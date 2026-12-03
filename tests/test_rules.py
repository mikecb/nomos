from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

import pytest

from nomos import reconcile, rules
from nomos.collect import lit
from nomos.store import Assertion

G = "observed/test"
NORMS = Path(__file__).parent.parent / "norms"

RULE = """# METADATA
# title: Datastores are encrypted
# custom:
#   nomos:
#     select: {class: Datastore, where: {retired: false}}
#     reads: {encrypted: one}
#     severity: high
#     persist: PERSIST
package nomos.norms.test.encrypted

deviation contains d if {
	input.item.attrs.encrypted == false
	d := {"reason": "REASON", "cites": ["encrypted"]}
}
"""


@pytest.fixture(scope="module")
def opa():
    try:
        return rules.find_opa()
    except RuntimeError:
        if os.environ.get("NOMOS_REQUIRE_OPA"):
            raise
        pytest.skip("no opa binary")


def norm(tmp_path, opa, persist="0s", reason="not encrypted"):
    (tmp_path / "encrypted.rego").write_text(
        RULE.replace("PERSIST", persist).replace("REASON", reason)
    )
    return rules.load_norms(tmp_path, opa)


def db(key, encrypted=None, retired=False):
    facts = [Assertion("+", key, "Datastore", "db", "s1", "retired", False, lit(retired))]
    if encrypted is not None:
        facts.append(
            Assertion("+", key, "Datastore", "db", "s1", "encrypted", False, lit(encrypted))
        )
    return facts


def state(store):
    return {key: result for _norm, key, result, _unknown in rules.results(store)}


def test_the_norms_in_the_repository_load(opa):
    norms = rules.load_norms(NORMS, opa)
    assert len(norms) == 9
    assert all(n.name.startswith("nomos.norms.github.") for n in norms)
    assert all("archived" in n.reads or "state" in n.reads for n in norms)


def test_a_deviation_opens_a_finding_and_a_fix_resolves_it(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False) + db("db2", True))
    counts = rules.evaluate(store, opa)
    assert (counts["deviates"], counts["conforms"], counts["opened"]) == (1, 1, 1)
    (f,) = rules.findings(store)
    assert (f["item"], f["severity"], f["why_opened"]) == ("db1", "high", "first evaluated")
    assert f["deviations"] == [{"reason": "not encrypted", "cites": ["encrypted"]}]
    # The finding cites the fact it rests on, in the view and in its source.
    assert store.conn.execute("SELECT count(*) FROM finding_cite").fetchone()[0] == 2

    assert rules.evaluate(store, opa)["unchanged"] == 2

    store.collect(G, ["s1"], db("db1", True) + db("db2", False))
    counts = rules.evaluate(store, opa)
    assert (counts["opened"], counts["resolved"]) == (1, 1)
    (f,) = rules.findings(store)
    assert (f["item"], f["why_opened"]) == ("db2", "a fact changed")
    resolved = rules.findings(store, "resolved")
    assert [(r["item"], r["why_resolved"]) for r in resolved] == [("db1", "conforms")]


def test_what_was_not_read_is_unknown_and_never_a_pass(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1"), uncovered=["encrypted"])
    counts = rules.evaluate(store, opa)
    assert (counts["unknown"], counts["conforms"], counts["opened"]) == (1, 0, 0)
    assert rules.results(store)[0][3] == ["encrypted"]

    # Once it can be read, what was already there shows.
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)
    assert rules.findings(store)[0]["why_opened"] == "coverage arrived"


def test_a_fact_known_to_be_absent_is_not_unknown(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1"))
    assert rules.evaluate(store, opa)["conforms"] == 1


def test_losing_sight_of_a_deviation_does_not_close_it(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)
    # The next read is refused the setting: the old fact stays, unknown now.
    store.collect(G, ["s1"], db("db1"), uncovered=["encrypted"])
    counts = rules.evaluate(store, opa)
    assert (counts["unknown"], counts["resolved"]) == (1, 0)
    assert len(rules.findings(store)) == 1


def test_facts_not_read_for_too_long_are_unknown(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", True))
    assert state(store) == {} and rules.evaluate(store, opa)["conforms"] == 1
    store.clock.now += rules.STALE_AFTER
    assert rules.evaluate(store, opa)["unknown"] == 1


def test_an_item_outside_the_scope_is_not_evaluated(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)
    store.collect(G, ["s1"], db("db1", False, retired=True))
    assert rules.evaluate(store, opa)["resolved"] == 1
    assert state(store) == {}
    assert rules.findings(store, "resolved")[0]["why_resolved"] == "the item left the norm's scope"


def test_an_item_that_disappears_takes_its_finding_with_it(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False) + db("db2", True))
    rules.evaluate(store, opa)
    store.collect(G, ["s1"], db("db2", True))
    assert rules.evaluate(store, opa)["resolved"] == 1
    assert state(store) == {"db2": "conforms"}


def test_a_changed_norm_closes_findings_under_the_old_one(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)
    out = rules.adopt(store, norm(tmp_path, opa, reason="stored in the clear"), "ana")
    assert out["changed"] == ["nomos.norms.test.encrypted"]
    counts = rules.evaluate(store, opa)
    assert (counts["resolved"], counts["opened"]) == (1, 1)
    assert rules.findings(store, "resolved")[0]["why_resolved"] == "the norm changed"
    (f,) = rules.findings(store)
    assert f["why_opened"] == "the norm changed"
    assert f["deviations"][0]["reason"] == "stored in the clear"


def test_a_retired_norm_closes_its_findings(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)
    assert rules.retire(store, "nomos.norms.test.encrypted")
    assert rules.evaluate(store, opa)["resolved"] == 1
    assert state(store) == {}


def test_a_result_must_last_before_a_finding_opens_or_closes(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa, persist="30m"), "ana")
    store.collect(G, ["s1"], db("db1", False))
    assert rules.evaluate(store, opa)["opened"] == 0
    store.clock.now += timedelta(minutes=10)
    assert rules.evaluate(store, opa)["opened"] == 0
    store.clock.now += timedelta(minutes=30)
    assert rules.evaluate(store, opa)["opened"] == 1

    # A fix that does not last does not close it.
    store.collect(G, ["s1"], db("db1", True))
    assert rules.evaluate(store, opa)["resolved"] == 0
    store.collect(G, ["s1"], db("db1", False))
    store.clock.now += timedelta(minutes=40)
    assert rules.evaluate(store, opa)["resolved"] == 0
    assert len(rules.findings(store)) == 1

    store.collect(G, ["s1"], db("db1", True))
    rules.evaluate(store, opa)
    store.clock.now += timedelta(minutes=40)
    assert rules.evaluate(store, opa)["resolved"] == 1


def test_thinning_keeps_a_fact_a_finding_cites(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.mark_churn("encrypted")
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)  # the finding cites this version, in source and view
    for encrypted in (True, False, True):  # each closed within the hour
        store.collect(G, ["s1"], db("db1", encrypted))
        reconcile.reconcile(store)
    assert store.counts()["fact_history"] == 6
    store.thin(store.clock() + timedelta(days=62))
    kept = store.conn.execute(
        "SELECT count(*) FROM fact_history h JOIN finding_cite c "
        "ON c.s = h.s AND c.p = h.p AND c.valid_from = h.valid_from AND c.o = h.o"
    ).fetchone()[0]
    assert kept == 2
    assert store.counts()["fact_history"] == 2
