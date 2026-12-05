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
    assert len(norms) == 50
    hub = [n for n in norms if n.name.startswith("nomos.norms.github.")]
    assert len(hub) == 9
    assert all("archived" in n.reads or "state" in n.reads for n in hub)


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


# -- what lies around an item -------------------------------------------------

AROUND = """# METADATA
# title: Applications keep their data encrypted
# custom:
#   nomos:
#     select: {class: Application}
#     needs:
#       stores: {follow: [stores_in], class: Datastore, reads: {encrypted: one}}
#     severity: high
package nomos.norms.test.app_data

deviation contains d if {
	some store in input.needs.stores
	store.attrs.encrypted == false
	d := {"reason": sprintf("%s is not encrypted", [store.label])}
}
"""


def app(*stores):
    return [
        Assertion("+", "app", "Application", "svc", "s1", "stores_in", True, k) for k in stores
    ] + [Assertion("+", "app", "Application", "svc", "s1", "name", False, lit("shop"))]


def test_a_rule_can_be_shown_what_an_item_is_related_to(store, opa, tmp_path):
    (tmp_path / "around.rego").write_text(AROUND)
    rules.adopt(store, rules.load_norms(tmp_path, opa), "ana")
    store.collect(G, ["s1"], app("db1", "db2") + db("db1", True) + db("db2", False))
    assert rules.evaluate(store, opa)["deviates"] == 1
    assert rules.findings(store)[0]["deviations"] == [{"reason": "db2 is not encrypted"}]
    store.collect(G, ["s1"], app("db1", "db2") + db("db1", True) + db("db2", True))
    assert rules.evaluate(store, opa)["conforms"] == 1


def test_a_neighbour_out_of_sight_makes_the_result_unknown(store, opa, tmp_path):
    (tmp_path / "around.rego").write_text(AROUND)
    rules.adopt(store, rules.load_norms(tmp_path, opa), "ana")
    # db2 is named and never read: a lead.
    store.collect(G, ["s1"], app("db1", "db2") + db("db1", True))
    assert rules.evaluate(store, opa)["unknown"] == 1
    assert rules.results(store)[0][3] == ["needs.stores"]


def owned(opa):
    return [n for n in rules.load_norms(NORMS / "inventory", opa) if n.name.endswith(".owned")]


def thing(key, class_="Datastore", scope="s1", **edges):
    out = [Assertion("+", key, class_, "t", scope, "name", False, lit(key))]
    for pred, target in edges.items():
        out.append(Assertion("+", key, class_, "t", scope, pred, True, target))
    return out


def test_an_item_nobody_owns_is_a_finding(store, opa):
    rules.adopt(store, owned(opa), "ana")
    store.collect(G, ["s1"], thing("db1") + thing("team", "Team"))
    rules.evaluate(store, opa)
    (f,) = rules.findings(store)
    assert (f["item"], rules.results(store)[0][2]) == ("db1", "deviates")
    kind = store.conn.execute("SELECT kind FROM finding").fetchone()[0]
    assert kind == "unowned"

    store.collect(G, ["s1"], thing("db1", owned_by="team") + thing("team", "Team"))
    assert rules.evaluate(store, opa)["resolved"] == 1


def test_ownership_is_inherited_from_what_an_item_is_part_of(store, opa):
    rules.adopt(store, owned(opa), "ana")
    store.collect(
        G,
        ["s1"],
        thing("db1", part_of="app")
        + thing("app", "Application", owned_by="team")
        + thing("team", "Team"),
    )
    counts = rules.evaluate(store, opa)
    assert (counts["conforms"], counts["deviates"]) == (2, 0)


def test_an_owner_stated_from_the_other_end_counts(store, opa):
    rules.adopt(store, owned(opa), "ana")
    store.collect(G, ["s1"], thing("db1") + thing("team", "Team", owns="db1"))
    assert rules.evaluate(store, opa)["conforms"] == 1


def test_a_parent_never_read_leaves_ownership_unknown(store, opa):
    rules.adopt(store, owned(opa), "ana")
    # db1 is part of an account that no source has described.
    store.collect(G, ["s1"], thing("db1", part_of="account-7"))
    counts = rules.evaluate(store, opa)
    assert (counts["unknown"], counts["deviates"]) == (1, 0)


def test_only_a_norm_that_declares_today_is_shown_it(store, opa, tmp_path):
    rules.adopt(store, norm(tmp_path, opa), "ana")
    store.collect(G, ["s1"], db("db1", False))
    rules.evaluate(store, opa)
    store.clock.now += timedelta(days=1)
    store.collect(G, ["s1"], db("db1", False))
    assert rules.evaluate(store, opa)["unchanged"] == 1  # the date is not part of its input

    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "n.rego").write_text(
        RULE.replace("PERSIST", "0s")
        .replace("REASON", "x")
        .replace("#     severity", "#     today: daily\n#     severity", 1)
    )
    with pytest.raises(ValueError, match="`today` is either declared true"):
        rules.load_norms(tmp_path / "bad", opa)


def test_a_step_that_follows_nothing_is_refused(opa, tmp_path):
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "n.rego").write_text(
        RULE.replace("PERSIST", "0s")
        .replace("REASON", "x")
        .replace(
            "#     severity",
            "#     needs:\n#       x: {steps: [{class: Person}]}\n#     severity",
            1,
        )
    )
    with pytest.raises(ValueError, match="each step of `x` follows something"):
        rules.load_norms(tmp_path / "bad", opa)


def test_an_opa_too_old_to_say_where_a_module_is_is_named(tmp_path):
    import json

    old = tmp_path / "opa"
    entry = {"annotations": {"scope": "package", "custom": {"nomos": {"severity": "low"}}},
             "path": [{"value": "data"}, {"value": "x"}]}  # fmt: skip
    old.write_text(f"#!/bin/sh\necho '{json.dumps({'annotations': [entry]})}'\n")
    old.chmod(0o755)
    with pytest.raises(RuntimeError, match=f"tested with OPA {rules.OPA_VERSION}"):
        rules.load_norms(tmp_path, str(old))
