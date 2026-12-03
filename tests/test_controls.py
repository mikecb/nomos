from __future__ import annotations

import json
from datetime import timedelta

import pytest

from nomos import auth, controls, decide, feeds, rules, systems
from nomos.collect import lit, pallas
from nomos.store import Assertion
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_systems import REPO, G, estate, thing

FLAG = """# METADATA
# title: Workloads are flagged ok
# custom:
#   nomos:
#     select: {class: Workload}
#     reads: {ok: one}
#     severity: high
package nomos.norms.test.flag

deviation contains d if {
	input.item.attrs.ok == false
	d := {"reason": "not ok", "cites": ["ok"]}
}
"""

PRIVATE = """# METADATA
# title: Repositories are private
# custom:
#   nomos:
#     select: {class: Repository}
#     reads: {private: one}
#     severity: high
package nomos.norms.test.private

deviation contains d if {
	input.item.attrs.private == false
	d := {"reason": "public", "cites": ["private"]}
}
"""

FLAG_N, PRIVATE_N = "nomos.norms.test.flag", "nomos.norms.test.private"


def facts(job_ok=True, private=True):
    """repo (a Repository) holds flow and job (Workloads). ana owns the
    system and the sub-controls; bob is someone else."""
    return estate(
        thing("ana", "Person", verified_email="ana@example.org"),
        thing("bob", "Person", verified_email="bob@example.org"),
        [
            Assertion("+", "flow", "Workload", "t", "s1", "ok", False, lit(True)),
            Assertion("+", "job", "Workload", "t", "s1", "ok", False, lit(job_ok)),
            Assertion("+", "repo", "Repository", "t", "s1", "private", False, lit(private)),
        ],
    )


def expectation(system, sub="CC-1", relevant=("Repository", "Workload"), **more):
    """A record as Pallas's expected-controls feed gives it (its FEEDS 2.1)."""
    return {
        "type": "record",
        "system_id": system,
        "sub_control": {
            "id": sub,
            "statement": "Things are checked",
            "type": "detective",
            "relevant_kinds": list(relevant),
            "owner": {"email": "Ana@Example.org", "person": None},
        },
        "common_control": {"id": "CC", "name": "Checking"},
        "basis": "policy",
        "effective_from": "2026-01-01",
        "provisional": False,
        "provisional_because": None,
        "exception": None,
        "system_owner": {"email": "ana@example.org", "person": None},
        "provenance": [],
        "since_cursor": "1",
    } | more


def snapshot(feed, *records, count=None):
    head = {"type": "header", "feed": feed, "schema": 1, "kind": "snapshot", "cursor": "9",
            "as_of": "2026-12-03", "generated_at": "2026-12-03T00:00:00Z"}  # fmt: skip
    end = {"type": "end", "cursor": "9", "count": len(records) if count is None else count,
           "more": False}  # fmt: skip
    return [head, *records, end]


def read(store, tmp_path, *lines):
    path = tmp_path / "expected.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot("expected-controls", *lines)))
    return pallas.collect(store, pallas.file_fetch(str(path)))


@pytest.fixture
def shop(store, tmp_path, opa):  # noqa: F811
    (tmp_path / "norms").mkdir()
    (tmp_path / "norms" / "flag.rego").write_text(FLAG)
    (tmp_path / "norms" / "private.rego").write_text(PRIVATE)
    rules.adopt(store, rules.load_norms(tmp_path / "norms", opa), "ana")
    store.collect(G, ["s1"], facts())
    id_ = systems.propose(store, "shop", REPO, by="t")
    sys_ = systems.confirm(store, id_, by="ana", owner=store.item_id(G, "ana"))
    rules.evaluate(store, opa)
    return sys_


def result(store, sys_, sub="CC-1"):
    return controls.results(store).get((sys_, sub))


def as_(store, issuer, name, **kw):  # noqa: F811
    return principal(store, issuer, email=f"{name}@example.org", **kw)


def bind(store, issuer, sub, class_, norm):  # noqa: F811
    b = decide.propose_binding(store, as_(store, issuer, "bob"), sub, class_, [norm], "it checks")
    decide.decide_binding(store, as_(store, issuer, "ana"), controls.binding_id(b), True)
    return b


def test_pallas_is_read_as_a_source(store, tmp_path):
    lines = [expectation("sys_A"), expectation("acme", "X")]
    stats, reading = read(store, tmp_path, *lines)
    assert reading.expected == 1 and len(reading.skipped) == 1
    (e,) = controls.expected(store)
    assert e["owner_email"] == "ana@example.org" and e["relevant_to"] == ["Repository", "Workload"]
    assert (e["basis"], e["provisional"]) == ("policy", False)

    # A snapshot cut short, or of another feed, is refused, and closes nothing.
    path = tmp_path / "short.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot("expected-controls",
                    expectation("sys_A"))[:-1]))  # fmt: skip
    with pytest.raises(pallas.Incomplete):
        pallas.collect(store, pallas.file_fetch(str(path)))
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot("expected-controls",
                    count=3)))  # fmt: skip
    with pytest.raises(pallas.Incomplete):
        pallas.collect(store, pallas.file_fetch(str(path)))
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot("acknowledgements")))
    with pytest.raises(pallas.Unreadable, match="not expected-controls"):
        pallas.collect(store, pallas.file_fetch(str(path)))
    assert len(controls.expected(store)) == 1

    # Pallas names no kinds: none is owed a binding.
    read(store, tmp_path, expectation("sys_A", relevant=()) | {"sub_control": {"id": "CC-1",
         "relevant_kinds": None, "owner": None}})  # fmt: skip
    assert controls.expected(store)[0]["relevant_to"] == []
    # Pallas stops expecting it: its facts close.
    stats, _ = read(store, tmp_path)
    assert stats.closed > 0 and controls.expected(store) == []


def test_unbound_then_partial_then_conforms(store, tmp_path, shop, issuer, opa):  # noqa: F811
    read(store, tmp_path, expectation(shop))
    r = result(store, shop)
    assert (r["result"], r["unbound_reason"]) == ("unbound", "no_binding")
    assert r["unbound_classes"] == ["Repository", "Workload"]

    # Proposed is not bound.
    b = decide.propose_binding(
        store, as_(store, issuer, "bob", actor="agent:norms"), "CC-1", "Workload", [FLAG_N], "ok"
    )
    assert result(store, shop)["result"] == "unbound"
    decide.decide_binding(store, as_(store, issuer, "ana"), controls.binding_id(b), True)
    r = result(store, shop)
    assert (r["result"], r["unbound_classes"], r["unbound_reason"]) == (
        "partial", ["Repository"], "no_binding",
    )  # fmt: skip
    assert r["bindings"] == [
        {"binding": b, "version": 1, "class": "Workload", "result": "conforms"}
    ]
    assert r["coverage"] == {"in_scope": 2, "evaluated": 2, "deviating": 0, "unknown": 0}

    bind(store, issuer, "CC-1", "Repository", PRIVATE_N)
    assert result(store, shop)["result"] == "conforms"
    assert {e["sources"][0] for e in result(store, shop)["evidence"]} == {"test"}


def test_a_deviation_wins_and_names_its_findings(store, tmp_path, shop, issuer, opa):  # noqa: F811
    read(store, tmp_path, expectation(shop))
    bind(store, issuer, "CC-1", "Workload", FLAG_N)
    store.collect(G, ["s1"], facts(job_ok=False))
    rules.evaluate(store, opa)
    r = result(store, shop)
    assert r["result"] == "deviates" and r["coverage"]["deviating"] == 1
    (ev,) = r["evidence"]
    assert ev["norm"].startswith("nrm_") and len(ev["findings"]) == 1
    # And the finding says which sub-control it bears on.
    lines = feeds.changes(store, "findings")
    assert lines[-1]["record"]["sub_controls"] == ["CC-1"]


def test_a_norm_retired_or_nothing_evaluated_is_unknown(store, tmp_path, shop, issuer, opa):  # noqa: F811
    read(store, tmp_path, expectation(shop, relevant=()))
    bind(store, issuer, "CC-1", "Workload", FLAG_N)
    rules.retire(store, FLAG_N)
    assert result(store, shop)["result"] == "unknown"


def test_exceptions_and_dates(store, tmp_path, shop, issuer):  # noqa: F811
    day = lambda n: (store.clock() + timedelta(days=n)).date().isoformat()  # noqa: E731
    read(
        store,
        tmp_path,
        expectation(shop, "CC-1", exception={"id": "EXC-1", "until": day(30)}),
        expectation(shop, "CC-2", exception={"id": "EXC-2", "until": day(-1)}),
        expectation(shop, "CC-4", exception={"id": "EXC-4", "until": day(0)}),
        expectation(shop, "CC-3", effective_from=day(30)),
        expectation("sys_UNKNOWN", "CC-1"),
    )
    got = controls.results(store)
    assert got[(shop, "CC-1")]["exception"] == "EXC-1"
    assert got[(shop, "CC-2")]["exception"] is None
    # An exception holds through the day it runs until.
    assert got[(shop, "CC-4")]["exception"] == "EXC-4"
    # Not yet in effect, and a system Nomos does not have: nothing is said.
    assert set(got) == {(shop, "CC-1"), (shop, "CC-2"), (shop, "CC-4")}


def test_only_the_sub_control_owner_decides(store, tmp_path, shop, issuer):  # noqa: F811
    read(store, tmp_path, expectation(shop))
    bob = as_(store, issuer, "bob")
    with pytest.raises(ValueError, match="does not look at a Repository"):
        decide.propose_binding(store, bob, "CC-1", "Repository", [FLAG_N], "x")
    with pytest.raises(ValueError, match="no adopted norm"):
        decide.propose_binding(store, bob, "CC-1", "Workload", ["nomos.norms.none"], "x")
    b = controls.binding_id(decide.propose_binding(store, bob, "CC-1", "Workload", [FLAG_N], "x"))
    with pytest.raises(ValueError, match="already has a proposal"):
        decide.propose_binding(store, bob, "CC-1", "Workload", [FLAG_N], "x")
    with pytest.raises(auth.Forbidden, match="sub-control's owner"):
        decide.decide_binding(store, bob, b, True)
    with pytest.raises(auth.Forbidden, match="not an agent"):
        decide.decide_binding(store, as_(store, issuer, "ana", actor="agent:x"), b, True)
    decide.decide_binding(store, as_(store, issuer, "ana"), b, False)
    assert result(store, shop)["result"] == "unbound"
    decide.mark_unbindable(store, as_(store, issuer, "ana"), "CC-1", "no_source")
    assert result(store, shop)["unbound_reason"] == "no_source"
    actions = [d["action"] for d in decide.ledger(store)]
    assert actions[:3] == ["mark_unbindable", "refuse_binding", "propose_binding"]


def test_a_new_version_replaces_the_old(store, tmp_path, shop, issuer):  # noqa: F811
    read(store, tmp_path, expectation(shop, relevant=("Workload",)))
    b = controls.binding_id(bind(store, issuer, "CC-1", "Workload", FLAG_N))
    bind(store, issuer, "CC-1", "Workload", FLAG_N)
    states = [v["state"] for v in controls.binding(store, b)["versions"]]
    assert states == ["retired", "approved"]
    assert result(store, shop)["bindings"][0]["version"] == 2
    decide.retire_binding(store, as_(store, issuer, "ana"), b)
    assert result(store, shop)["result"] == "unbound"


def test_the_feed(store, tmp_path, shop, issuer, opa):  # noqa: F811
    read(store, tmp_path, expectation(shop, relevant=("Workload",)))
    bind(store, issuer, "CC-1", "Workload", FLAG_N)
    feeds.publish(store)
    (line,) = feeds.changes(store, "control-results")
    assert line["key"] == {"system": shop, "sub_control": "CC-1"}
    assert line["record"]["result"] == "conforms" and line["record"]["since"]
    since = line["record"]["since"]

    # Nothing changed: no line, however often it is checked.
    assert feeds.publish(store)["control-results"] == 0
    # Coverage moves but the result holds: a line, with the same since.
    store.collect(G, ["s1"], facts() + thing("job2", "Workload", part_of=("repo",)))
    systems.place(store)
    rules.evaluate(store, opa)
    last = feeds.changes(store, "control-results")[-1]
    assert last["record"]["coverage"]["in_scope"] == 3 and last["record"]["since"] == since

    store.clock.now += timedelta(hours=1)
    store.collect(G, ["s1"], facts(job_ok=False) + thing("job2", "Workload", part_of=("repo",)))
    rules.evaluate(store, opa)
    last = feeds.changes(store, "control-results")[-1]
    assert last["record"]["result"] == "deviates" and last["record"]["since"] != since

    # Pallas stops expecting it: the line is retired.
    read(store, tmp_path)
    feeds.publish(store)
    last = feeds.changes(store, "control-results")[-1]
    assert last["op"] == "retire"
    assert feeds.snapshot(store, "control-results")[0]["op"] == "retire"
