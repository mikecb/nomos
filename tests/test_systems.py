from __future__ import annotations

import pytest

from nomos import reconcile, rules, systems
from nomos.collect import lit
from nomos.store import Assertion
from tests.test_rules import NORMS, opa  # noqa: F401

G = "observed/test"
REPO = {"under": {"graph": G, "key": "repo"}}


def thing(key, class_, **facts):
    out = [Assertion("+", key, class_, "t", "s1", "name", False, lit(key))]
    for pred, value in facts.items():
        is_item = isinstance(value, tuple)
        out.append(
            Assertion(
                "+", key, class_, "t", "s1", pred, is_item, value[0] if is_item else lit(value)
            )
        )
    return out


def estate(*more):
    return (
        thing("repo", "Repository")
        + thing("flow", "Workload", part_of=("repo",))
        + thing("job", "Workload", part_of=("flow",))
        + thing("other", "Repository")
        + thing("ana", "Person")
        + [a for m in more for a in m]
    )


def members(store, id_):
    return {
        r[0]
        for r in store.conn.execute(
            "SELECT coalesce(r.key, i.key) FROM system_member m JOIN item i ON i.id = m.view "
            "LEFT JOIN view_anchor a ON a.view = i.id LEFT JOIN item r ON r.id = a.anchor "
            "WHERE m.system = %s",
            (id_,),
        )
    }


def test_a_candidate_places_nothing_until_confirmed(store):
    store.collect(G, ["s1"], estate())
    id_ = systems.propose(store, "shop", REPO, by="agent:discovery")
    systems.place(store)
    assert members(store, id_) == set()
    assert systems.listing(store)[0]["identifier"] is None

    with pytest.raises(ValueError, match="no owner"):
        systems.confirm(store, id_, by="ana")
    key = systems.confirm(store, id_, by="ana", owner=store.item_id(G, "ana"))
    assert key.startswith("sys_")
    assert members(store, id_) == {"repo", "flow", "job"}


def test_membership_follows_the_estate(store):
    store.collect(G, ["s1"], estate())
    id_ = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "ana"))
    key = systems.confirm(store, id_, by="ana")
    store.collect(G, ["s1"], estate(thing("deploy", "Workload", part_of=("repo",))))
    assert systems.place(store)["placed"] == 1
    assert "deploy" in members(store, id_)
    # Renamed and re-ruled, it is still the same system.
    systems.amend(store, id_, "ana", name="storefront", rule={"class": "Repository"})
    assert members(store, id_) == {"repo", "other"}
    assert systems.identifier(store, id_) == key
    systems.retire(store, id_, "ana")
    assert members(store, id_) == set()
    assert systems.identifier(store, id_) == key


def test_a_rule_can_select_by_kind_and_value(store):
    store.collect(
        G,
        ["s1"],
        thing("a", "Datastore", env="prod")
        + thing("b", "Datastore", env="test")
        + thing("ana", "Person"),
    )
    rule = {"class": "Datastore", "where": {"env": "prod"}}
    id_ = systems.propose(store, "ledger", rule, by="ana", owner=store.item_id(G, "ana"))
    systems.confirm(store, id_, by="ana")
    assert members(store, id_) == {"a"}


def test_a_system_gives_its_members_an_owner_and_a_place(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "inventory", opa), "ana")
    store.collect(G, ["s1"], estate())
    rules.evaluate(store, opa)
    state = {(n.rsplit(".", 1)[-1], k): r for n, k, r, _ in rules.results(store)}
    assert {state["owned", k] for k in ("repo", "flow", "job", "other")} == {"deviates"}
    assert {state["placed", k] for k in ("repo", "flow", "job", "other")} == {"deviates"}

    id_ = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "ana"))
    systems.confirm(store, id_, by="ana")
    counts = rules.evaluate(store, opa)
    assert counts["resolved"] == 6
    state = {(n.rsplit(".", 1)[-1], k): r for n, k, r, _ in rules.results(store)}
    assert state["owned", "job"] == state["placed", "job"] == "conforms"
    assert state["owned", "other"] == state["placed", "other"] == "deviates"
    # The view says so too: the member is part of the system.
    job = reconcile.view_item(store, G, "job")
    system = systems.identifier(store, id_)
    assert ("part_of", system) in {(f.predicate, f.o) for f in store.facts(job)}


def test_candidates_are_suggested_once_for_each_repository(store):
    store.collect(G, ["s1"], estate(thing("lib", "Repository", owned_by=("ana",))))
    made = systems.suggest(store)
    assert len(made) == 3
    assert systems.suggest(store) == []
    by_name = {s["name"]: s for s in systems.listing(store)}
    assert by_name["lib"]["owner"] == "ana"  # the declared owner of the code
    assert by_name["repo"]["owner"] is None
    assert {s["state"] for s in by_name.values()} == {"candidate"}
