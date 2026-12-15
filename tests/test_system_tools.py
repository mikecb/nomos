"""Proposing a system, and an owner's word on its attributes (TOOLS 2.4)."""

from __future__ import annotations

import pytest

from nomos import decide, feeds, systems
from tests.test_answers import PLACED, G, rec, w2  # noqa: F401
from tests.test_auth import issuer, principal  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_tools import item_key, use, world  # noqa: F401


def keyed(k: str) -> dict:
    return {"idempotency_key": k, "rationale": "r"}


def proposed(store, issuer, **args):  # noqa: F811
    """propose_system as bob, or `_by`; `name` is the tool's, not use()'s."""
    from nomos import tools

    by, actor = args.pop("_by", "bob"), args.pop("_actor", None)
    p = principal(store, issuer, email=f"{by}@example.org", actor=actor)
    try:
        return tools.call(store, p, "propose_system", args | keyed(f"p-{len(args)}-{by}"))
    except tools.ToolError as e:
        return e.payload()


def test_a_system_is_proposed_to_its_likely_owner(store, world, issuer):  # noqa: F811
    other, bob = item_key(store, "other"), item_key(store, "bob")
    got = proposed(store, issuer, name="Other", rule={"under": other}, owner=bob,
                   evidence="w2 is part of the repository other", _actor="agent:x")  # fmt: skip
    assert got["outcome"] == "proposed" and got["to"]["id"] == bob and not got["unclaimed"]
    # The repository and the workload in it, neither in a system yet.
    assert (got["would_hold"], got["in_no_system_now"]) == (2, 2)
    cid = got["system"]
    (row,) = [r for r in systems.listing(store) if str(r["id"]) == cid]
    assert row["state"] == "candidate" and row["rule"] == {"under": {"graph": G, "key": "other"}}
    assert row["proposed_by"] == "agent:x"
    # It waits on bob, as a candidate proposed to him; nothing is placed.
    listed = use(store, issuer, "bob", "list_systems")["systems"]
    assert [s["system"] for s in listed if not s.get("unclaimed")] == [int(cid)]
    assert use(store, issuer, "bob", "get_system", system=cid)["owner"]["id"] == bob
    assert not store.conn.execute("SELECT 1 FROM system_member").fetchone()

    # The same rule twice is refused, saying which.
    again = proposed(store, issuer, name="Again", rule={"under": other}, evidence="e", _by="cy")
    assert again["error"] == "invalid_input" and f"candidate {cid}" in again["message"]
    # bob confirms it, and it holds what it said it would.
    ident = use(store, issuer, "bob", "confirm_system", system=int(cid), **keyed("c"))["system"]
    assert use(store, issuer, "bob", "get_system", system=ident)["members"] == 2


def test_what_a_proposal_may_name(store, world, issuer):  # noqa: F811
    db9, acct = item_key(store, "db9"), item_key(store, "acct")
    # Nothing the caller cannot see.
    got = proposed(store, issuer, name="x", rule={"under": db9}, evidence="e")
    assert got["error"] == "not_found"
    # An owner is a person.
    got = proposed(store, issuer, name="x", rule={"class": "Workload"}, owner=acct, evidence="e")
    assert (got["error"], got["field"]) == ("invalid_input", "owner")
    for bad in ({"label": "x"}, {"under": 3}, {"any": []}, {"class": "Workload", "where": 1}):
        got = proposed(store, issuer, name="x", rule=bad, evidence="e")
        assert (got["error"], got["field"]) == ("invalid_input", "rule"), bad
    got = proposed(store, issuer, name="x", rule={"class": "Nothing"}, evidence="e")
    assert "holds nothing" in got["message"]
    # With no likely owner it is unclaimed: anyone may take it.
    got = proposed(store, issuer, name="Workloads", evidence="e",
                   rule={"any": [{"class": "Workload"}, {"class": "Datastore"}]})  # fmt: skip
    assert got["unclaimed"] and got["to"] is None
    # Counted whole, and what bob may not see (db9, which only cy owns) counted apart.
    assert got["would_hold"] > got["not_visible"] >= 1


@pytest.fixture
def confirmed(store, world, issuer):  # noqa: F811
    (cid,) = [c for c in systems.suggest(store) if any(
        r["id"] == c and r["owner"] for r in systems.listing(store))]  # fmt: skip
    return use(store, issuer, "bob", "confirm_system", system=cid, **keyed("c"))["system"]


def attribute(store, issuer, who, ident, attr, value, k="a", **extra):  # noqa: F811
    return use(store, issuer, who, "assert_attribute", system=ident, attribute=attr, value=value,
               **keyed(k), **extra)  # fmt: skip


def test_an_owner_states_what_their_system_is(store, confirmed, issuer):  # noqa: F811
    got = attribute(store, issuer, "bob", confirmed, "data_kinds", '["personal", "cardholder"]')
    assert got["outcome"] == "applied" and got["basis"] == "asserted" and got["before"] is None
    assert got["value"] == ["personal", "cardholder"]
    got = attribute(store, issuer, "bob", confirmed, "hosted_in", '["DE", "IE"]', k="b")
    assert got["value"] == ["DE", "IE"]
    got = attribute(store, issuer, "bob", confirmed, "customer_facing", "true", k="c")
    assert got["value"] is True
    got = attribute(store, issuer, "bob", confirmed, "criticality", "tier_1", k="d")
    assert got["value"] == "tier_1"
    # Stating it again replaces it, and says what it replaced.
    got = attribute(store, issuer, "bob", confirmed, "data_kinds", '["health"]', k="e")
    assert got["before"]["observed"]["untrusted_value"] == ["personal", "cardholder"]
    assert decide.ledger(store)[0]["action"] == "assert_attribute"

    # It is what the catalog publishes, with its basis.
    record = feeds._catalog(store)[confirmed][1]["attributes"]
    assert record["data_kinds"]["value"] == ["health"] and record["data_kinds"]["basis"] == (
        "asserted"
    )
    assert record["serves"]["basis"] == "absent"
    # And what is inferred does not replace it.
    (sid,) = [r["id"] for r in systems.listing(store) if r["identifier"] == confirmed]
    with pytest.raises(ValueError, match="asserted by the owner"):
        systems.amend(store, sid, "inference",
                      attributes={"data_kinds": {"value": ["personal"], "basis": "inferred"}})  # fmt: skip


def test_only_the_owner_and_only_in_form(store, confirmed, issuer):  # noqa: F811
    for attr, bad in (
        ("data_kinds", '["Personal"]'),
        ("data_kinds", '"personal"'),
        ("hosted_in", '["de"]'),
        ("serves", '["DE", "DE"]'),
        ("customer_facing", '"yes"'),
        ("criticality", '"tier_9"'),
    ):
        got = attribute(store, issuer, "bob", confirmed, attr, bad, k=f"{attr}{bad}")
        assert (got["error"], got["field"]) == ("invalid_input", "value"), (attr, bad)
    got = attribute(store, issuer, "bob", confirmed, "owner", '"x"')
    assert got["field"] == "attribute"
    # Not an agent acting for the owner.
    got = attribute(store, issuer, "bob", confirmed, "contains_ai", "false", _actor="agent:x")
    assert got["error"] == "not_permitted_for_tier"
    # cy sees the system (what it holds is in cy's organisation) but does
    # not own it, so may not say what it is; Nomos's owners may.
    got = attribute(store, issuer, "cy", confirmed, "contains_ai", "false")
    assert got["error"] == "not_permitted_for_tier" and "owner" in got["message"]
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    got = attribute(store, issuer, "dee", confirmed, "contains_ai", "false", k="nomos-owner")
    assert got["outcome"] == "applied"


def test_a_candidate_is_described_as_it_is_confirmed(store, world, issuer):  # noqa: F811
    made = systems.suggest(store)
    got = attribute(store, issuer, "bob", str(made[0]), "contains_ai", "false")
    assert (got["error"], got["field"]) == ("invalid_input", "system")


def amended(store, issuer, who, ident, k, _actor=None, **args):  # noqa: F811
    """amend_system as `who`; `name` is the tool's, as in proposed()."""
    from nomos import tools

    p = principal(store, issuer, email=f"{who}@example.org", actor=_actor)
    try:
        return tools.call(store, p, "amend_system", args | {"system": ident} | keyed(k))
    except tools.ToolError as e:
        return e.payload()


def test_a_system_is_split_by_its_owner(store, confirmed, issuer):  # noqa: F811
    other = item_key(store, "other")
    # What leaves is proposed first, as its own system: the workloads in `other`.
    got = proposed(store, issuer, name="Other workloads", owner=item_key(store, "bob"),
                   rule={"all": [{"under": other}, {"class": "Workload"}]},
                   evidence="w2 runs from other")  # fmt: skip
    assert got["would_hold"] == 1
    new = use(store, issuer, "bob", "confirm_system", system=int(got["system"]),
              **keyed("c2"))["system"]  # fmt: skip
    # Meanwhile w2 is in both, never in neither.
    assert use(store, issuer, "bob", "get_system", system=new)["members"] == 1
    assert use(store, issuer, "bob", "get_system", system=confirmed)["members"] == 2
    feeds.publish(store)
    seen = len(feeds.changes(store, "inventory-changes"))

    # Then the owner narrows the old one; its identifier stays.
    got = amended(store, issuer, "bob", confirmed, "a", name="Other repository",
                  rule={"under": other, "except": {"class": "Workload"}})  # fmt: skip
    assert got == {"outcome": "applied", "system": confirmed, "name": "Other repository",
                   "members": 1, "left": 1, "joined": 0}  # fmt: skip
    got = use(store, issuer, "bob", "get_system", system=confirmed)
    assert got["composition"] == [{"class": "Repository", "count": 1}]
    assert got["observed"]["untrusted_name"] == "Other repository"
    assert decide.ledger(store)[0]["action"] == "amend_system"
    # w2 leaving is published as a removal from the old system, which changed.
    feeds.publish(store)
    lines = feeds.changes(store, "inventory-changes")[seen:]
    assert sorted((x["record"]["type"], x["record"]["system"]) for x in lines
                  if x.get("record")) == [("asset.removed", confirmed),
                                          ("system.composition_changed", confirmed)]  # fmt: skip


def test_only_the_owner_amends_and_only_in_form(store, confirmed, issuer):  # noqa: F811
    other = item_key(store, "other")

    def amend(who, k, **args):
        return amended(store, issuer, who, confirmed, k, **args)

    assert amend("bob", "1")["field"] == "name"  # nothing to change
    assert amend("bob", "2", name=" ")["field"] == "name"
    for bad in ({"except": {"class": "Workload"}}, {"all": []}, {"all": [{"under": other}], "x": 1},
                {"under": other, "except": {"label": "x"}}):  # fmt: skip
        got = amend("bob", f"r{bad}", rule=bad)
        assert (got["error"], got["field"]) == ("invalid_input", "rule"), bad
    got = amend("bob", "3", rule={"under": other, "except": {"under": other}})
    assert "holds nothing" in got["message"]
    # Not an agent acting for the owner, and not someone else.
    assert amend("bob", "4", name="x", _actor="agent:x")["error"] == "not_permitted_for_tier"
    assert amend("cy", "5", name="x")["error"] == "not_permitted_for_tier"
    assert use(store, issuer, "bob", "get_system", system=confirmed)["members"] == 2
