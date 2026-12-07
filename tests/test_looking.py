"""The tools that look closer: explain_view, get_history, diff, find_path,
evaluate, get_system, and assert_not_same (TOOLS 2.2, 2.4, 2.5, 2.6)."""

from __future__ import annotations

import pytest

from nomos import decide, proposals, reconcile, rules, systems, tools
from nomos.collect import lit
from nomos.store import Assertion
from tests.test_answers import PLACED, G, rec, w2  # noqa: F401
from tests.test_answers import world as estate
from tests.test_auth import issuer, principal  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_tools import item_key, use, world  # noqa: F401

G2 = "test/other-source"

TIERED = """# METADATA
# title: Workloads are tier one
# custom:
#   nomos:
#     select: {class: Workload}
#     reads:
#       tier: one
#     severity: low
package nomos.norms.test.tiered

deviation contains d if {
	input.item.attrs.tier != 1
	d := {"reason": "it is not tier one", "cites": ["tier"]}
}
"""


def w2_tier(value) -> list:
    return [Assertion("+", "w2", "Workload", "t", "s1", "tier", False, lit(value))]


def account_id(key: str, value: str, graph_scope: str = "s1") -> list:
    return [Assertion("+", key, "Account", "t", graph_scope, "account_id", False, lit(value))]


@pytest.fixture
def joined(store, world):  # noqa: F811
    """bob's account `acct`, and a record of it in a second source, `acct2`,
    joined by the AWS account id they share. Each names it differently."""
    store.collect(G, ["s1"], estate() + account_id("acct", "111"))
    store.collect(
        G2,
        ["s9"],
        [Assertion("+", "acct2", "Account", "t", "s9", "name", False, lit("acct2"))]
        + account_id("acct2", "111", "s9"),
    )
    reconcile.reconcile(store)
    return reconcile.view_item(store, G, "acct")


def test_where_each_value_came_from(store, joined, issuer):  # noqa: F811
    acct = item_key(store, "acct")
    assert reconcile.view_item(store, G2, "acct2") == joined
    got = use(store, issuer, "bob", "explain_view", item=acct)
    assert {r["source"] for r in got["records"]} == {G, G2}
    (link,) = [x for x in got["links"] if x["joins_this_item"]]
    assert link["same"] and link["by_rule"] == "aws-account-by-id" and not link["blocked"]
    # Neither source is ranked, so neither wins `name` over the other.
    name = got["attributes"]["name"]
    assert name["tied"] and {c["observed"]["untrusted_value"] for c in name["claims"]} == {
        "acct",
        "acct2",
    }
    assert sorted(name["observed"]["untrusted_value"]) == ["acct", "acct2"]

    # Ranked, the better source wins, and says so.
    reconcile.rank_source(store, G, 1)
    reconcile.rank_source(store, G2, 5)
    reconcile.reconcile(store)
    name = use(store, issuer, "bob", "explain_view", item=acct, attribute="name")["attributes"]
    name = name["name"]
    assert (name["decided_by"], name["tied"]) == ("source_rank", False)
    assert name["observed"]["untrusted_value"] == "acct"
    assert {c["source"]: c["won"] for c in name["claims"]} == {G: True, G2: False}
    # A precedence for that attribute of the class outranks rank.
    reconcile.prefer(store, "Account", "name", [G2])
    reconcile.reconcile(store)
    name = use(store, issuer, "bob", "explain_view", item=acct)["attributes"]["name"]
    assert name["decided_by"] == "precedence" and name["observed"]["untrusted_value"] == "acct2"
    # account_id comes from both and they agree.
    assert not use(store, issuer, "bob", "explain_view", item=acct)["attributes"]["account_id"][
        "tied"
    ]
    # Someone who cannot see the item cannot see where it came from.
    assert use(store, issuer, "dee", "explain_view", item=acct)["error"] == "not_found"


def test_a_person_says_two_records_are_different_things(store, joined, issuer):  # noqa: F811
    acct = item_key(store, "acct")
    recs = {r["source"]: r["record"] for r in
            use(store, issuer, "bob", "explain_view", item=acct)["records"]}  # fmt: skip
    args = dict(a=recs[G], b=recs[G2], evidence="acct2 is the staging account")
    keyed = dict(idempotency_key="k", rationale="they differ")

    # Not an agent acting for the owner, and not someone who does not answer for it.
    got = use(store, issuer, "bob", "assert_not_same", _actor="agent:helper", **args, **keyed)
    assert got["error"] == "not_permitted_for_tier" and "agent" in got["message"]
    got = use(store, issuer, "cy", "assert_not_same", **args, **keyed)
    assert got["error"] == "not_found"

    got = use(store, issuer, "bob", "assert_not_same", **args, **keyed)
    assert got["outcome"] == "applied" and got["separate"], got
    assert got["a"]["item"] == acct and got["b"]["item"] != acct
    # The rule's link stands, and is blocked: no rule joins them again.
    reconcile.reconcile(store, full=True)
    assert reconcile.view_item(store, G2, "acct2") != joined
    shown = use(store, issuer, "bob", "explain_view", item=acct)
    assert [r["source"] for r in shown["records"]] == [G]
    kinds = {(x["same"], x["blocked"]) for x in shown["links"]}
    assert kinds == {(True, True), (False, False)}
    (apart,) = [x for x in shown["links"] if not x["same"]]
    assert apart["made_by"] == item_key(store, "bob")
    assert decide.ledger(store)[0]["action"] == "assert_not_same"

    # Nothing proposed joins them over a person's word.
    other = got["b"]["item"]
    dee = principal(store, issuer, email="dee@example.org")
    with pytest.raises(proposals.ProposalError, match="different things"):
        proposals.identity_link(
            store,
            dee,
            reconcile.view_item(store, G, "acct"),
            reconcile.view_item(store, G2, "acct2"),
            True,
            "the same account id",
        )
    # acct2 is now a thing of its own, which bob does not own or see.
    again = use(store, issuer, "bob", "assert_not_same", **args, idempotency_key="k2",
                rationale="again")  # fmt: skip
    assert again["error"] == "not_found"
    # Nomos's owners see both, and saying it twice is refused.
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    again = use(store, issuer, "dee", "assert_not_same", **args, idempotency_key="k3",
                rationale="again")  # fmt: skip
    assert again["error"] == "invalid_input"
    assert other.startswith("itm_")


def test_the_timeline_of_a_fact(store, world, issuer):  # noqa: F811
    store.collect(G, ["s1"], estate() + w2_tier(1))
    reconcile.reconcile(store)
    store.collect(G, ["s1"], estate() + w2_tier(2))
    reconcile.reconcile(store)
    w2_ = item_key(store, "w2")
    got = use(store, issuer, "bob", "get_history", item=w2_, predicate="tier")
    first, second = got["versions"]
    assert first["observed"]["untrusted_value"] == 1 and not first["current"]
    assert first["held_until"]["after"] <= first["held_until"]["by"]
    assert second["observed"]["untrusted_value"] == 2 and second["current"]
    assert second["held_until"] is None and second["run"]["source"] == G
    assert second["learned_at"] >= second["held_from"]
    # Relationships are named where the caller may see the far end.
    everything = use(store, issuer, "bob", "get_history", item=w2_)["versions"]
    (part,) = [v for v in everything if v["predicate"] == "part_of"]
    assert part["item"] == item_key(store, "other")
    db9 = item_key(store, "db9")
    assert use(store, issuer, "bob", "get_history", item=db9)["error"] == "not_found"


def test_what_changed_between_two_times(store, world, issuer):  # noqa: F811
    start = tools._t(store.clock())
    store.collect(G, ["s1"], estate() + w2_tier(1))
    reconcile.reconcile(store)
    middle = tools._t(store.clock())
    store.collect(G, ["s1"], estate() + w2_tier(2))
    reconcile.reconcile(store)
    w2_ = item_key(store, "w2")

    got = use(store, issuer, "bob", "diff", item=w2_, since=middle)
    (one,) = got["changed"]
    assert one["observed"]["untrusted_changed"] == {"tier": {"before": 1, "after": 2}}
    got = use(store, issuer, "bob", "diff", item=w2_, since=start, until=middle)
    assert got["changed"][0]["observed"]["untrusted_added"] == {"tier": 1}
    # Over a kind, only what the caller may see.
    got = use(store, issuer, "bob", "diff", items={"class": "Workload"}, since=middle)
    assert [c["item"]["id"] for c in got["changed"]] == [w2_]
    got = use(store, issuer, "cy", "diff", items={"class": "Datastore"}, since=middle)
    assert got["changed"] == [] and got["items_compared"] == 1
    # One subject, and times in order.
    assert use(store, issuer, "bob", "diff", since=middle)["error"] == "invalid_input"
    bad = use(store, issuer, "bob", "diff", item=w2_, since=middle, until=start)
    assert bad["error"] == "invalid_input"
    assert use(store, issuer, "bob", "diff", item=w2_, since="Tuesday")["field"] == "since"


def test_paths_between_items_and_kinds(store, world, issuer):  # noqa: F811
    w2_, acct = item_key(store, "w2"), item_key(store, "acct")
    got = use(store, issuer, "bob", "find_path", **{"from": w2_, "to": acct})
    (path,) = got["paths"]
    assert path["items"] == [w2_, item_key(store, "other"), acct]
    assert [h["verb"] for h in path["hops"]] == ["part_of", "owned_by"]
    assert path["hops"][0]["sources"] == [G] and path["hops"][0]["between"] == path["items"][:2]
    # Only along part_of, there is none.
    got = use(store, issuer, "bob", "find_path", along=["part_of"], **{"from": w2_, "to": acct})
    assert got["paths"] == []
    # Only one path avoids nothing the first passed through.
    got = use(store, issuer, "bob", "find_path", paths=3, **{"from": w2_, "to": acct})
    assert len(got["paths"]) == 1
    # From a kind to an item: searched backwards, given forwards.
    got = use(store, issuer, "bob", "find_path", **{"from": {"class": "Workload"}, "to": acct})
    assert got["paths"][0]["items"] == [w2_, item_key(store, "other"), acct]
    both = use(store, issuer, "bob", "find_path", **{"from": {"class": "A"}, "to": {"class": "B"}})
    assert both["error"] == "invalid_input"
    assert use(store, issuer, "bob", "find_path", **{"from": w2_, "to": 3})["field"] == "to"


def test_a_norm_is_evaluated_and_nothing_recorded(store, world, issuer, opa, tmp_path):  # noqa: F811
    (tmp_path / "tiered.rego").write_text(TIERED)
    rules.adopt(store, rules.load_norms(tmp_path, opa), "ana")
    store.collect(G, ["s1"], estate() + w2_tier(1))
    reconcile.reconcile(store)
    then = tools._t(store.clock())
    store.collect(G, ["s1"], estate() + w2_tier(2))
    reconcile.reconcile(store)
    w2_ = item_key(store, "w2")
    before = store.conn.execute("SELECT count(*) FROM evaluation").fetchone()

    got = use(store, issuer, "bob", "evaluate", norm="nomos.norms.test.tiered", item=w2_)
    (r,) = got["results"]
    assert r["result"] == "deviates" and r["cites"] == ["tier"]
    assert r["observed"]["untrusted_reasons"] == ["it is not tier one"]
    assert '"tier": 2' in r["observed"]["untrusted_facts"]
    got = use(store, issuer, "bob", "evaluate", norm="nomos.norms.test.tiered", item=w2_,
              as_of=then)  # fmt: skip
    assert got["results"][0]["result"] == "conforms" and got["as_of"] == then
    # Before tier was held at all, it was not known.
    got = use(store, issuer, "bob", "evaluate", norm="nomos.norms.test.tiered", item=w2_,
              as_of="2026-01-01")  # fmt: skip
    assert got["results"][0]["result"] == "unknown" and got["results"][0]["unknown"] == ["tier"]
    # A norm shown more than the item is evaluated only now.
    got = use(store, issuer, "bob", "evaluate", norm=PLACED, item=w2_)
    assert got["results"][0]["result"] == "deviates"
    got = use(store, issuer, "bob", "evaluate", norm=PLACED, item=w2_, as_of=then)
    assert got["error"] == "invalid_input"
    # Over a kind; and an item the norm does not select is counted, not run.
    got = use(store, issuer, "bob", "evaluate", norm="nomos.norms.test.tiered",
              items={"class": "Repository"})  # fmt: skip
    assert got["results"] == [] and got["not_selected"] == 1
    assert store.conn.execute("SELECT count(*) FROM evaluation").fetchone() == before
    assert use(store, issuer, "bob", "evaluate", norm="nope", item=w2_)["error"] == "not_found"


def test_one_system(store, world, issuer):  # noqa: F811
    made = systems.suggest(store)
    mine = [
        c for c in use(store, issuer, "bob", "list_systems")["systems"] if not c.get("unclaimed")
    ]
    (cid,) = [c["system"] for c in mine]
    assert cid in made
    got = use(store, issuer, "bob", "get_system", system=str(cid))
    assert got["state"] == "candidate" and got["owner"]["id"] == item_key(store, "acct")
    assert "criticality_tiers" in got
    assert use(store, issuer, "cy", "get_system", system=str(cid))["error"] == "not_found"

    ident = use(store, issuer, "bob", "confirm_system", system=cid, idempotency_key="c",
                rationale="mine", criticality="tier_2")["system"]  # fmt: skip
    rules.evaluate(store, rules.find_opa())
    got = use(store, issuer, "bob", "get_system", system=ident)
    assert got["system"] == ident and got["state"] == "confirmed" and got["owned_by_caller"]
    assert {c["class"]: c["count"] for c in got["composition"]} == {
        "Repository": 1,
        "Workload": 1,
    }
    tier = got["attributes"]["criticality"]
    assert tier["basis"] == "asserted" and tier["observed"]["untrusted_value"] == "tier_2"
    assert got["attributes"]["data_kinds"]["basis"] == "absent"
    assert got["controls"] == []
    assert use(store, issuer, "dee", "get_system", system=ident)["error"] == "not_found"


def test_the_new_tools_are_offered(store, world, issuer):  # noqa: F811
    names = {"explain_view", "get_history", "diff", "find_path", "evaluate", "get_system",
             "assert_not_same"}  # fmt: skip
    assert names <= set(tools.TOOLS)
    assert {tools.TOOLS[n].tier for n in names - {"assert_not_same"}} == {"Read"}
    assert tools.TOOLS["assert_not_same"].tier == "Decide"
