from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import actuate, auth, decide, drafts, rules, tools
from tests.test_answers import PLACED, rec, w2, who  # noqa: F401
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_decide import people  # noqa: F401
from tests.test_rules import RULE, opa  # noqa: F401
from tests.test_tools import item_key


def use(store, p, tool, **args):
    try:
        return tools.call(store, p, tool, args)
    except tools.ToolError as e:
        return e.payload()


def draft(store, p, kind, rationale="r", key="k", **args):
    return use(store, p, "draft_human_action", kind=kind, args=args, rationale=rationale,
               idempotency_key=key)  # fmt: skip


def number(d):
    return drafts.number(d["draft"])


def test_an_agent_drafts_and_a_person_commits(store, people, opa):  # noqa: F811
    bob_agent = people("bob", actor="agent:tidy")
    d = draft(store, bob_agent, "retire_norm", rationale="nobody uses it", norm=PLACED)
    assert d["outcome"] == "drafted" and d["state"] == "waiting" and not d["may_commit"]
    assert d["link"].endswith(f"/approvals/{d['draft']}")
    assert "Retire the norm" in d["observed"]["untrusted_says"]
    # What it would change, as the preparer may see it: bob's findings close.
    assert d["what_if"]["closed"] and not d["what_if"]["opened"]
    # Nothing has happened yet.
    assert PLACED in {n.name for n in rules.adopted(store)}

    # It waits for dee, who runs Nomos, and not for bob or cy.
    dee = people("dee")
    waiting = use(store, dee, "list_my_actions")["approvals_to_commit"]
    assert [w["draft"] for w in waiting] == [d["draft"]]
    assert use(store, people("bob"), "list_my_actions")["approvals_to_commit"] == []
    assert use(store, dee, "get_approval", draft=d["draft"])["may_commit"]
    assert use(store, people("bob"), "get_approval", draft=d["draft"])["state"] == "waiting"
    assert use(store, people("cy"), "get_approval", draft=d["draft"])["error"] == "not_found"

    # Committing is the person's own act, signed in just now, as it is anywhere.
    n = number(d)
    with pytest.raises(auth.Forbidden, match="not an agent"):
        drafts.commit(store, people("dee", actor="agent:dee"), n)
    with pytest.raises(auth.Forbidden, match="sign in again"):
        drafts.commit(store, people("dee", signed_in_ago=timedelta(hours=1)), n)
    with pytest.raises(auth.Forbidden, match="not yours"):
        drafts.commit(store, people("bob"), n)
    done = drafts.commit(store, dee, n)
    assert done["state"] == "committed" and done["decided_by"] == who(store, "dee")
    assert PLACED not in {n.name for n in rules.adopted(store)}
    actions = [x["action"] for x in decide.ledger(store, 2)]
    assert actions == ["commit_draft", "retire_norm"]
    with pytest.raises(drafts.Gone):
        drafts.commit(store, dee, n)
    assert use(store, dee, "list_my_actions")["approvals_to_commit"] == []


def test_a_draft_that_has_been_overtaken_cannot_be_committed(store, people):  # noqa: F811
    d = draft(store, people("bob"), "grant_role", person=item_key(store, "cy"))
    assert d["state"] == "waiting" and not d["stale"]
    # Meanwhile dee grants it by hand.
    decide.grant(store, people("dee"), rec(store, "cy"))
    dee = people("dee")
    assert use(store, dee, "get_approval", draft=d["draft"])["stale"]
    with pytest.raises(drafts.Stale, match="changed since"):
        drafts.commit(store, dee, number(d))
    # It can still be declined, without a fresh sign-in.
    out = drafts.decline(store, people("dee", signed_in_ago=timedelta(hours=2)), number(d), "done")
    assert out["state"] == "declined" and out["decided_why"] == "done"
    assert decide.ledger(store, 1)[0]["action"] == "decline_draft"


def test_norms_are_drafted_for_adoption_with_their_what_if(store, people, opa):  # noqa: F811
    rego = RULE.replace("PERSIST", "0s").replace("REASON", "not encrypted")
    d = draft(store, people("bob"), "adopt_norms", rego=[rego])
    assert "nomos.norms.test.encrypted (new)" in d["observed"]["untrusted_says"]
    assert "what_if" in d and d["what_if"]["evaluated"]
    drafts.commit(store, people("dee"), number(d))
    assert "nomos.norms.test.encrypted" in {n.name for n in rules.adopted(store)}
    bad = draft(store, people("bob"), "adopt_norms", key="k2", rego=["package x\n\nnot rego"])
    assert bad["error"] == "invalid_input" and bad["field"] == "rego"


def test_whoever_set_a_stop_may_lift_it_from_a_draft(store, people):  # noqa: F811
    sid = actuate.stop(store, people("bob"), False, "looking into it")
    d = draft(store, people("bob", actor="agent:ops"), "lift_stop", stop=sid)
    assert d["may_commit"]  # its person may, though only they, not the agent, can
    bob = people("bob")
    assert [w["draft"] for w in use(store, bob, "list_my_actions")["approvals_to_commit"]] == [
        d["draft"]
    ]
    drafts.commit(store, bob, number(d))
    assert actuate.stops(store) == []


def test_what_cannot_be_drafted(store, people):  # noqa: F811
    bob = people("bob")
    assert draft(store, bob, "make_coffee")["error"] == "invalid_input"
    nope = draft(store, bob, "retire_norm", norm="nomos.norms.none")
    assert nope["error"] == "invalid_input" and nope["field"] == "norm"
    steps = draft(store, bob, "set_severity_rule", reason="tier_1_system", steps=9)
    assert steps["field"] == "steps"
    lead = draft(store, bob, "set_team_lead", team=item_key(store, "w2"))
    assert lead["field"] == "team"
    # A draft not acted on in time expires.
    d = draft(store, bob, "enable_action", key="e", action=next(iter(actuate.ACTIONS)))
    store.clock.now += drafts.LIFETIME + timedelta(days=1)
    assert use(store, people("dee"), "get_approval", draft=d["draft"])["state"] == "expired"
    with pytest.raises(drafts.Gone, match="expired"):
        drafts.commit(store, people("dee"), number(d))


def test_every_write_can_be_tried_first_and_a_dry_run_keeps_nothing(store, people, opa):  # noqa: F811
    for t in tools.TOOLS.values():
        props = t.schema()["inputSchema"]["properties"]
        assert ("dry_run" in props) == t.records, t.name
    bob_agent = people("bob", actor="agent:tidy")
    dee = people("dee")
    args = dict(kind="retire_norm", args={"norm": PLACED}, rationale="r", idempotency_key="dry")
    tried = use(store, bob_agent, "draft_human_action", dry_run=True, **args)
    assert tried["outcome"] == "drafted" and tried["dry_run"] and not tried["written"]
    assert use(store, dee, "list_my_actions")["approvals_to_commit"] == []
    # The same key afterwards is a first call, not a replay of the dry run.
    done = use(store, bob_agent, "draft_human_action", **args)
    assert done["outcome"] == "drafted" and "dry_run" not in done
    waiting = use(store, dee, "list_my_actions")["approvals_to_commit"]
    assert [w["draft"] for w in waiting] == [done["draft"]]
    # Refused for the same reasons as the real call.
    bad = use(
        store,
        bob_agent,
        "draft_human_action",
        dry_run=True,
        **(args | {"kind": "nope", "idempotency_key": "bad"}),
    )
    assert bad["error"] == "invalid_input"
    assert use(
        store, bob_agent, "draft_human_action", dry_run="yes", **(args | {"idempotency_key": "b2"})
    )["error"] == ("invalid_input")


def test_a_system_is_split_by_a_draft_its_owner_commits(store, people):  # noqa: F811
    from nomos import systems
    from tests.test_answers import G

    other = {"under": {"graph": G, "key": "other"}}
    id_ = decide.propose_system(store, people("bob"), "other", other, owner=rec(store, "acct"))
    ident = decide.confirm_system(store, people("bob"), id_)
    assert [r["members"] for r in systems.listing(store) if r["id"] == id_] == [2]

    # An agent drafts it: a new name, and a rule that leaves w2 out and
    # takes in the other repository.
    agent = people("bob", actor="agent:tidy")
    d = draft(store, agent, "amend_system", rationale="w2 is its own thing", system=ident,
              name="other repo", rule={"class": "Repository"})  # fmt: skip
    assert d["outcome"] == "drafted" and d["may_commit"]
    says = d["observed"]["untrusted_says"]
    assert "Rename" in says and "'other repo'" in says
    assert "hold 2 items, 1 of those it holds now leaving it and 1 joining" in says
    # Nothing has moved yet; cy, who neither owns it nor runs Nomos, may not commit it.
    assert [r["members"] for r in systems.listing(store) if r["id"] == id_] == [2]
    with pytest.raises(auth.Forbidden, match="not yours"):
        drafts.commit(store, people("cy"), number(d))
    with pytest.raises(auth.Forbidden, match="not an agent"):
        drafts.commit(store, agent, number(d))

    drafts.commit(store, people("bob"), number(d))
    (row,) = [r for r in systems.listing(store) if r["id"] == id_]
    assert (row["name"], row["rule"], row["members"], row["identifier"]) == (
        "other repo", {"class": "Repository"}, 2, ident,
    )  # fmt: skip
    assert [x["action"] for x in decide.ledger(store, 2)] == ["commit_draft", "amend_system"]

    # Drafted against a name that has since changed, it cannot be committed.
    d2 = draft(store, agent, "amend_system", key="k2", system=ident, name="again")
    decide.amend_system(store, people("dee"), id_, name="renamed")
    with pytest.raises(drafts.Stale):
        drafts.commit(store, people("bob"), number(d2))


def test_what_an_amendment_may_say(store, people):  # noqa: F811
    from tests.test_answers import G

    other = {"under": {"graph": G, "key": "other"}}
    id_ = decide.propose_system(store, people("bob"), "other", other, owner=rec(store, "acct"))
    ident = decide.confirm_system(store, people("bob"), id_)
    bob = people("bob")
    assert draft(store, bob, "amend_system", system="sys_NOPE", name="x")["field"] == "system"
    assert draft(store, bob, "amend_system", system=ident)["field"] == "args"
    assert draft(store, bob, "amend_system", system=ident, name=" ")["field"] == "name"
    for bad in ({"label": "x"}, {"class": "Nothing"}, "Workload"):
        assert draft(store, bob, "amend_system", system=ident, rule=bad)["field"] == "rule", bad
