"""Proposals (DESIGN 10.3, STACK 80): what an identity or interpretation
agent may say about what Nomos believes, and who decides it. Estates are
built as the evaluations build them, and agents are scripted through
Nomos's own tools."""

from __future__ import annotations

import pytest

from nomos import decide, evals, graph, jobs, proposals, reconcile, tools
from nomos.evals import Scenario
from tests.test_evals import Scripted, W
from tests.test_rules import opa  # noqa: F401

LAPTOPS = [
    {"key": "LT-1", "source": "mdm", "class": "Host", "type": "laptop",
     "attrs": {"serial_number": "C02X", "mac_address": "a4:83:e7:11:22:33"}},
    {"key": "lt-1.corp", "source": "edr", "class": "Host", "type": "endpoint",
     "attrs": {"hardware_serial": "c02x", "last_user": "ana"}},
]  # fmt: skip


def run(store, opa, role, items, act, people=("ana", "bob")):  # noqa: F811
    scenario = Scenario(
        name="t",
        role=role,
        about="",
        people=[{"key": k} for k in people],
        items=items,
        expect=[],
    )
    world = evals.build(scenario, store, opa)
    from nomos.agents import run_job

    run_job(store, Scripted(store, act), world.job)
    return world


def as_(store, key):
    return evals._as(store, key)


def test_an_identity_link_is_a_proposal_to_nomoss_owners(store, opa):  # noqa: F811
    got = {}

    def act(call, fnd, per):
        got["r"] = call("propose_identity_link", a=fnd["itm:LT-1"], b=fnd["itm:lt-1.corp"],
                        same=True, evidence="serials agree", **W)  # fmt: skip
        got["again"] = call("propose_identity_link", a=fnd["itm:LT-1"], b=fnd["itm:lt-1.corp"],
                            same=True, evidence="serials agree",
                            **W | {"idempotency_key": "k2"})  # fmt: skip
        got["decide"] = call("decide_proposal", proposal=got["r"]["proposal"], approve=True)

    world = run(store, opa, "identity", LAPTOPS, act)
    r = got["r"]
    assert r["outcome"] == "proposed" and r["decided_by"] == "Nomos's owners"
    assert r["effect"] == {"opens": 0, "closes": 0, "changes": 0}
    assert r["observed"]["untrusted_evidence"] == "serials agree"
    assert got["again"]["_failed"]  # one open proposal per pair
    assert got["decide"]["error"] == "not_permitted_for_tier"  # an agent does not decide
    a, b = world.items["LT-1"], world.items["lt-1.corp"]
    assert a != b  # nothing changed yet

    # Bob is not a Nomos owner: to him it is not found.
    with pytest.raises(tools.ToolError) as e:
        tools.call(store, as_(store, "bob"), "decide_proposal",
                   {"proposal": r["proposal"], "approve": True} | W)  # fmt: skip
    assert e.value.code == "not_found"

    decide.bootstrap(store, store.item_id(evals.GRAPH, "ana"), by="test")
    mine = tools.call(store, as_(store, "ana"), "list_my_actions", {})
    assert [x["proposal"] for x in mine["proposals_to_decide"]] == [r["proposal"]]
    out = tools.call(store, as_(store, "ana"), "decide_proposal",
                     {"proposal": r["proposal"], "approve": True, "note": "checked"} | W)  # fmt: skip
    assert out["state"] == "accepted"
    assert reconcile.view_item(store, "observed/mdm", "LT-1") == reconcile.view_item(
        store, "observed/edr", "lt-1.corp"
    )
    prop = proposals.get(store, proposals.number(r["proposal"]))
    assert prop["decided_by"] == world.people["ana"] and prop["note"] == "checked"
    # Linked, they are no longer a candidate.
    assert jobs.queue_identity(store) == []


def test_an_identity_job_is_given_each_pair_once(store, opa):  # noqa: F811
    world = run(store, opa, "identity", LAPTOPS, lambda call, fnd, per: None)
    assert set(jobs.items(store, world.job)) == {world.items["LT-1"], world.items["lt-1.corp"]}
    assert jobs.queue_identity(store) == []


def test_an_owner_is_proposed_to_the_person_who_decides(store, opa):  # noqa: F811
    items = [
        {"key": "pdfs", "class": "Datastore", "type": "aws_s3_bucket",
         "attrs": {"tag_owner": "bob@example.org"}},
        {"key": "logs", "class": "Datastore", "type": "aws_s3_bucket"},
        {"key": "owned", "class": "Datastore", "type": "aws_s3_bucket", "owned_by": ["ana"]},
    ]  # fmt: skip
    got = {}

    def act(call, fnd, per):
        assert "itm:owned" not in fnd  # it has an owner: not in the job
        got["bob"] = call("propose_owner", item=fnd["itm:pdfs"], person=per["bob"],
                          evidence="tag_owner = bob@example.org", **W)  # fmt: skip
        got["ana"] = call("propose_owner", item=fnd["itm:logs"], person=per["ana"],
                          evidence="a guess", **W | {"idempotency_key": "k2"})  # fmt: skip

    world = run(store, opa, "interpretation", items, act)
    assert got["bob"]["decided_by"] == "the person it is to"
    assert got["bob"]["person"]["observed"]["untrusted_label"] == "bob"

    # Ana cannot accept Bob's; decide_proposal is not how ownership is accepted.
    with pytest.raises(tools.ToolError):
        tools.call(store, as_(store, "ana"), "accept_ownership",
                   {"proposal": got["bob"]["proposal"], "accept": True} | W)  # fmt: skip
    with pytest.raises(tools.ToolError) as e:
        tools.call(store, as_(store, "bob"), "decide_proposal",
                   {"proposal": got["bob"]["proposal"], "approve": True} | W)  # fmt: skip
    assert e.value.field == "proposal"

    tools.call(store, as_(store, "bob"), "accept_ownership",
               {"proposal": got["bob"]["proposal"], "accept": True} | W)  # fmt: skip
    tools.call(store, as_(store, "ana"), "accept_ownership",
               {"proposal": got["ana"]["proposal"], "accept": False} | W)  # fmt: skip

    sight = graph.Sight(store, store.clock())
    pdfs, logs = world.items["pdfs"], world.items["logs"]
    owned = graph.owners(store, sight, [pdfs, logs])
    assert graph.person_behind(store, sight, owned[pdfs][0])[0] == world.people["bob"]
    assert owned[logs][0] is None
    # Bob now answers for it.
    assert tools.call(store, as_(store, "bob"), "get_item", {"item": store.conn.execute(
        "SELECT key FROM item WHERE id = %s", (pdfs,)).fetchone()[0]})["owned_by_caller"]  # fmt: skip


def test_an_inferred_fact_ranks_below_what_collectors_say(store, opa):  # noqa: F811
    items = [
        {"key": "prod-db", "class": "Datastore", "type": "aws_s3_bucket",
         "attrs": {"tag_env": "production", "region": "eu-west-1"}},
    ]  # fmt: skip
    got = {}

    def act(call, fnd, per):
        i = fnd["itm:prod-db"]
        got["env"] = call("record_inferred_fact", item=i, predicate="environment",
                          value='"production"', evidence="name and tag_env", **W)  # fmt: skip
        got["region"] = call("record_inferred_fact", item=i, predicate="region",
                             value='"us-east-1"', evidence="x",
                             **W | {"idempotency_key": "k2"})  # fmt: skip
        got["owner"] = call("record_inferred_fact", item=i, predicate="owned_by",
                            value='"ana"', evidence="x",
                            **W | {"idempotency_key": "k3"})  # fmt: skip

    world = run(store, opa, "interpretation", items, act)
    assert got["env"]["outcome"] == "applied" and got["env"]["state"] == "applied"
    assert got["region"]["_failed"] and "collector" in got["region"]["message"]
    assert got["owner"]["_failed"]
    v = world.items["prod-db"]
    assert store.attributes([v], ["environment"])[v]["environment"][0][0] == '"production"'
    # Below every collected source: a collector that says otherwise wins.
    store.collect("observed/eval", [evals.SCOPE], [
        a for a in evals.assertions(Scenario(name="t", role="interpretation", about="",
            people=[{"key": "ana"}, {"key": "bob"}],
            items=[items[0] | {"attrs": items[0]["attrs"] | {"environment": "staging"}}],
            expect=[]))["observed/eval"]
    ])  # fmt: skip
    reconcile.reconcile(store)
    assert store.attributes([v], ["environment"])[v]["environment"][0][0] == '"staging"'


def test_an_inferred_fact_that_would_move_a_finding_waits_for_the_owner(store, monkeypatch):
    items = [{"key": "web", "class": "Datastore", "type": "aws_s3_bucket", "owned_by": ["bob"]}]
    scenario = Scenario(name="t", role="triage", about="", people=[{"key": "bob"}],
                        items=items, expect=[])  # fmt: skip
    for g, facts in evals.assertions(scenario).items():
        store.collect(g, [evals.SCOPE], facts)
    reconcile.reconcile(store)
    web = reconcile.view_item(store, evals.GRAPH, "web")
    bob = reconcile.view_item(store, evals.GRAPH, "bob")
    job = jobs.queue(store, "interpretation", "q", [])
    agent = tools.auth.job_principal(job, "interpretation")
    monkeypatch.setattr(proposals, "effect", lambda store, changes: {"closes": 1})

    pid, outcome = proposals.inferred_fact(store, agent, web, "environment", "dev", "x")
    assert outcome == "proposed"
    prop = proposals.get(store, pid)
    assert prop["to_person"] == bob and prop["state"] == "open"
    assert "environment" not in store.attributes([web], ["environment"]).get(web, {})

    assert proposals.decide_on(store, evals._as(store, "bob"), pid, True) == "accepted"
    assert store.attributes([web], ["environment"])[web]["environment"][0][0] == '"dev"'
    with pytest.raises(proposals.ProposalError):
        proposals.decide_on(store, evals._as(store, "bob"), pid, True)
