"""Connections outside the company, made known (external.py, STACK 112)."""

from __future__ import annotations

import pytest

from nomos import evals, external, feeds, jobs, reconcile, systems, tools
from nomos.collect import lit
from nomos.store import Assertion
from tests.test_sources import AWS, IAM, build, call

REF = "arn:aws:iam::222222222222:role/deploy"


@pytest.fixture
def placed(store):
    """The role `ci` names a role in an account outside the company, and is
    in a confirmed system that ops owns."""
    build(store)
    id_ = systems.propose(store, "ci", {"under": {"graph": AWS, "key": "acct"}}, by="t")
    sys_ = systems.confirm(store, id_, by="ops", owner=store.item_id(evals.GRAPH, "ops"))
    systems.place(store)
    (lead,) = call(store, "ops", "list_leads")["leads"]
    return sys_, lead["lead"]


def report(store, who, sys_, lead, **more):
    return call(store, who, "report_external_connection", lead=lead, system=sys_,
                provider="Acme Deploy", service="deployments", **more)  # fmt: skip


def dependency_events(store):
    return [
        x["record"]
        for x in feeds.changes(store, "inventory-changes")
        if x.get("record", {}).get("type", "").startswith("dependency.")
    ]


def test_a_reported_connection_is_published_once_and_removed_when_withdrawn(store, placed):
    sys_, lead = placed
    r = report(store, "ops", sys_, lead)
    assert r["outcome"] == "reported" and r["state"] == "open"
    assert r["observed"]["untrusted_reference"] == REF
    again = report(store, "ops", sys_, lead, idempotency_key="again")
    assert again["outcome"] == "already_reported" and again["connection"] == r["connection"]
    (held,) = call(store, "ops", "list_leads")["leads"][0]["systems"]
    assert held["reported"] == r["connection"]

    feeds.publish(store)
    feeds.publish(store)  # nothing new the second time
    (added,) = dependency_events(store)
    assert added["type"] == "dependency.external_added" and added["system"] == sys_
    assert added["subject"]["label"] == REF and added["subject"]["connection"] == r["connection"]
    assert added["subject"]["item"] == lead and added["subject"]["class"] == "Lead"
    assert (added["provider_hint"], added["service_hint"]) == ("Acme Deploy", "deployments")

    w = call(store, "ops", "withdraw_external_connection", connection=r["connection"])
    assert w["state"] == "ended"
    with pytest.raises(tools.ToolError):  # once
        call(store, "ops", "withdraw_external_connection", connection=r["connection"],
             idempotency_key="twice")  # fmt: skip
    feeds.publish(store)
    added, removed = dependency_events(store)
    assert removed["type"] == "dependency.external_removed"
    assert removed["subject"]["connection"] == r["connection"]
    assert "withdrawn by" in removed["why"]
    # Reported again, it is a new connection.
    anew = report(store, "ops", sys_, lead, idempotency_key="anew")
    assert anew["connection"] != r["connection"]


def test_it_is_removed_when_the_system_stops_naming_it(store, placed):
    sys_, lead = placed
    report(store, "ops", sys_, lead)
    feeds.publish(store)
    # The role no longer may assume the role outside: the lead is not named.
    store.collect(AWS, [IAM], [
        Assertion("+", "ci", "Account", "iam_role", IAM, "name", False, lit("ci")),
        Assertion("+", "ci", "Account", "iam_role", IAM, "owned_by", True, "bob@aws"),
        Assertion("+", "bob@aws", "Person", "person", IAM, "verified_email", False,
                  lit("bob@example.org")),
        Assertion("+", "ci", "Account", "iam_role", IAM, "part_of", True, "acct"),
        Assertion("+", "acct", "Account", "aws_account", IAM, "name", False, lit("acct")),
    ])  # fmt: skip
    reconcile.reconcile(store)
    feeds.publish(store)
    types = [e["type"] for e in dependency_events(store)]
    assert types == ["dependency.external_added", "dependency.external_removed"]
    (c,) = external.listing(store)
    assert c["ended_why"] == "the system no longer names it"


def test_only_from_a_system_that_names_it_and_only_by_who_sees_it(store, placed):
    sys_, lead = placed
    with pytest.raises(tools.ToolError, match="names"):
        report(store, "ops", "sys_ZZZZ", lead)
    with pytest.raises(tools.ToolError):
        report(store, "ops", sys_, "itm_NOPE")
    with pytest.raises(tools.ToolError):
        call(store, "ops", "report_external_connection", lead=lead, system=sys_,
             idempotency_key="k", rationale=" ")  # fmt: skip


def test_the_discovery_agent_reports_what_its_job_names(store, placed, monkeypatch):
    sys_, lead = placed
    (job,) = jobs.queue_discovery(store)
    jobs.start(store, job, "test")
    agent = tools.auth.job_principal(job, "discovery")
    assert "report_external_connection" in {t.name for t in tools.offered(agent)}
    r = report(store, agent, sys_, lead)
    assert r["outcome"] == "reported" and r["reported_by"] == "platform:discovery"
    # An agent does not take a report back.
    assert "withdraw_external_connection" not in {t.name for t in tools.offered(agent)}
    with pytest.raises(tools.ToolError):
        call(store, "bob", "withdraw_external_connection", connection=r["connection"])


def register(store, *parties):
    """Pallas's register of third parties, read whole (issue #130)."""
    from nomos.collect import pallas

    lines = [
        {"feed": "third-parties", "v": 2, "cursor": str(n), "op": "upsert",
         "recorded_at": "2026-12-01T09:00:00Z", "effective_at": "2026-12-01T09:00:00Z",
         "key": {"third_party": p["third_party"]},
         "record": {"name": None, "parent": None, "jurisdictions": None, "data_kinds": None,
                    "services": None, "contract": {"reference": None, "start": None, "end": None},
                    "other_facts": {}, "systems": [], "ended": False} | p}
        for n, p in enumerate(parties, 1)
    ]  # fmt: skip
    trailer = {"feed": "third-parties", "v": 2, "trailer": True, "cursor": str(len(lines)),
               "count": len(lines), "more": False}  # fmt: skip
    pallas.collect(store, lambda feed: lines + [trailer], "third-parties")


def posture(store):
    feeds.publish(store)
    return {
        x["key"]["indicator"]: x
        for x in feeds.snapshot(store, "readings")
        if not x.get("trailer") and x["key"]["indicator"].split(":")[1].startswith("ent_")
    }


def test_third_party_posture_is_published_as_readings(store, placed):
    sys_, lead = placed
    # Before the register is read nothing is known of any third party.
    report(store, "ops", sys_, lead)
    assert posture(store) == {}

    acme = {"third_party": "ent_acme", "name": "Acme Deploy Ltd.", "parent": "ent_group"}
    group = {"third_party": "ent_group", "name": "Acme Group plc",
             "systems": [{"system_id": sys_, "service": "hosting"},
                         {"system_id": "sys_NOTOURS", "service": "hosting"}]}  # fmt: skip
    gone = {"third_party": "ent_gone", "name": "Gone Ltd", "ended": True,
            "systems": [{"system_id": sys_, "service": "mail"}]}  # fmt: skip
    register(store, acme, group, gone)
    got = posture(store)
    # Each third party alone, by Pallas's identifier; an ended one not at all.
    assert set(got) == {
        f"nomos:{p}:thirdparty.{m}"
        for p in ("ent_acme", "ent_group")
        for m in ("systems", "connections_unrecorded")
    }
    value = {k.removeprefix("nomos:"): x["record"]["value"] for k, x in got.items()}
    assert value == {
        # No system is recorded as depending on Acme, and the reporter's hint
        # ("Acme Deploy") names it: one connection nobody has recorded.
        "ent_acme:thirdparty.systems": 0,
        "ent_acme:thirdparty.connections_unrecorded": 1,
        # The parent's count is its own: the active system, not one Nomos does
        # not hold, and nothing of its subsidiary's.
        "ent_group:thirdparty.systems": 1,
        "ent_group:thirdparty.connections_unrecorded": 0,
    }
    r = got["nomos:ent_acme:thirdparty.connections_unrecorded"]["record"]
    assert (r["where"], r["unit"], r["ref"]) == ("ent_acme", "count", None)
    assert r["name"].endswith(", Acme Deploy Ltd.")
    assert r["counts"] == {
        "feed": "inventory-changes", "type": ["dependency.external_added"], "open": True,
        "system": None, "tier": None, "third_party": "ent_acme",
    }  # fmt: skip
    assert got["nomos:ent_group:thirdparty.systems"]["record"]["counts"] == {
        "feed": "third-parties", "ended": False, "system": None, "tier": None,
        "third_party": "ent_group",
    }  # fmt: skip
    # The estate's own readings are as they were: no third party is a place in them.
    assert feeds.publish(store)["readings"] == 0

    # The governance function records the link: the connection is accounted for.
    register(store, acme | {"systems": [{"system_id": sys_, "service": "deployments"}]}, group)
    got = posture(store)
    assert got["nomos:ent_acme:thirdparty.systems"]["record"]["value"] == 1
    assert got["nomos:ent_acme:thirdparty.connections_unrecorded"]["record"]["value"] == 0

    # A third party that ends has its readings retired, and so has one that
    # leaves the register.
    register(store, acme | {"ended": True})
    got = posture(store)
    assert {x["op"] for x in got.values()} == {"retire"} and len(got) == 4


def test_a_hint_names_a_third_party_by_its_name_or_identifier(store, placed):
    sys_, lead = placed
    assert feeds._named("ACME  Deploy, Ltd.") == feeds._named("Acme Deploy") == "acme deploy"
    assert feeds._named("Co") == "co" and feeds._named(None) == ""
    register(
        store,
        {"third_party": "ent_a", "name": "Acme Deploy Inc"},
        {"third_party": "ent_b", "name": "Acme Deploy GmbH"},
        {"third_party": "ent_c", "name": "Other"},
    )
    # A hint that names two third parties names neither: nothing is counted
    # for a third party on a guess.
    report(store, "ops", sys_, lead)
    got = posture(store)
    assert {x["record"]["value"] for x in got.values()} == {0}
    call(store, "ops", "withdraw_external_connection",
         connection=external.listing(store, True)[0]["id"])  # fmt: skip
    call(store, "ops", "report_external_connection", lead=lead, system=sys_, provider="ent_c",
         idempotency_key="by-id")  # fmt: skip
    got = posture(store)
    assert got["nomos:ent_c:thirdparty.connections_unrecorded"]["record"]["value"] == 1
    assert got["nomos:ent_a:thirdparty.connections_unrecorded"]["record"]["value"] == 0
