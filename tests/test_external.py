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
