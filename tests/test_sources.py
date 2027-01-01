"""Sources, run requests and leads (STACK 82): where a source may look, who
may ask it to, and what is left that no source describes."""

from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import decide, evals, jobs, proposals, sources, tools
from nomos.collect import lit
from nomos.evals import Scenario
from nomos.store import Assertion
from tests.test_evals import W

AWS = "observed/aws"
IAM = "aws:account:111111111111/iam"


def build(store, owner="ops"):
    """A role that may assume one in an account no source has read, Bob who
    owns the role, and ops, Nomos's owner."""
    scenario = Scenario(
        name="t", role="discovery", about="", people=[{"key": "bob"}, {"key": "ops"}],
        items=[], expect=[],
    )  # fmt: skip
    for g, facts in evals.assertions(scenario).items():
        store.collect(g, [evals.SCOPE], facts)
    store.collect(AWS, [IAM], [
        Assertion("+", "ci", "Account", "iam_role", IAM, "name", False, lit("ci")),
        Assertion("+", "ci", "Account", "iam_role", IAM, "owned_by", True, "bob@aws"),
        Assertion("+", "bob@aws", "Person", "person", IAM, "verified_email", False,
                  lit("bob@example.org")),
        Assertion("+", "ci", "Account", "iam_role", IAM, "can_assume", True,
                  "arn:aws:iam::222222222222:role/deploy"),
        Assertion("+", "ci", "Account", "iam_role", IAM, "part_of", True, "acct"),
        Assertion("+", "acct", "Account", "aws_account", IAM, "name", False, lit("acct")),
    ])  # fmt: skip
    from nomos import reconcile

    reconcile.reconcile(store)
    if owner:
        decide.bootstrap(store, store.item_id(evals.GRAPH, owner), by="test")


def as_(store, key):
    return evals._as(store, key)


def call(store, who, name, **args):
    p = who if not isinstance(who, str) else as_(store, who)
    return tools.call(store, p, name, (W if tools.TOOLS[name].records else {}) | args)


def test_a_run_is_asked_for_only_where_the_source_may_look(store):
    build(store)
    # A scope it has read is approved.
    r = call(store, "ops", "request_run", source=AWS, scope=IAM)
    assert r["outcome"] == "requested" and r["state"] == "requested"
    again = call(store, "ops", "request_run", source=AWS, scope=IAM,
                 **{"idempotency_key": "k2"})  # fmt: skip
    assert again["outcome"] == "already_requested" and again["request"] == r["request"]

    other = "aws:account:222222222222/iam"
    with pytest.raises(tools.ToolError) as e:
        call(store, "ops", "request_run", source=AWS, scope=other, **{"idempotency_key": "k3"})
    assert e.value.code == "outside_scope"
    with pytest.raises(ValueError):
        sources.approve(store, as_(store, "ops"), AWS, "*")
    sources.approve(store, as_(store, "ops"), AWS, "aws:account:222222222222*")
    assert call(store, "ops", "request_run", source=AWS, scope=other,
                **{"idempotency_key": "k4"})["outcome"] == "requested"  # fmt: skip

    # Done once a complete full run has covered the scope since.
    store.collect(AWS, [other], [])
    states = {r["scope"]: r["state"] for r in sources.requests(store)}
    assert states == {IAM: "requested", other: "done"}


def test_a_source_is_seen_by_its_owner_and_nomoss_owners_only(store):
    build(store)
    bob = as_(store, "bob")
    assert call(store, bob, "list_sources")["sources"] == []
    with pytest.raises(tools.ToolError) as e:
        call(store, bob, "request_run", source=AWS, scope=IAM)
    assert e.value.code == "not_found"
    with pytest.raises(tools.ToolError):
        call(store, bob, "get_coverage", source=AWS)

    sources.set_owner(store, as_(store, "ops"), AWS, evals._person(store, "bob"))
    listed = call(store, bob, "list_sources")["sources"]
    assert [s["source"] for s in listed] == [AWS]
    assert listed[0]["scopes"][0]["scope"] == IAM and not listed[0]["scopes"][0]["stale"]
    assert call(store, bob, "request_run", source=AWS, scope=IAM)["outcome"] == "requested"
    ops = call(store, "ops", "list_sources")["sources"]
    assert {s["source"] for s in ops} == {AWS, evals.GRAPH}


def test_leads_are_seen_by_whoever_sees_what_named_them(store):
    build(store)
    leads = call(store, "bob", "list_leads")["leads"]
    assert [x["observed"]["untrusted_reference"] for x in leads] == [
        "arn:aws:iam::222222222222:role/deploy"
    ]
    assert leads[0]["named_by"][0]["as"] == "can_assume"
    other = Scenario(name="t", role="t", about="", people=[{"key": "cy"}], items=[], expect=[])
    for g, facts in evals.assertions(other).items():
        store.collect(g, ["cy"], facts, complete=False)
    from nomos import reconcile

    reconcile.reconcile(store)
    assert call(store, "cy", "list_leads")["leads"] == []


def test_discovery_is_given_each_lead_once_and_coverage_what_stays_open(store):
    build(store)
    (job,) = jobs.queue_discovery(store)
    assert jobs.queue_discovery(store) == []
    (lead,) = jobs.items(store, job)
    # A discovery job sees what named its lead.
    s = tools.authority.job_scope(store, job)
    namer = store.conn.execute(
        "SELECT v.view FROM view_of v JOIN item i ON i.id = v.source WHERE i.key = 'ci'"
    ).fetchone()[0]
    account = store.conn.execute(
        "SELECT v.view FROM view_of v JOIN item i ON i.id = v.source WHERE i.key = 'acct'"
    ).fetchone()[0]
    # ...and the account it is part of: where the reference comes from.
    assert s.sees(namer) and s.sees(account) and lead in s.job_items

    assert jobs.queue_coverage(store) == []  # discovery has not looked yet
    store.conn.execute(
        "UPDATE agent_job SET status = 'completed', finished_at = %s WHERE id = %s",
        (store.clock() - timedelta(days=2), job),
    )
    (cov,) = jobs.queue_coverage(store)
    assert "still open after discovery looked" in jobs.items(store, cov)[lead]
    assert jobs.queue_coverage(store) == []


def test_a_source_change_is_proposed_to_nomoss_owners(store, monkeypatch):
    build(store)
    job = jobs.queue_items(store, "coverage", "q", {})
    agent = tools.auth.job_principal(job, "coverage")
    monkeypatch.setattr(tools, "_admit", lambda store, p, t: None)
    with pytest.raises(tools.ToolError):  # it may read it already
        call(store, agent, "propose_source_change", source=AWS, scope=IAM, evidence="x")
    with pytest.raises(tools.ToolError):
        call(store, agent, "propose_source_change", source=AWS, scope="aws:account:*",
             evidence="x")  # fmt: skip
    r = call(store, agent, "propose_source_change", source=AWS,
             scope="aws:account:222222222222*", evidence="a lead names it",
             **{"idempotency_key": "k2"})  # fmt: skip
    assert r["decided_by"] == "Nomos's owners" and r["pattern"] == "aws:account:222222222222*"

    with pytest.raises(tools.ToolError):  # Bob is not a Nomos owner
        call(store, "bob", "decide_proposal", proposal=r["proposal"], approve=True)
    call(store, "ops", "decide_proposal", proposal=r["proposal"], approve=True)
    assert "aws:account:222222222222*" in sources.patterns(store, AWS)
    assert proposals.get(store, proposals.number(r["proposal"]))["state"] == "accepted"
    assert sources.approved(store, AWS, "aws:account:222222222222/iam")


def test_coverage_says_what_a_source_could_not_read(store):
    build(store)
    store.collect(AWS, ["aws:account:111111111111/s3"], [
        Assertion("+", "b", "Datastore", "aws_s3_bucket", "aws:account:111111111111/s3",
                  "name", False, lit("b")),
    ], uncovered_items={"b": ["denies_insecure_transport"]})  # fmt: skip
    from nomos import reconcile

    reconcile.reconcile(store)
    key = store.conn.execute(
        "SELECT v.key FROM item v JOIN view_of o ON o.view = v.id JOIN item i ON i.id = o.source "
        "WHERE i.key = 'b'"
    ).fetchone()[0]
    c = call(store, "ops", "get_coverage", item=key)
    (src,) = c["sources"]
    assert src["source"] == AWS and src["could_not_read"] == ["denies_insecure_transport"]
    run = call(store, "ops", "get_run", run=sources.run_ident(
        store.conn.execute(
        "SELECT max(r.id) FROM run r JOIN dict_graph g ON g.id = r.g WHERE g.name = %s", (AWS,)
    ).fetchone()[0]))  # fmt: skip
    assert run["complete"] and run["uncovered_items"] == 1


def test_a_lead_names_its_systems_and_the_suppliers_pallas_records(store, tmp_path):
    """Mike's rule (Pallas DESIGN 4.7): a system with no supplier recorded is
    unknown, not out of scope, and discovery reports the connection so that
    it is recorded. A lead says which systems it would connect to and what
    Pallas's register records for each."""
    import json

    from nomos import systems
    from nomos.collect import pallas

    build(store)
    id_ = systems.propose(store, "ci", {"under": {"graph": AWS, "key": "acct"}}, by="t")
    sys_ = systems.confirm(store, id_, by="ops", owner=store.item_id(evals.GRAPH, "ops"))
    systems.place(store)

    def lead():
        (x,) = call(store, "ops", "list_leads")["leads"]
        (held,) = x["systems"]
        assert held["system"] == sys_ and held["name"] == "ci"
        return held["suppliers"]

    assert lead() is None  # the register has not been read

    def register(systems_):
        record = {
            "third_party": "ent_acme", "name": "Acme Deploy Ltd", "parent": None,
            "jurisdictions": None, "data_kinds": None, "services": None,
            "contract": {"reference": None, "start": None, "end": None},
            "other_facts": {}, "systems": systems_, "ended": False,
        }  # fmt: skip
        lines = [
            {"feed": "third-parties", "v": 2, "cursor": "1", "op": "upsert",
             "recorded_at": "2026-12-01T09:00:00Z", "effective_at": "2026-12-01T09:00:00Z",
             "key": {"third_party": "ent_acme"}, "record": record},
            {"feed": "third-parties", "v": 2, "trailer": True, "cursor": "1", "count": 1,
             "more": False},
        ]  # fmt: skip
        path = tmp_path / "tp.ndjson"
        path.write_text("".join(json.dumps(x) + "\n" for x in lines))
        pallas.collect(store, pallas.file_fetch(str(path)), "third-parties")

    register([{"system_id": "sys_other", "service": "hosting"}])
    assert lead() == []  # read, and none recorded for this system: unknown

    register([{"system_id": sys_, "service": "deployments"}])
    assert lead() == [
        {
            "third_party": "ent_acme",
            "ended": False,
            "observed": {"untrusted_name": "Acme Deploy Ltd", "untrusted_service": "deployments"},
        }
    ]

    # Once Aletheia's risk feed is read, what is at stake at the supplier is
    # shown beside it (issue #129): bands and counts, never the money.
    from nomos.collect import aletheia
    from tests.test_aletheia import snapshot, third_party

    aletheia.collect(store, lambda: snapshot())
    assert "at_stake" not in lead()[0]  # Aletheia said nothing of it: unknown
    aletheia.collect(store, lambda: snapshot(third_party(1, "ent_acme")))
    at = lead()[0]["at_stake"]
    assert at.pop("read_at") and at == {
        "band": "high", "active_risks": 5, "named": 1, "through_systems": 3,
        "through_subsidiaries": 1, "breach_open": False, "subsidiaries": ["ent_acme_eu"],
        "scopes": ["scp_finance", "scp_payments"], "stale": False,
    }  # fmt: skip
