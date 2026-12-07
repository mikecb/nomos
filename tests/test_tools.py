from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import api, authority, rules, systems, tools
from nomos.collect import lit
from nomos.feeds import b32
from nomos.store import Assertion
from tests.test_answers import PLACED, G, rec, w2, who  # noqa: F401
from tests.test_auth import AUD, call, issuer, principal  # noqa: F401
from tests.test_rules import opa  # noqa: F401


@pytest.fixture
def world(store, w2, opa):  # noqa: F811
    """As in test_answers, with db9, which only cy owns."""
    store.collect(
        G,
        ["s2"],
        [
            Assertion("+", "db9", "Datastore", "t", "s2", "name", False, lit("db9")),
            Assertion("+", "db9", "Datastore", "t", "s2", "owned_by", True, "cy"),
        ],
    )
    rules.evaluate(store, opa)
    return w2


def fnd(f):
    return f"fnd_{b32(f)}"


def item_key(store, key):
    from nomos import reconcile

    v = reconcile.view_item(store, G, key)
    return store.conn.execute("SELECT key FROM item WHERE id = %s", (v,)).fetchone()[0]


def db9_finding(store):
    (f,) = [f["id"] for f in rules.findings(store) if f["item"] == "db9"]
    return f


def use(store, issuer, name, tool, **args):  # noqa: F811
    actor = args.pop("_actor", None)
    ago = args.pop("_ago", timedelta(0))
    p = principal(store, issuer, email=f"{name}@example.org", actor=actor, signed_in_ago=ago)
    try:
        return tools.call(store, p, tool, args)
    except tools.ToolError as e:
        return e.payload()


def test_each_person_sees_what_they_own_and_what_it_is_part_of(store, world, issuer):  # noqa: F811
    bob = authority.scope(store, principal(store, issuer, email="bob@example.org"))
    view = {k: rec(store, k) for k in ("acct", "other", "w2", "org", "db9")}
    from nomos import reconcile

    v = {k: reconcile.view_item(store, G, k) for k in view}
    assert bob.mine == {v["acct"], v["other"], v["w2"]}
    assert bob.context == {v["org"]} and not bob.sees(v["db9"])

    # cy owns the organisation, so sees what is in it, and db9.
    cy = authority.scope(store, principal(store, issuer, email="cy@example.org"))
    assert {v["org"], v["other"], v["w2"], v["db9"]} <= cy.mine

    # dee owns no item, but owns the norm, so sees what it found.
    dee = authority.scope(store, principal(store, issuer, email="dee@example.org"))
    assert dee.mine == set() and dee.norms == {PLACED}
    assert {v["w2"], v["other"], v["db9"]} <= dee.norm_items


def test_what_is_not_yours_is_not_found(store, world, issuer):  # noqa: F811
    f = fnd(db9_finding(store))
    assert use(store, issuer, "bob", "get_finding", finding=f)["error"] == "not_found"
    assert use(store, issuer, "bob", "get_finding", finding="fnd_zzzz")["error"] == "not_found"
    got = use(store, issuer, "bob", "get_item", item=item_key(store, "db9"))
    assert got["error"] == "not_found"
    assert use(store, issuer, "bob", "search_items", text="db9")["items"] == []
    assert use(store, issuer, "cy", "get_finding", finding=f)["id"] == f
    found = use(store, issuer, "bob", "list_findings")["findings"]
    assert {x["item"]["id"] for x in found} == {item_key(store, "w2"), item_key(store, "other")}
    # Another person is not part of what bob sees.
    assert use(store, issuer, "bob", "get_item", item=item_key(store, "dee"))["error"] == (
        "not_found"
    )


def test_an_item_shows_its_owner_and_marks_what_the_estate_said(store, world, issuer):  # noqa: F811
    got = use(store, issuer, "bob", "get_item", item=item_key(store, "w2"))
    assert got["observed"] == {"untrusted_label": "w2"}
    assert got["attributes"]["name"]["observed"] == {"untrusted_value": "w2"}
    assert got["attributes"]["name"]["known"] == "current"
    assert got["owner"]["item"]["id"] == item_key(store, "acct")
    assert got["owner"]["through"] == [item_key(store, "other")]
    assert got["owner"]["answered_by"]["id"] == item_key(store, "bob")
    assert got["related"]["part_of"] == [item_key(store, "other")]
    # Each related item is named, as the caller may see it.
    named = got["named"][item_key(store, "other")]
    assert named["observed"]["untrusted_label"] == "other" and named["class"]
    assert set(got["named"]) == {k for ks in got["related"].values() for k in ks}
    assert got["owned_by_caller"] and len(got["open_findings"]) == 1


def test_an_owner_answers_through_the_tools(store, world, issuer):  # noqa: F811
    f = fnd(world)
    me = use(store, issuer, "bob", "whoami")
    assert me["person"]["id"] == item_key(store, "bob") and me["owns"]["items"] == 3
    todo = use(store, issuer, "bob", "list_my_actions")["findings_to_answer"]
    assert f in [x["id"] for x in todo] and all(x["due"] for x in todo)

    missing = use(store, issuer, "bob", "acknowledge_finding", finding=f, idempotency_key="k1")
    assert (missing["error"], missing["field"]) == ("invalid_input", "rationale")
    got = use(
        store,
        issuer,
        "bob",
        "acknowledge_finding",
        finding=f,
        idempotency_key="k1",
        rationale="fixing it",
        _actor="agent:helper",
    )
    assert got == {"outcome": "applied", "finding": f, "state": "acknowledged"}
    # The same key again: the same answer, and nothing new recorded.
    again = use(
        store,
        issuer,
        "bob",
        "acknowledge_finding",
        finding=f,
        idempotency_key="k1",
        rationale="fixing it",
        _actor="agent:helper",
    )
    assert again == got
    other = use(
        store, issuer, "bob", "acknowledge_finding", finding=f, idempotency_key="k2", rationale="r"
    )
    assert other["error"] == "conflict"
    # cy may see it, being up the path, but only bob answers it.
    no = use(
        store, issuer, "cy", "acknowledge_finding", finding=f, idempotency_key="k", rationale="r"
    )
    assert no["error"] == "not_permitted_for_tier"
    logged = store.conn.execute(
        "SELECT tool, outcome, idem_key, rationale, via->>'actor' FROM tool_call ORDER BY seq"
    ).fetchall()
    assert ("acknowledge_finding", "ok", "k1", "fixing it", "agent:helper") in logged
    assert ("whoami", "ok", None, None, None) in logged


def test_waivers_are_asked_for_and_granted_by_a_person(store, world, issuer):  # noqa: F811
    f = fnd(world)
    asked = use(
        store,
        issuer,
        "bob",
        "request_waiver",
        finding=f,
        why="a vendor's repository",
        instead="reviewed monthly",
        until="2027-06-01",
        idempotency_key="w",
        rationale="vendor",
    )
    assert asked["outcome"] == "proposed"
    todo = use(store, issuer, "dee", "list_my_actions")["to_decide"]
    assert [(x["id"], x["asks"]) for x in todo] == [(f, "waiver")]

    by_agent = use(
        store,
        issuer,
        "dee",
        "decide_waiver",
        finding=f,
        grant=True,
        idempotency_key="d",
        rationale="fine",
        _actor="agent:x",
    )
    assert by_agent["error"] == "not_permitted_for_tier"
    stale = use(
        store,
        issuer,
        "dee",
        "decide_waiver",
        finding=f,
        grant=True,
        idempotency_key="d",
        rationale="fine",
        _ago=timedelta(hours=1),
    )
    assert "sign in again" in stale["message"]
    got = use(
        store, issuer, "dee", "decide_waiver", finding=f, grant=True, idempotency_key="d",
        rationale="fine",
    )  # fmt: skip
    assert got["state"] == "waived"
    shown = use(store, issuer, "bob", "get_finding", finding=f)
    assert shown["state"] == "waived" and shown["answers"]["waiver"]["until"].startswith("2027")


def test_a_candidate_system_is_confirmed_by_its_owner(store, world, issuer):  # noqa: F811
    made = systems.suggest(store)
    # One candidate per repository; only `other` has an owner, bob. The rest
    # have none, and are listed to anyone as unclaimed.
    listed = use(store, issuer, "bob", "list_systems")["systems"]
    mine = [s for s in listed if not s.get("unclaimed")]
    assert [s["state"] for s in mine] == ["candidate"] and mine[0]["system"] in made
    assert {s["system"] for s in listed} == set(made)
    cid = mine[0]["system"]
    no = use(store, issuer, "cy", "confirm_system", system=cid, idempotency_key="c", rationale="r")
    assert no["error"] == "not_found"
    got = use(
        store, issuer, "bob", "confirm_system", system=cid, idempotency_key="c", rationale="mine"
    )
    assert got["outcome"] == "applied" and got["system"].startswith("sys_")
    (s,) = [
        s for s in use(store, issuer, "bob", "list_systems")["systems"] if s["state"] != "candidate"
    ]
    assert s["system"] == got["system"] and s["owned_by_caller"]


def test_the_tools_over_mcp(store, world, issuer):  # noqa: F811
    app = api.app(store, issuer.verifier(AUD), {})
    bob = issuer.token(AUD, email="bob@example.org")

    status, got = call(app, "POST", "/mcp", None, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert status == 401
    status, meta = call(app, "GET", "/.well-known/oauth-protected-resource")
    assert status == 200 and meta["authorization_servers"] == [issuer.issuer]
    assert call(app, "GET", "/mcp", bob)[0] == 405

    def rpc(method, params=None, id_=1, token=bob):
        msg = {"jsonrpc": "2.0", "method": method}
        if id_ is not None:
            msg["id"] = id_
        if params is not None:
            msg["params"] = params
        return call(app, "POST", "/mcp", token, msg)

    status, got = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
    assert status == 200 and got["result"]["protocolVersion"] == "2025-06-18"
    assert "untrusted_" in got["result"]["instructions"]
    assert rpc("notifications/initialized", id_=None)[0] == 202
    listed = rpc("tools/list")[1]["result"]["tools"]
    # Everything but the Job tools, which only a platform agent under a job holds.
    assert len(listed) == len(tools.TOOLS) - 4 == 58
    assert not {t["name"] for t in listed} & {
        "get_job",
        "group_findings",
        "post_briefing",
        "complete_job",
    }
    ack = next(t for t in listed if t["name"] == "acknowledge_finding")
    assert {"finding", "idempotency_key", "rationale"} <= set(ack["inputSchema"]["required"])

    _, got = rpc("tools/call", {"name": "whoami", "arguments": {}})
    assert not got["result"]["isError"]
    assert got["result"]["structuredContent"]["person"]["id"] == item_key(store, "bob")
    _, got = rpc("tools/call", {"name": "get_item", "arguments": {"item": "itm_nope"}})
    assert got["result"]["isError"] and got["result"]["structuredContent"]["error"] == "not_found"
    assert rpc("tools/call", {"name": "rm_rf"})[1]["error"]["code"] == -32602
    assert rpc("resources/list")[1]["error"]["code"] == -32601

    # A service's token reads feeds; the tools refuse it.
    svc = issuer.token(AUD, client="pallas")
    _, got = rpc("tools/call", {"name": "whoami", "arguments": {}}, token=svc)
    assert got["result"]["structuredContent"]["error"] == "not_permitted_for_tier"


def test_a_nomos_owner_sees_everything(store, world, issuer):  # noqa: F811
    from nomos import decide

    decide.bootstrap(store, rec(store, "dee"), by="operator")
    found = use(store, issuer, "dee", "list_findings")["findings"]
    assert item_key(store, "db9") in {x["item"]["id"] for x in found}
    assert use(store, issuer, "dee", "whoami")["roles"] == ["nomos_owner"]
    assert who(store, "dee")


def test_search_by_attribute_finding_and_owner(store, world, issuer):  # noqa: F811
    def keys(**args):
        got = use(store, issuer, "bob", "search_items", **args)
        return {x["id"] for x in got["items"]}, got.get("unknown")

    w2_, other, acct = (item_key(store, k) for k in ("w2", "other", "acct"))
    assert keys(where={"name": "w2"}) == ({w2_}, 0)
    assert keys(where={"name": ["w2", "other"]}) == ({w2_, other}, 0)
    # An attribute no source states is not known of anything: nothing is
    # listed, and every item is counted as one that could not be told.
    found, unknown = keys(where={"colour": "red"})
    assert found == set() and unknown >= 3
    # Items with an open finding bob may see, of a norm, at a severity.
    assert keys(finding={"norm": PLACED})[0] == {w2_, other}
    assert keys(finding={"severity": "critical"})[0] == set()
    assert keys(finding={"norm": PLACED}, text="w2")[0] == {w2_}
    # What a person answers for; a person not known answers for nothing.
    bob = use(store, issuer, "bob", "whoami")["person"]["id"]
    assert {w2_, other, acct} <= keys(owner=bob)[0]
    assert keys(owner="per_ZZZZ")[0] == set()
    bad = use(store, issuer, "bob", "search_items", finding={"severity": "dire"})
    assert bad["error"] == "invalid_input" and bad["field"] == "finding"


def test_an_items_neighbourhood_is_what_the_caller_may_see(store, world, issuer):  # noqa: F811
    org, other, w2_ = (item_key(store, k) for k in ("org", "other", "w2"))
    n = use(store, issuer, "bob", "get_neighbourhood", item=other)
    assert n["item"] == other and n["nodes"][0]["id"] == other
    assert {x["id"] for x in n["nodes"]} >= {org, w2_}
    edges = {(e["from"], e["verb"], e["to"]): e for e in n["edges"]}
    # Both ways: what it is part of, and what is part of it.
    assert (other, "part_of", org) in edges and (w2_, "part_of", other) in edges
    assert edges[(w2_, "part_of", other)]["known"] == "current"
    marked = {x["id"]: x for x in n["nodes"]}
    assert marked[w2_]["open_findings"] == 1 and marked[w2_]["worst"] == "low"
    assert marked[org]["open_findings"] == 0 and marked[org]["worst"] is None
    # Around the organisation, bob is told something is there, not what.
    at_org = use(store, issuer, "bob", "get_neighbourhood", item=org)
    assert {x["id"] for x in at_org["nodes"]} == {org, other} and at_org["not_visible"] >= 1
    cy = use(store, issuer, "cy", "get_neighbourhood", item=org)
    assert len(cy["nodes"]) > len(at_org["nodes"])
    # Only the relationships asked about.
    only = use(store, issuer, "bob", "get_neighbourhood", item=other, along=["owned_by"])
    assert {e["verb"] for e in only["edges"]} == {"owned_by"}
    db9 = item_key(store, "db9")
    assert use(store, issuer, "bob", "get_neighbourhood", item=db9)["error"] == "not_found"


def test_the_lists(store, world, issuer):  # noqa: F811
    norms = use(store, issuer, "bob", "list_norms")["norms"]
    (placed,) = [n for n in norms if n["norm"] == PLACED]
    assert placed["origin"] == "nomos" and placed["severity"] == "low"
    # Counted over what each may see: cy also sees db9, which deviates.
    (by_cy,) = [n for n in use(store, issuer, "cy", "list_norms")["norms"] if n["norm"] == PLACED]
    assert placed["results"]["deviates"] == 2 and by_cy["results"]["deviates"] == 3
    assert use(store, issuer, "bob", "list_norms", origin="cis")["norms"] == []
    bob = use(store, issuer, "bob", "whoami")["person"]["id"]
    mine = use(store, issuer, "bob", "list_findings", owner=bob)["findings"]
    assert mine and all(f["item"]["id"] != item_key(store, "db9") for f in mine)
    assert use(store, issuer, "bob", "list_findings", owner="per_zzzz")["findings"] == []
    acts = use(store, issuer, "bob", "list_actions")
    assert acts["remediations"] == [] and "stops" in acts
