from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from nomos import reconcile, rules, systems, tools
from nomos.collect import pallas
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_controls import snapshot
from tests.test_rules import opa  # noqa: F401
from tests.test_systems import REPO, G, estate, thing

# Printed by a running Pallas (`pallas feed acknowledgements`, Pallas
# 440514a): one policy, four people in its audience, dana has accepted it.
ACKS = Path(__file__).parent / "data" / "pallas_acknowledgements.ndjson"
NORMS = Path(__file__).parents[1] / "norms" / "people"
DOC = "doc_pol_access_policy"


def acks(store):
    return pallas.collect(store, pallas.file_fetch(str(ACKS)), "acknowledgements")


def use(store, issuer, email, tool, **args):  # noqa: F811
    p = principal(store, issuer, email=email)
    try:
        return tools.call(store, p, tool, args)
    except tools.ToolError as e:
        return e.payload()


def test_pallas_s_own_snapshot_is_read(store):
    stats, reading = acks(store)
    assert (reading.records, reading.skipped, reading.cursor) == (4, [], "7")
    items = store.select_items(pallas.GRAPH, pallas.ACK)
    assert len(items) == 4
    facts = store.attributes([i[0] for i in items], ["met", "document", "required_version"])
    met = sorted(json.loads(f["met"][0][0]) for f in facts.values())
    assert met == [False, False, False, True]
    assert {json.loads(f["document"][0][0]) for f in facts.values()} == {DOC}
    # Nothing about a person beyond the requirement and whether it is met.
    preds = {
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT dp.name FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
            "WHERE f.g = %s",
            (store.graph(pallas.GRAPH),),
        )
    }
    assert preds == {
        "verified_email", "owned_by", "document", "required_version", "required_since",
        "met", "met_since",
    }  # fmt: skip


def test_an_acknowledgement_is_its_person_s_and_links_to_the_directory(store):
    store.collect(G, ["s1"], estate(thing("lee", "Person", verified_email="lee@example.org")))
    acks(store)
    reconcile.reconcile(store)
    assert reconcile.view_item(store, G, "lee") == reconcile.view_item(
        store, pallas.GRAPH, pallas.person_key("lee@example.org")
    )


def test_unaccepted_for_two_weeks_is_a_finding_for_that_person(store, issuer, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "olga")
    acks(store)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    assert rules.findings(store) == []  # Pallas's reminders come first

    # Required since 2026-12-03, and Nomos's clock starts on 2026-12-01. Read
    # daily, as a reader of this feed should (Pallas's FEEDS 3.3): facts not
    # re-read go stale, and stale facts are unknown, not deviating.
    for _ in range(15):
        store.clock.now += timedelta(days=1)
        acks(store)
    assert rules.evaluate(store, opa)["opened"] == 0  # thirteen days
    for _ in range(2):
        store.clock.now += timedelta(days=1)
        acks(store)
    rules.evaluate(store, opa)
    opened = rules.findings(store)
    assert len(opened) == 3 and {f["norm"] for f in opened} == {"nomos.norms.people.acknowledged"}
    # A person's own required items are routed to them and never published.
    from nomos import exports, feeds

    assert feeds.changes(store, "findings") == [] and exports.ocsf(store) == []

    (mine,) = use(store, issuer, "lee@example.org", "list_my_actions")["findings_to_answer"]
    assert "is not accepted" in json.dumps(mine)
    # dana accepted; she has nothing to answer and cannot see lee's.
    assert use(store, issuer, "dana@example.org", "list_my_actions")["findings_to_answer"] == []
    hidden = use(store, issuer, "dana@example.org", "get_finding", finding=mine["id"])
    assert hidden["error"] == "not_found"

    # lee accepts: Pallas says so, and the finding closes at once.
    lines = [json.loads(x) for x in ACKS.read_text().splitlines()]
    for x in lines:
        if x.get("person", {}).get("email") == "lee@example.org":
            x |= {"met": True, "met_since": "2026-12-18"}
    path = ACKS.parent / "_lee.ndjson"
    try:
        path.write_text("".join(json.dumps(x) + "\n" for x in lines))
        pallas.collect(store, pallas.file_fetch(str(path)), "acknowledgements")
    finally:
        path.unlink()
    rules.evaluate(store, opa)
    assert len(rules.findings(store)) == 2


def tiers_snapshot(tmp_path, version=1):
    rows = [
        {"type": "record", "tier": f"tier_{n}", "rank": n, "definition": f"Tier {n} means {n}.",
         "rules": ["A system takes the highest tier any one line puts it in."],
         "version": version, "effective_from": "2026-12-02", "since_cursor": "120"}
        for n in (1, 2, 3)
    ]  # fmt: skip
    path = tmp_path / "tiers.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot("criticality-tiers", *rows)))
    return pallas.file_fetch(str(path))


def test_tiers_are_worded_by_pallas_and_an_owner_asserts_against_a_version(
    store,
    tmp_path,
    issuer,  # noqa: F811
):
    assert systems.tiers(store) == {}
    pallas.collect(store, tiers_snapshot(tmp_path), "criticality-tiers")
    worded = systems.tiers(store)
    assert list(worded) == ["tier_1", "tier_2", "tier_3"]
    assert worded["tier_1"]["definition"] == "Tier 1 means 1." and worded["tier_1"]["version"] == 1

    store.collect(G, ["s1"], estate(thing("ana", "Person", verified_email="ana@example.org")))
    reconcile.reconcile(store)
    id_ = systems.propose(store, "shop", REPO, by="t", owner=store.item_id(G, "ana"))
    actions = use(store, issuer, "ana@example.org", "list_my_actions")
    assert actions["criticality_tiers"]["tier_2"]["untrusted_definition"] == "Tier 2 means 2."
    w = {"idempotency_key": "c", "rationale": "it is ours"}
    bad = use(store, issuer, "ana@example.org", "confirm_system", system=id_, criticality="gold",
              **w)  # fmt: skip
    assert (bad["error"], bad["field"]) == ("invalid_input", "criticality")
    got = use(store, issuer, "ana@example.org", "confirm_system", system=id_, criticality="tier_2",
              **w)  # fmt: skip
    assert got["criticality"] == {"tier": "tier_2", "version": 1}
    (s,) = systems.listing(store)
    assert s["attributes"]["criticality"]["tier_version"] == 1

    # Pallas rewords the tiers: the system keeps the version it was asserted against.
    pallas.collect(store, tiers_snapshot(tmp_path, version=2), "criticality-tiers")
    assert systems.tiers(store)["tier_2"]["version"] == 2
    assert systems.listing(store)[0]["attributes"]["criticality"]["tier_version"] == 1


ACCESS = "nomos.norms.people.access_accepted"


def grant(key, holder):
    return thing(key, "Entitlement", role="write", grants_to=(holder,), on=("repo",))


def test_access_is_checked_against_what_holders_accepted(store, tmp_path, issuer, opa):  # noqa: F811
    from tests.test_controls import bind, expectation, read

    # lee has not accepted the access policy, dana has; nobody knows who
    # `ghost` is, a code host's user with no email and no directory record.
    people = [
        thing("ana", "Person", verified_email="ana@example.org"),
        thing("bob", "Person", verified_email="bob@example.org"),
        thing("lee", "Person", verified_email="lee@example.org"),
        thing("dana", "Person", verified_email="dana@example.org"),
        thing("ghost", "Person"),
    ]
    store.collect(G, ["s1"], estate(*people, grant("g-lee", "lee"), grant("g-dana", "dana"),
                                    grant("g-ghost", "ghost")))  # fmt: skip
    # Required since long enough ago to be past the fourteen days.
    lines = [json.loads(x) for x in ACKS.read_text().splitlines()]
    for x in lines:
        if x["type"] == "record":
            x["required_since"] = "2026-11-01"
    path = tmp_path / "acks.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    pallas.collect(store, pallas.file_fetch(str(path)), "acknowledgements")

    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    id_ = systems.propose(store, "shop", REPO, by="t")
    shop = systems.confirm(store, id_, by="ana", owner=store.item_id(G, "ana"))
    systems.place(store)
    from tests.test_systems import members

    assert {"g-lee", "g-dana", "g-ghost"} <= members(store, id_)  # grants on a member

    read(store, tmp_path, expectation(shop, "CC-ACC", relevant=("Entitlement",)))
    bind(store, issuer, "CC-ACC", "Entitlement", ACCESS)
    rules.evaluate(store, opa)
    got = {k: r for n, k, r, _ in rules.results(store) if n == ACCESS}
    assert got == {"g-lee": "deviates", "g-dana": "conforms", "g-ghost": "unknown"}

    from nomos import controls

    r = controls.results(store)[(shop, "CC-ACC")]
    assert r["result"] == "deviates"
    assert r["coverage"] == {"in_scope": 3, "evaluated": 2, "deviating": 1, "unknown": 1}
    # The finding is the system owner's to answer: they hold the access.
    (f,) = use(store, issuer, "ana@example.org", "list_my_actions")["findings_to_answer"]
    assert "has not accepted version 1 of doc_pol_access_policy" in json.dumps(f)
    # lee answers for their own acceptance, not for the grant.
    lees = use(store, issuer, "lee@example.org", "list_my_actions")["findings_to_answer"]
    assert "access_accepted" not in json.dumps(lees)

    # ghost's access is removed and lee accepts: the control conforms.
    store.collect(G, ["s1"], estate(*people, grant("g-lee", "lee"), grant("g-dana", "dana")))
    for x in lines:
        if x.get("person", {}).get("email") == "lee@example.org":
            x |= {"met": True, "met_since": "2026-12-01"}
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    pallas.collect(store, pallas.file_fetch(str(path)), "acknowledgements")
    rules.evaluate(store, opa)
    assert controls.results(store)[(shop, "CC-ACC")]["result"] == "conforms"
    assert not [f for f in rules.findings(store) if f["norm"] == ACCESS]


def test_pallas_is_read_with_a_client_token_or_else_the_static_one(monkeypatch):
    from nomos import auth
    from nomos.collect import http

    sent = []

    def urlopen(url, headers, timeout=60):
        sent.append(headers["Authorization"])
        return 200, {}, b'{"type": "header"}\n'

    monkeypatch.setattr(http, "urlopen", urlopen)
    tokens = iter(["one", "two"])
    fetch = pallas.url_fetch("https://pallas.example.org", lambda: next(tokens))
    fetch("acknowledgements")
    fetch("criticality-tiers")
    assert sent == ["Bearer one", "Bearer two"]  # asked for each request; kept by its giver

    monkeypatch.setenv("NOMOS_PALLAS_TOKEN", "static")
    monkeypatch.delenv("NOMOS_PALLAS_CLIENT_ID", raising=False)
    monkeypatch.delenv("NOMOS_ALLOW_STATIC_TOKENS", raising=False)
    assert pallas.token_from_env() is None  # a static token is for development only
    monkeypatch.setenv("NOMOS_ALLOW_STATIC_TOKENS", "1")
    assert pallas.token_from_env() == "static"
    monkeypatch.setenv("NOMOS_PALLAS_CLIENT_ID", "reader")
    monkeypatch.setenv("NOMOS_PALLAS_CLIENT_SECRET", "s3cret")
    monkeypatch.setenv("NOMOS_ISSUER", "https://idp.example")
    got = pallas.token_from_env()
    assert callable(got) and isinstance(got.__self__, auth.ClientCredentials)
    assert got.__self__.client_id == "reader"


def test_a_grant_to_a_group_is_held_by_everyone_in_it(store, tmp_path, opa):  # noqa: F811
    # admins holds lee directly and dana through ops, a group within it; ops
    # holds dana alone; nobody has read who is in contractors.
    people = [
        thing("lee", "Person", verified_email="lee@example.org", member_of=("admins",)),
        thing("dana", "Person", verified_email="dana@example.org", member_of=("ops",)),
        thing("ops", "Team", member_of=("admins",)),
        thing("admins", "Team"),
        thing("contractors", "Team"),
    ]
    store.collect(G, ["s1"], estate(*people, grant("g-admins", "admins"), grant("g-ops", "ops"),
                                    grant("g-contractors", "contractors")),
                  uncovered_items={"contractors": ["^member_of"]})  # fmt: skip
    lines = [json.loads(x) for x in ACKS.read_text().splitlines()]
    for x in lines:
        if x["type"] == "record":
            x["required_since"] = "2026-11-01"
    path = tmp_path / "acks.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    pallas.collect(store, pallas.file_fetch(str(path)), "acknowledgements")
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    rules.evaluate(store, opa)
    got = {k: r for n, k, r, _ in rules.results(store) if n == ACCESS}
    assert got == {"g-admins": "deviates", "g-ops": "conforms", "g-contractors": "unknown"}


def test_the_common_line_is_read_as_the_old_one_was(store, tmp_path):
    """FEED-CONVENTION v0.3: Pallas serves its feeds in the common line
    (schema 2) under /feeds/v1. The same records read the same way, and a
    retired one is not current."""
    old = [json.loads(x) for x in ACKS.read_text().splitlines() if x.strip()]
    records = [x for x in old if x.get("type") == "record"]
    common = [
        {
            "feed": "acknowledgements",
            "v": 2,
            "cursor": old[-1]["cursor"],
            "op": "upsert",
            "recorded_at": "2026-12-01T09:00:00Z",
            "effective_at": "2026-12-01T09:00:00Z",
            "key": {"email": r["person"]["email"], "document_id": r["document_id"]},
            "record": {k: v for k, v in r.items() if k != "type"},
        }
        for r in records
    ]
    gone = dict(common[0], op="retire", key={"email": "x@example.org", "document_id": DOC})
    trailer = {"feed": "acknowledgements", "v": 2, "trailer": True, "cursor": old[-1]["cursor"]}
    lines = [*common, gone, trailer | {"count": len(common) + 1, "more": False}]
    path = tmp_path / "acks.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    _, reading = pallas.collect(store, pallas.file_fetch(str(path)), "acknowledgements")
    assert (reading.records, reading.cursor) == (4, old[-1]["cursor"])
    assert len(store.select_items(pallas.GRAPH, pallas.ACK)) == 4
    # Cut short: the trailer counts more lines than came.
    path.write_text("".join(json.dumps(x) + "\n" for x in [*lines[:2], lines[-1]]))
    try:
        pallas.collect(store, pallas.file_fetch(str(path)), "acknowledgements")
    except pallas.Incomplete:
        pass
    else:
        raise AssertionError("a short snapshot was read")


def test_pallas_is_asked_for_the_common_line():
    asked = []

    class Transport:
        def call(self, f):
            return f()

    from nomos.collect import http as nhttp

    original = nhttp.urlopen
    nhttp.urlopen = lambda url, headers, timeout=60: asked.append(url) or (200, {}, b"")
    try:
        pallas.url_fetch("https://pallas.example.org", "t", Transport())("expected-controls")
    finally:
        nhttp.urlopen = original
    assert asked == ["https://pallas.example.org/feeds/v1/expected-controls/snapshot"]


def test_the_register_of_third_parties_is_read(store, tmp_path):
    """Issue #103: each third party is a ThirdParty item keyed to Pallas's
    register, and each system decided to depend on it a SupplierLink."""

    def record(party, name, systems, ended=False, **facts):
        return {
            "third_party": party,
            "name": name,
            "parent": None,
            "jurisdictions": facts.get("jurisdictions"),
            "data_kinds": facts.get("data_kinds"),
            "services": facts.get("services"),
            "contract": {"reference": facts.get("contract"), "start": None, "end": None},
            "other_facts": {},
            "systems": systems,
            "ended": ended,
        }

    acme = record(
        "ent_acme",
        "Acme Payments Ltd",
        [{"system_id": "sys_pay", "service": "card processing"}],
        jurisdictions=["GB"],
        data_kinds=["cardholder", "personal"],
        contract="MSA-1",
    )
    gone = record(
        "ent_old", "Old Co", [{"system_id": "sys_wiki", "service": "hosting"}], ended=True
    )
    lines = [
        {"feed": "third-parties", "v": 2, "cursor": str(n), "op": "upsert",
         "recorded_at": "2026-12-01T09:00:00Z", "effective_at": "2026-12-01T09:00:00Z",
         "key": {"third_party": r["third_party"]}, "record": r}
        for n, r in enumerate([acme, gone, record("bad", "x", [])], 1)
    ]  # fmt: skip
    trailer = {"feed": "third-parties", "v": 2, "trailer": True, "cursor": "3", "count": 3}
    path = tmp_path / "tp.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in [*lines, trailer | {"more": False}]))
    _, reading = pallas.collect(store, pallas.file_fetch(str(path)), "third-parties")
    assert reading.records == 2 and reading.skipped == ['"bad"']
    parties = store.select_items(pallas.GRAPH, pallas.PARTY)
    links = store.select_items(pallas.GRAPH, pallas.LINK)
    assert len(parties) == 2 and len(links) == 2
    facts = store.attributes(
        [i[0] for i in parties], ["name", "jurisdiction", "ended", "data_kind"]
    )
    by_name = {json.loads(f["name"][0][0]): f for f in facts.values()}
    assert {json.loads(v[0]) for v in by_name["Acme Payments Ltd"]["data_kind"]} == {
        "cardholder",
        "personal",
    }
    assert json.loads(by_name["Old Co"]["ended"][0][0]) is True
    link = store.attributes([i[0] for i in links], ["system", "service"])
    assert sorted(json.loads(f["system"][0][0]) for f in link.values()) == ["sys_pay", "sys_wiki"]
