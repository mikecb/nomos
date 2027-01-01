from __future__ import annotations

import io
import json
import random

import pytest

from nomos import feeds, rules, severity, systems
from tests.test_rules import NORMS, opa  # noqa: F401
from tests.test_systems import REPO, G, estate, thing


def account():
    return thing("acct", "Account") + thing("repo", "Repository", part_of=("acct",))


def story(store, opa):  # noqa: F811
    """A system through its life, with an evaluation, and so a publication,
    after every step. Returns the system's number."""
    rules.adopt(store, rules.load_norms(NORMS / "inventory", opa), "ana")
    store.collect(G, ["s1"], estate(account()))
    rules.evaluate(store, opa)
    id_ = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "ana"))
    systems.confirm(store, id_, by="ana")
    rules.evaluate(store, opa)
    systems.amend(
        store, id_, by="ana", attributes={"criticality": {"value": "tier_1", "basis": "asserted"}}
    )
    rules.evaluate(store, opa)
    store.collect(G, ["s1"], estate(account(), thing("db", "DataStore", part_of=("repo",))))
    rules.evaluate(store, opa)
    return id_


def apply(state, lines):
    for x in lines:
        state[json.dumps(x["key"], sort_keys=True)] = x
    return state


def latest(lines):
    return apply({}, [x for x in lines if not x.get("trailer")])


def test_the_catalog_says_what_a_system_is(store, opa):  # noqa: F811
    id_ = story(store, opa)
    *lines, trailer = feeds.snapshot(store, "catalog")
    assert trailer["trailer"] and trailer["count"] == 1
    (line,) = lines
    key = systems.identifier(store, id_)
    assert line["key"] == {"system": key} and line["op"] == "upsert"
    record = line["record"]
    assert record["name"] == "shop" and record["status"] == "active"
    assert record["owner"]["class"] == "Person" and record["owner"]["person"].startswith("per_")
    # Every attribute is there. What nobody has said is said to be absent.
    assert set(record["attributes"]) == set(systems.ATTRIBUTES)
    assert record["attributes"]["criticality"]["value"] == "tier_1"
    assert record["attributes"]["data_kinds"] == {"value": None, "basis": "absent"}
    assert {"class": "DataStore", "count": 1} in record["composition"]
    assert record["operator_evidence"] == [{"kind": "t", "id": "acct", "items": 1}]


def test_what_happened_to_a_system_is_a_line_each(store, opa):  # noqa: F811
    id_ = story(store, opa)
    lines = feeds.changes(store, "inventory-changes")
    events = [x["record"] for x in lines if x["record"]["type"].startswith("system.")]
    assert [e["type"] for e in events] == [
        "system.confirmed",
        "system.attribute_changed",
        "system.composition_changed",
    ]
    assert events[1]["attribute"] == "criticality"
    assert events[2]["added"] == ["DataStore"]
    assert {e["system"] for e in events} == {systems.identifier(store, id_)}

    systems.retire(store, id_, by="ana")
    rules.evaluate(store, opa)
    assert feeds.changes(store, "inventory-changes")[-1]["record"]["type"] == "system.retired"
    last = feeds.changes(store, "catalog")[-1]
    assert last["op"] == "retire" and last["record"]["status"] == "retired"
    # A retired system stays in the snapshot, and says it is retired.
    assert feeds.snapshot(store, "catalog")[0]["op"] == "retire"


def test_assets_joining_and_leaving_a_system_are_events(store):
    store.collect(G, ["s1"], estate())
    id_ = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "ana"))
    key = systems.confirm(store, id_, by="ana")
    feeds.publish(store)

    def assets():
        return [
            x["record"]
            for x in feeds.changes(store, "inventory-changes")
            if x["record"]["type"].startswith("asset.")
        ]

    # What the system had when it was confirmed is published, marked initial.
    first = assets()
    assert {(e["type"], e["subject"]["label"], e["initial"]) for e in first} == {
        ("asset.added", "repo", True),
        ("asset.added", "flow", True),
        ("asset.added", "job", True),
    }
    assert {e["system"] for e in first} == {key}
    assert sum(feeds.publish(store).values()) == 0

    # A new member, and one that leaves, each say so once.
    store.collect(G, ["s1"], [a for a in estate() if a.s_key != "job"]
                  + thing("deploy", "Workload", part_of=("repo",),
                          mac_address="aa:bb:cc:00:11:22"))  # fmt: skip
    systems.place(store)
    feeds.publish(store)
    later = assets()[len(first) :]
    assert [(e["type"], e["subject"]["label"], e["initial"]) for e in later] == [
        ("asset.added", "deploy", False),
        ("asset.removed", "job", False),
    ]
    assert later[0]["subject"]["mac"] == "aa:bb:cc:00:11:22"
    removed = later[1]["subject"]
    assert removed["class"] == "Workload" and removed["item"]
    assert sum(feeds.publish(store).values()) == 0

    # Retiring says so once, and does not remove every member one by one.
    systems.retire(store, id_, by="ana")
    feeds.publish(store)
    tail = [x["record"]["type"] for x in feeds.changes(store, "inventory-changes")]
    assert tail[-1] == "system.retired" and tail.count("asset.removed") == 1


def test_findings_are_published_open_and_resolved(store, opa):  # noqa: F811
    id_ = story(store, opa)
    lines = latest(feeds.snapshot(store, "findings")).values()
    state = {(x["record"]["items"][0]["item"], x["record"]["norm"]["title"]): x for x in lines}
    assert {x["op"] for x in lines} == {"upsert", "retire"}
    for x in lines:
        record = x["record"]
        assert x["key"]["finding"].startswith("fnd_") and record["norm"]["id"].startswith("nrm_")
        assert (x["op"] == "retire") == (record["state"] == "resolved")
        # The story's system is tier 1, so what is in it is raised (DESIGN 7.2).
        sev = record["severity"]
        why = ["tier_1_system"] if record["system"] == systems.identifier(store, id_) else []
        assert sev["raised_for"] == why
        assert sev["effective"] == severity.raise_(sev["base"], why, severity.rule(store))
        if record["state"] == "resolved":
            assert record["resolved_by"] == "world_changed"
            assert record["system"] == systems.identifier(store, id_)
        else:
            assert record["resolved_at"] is None and record["resolved_by"] is None
        assert record["cause"]["kind"] in ("first_evaluation", "fact_change")
    assert len(state) == len(lines)


def test_publishing_again_adds_nothing(store, opa):  # noqa: F811
    story(store, opa)
    assert sum(feeds.publish(store).values()) == 0
    assert rules.evaluate(store, opa)["published"] == 0


def test_changes_after_any_cursor_lead_to_the_snapshot(store, opa):  # noqa: F811
    story(store, opa)
    everything = sorted(
        (x for f in feeds.FEEDS for x in feeds.changes(store, f)), key=lambda x: int(x["cursor"])
    )
    cursors = [int(x["cursor"]) for x in everything]
    assert cursors == sorted(set(cursors)), "one order across every feed"
    stamps = [x["recorded_at"] for x in everything]
    assert stamps == sorted(stamps)

    rng = random.Random(7)
    for feed in feeds.FEEDS:
        *final, trailer = feeds.snapshot(store, feed)
        want = latest(final)
        for at in [0, cursors[-1], *rng.sample(cursors, 6)]:
            # The same question asked twice has the same answer.
            assert feeds.changes(store, feed, str(at)) == feeds.changes(store, feed, str(at))
            # A reader who stopped at any cursor, of any feed, ends where the snapshot is.
            seen = apply(
                {}, (x for x in everything if x["feed"] == feed and int(x["cursor"]) <= at)
            )
            assert apply(seen, feeds.changes(store, feed, str(at))) == want
        assert trailer["cursor"] == str(cursors[-1])
        assert feeds.changes(store, feed, trailer["cursor"]) == []


def test_a_snapshot_can_be_asked_for_as_of_an_earlier_time(store, opa):  # noqa: F811
    story(store, opa)
    lines = feeds.changes(store, "catalog")
    assert len(lines) == 3
    first = feeds.app(store, {"t": {"catalog"}})
    body = call(first, f"/feeds/v1/catalog/snapshot?as_of={lines[0]['recorded_at']}")[1]
    line, trailer = body
    assert line == lines[0]
    # The trailer names the last line of any feed at that time, and a reader
    # going on from it gets what came after.
    assert int(lines[0]["cursor"]) <= int(trailer["cursor"]) < int(lines[1]["cursor"])
    assert feeds.changes(store, "catalog", trailer["cursor"]) == lines[1:]
    assert line["record"]["attributes"]["criticality"]["value"] is None


def call(app, url, token="t", method="GET"):
    path, _, query = url.partition("?")
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query}
    environ["wsgi.input"] = io.BytesIO()
    if token:
        environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    got = {}
    body = b"".join(app(environ, lambda status, headers: got.update(status=status)))
    if not got["status"].startswith("200"):
        return int(got["status"][:3]), body
    return 200, [json.loads(x) for x in body.splitlines()]


def test_a_reader_gets_the_feeds_it_was_granted_and_no_others(store, opa):  # noqa: F811
    story(store, opa)
    app = feeds.app(store, {"pallas": {"catalog", "inventory-changes"}, "aletheia": {"findings"}})
    status, lines = call(app, "/feeds/v1/catalog/snapshot", "pallas")
    assert status == 200 and lines == feeds.snapshot(store, "catalog")
    after = lines[-1]["cursor"]
    empty = {"feed": "findings", "v": 1, "trailer": True, "cursor": after, "count": 0}
    got = call(app, f"/feeds/v1/findings/changes?after={after}", "aletheia")
    assert got == (200, [empty | {"more": False}])
    assert call(app, "/feeds/v1/findings/changes?after=0", "aletheia")[1][:-1] == feeds.changes(
        store, "findings"
    )
    assert call(app, "/feeds/v1/findings/snapshot", "pallas")[0] == 403
    assert call(app, "/feeds/v1/catalog/snapshot", "nobody")[0] == 401
    assert call(app, "/feeds/v1/catalog/snapshot", None)[0] == 401
    # A feed that exists and was not granted is refused; one that does not exist is not found.
    assert call(app, "/feeds/v1/control-results/snapshot", "pallas")[0] == 403
    assert call(app, "/feeds/v1/no-such-feed/snapshot", "pallas")[0] == 404
    assert call(app, "/feeds/v1/catalog/changes?after=x", "pallas")[0] == 400
    assert call(app, "/feeds/v1/catalog/changes?since=1", "pallas")[0] == 400
    assert call(app, "/feeds/v1/catalog/changes", "pallas")[0] == 400
    assert call(app, "/feeds/v1/catalog/changes?after=0&limit=0", "pallas")[0] == 400
    assert call(app, "/feeds/v1/catalog/snapshot", "pallas", method="POST")[0] == 405


def test_a_published_line_cannot_be_changed(store, opa):  # noqa: F811
    story(store, opa)
    for sql in ("UPDATE feed_log SET op = 'retire'", "DELETE FROM feed_log"):
        with pytest.raises(Exception, match="append"), store.conn.transaction():
            store.conn.execute(sql)


def test_tokens_are_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("NOMOS_FEED_TOKENS", "a=catalog,inventory-changes; b=findings")
    assert feeds.tokens_from_env() == {"a": {"catalog", "inventory-changes"}, "b": {"findings"}}


def lines_written(store):
    """A few lines in each feed, written straight to the log: a key changed
    and one retired, so that the snapshot is not the log."""
    from datetime import UTC, datetime

    from psycopg.types.json import Jsonb

    at = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    for feed in feeds.FEEDS:
        for n, (key, op) in enumerate(
            [("a", "upsert"), ("b", "upsert"), ("a", "upsert"), ("b", "retire"), ("c", "upsert")]
        ):
            store.conn.execute(
                "INSERT INTO feed_log (feed, v, op, key, key_text, record, recorded_at, effective_at)"
                " VALUES (%s, 1, %s, %s, %s, %s, %s, %s)",
                (feed, op, Jsonb({"id": key}), key, Jsonb({"id": key, "n": n}), at, at),
            )


def test_changes_come_a_page_at_a_time(store):
    """Issue #101: a page holds at most `limit` lines and its trailer says
    whether there are more; following the pages gives every change once."""
    lines_written(store)
    everything = feeds.changes(store, "catalog")
    app = feeds.app(store, {"t": {"catalog"}})
    seen, after, pages = [], "0", 0
    while True:
        status, lines = call(app, f"/feeds/v1/catalog/changes?after={after}&limit=2")
        assert status == 200 and len(lines) <= 3
        *body, trailer = lines
        assert trailer["trailer"] and trailer["count"] == len(body)
        seen, after, pages = seen + body, trailer["cursor"], pages + 1
        if not trailer["more"]:
            break
    assert seen == everything and pages == 3
    assert after == everything[-1]["cursor"]


def test_the_feeds_keep_the_convention(store):
    """The family's conformance kit (FEED-CONVENTION v0.3), run on every feed."""
    from tests import feedcheck

    lines_written(store)
    app = feeds.app(store, {"t": set(feeds.FEEDS)})

    def get(path, query, token="t"):
        from urllib.parse import urlencode

        url = f"{path}?{urlencode(query)}" if query else path
        environ = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": path,
            "QUERY_STRING": url.partition("?")[2],
        }
        environ["wsgi.input"] = io.BytesIO()
        if token:
            environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        got = {}
        body = b"".join(app(environ, lambda status, headers: got.update(status=status)))
        return int(got["status"][:3]), body.decode()

    for feed in feeds.FEEDS:
        problems = feedcheck.check_publisher(
            get,
            feed,
            anonymous=lambda p, q: get(p, q, None),
            # The inventory-changes snapshot is the last ninety days of events.
            replays_from_zero=feed != "inventory-changes",
        )
        assert problems == [], feed


def readings_now(store):
    return {
        x["key"]["indicator"]: x for x in feeds.snapshot(store, "readings") if not x.get("trailer")
    }


def test_readings_count_the_estate_by_tier_and_by_system(store, opa):  # noqa: F811
    from datetime import timedelta

    id_ = story(store, opa)
    key = systems.identifier(store, id_)
    got = readings_now(store)
    places = {i.split(":")[1] for i in got}
    assert places == {"all", "tier_1", key}
    assert all(i.startswith("nomos:") for i in got)

    # The estate's count is the findings feed's own count of live findings.
    live = [
        x["record"]
        for x in latest(feeds.snapshot(store, "findings")).values()
        if x["record"]["state"] in feeds.LIVE
    ]
    assert live, "the story leaves findings open"
    open_all = got["nomos:all:findings.open"]["record"]
    assert open_all["value"] == len(live) and open_all["unit"] == "count"
    on_system = sum(1 for r in live if r["system"] == key)
    assert got[f"nomos:{key}:findings.open"]["record"]["value"] == on_system
    assert got["nomos:tier_1:findings.open"]["record"]["value"] == on_system

    # Each reading says what it counts, and nothing about risk.
    counts = got[f"nomos:{key}:findings.open_high"]["record"]["counts"]
    assert counts == {
        "feed": "findings",
        "state": ["open", "acknowledged", "remediating"],
        "severity": ["high", "critical"],
        "older_than_days": None,
        "system": key,
        "tier": None,
    }
    assert got["nomos:tier_1:inventory.changes_7d"]["record"]["counts"]["tier"] == "tier_1"
    # No control is expected of the system, so what Nomos cannot see is not known.
    assert got["nomos:all:coverage.unknown_share"]["record"]["value"] is None
    # The system's confirmation and later changes are changes; its first members are not.
    assert got[f"nomos:{key}:inventory.changes_7d"]["record"]["value"] >= 2

    # Only a change of value is a line: time passing alone adds nothing...
    assert feeds.publish(store)["readings"] == 0
    # ...until a count moves: a month on, the changes are old and the open
    # findings older than thirty days are the backlog.
    store.clock.now += timedelta(days=31)
    feeds.publish(store)
    later = readings_now(store)
    assert later[f"nomos:{key}:inventory.changes_7d"]["record"]["value"] == 0
    high = later["nomos:all:findings.open_high"]["record"]["value"]
    assert later["nomos:all:findings.open_high_over_30d"]["record"]["value"] == high

    # A retired system's readings are retired; the estate's go on.
    systems.retire(store, id_, by="ana")
    feeds.publish(store)
    last = readings_now(store)
    assert last[f"nomos:{key}:findings.open"]["op"] == "retire"
    assert last["nomos:tier_1:findings.open"]["op"] == "retire"
    assert last["nomos:all:findings.open"]["op"] == "upsert"


def test_coverage_is_the_share_nomos_cannot_see(store, monkeypatch):
    from nomos import controls

    store.collect(G, ["s1"], estate())
    id_ = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "ana"))
    key = systems.confirm(store, id_, by="ana")
    results = {
        (key, "A"): {"result": "conforms"},
        (key, "B"): {"result": "unknown"},
        (key, "C"): {"result": "unbound"},
        (key, "D"): {"result": "deviates"},
    }
    monkeypatch.setattr(controls, "results", lambda store, now=None: results)
    feeds.publish(store)
    got = readings_now(store)
    assert got[f"nomos:{key}:coverage.unknown_share"]["record"]["value"] == 0.5
    assert got["nomos:all:coverage.unknown_share"]["record"]["value"] == 0.5


# -- structure (FEEDS 6b) ----------------------------------------------------------


def network(*more):
    """A site whose system holds a hub; the hub connects through a switch
    that is in no system, and a person is on the estate too."""
    return (
        thing("repo", "Repository")
        + thing(
            "hub",
            "Host",
            part_of=("repo",),
            connects_to=("switch",),
            mac_address="aa:bb:cc:00:11:22",
        )  # fmt: skip
        + thing("switch", "Host", mac_address="aa:bb:cc:00:99:01")
        + thing("sensor", "Host", part_of=("hub",), runs_on=("hub",))
        + thing("far", "Host", connects_to=("switch",))  # neither end in a system
        + thing("ana", "Person", part_of=("repo",))
        + [a for m in more for a in m]
    )


def structure(store):
    return {
        (x["key"]["subject"], x["key"]["verb"], x["key"]["object"]): x
        for x in latest(feeds.snapshot(store, "structure")).values()
    }


def labels(lines):
    return {
        (x["record"]["subject"]["label"], x["record"]["verb"], x["record"]["object"]["label"])
        for x in lines
    }


def hours(store, n):
    store.clock.now += feeds.timedelta(hours=n)


def test_structure_says_what_rests_on_what(store):
    store.collect(G, ["s1"], network())
    id_ = systems.propose(store, "site", REPO, by="ana", owner=store.item_id(G, "ana"))
    key = systems.confirm(store, id_, by="ana")
    feeds.publish(store)
    said = structure(store)
    # A connection is not published until it has held for an hour.
    assert labels(said.values()) == {
        ("hub", "part_of", "repo"), ("sensor", "part_of", "hub"), ("sensor", "runs_on", "hub"),
    }  # fmt: skip
    hours(store, 1)
    feeds.publish(store)
    said = structure(store)
    # The switch is in no system and is published all the same: one end is
    # enough. The person is not, nor a relationship wholly outside a system.
    assert labels(said.values()) == {
        ("hub", "part_of", "repo"), ("sensor", "part_of", "hub"), ("sensor", "runs_on", "hub"),
        ("hub", "connects_to", "switch"),
    }  # fmt: skip
    (line,) = [x for x in said.values() if x["record"]["verb"] == "connects_to"]
    record = line["record"]
    assert line["op"] == "upsert" and record["rests_on"] == "object" and record["ended"] is None
    assert record["subject"] == {
        "item": line["key"]["subject"], "class": "Host", "type": "t", "label": "hub",
        "mac": "aa:bb:cc:00:11:22", "systems": [key],
    }  # fmt: skip
    assert record["object"]["mac"] == "aa:bb:cc:00:99:01" and record["object"]["systems"] == []
    assert record["sources"] == ["test"] and record["since"] == line["effective_at"]
    # Every field is on every line (FEEDS 2.3, rule 6).
    fields = {"verb", "rests_on", "subject", "object", "sources", "since", "ended"}
    assert all(set(x["record"]) == fields for x in said.values())
    assert sum(feeds.publish(store).values()) == 0


def test_structure_follows_what_changes(store):
    store.collect(G, ["s1"], network())
    id_ = systems.propose(store, "site", REPO, by="ana", owner=store.item_id(G, "ana"))
    systems.confirm(store, id_, by="ana")
    hours(store, 1)
    feeds.publish(store)
    first = structure(store)
    since = {k: x["record"]["since"] for k, x in first.items()}

    # The hub moves to another switch, and the sensor stops running on it.
    moved = [
        a for a in network(thing("switch2", "Host"))
        if (a.s_key, a.p) not in {("hub", "connects_to"), ("sensor", "runs_on")}
    ] + thing("hub", "Host", connects_to=("switch2",))  # fmt: skip
    store.collect(G, ["s1"], moved)
    systems.place(store)
    feeds.publish(store)
    now = structure(store)
    # What is not a connection ends at once. The connection is neither ended
    # nor replaced yet: within the hour the hub is shown where it was.
    gone = [x for x in now.values() if x["op"] == "retire"]
    assert labels(gone) == {("sensor", "runs_on", "hub")} and gone[0]["record"]["ended"]
    assert labels(x for x in now.values() if x["op"] == "upsert") == {
        ("hub", "part_of", "repo"), ("sensor", "part_of", "hub"), ("hub", "connects_to", "switch"),
    }  # fmt: skip

    hours(store, 1)
    feeds.publish(store)
    now = structure(store)
    assert labels(x for x in now.values() if x["op"] == "retire") == {
        ("sensor", "runs_on", "hub"), ("hub", "connects_to", "switch"),
    }  # fmt: skip
    assert ("hub", "connects_to", "switch2") in labels(
        x for x in now.values() if x["op"] == "upsert"
    )
    # What did not change kept its line and its `since`.
    same = [k for k in first if now[k]["op"] == "upsert"]
    assert same and all(now[k]["cursor"] == first[k]["cursor"] for k in same)
    assert all(now[k]["record"]["since"] == since[k] for k in same)
    assert sum(feeds.publish(store).values()) == 0
    assert store.conn.execute("SELECT count(*) FROM structure_gone").fetchone()[0] == 0

    # A connection that drops and comes back within the hour never ends.
    store.collect(G, ["s1"], [a for a in moved if (a.s_key, a.p) != ("hub", "connects_to")])
    systems.place(store)
    feeds.publish(store)
    store.collect(G, ["s1"], moved)
    systems.place(store)
    hours(store, 2)
    feeds.publish(store)
    to_switch2 = next(k for k, x in now.items() if x["record"]["object"]["label"] == "switch2")
    back = structure(store)[to_switch2]
    assert back["op"] == "upsert" and back["cursor"] == now[to_switch2]["cursor"]

    # A retired system's relationships end, and after ninety days leave the snapshot.
    systems.retire(store, id_, by="ana")
    feeds.publish(store)
    hours(store, 1)
    feeds.publish(store)
    assert all(x["op"] == "retire" for x in structure(store).values())
    store.clock.now += feeds.EVENT_WINDOW
    assert structure(store) == {}
    assert len(feeds.changes(store, "structure")) >= len(now)


def test_structure_reads_each_relationship_once_and_knows_peers(store):
    both = (
        thing("repo", "Repository", contains=("disk",))
        + thing("disk", "Host", part_of=("repo",))
        + thing("a", "Host", part_of=("repo",), connects_to=("b",))
        + thing("b", "Host", part_of=("repo",), connects_to=("a",))
        + thing("ana", "Person")
    )
    store.collect(G, ["s1"], both)
    id_ = systems.propose(store, "site", REPO, by="ana", owner=store.item_id(G, "ana"))
    systems.confirm(store, id_, by="ana")
    hours(store, 1)
    feeds.publish(store)
    said = structure(store)
    # Stated from both ends, part of is published once.
    assert ("repo", "contains", "disk") not in labels(said.values())
    assert ("disk", "part_of", "repo") in labels(said.values())
    peers = [x["record"] for x in said.values() if x["record"]["verb"] == "connects_to"]
    assert len(peers) == 2 and all(p["rests_on"] is None for p in peers)


def test_a_mapped_predicate_is_published_under_its_verb(store):
    """UniFi says a client is `attached_to` its switch. Mapped to
    `connects_to` (FEEDS 9, question 6), that is what the feed says."""
    from nomos import mappings, reconcile

    store.collect(
        G,
        ["s1"],
        thing("repo", "Repository")
        + thing("hub", "Host", part_of=("repo",), attached_to=("switch",))
        + thing("switch", "Host")
        + thing("ana", "Person"),
    )
    id_ = systems.propose(store, "site", REPO, by="ana", owner=store.item_id(G, "ana"))
    systems.confirm(store, id_, by="ana")
    hours(store, 1)
    feeds.publish(store)
    assert labels(structure(store).values()) == {("hub", "part_of", "repo")}

    mappings.apply(store, "predicate", "attached_to", "connects_to", "ana")
    reconcile.reconcile(store)
    hours(store, 1)
    feeds.publish(store)
    said = structure(store)
    assert ("hub", "connects_to", "switch") in labels(said.values())
    (line,) = [x for x in said.values() if x["record"]["verb"] == "connects_to"]
    assert line["record"]["sources"] == ["test"]
