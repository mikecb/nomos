"""How fresh what Nomos reads from Pallas and Horae is (STACK 109)."""

from __future__ import annotations

from datetime import timedelta

from nomos.collect import horae, pallas
from tests.test_controls import read
from tests.test_pallas import acks
from tests.test_sources import as_, build, call


def listed(store, who="ops"):
    return {(f["publisher"], f["feed"]): f for f in call(store, who, "list_feeds")["feeds"]}


def test_each_feed_is_listed_with_when_it_was_read_and_whether_stale(store, monkeypatch):
    build(store)
    assert listed(store) == {}  # nothing read from a sibling yet
    acks(store)
    store.collect(horae.GRAPH, [horae.scope_of("home")], [])
    feeds = listed(store)
    # Once Pallas is read at all, a feed of its never read is stale.
    assert set(feeds) == {*(("pallas", f) for f in pallas.FEEDS), ("horae:home", "anomalies")}
    assert not feeds["pallas", "acknowledgements"]["stale"]
    assert feeds["pallas", "acknowledgements"]["scope"] == "pallas:acknowledgements"
    assert feeds["pallas", "expected-controls"] | {"scope": None} == {
        "publisher": "pallas", "feed": "expected-controls", "source": pallas.GRAPH,
        "scope": None, "read_at": None, "stale": True,
    }  # fmt: skip
    assert not feeds["horae:home", "anomalies"]["stale"]

    store.clock.now += timedelta(hours=27)
    assert all(f["stale"] for f in listed(store).values())
    # A deployment that reads less often allows longer; nothing read is changed either way.
    monkeypatch.setenv("NOMOS_FEED_STALE_HOURS", "48")
    assert not listed(store)["pallas", "acknowledgements"]["stale"]
    assert call(store, "ops", "list_feeds")["stale_after_hours"] == 48
    monkeypatch.delenv("NOMOS_FEED_STALE_HOURS")

    # A read that brings nothing new still makes it fresh.
    store.collect(horae.GRAPH, [horae.scope_of("home")], [])
    assert not listed(store)["horae:home", "anomalies"]["stale"]


def test_feeds_are_seen_by_nomoss_owners_and_their_sources_owners(store):
    build(store)
    acks(store)
    assert listed(store, as_(store, "bob")) == {}
    assert listed(store, "ops")


def test_bindings_say_how_fresh_the_expectations_are(store, tmp_path):
    build(store)
    assert call(store, "ops", "list_bindings")["expectations"] == {"read_at": None, "stale": True}
    read(store, tmp_path)  # an empty snapshot of expected-controls: read, and nothing expected
    fresh = call(store, "ops", "list_bindings")["expectations"]
    assert fresh["read_at"] and not fresh["stale"]
    store.clock.now += timedelta(days=2)
    assert call(store, "ops", "list_bindings")["expectations"]["stale"]
