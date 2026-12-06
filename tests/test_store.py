from __future__ import annotations

import psycopg
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from nomos.store import Assertion
from tests.conftest import make_store

G = "observed/test"


def a(key, p, o, scope="s1", is_item=False, op="+"):
    return Assertion(op, key, "Datastore", "db", scope, p, is_item, o)


def view(store, key, **kw):
    item = store.item_id(G, key)
    return {(f.predicate, f.o) for f in store.facts(item, **kw)} if item else set()


def test_full_run_opens_and_closes(store):
    store.collect(G, ["s1"], [a("db1", "encrypted", "false"), a("db1", "region", "eu")])
    assert view(store, "db1") == {("encrypted", "false"), ("region", "eu")}

    stats = store.collect(G, ["s1"], [a("db1", "encrypted", "true"), a("db1", "region", "eu")])
    assert (stats.opened, stats.closed) == (1, 1)
    assert view(store, "db1") == {("encrypted", "true"), ("region", "eu")}


def test_unchanged_run_writes_no_facts(store):
    facts = [a("db1", "region", "eu"), a("db2", "region", "us")]
    store.collect(G, ["s1"], facts)
    stats = store.collect(G, ["s1"], facts)
    assert (stats.opened, stats.closed) == (0, 0)
    assert store.counts()["fact_history"] == 0


def test_incomplete_run_closes_nothing(store):
    store.collect(G, ["s1"], [a("db1", "region", "eu"), a("db2", "region", "us")])
    stats = store.collect(G, ["s1"], [a("db1", "region", "eu")], complete=False)
    assert stats.closed == 0
    assert view(store, "db2") == {("region", "us")}


def test_what_a_run_could_not_read_of_one_item_stays_as_it_was(store):
    store.collect(G, ["s1"], [a("db1", "region", "eu"), a("db2", "region", "us")])
    # db1's region could not be read this time; db2's could, and is gone.
    stats = store.collect(G, ["s1"], [a("db1", "name", "one"), a("db2", "name", "two")],
                          uncovered_items={"db1": ["region"]})  # fmt: skip
    assert stats.closed == 1
    assert view(store, "db1") == {("region", "eu"), ("name", "one")}
    assert view(store, "db2") == {("name", "two")}
    db1, db2 = store.item_id(G, "db1"), store.item_id(G, "db2")
    assert store.item_coverage([db1, db2]) == {db1: {"region"}}
    # Read whole again, db1 is seen again and what it lacks is gone.
    store.collect(G, ["s1"], [a("db1", "name", "one"), a("db2", "name", "two")])
    assert view(store, "db1") == {("name", "one")}
    assert store.item_coverage([db1, db2]) == {}


def test_a_run_closes_only_its_own_scopes(store):
    store.collect(G, ["s1"], [a("db1", "region", "eu", scope="s1")])
    store.collect(G, ["s2"], [a("db9", "region", "us", scope="s2")])
    store.collect(G, ["s2"], [])
    assert view(store, "db1") == {("region", "eu")}
    assert view(store, "db9") == set()


def test_diff_run_adds_and_removes_only_what_it_names(store):
    store.collect(G, ["s1"], [a("db1", "region", "eu"), a("db1", "tier", "gold")])
    stats = store.collect(
        G, ["s1"], [a("db1", "tier", "gold", op="-"), a("db1", "tier", "silver")], kind="diff"
    )
    assert (stats.opened, stats.closed) == (1, 1)
    assert view(store, "db1") == {("region", "eu"), ("tier", "silver")}


def test_closed_fact_keeps_both_bounds(store):
    r1 = store.collect(G, ["s1"], [a("db1", "region", "eu")])
    r2 = store.collect(G, ["s1"], [a("db1", "region", "eu")])
    r3 = store.collect(G, ["s1"], [])
    low, high = store.conn.execute(
        "SELECT valid_to_low, valid_to_high FROM fact_history"
    ).fetchone()
    seen = {
        r: store.conn.execute("SELECT observed_at FROM run WHERE id = %s", (r,)).fetchone()[0]
        for r in (r1.run, r2.run, r3.run)
    }
    assert low == seen[r2.run]  # the last sighting
    assert high == seen[r3.run]  # the first run that did not see it


def test_relationship_to_something_unseen_is_a_lead(store):
    store.collect(G, ["s1"], [a("db1", "runs_on", "host7", is_item=True)])
    assert store.leads(G) == ["host7"]
    store.collect(G, ["s2"], [Assertion("+", "host7", "Host", "vm", "s2", "os", False, "linux")])
    assert store.leads(G) == []
    assert view(store, "db1") == {("runs_on", "host7")}


def test_history_is_append_only(store):
    store.collect(G, ["s1"], [a("db1", "region", "eu")])
    store.collect(G, ["s1"], [])
    with pytest.raises(psycopg.errors.RaiseException):
        store.conn.execute("DELETE FROM fact_history")
    with pytest.raises(psycopg.errors.RaiseException):
        store.conn.execute("UPDATE fact_history SET o = 0")


def test_profile_is_stored_once(store):
    members = [("package", "openssl 3.0.2"), ("package", "bash 5.1")]
    assert store.add_profile("h1", "software", members) is True
    assert store.add_profile("h1", "software", members) is False
    assert store.counts()["profile_member"] == 2


# -- properties (STACK 12) --------------------------------------------------

KEYS = st.sampled_from(["a", "b", "c"])
PREDS = st.sampled_from(["p", "q"])
VALS = st.sampled_from(["1", "2", "3"])
SNAPSHOT = st.sets(st.tuples(KEYS, PREDS, VALS), max_size=8)
RUN = st.tuples(SNAPSHOT, st.booleans())  # what the source shows; whether the run completes


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(RUN, min_size=1, max_size=6))
def test_reading_the_past_equals_what_was_read_then(runs):
    """A read as of a past instant equals what a read at that instant returned."""
    store = make_store()
    try:
        seen = []
        for snapshot, complete in runs:
            store.collect(G, ["s1"], [a(k, p, v) for k, p, v in snapshot], complete=complete)
            at = store.clock()
            seen.append((at, {k: view(store, k) for k in "abc"}))
        for at, then in seen:
            for k in "abc":
                assert view(store, k, known_at=at) == then[k]
            # The read of a whole scope agrees with the reads of its items.
            whole = store.scope_facts(G, "s1", known_at=at)
            assert {k: {(f.predicate, f.o) for f in fs} for k, fs in whole.items()} == {
                k: v for k, v in then.items() if v
            }
    finally:
        store.close()


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(SNAPSHOT, min_size=1, max_size=6))
def test_current_state_is_the_last_complete_snapshot(snapshots):
    store = make_store()
    try:
        for snapshot in snapshots:
            store.collect(G, ["s1"], [a(k, p, v) for k, p, v in snapshot])
        last = snapshots[-1]
        for k in "abc":
            assert view(store, k) == {(p, v) for kk, p, v in last if kk == k}
        # Every fact ever opened is either current or in history, never both.
        both = store.conn.execute(
            "SELECT count(*) FROM fact_current c JOIN fact_history h "
            "USING (s, p, g, o_is_item, o) WHERE h.valid_from = c.valid_from"
        ).fetchone()[0]
        assert both == 0
    finally:
        store.close()


def test_a_reset_clears_staging_left_by_unfinished_runs(store):
    run = store.begin_run(G, ["s1"])
    store.stage(run, [a("db1", "region", "eu")])
    # The run is never finished; its staging table is left behind.
    store.drop_schema()
    store.init_schema()
    assert store.collect(G, ["s1"], [a("db1", "region", "eu")]).opened == 1


def test_a_run_reports_where_its_time_went(store):
    stats = store.collect(G, ["s1"], [a("db1", "region", "eu")])
    assert stats.timings and all(t >= 0 for t in stats.timings.values())


def test_thinning_keeps_every_midnight_state(store):
    from datetime import UTC, datetime, timedelta

    start = datetime(2026, 1, 10, 0, 0, tzinfo=UTC)
    store.mark_churn("address")
    now = [start]
    store.clock = lambda: now[0]

    def at(hours, facts):
        now[0] = start + timedelta(hours=hours)
        store.collect(G, ["s1"], facts, observed_at=now[0])

    # 'address' changes four times a day for three days; 'region' once.
    for h in range(0, 72, 6):
        region = "eu" if h < 30 else "us"
        at(h, [a("db1", "address", f"10.0.0.{h}"), a("db1", "region", region)])

    midnights = [start + timedelta(days=d, minutes=1) for d in range(1, 3)]
    before = {m: view(store, "db1", known_at=m) for m in midnights}
    rows_before = store.counts()["fact_history"]

    now[0] = datetime(2026, 6, 1, tzinfo=UTC)
    res = store.thin(before=datetime(2026, 2, 1, tzinfo=UTC))
    assert res["rows_before"] == rows_before
    assert res["rows_after"] < res["rows_before"]

    # Whatever was the state at a midnight is still read back as it was.
    for m in midnights:
        assert view(store, "db1", known_at=m) == before[m]
    # Nothing of a predicate not marked as churn is dropped.
    kept = {r[1] for r in store.history(store.item_id(G, "db1"), "region")}
    assert kept == {"eu", "us"}
    # Thinning twice does nothing more.
    assert store.thin(before=datetime(2026, 2, 1, tzinfo=UTC))["partitions"] == 0


def test_a_scope_is_read_whole_and_alone(store):
    store.collect(G, ["s1"], [a("db1", "region", "eu"), a("db2", "region", "us")])
    store.collect(G, ["s2"], [a("db3", "region", "ap", scope="s2")])
    now = store.scope_facts(G, "s1")
    assert {k: [(f.predicate, f.o) for f in fs] for k, fs in now.items()} == {
        "db1": [("region", "eu")],
        "db2": [("region", "us")],
    }
    assert store.scope_facts(G, "nowhere") == {}
