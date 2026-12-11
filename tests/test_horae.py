"""Reading Horae's anomalies (collect/horae.py)."""

from __future__ import annotations

import json

import pytest

from nomos import cli
from nomos.collect import horae


def anomaly(n, status="open", op="upsert", **more):
    record = {
        "id": f"horae:default:anomaly:{n}",
        "anomaly": n,
        "site": "default",
        "system": "sys_01JE6Z3K8Q",
        "entity": "sensor.nas_cpu",
        "entity_kind": "host",
        "entity_name": "NAS",
        "mac": "AA:BB:CC:00:11:22",
        "series": "reading:sensor.nas_cpu",
        "status": status,
        "direction": "high",
        "peak_score": 6.2,
        "peak_time": "2026-12-09T11:55:00+00:00",
        "peak_observed": 91.0,
        "peak_expected": 34.5,
        "start_time": "2026-12-09T11:45:00+00:00",
        "end_time": None if status == "open" else "2026-12-09T12:30:00+00:00",
        "model": "baseline",
    } | more
    return {
        "feed": "anomalies",
        "v": 1,
        "cursor": str(n),
        "op": op,
        "recorded_at": "2026-12-09T12:00:00.000000Z",
        "effective_at": record["start_time"],
        "key": {"id": record["id"]},
        "record": record,
    }


def snapshot(*records, cursor="9"):
    trailer = {"feed": "anomalies", "v": 1, "trailer": True, "cursor": cursor}
    return list(records) + [trailer | {"count": len(records)}]


def facts(store, cls):
    items = store.select_items(horae.GRAPH, cls)
    preds = ["system", "peak_score", "mac_address", "name", "observed_on", "site"]
    found = store.attributes([i[0] for i in items], preds)
    return {
        p: sorted(v[0] if v[1] else json.loads(v[0]) for v in vals)
        for f in found.values()
        for p, vals in f.items()
    }, len(items)


def test_open_anomalies_are_read_and_closed_ones_close(store):
    lines = snapshot(
        anomaly(3),
        anomaly(4, entity="sensor.boiler", entity_name="Boiler", mac=None, system=None),
        anomaly(2, status="closed", op="retire"),
    )
    stats, reading = horae.collect(store, lambda: lines, "home")
    assert (reading.records, reading.open, reading.cursor, reading.skipped) == (3, 2, "9", [])
    seen, n = facts(store, horae.CLASS)
    assert n == 2
    assert seen["system"] == ["sys_01JE6Z3K8Q"]  # the boiler's system is not known
    assert seen["mac_address"] == ["aa:bb:cc:00:11:22"]
    assert seen["observed_on"] == [horae.host_key("home", "aa:bb:cc:00:11:22")]
    hosts, n = facts(store, horae.HOST)
    assert n == 1 and hosts["name"] == ["NAS"]

    # The NAS's anomaly closes: its facts, and the host record's, close.
    closed = snapshot(anomaly(3, status="closed", op="retire"), anomaly(4, mac=None, system=None))
    stats, reading = horae.collect(store, lambda: closed, "home")
    assert reading.open == 1 and stats.closed > 0
    assert facts(store, horae.CLASS)[1] == 1
    assert facts(store, horae.HOST)[1] == 0


@pytest.mark.parametrize(
    "lines, error",
    [
        ([anomaly(1)], horae.Incomplete),
        (
            snapshot(anomaly(1))[:-1]
            + [{"feed": "anomalies", "v": 1, "trailer": True, "count": 2}],
            horae.Incomplete,
        ),
        (snapshot(anomaly(1) | {"feed": "readings"}), horae.Unreadable),
        (snapshot(anomaly(1) | {"v": 2}), horae.Unreadable),
    ],
)
def test_a_snapshot_that_cannot_be_trusted_reads_nothing(lines, error):
    with pytest.raises(error):
        horae.read(lambda: lines, "home")


def test_a_record_without_an_id_or_a_score_is_skipped():
    reading = horae.read(lambda: snapshot(anomaly(1, peak_score=None), anomaly(2, id=None)), "home")
    assert reading.open == 0 and len(reading.skipped) == 2


def test_the_cli_reads_a_saved_snapshot(store, tmp_path, monkeypatch, capsys):
    from tests.conftest import TEST_DSN

    path = tmp_path / "anomalies.ndjson"
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot(anomaly(5))))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "horae", "home", "--file", str(path)]) == 0
    assert "1 open anomalies of 1 records" in capsys.readouterr().out
    assert cli.main(["collect", "horae", "home"]) == 2


def test_an_anomaly_keeps_the_nomos_changes_it_may_follow(store):
    """nomos#104: Horae names the inventory changes an anomaly may follow,
    and they are kept on the anomaly, so one event is seen as one."""
    lines = snapshot(
        anomaly(3, nomos_events=["evt_0007", "not-an-event"], site_system="sys_01JE6Z3HOME")
    )
    horae.collect(store, lambda: lines, "home")
    (item,) = store.select_items(horae.GRAPH, horae.CLASS)
    found = store.attributes([item[0]], ["nomos_event", "site_system"])[item[0]]
    assert [json.loads(v[0]) for v in found["nomos_event"]] == ["evt_0007"]
    assert [json.loads(v[0]) for v in found["site_system"]] == ["sys_01JE6Z3HOME"]


def test_an_anomaly_is_never_a_member_of_a_system(store):
    """nomos#104: an Anomaly read from Horae is never a system's member, so
    it is never published as asset.added and sent back to Horae."""
    from nomos import reconcile, systems

    horae.collect(store, lambda: snapshot(anomaly(3)), "home")
    reconcile.reconcile(store)
    (item,) = store.select_items(reconcile.VIEW, horae.CLASS)
    assert systems._assets(store, {item[0]}) == set()
    host = store.select_items(reconcile.VIEW, horae.HOST)
    assert systems._assets(store, {h[0] for h in host}) == {h[0] for h in host}
