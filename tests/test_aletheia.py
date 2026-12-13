"""Reading Aletheia's risk feed (collect/aletheia.py) and what is at stake on
a finding (stake.py, STACK 111)."""

from __future__ import annotations

import json

import pytest

from nomos import cli, feedhealth, severity, stake, systems
from nomos.collect import aletheia
from tests.test_auth import issuer  # noqa: F401
from tests.test_controls import shop  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_severity import failing, use  # noqa: F401


def line(n, key, record, op="upsert"):
    return {
        "feed": "risk",
        "v": 1,
        "cursor": str(n),
        "op": op,
        "recorded_at": "2026-12-12T10:00:00Z",
        "effective_at": "2026-12-12T10:00:00Z",
        "key": key,
        "record": record,
    }


def system(n, sys_, band="medium", breach=False, **more):
    record = {"kind": "system", "name": "Shop", "active_risks": 2, "scopes": ["scp_a"],
              "band": band, "breach_open": breach} | more  # fmt: skip
    return line(n, {"system_id": sys_}, record)


def obligation(n, sys_, sub="CC-1", band="high", met=True):
    record = {"kind": "obligation", "met": met, "controls": int(met), "band_if_failed": band}
    return line(n, {"system_id": sys_, "sub_control": sub}, record)


def snapshot(*lines, cursor="9", **more):
    trailer = {"feed": "risk", "v": 1, "trailer": True, "cursor": cursor, "more": False}
    return list(lines) + [trailer | {"count": len(lines)} | more]


SYS = "sys_01JE6Z3K8Q"


def test_systems_and_obligations_are_read_and_figures_never_kept(store):
    lines = snapshot(
        system(1, SYS, figures={"currency": "USD", "expected_loss": 1.0}),
        obligation(2, SYS),
        line(3, {"system_id": "not a system"}, {"kind": "system"}),
    )
    stats, reading = aletheia.collect(store, lambda: lines)
    assert (reading.systems, reading.obligations, reading.cursor) == (1, 1, "9")
    assert len(reading.skipped) == 1
    assert not any(a.p == "figures" or "expected_loss" in str(a.o) for a in reading.assertions)
    by_system, by_obligation = stake.read(store)
    assert by_system[SYS]["band"] == "medium" and by_system[SYS]["active_risks"] == 2
    assert by_obligation[(SYS, "CC-1")] == {
        "kind": "obligation", "system": SYS, "band": None, "active_risks": None,
        "breach_open": None, "sub_control": "CC-1", "met": True, "band_if_failed": "high",
    }  # fmt: skip

    # Aletheia stops saying anything of the obligation: its facts close.
    aletheia.collect(store, lambda: snapshot(system(4, SYS, band="severe")))
    by_system, by_obligation = stake.read(store)
    assert by_system[SYS]["band"] == "severe" and by_obligation == {}


@pytest.mark.parametrize(
    "lines",
    [
        [system(1, SYS)],  # no trailer
        snapshot(system(1, SYS), count=2),
        snapshot(system(1, SYS), more=True),
        snapshot(system(1, SYS) | {"feed": "findings"}),
        snapshot(system(1, SYS) | {"v": 2}),
    ],
)
def test_an_incomplete_or_foreign_snapshot_is_refused_and_nothing_read(store, lines):
    with pytest.raises((aletheia.Incomplete, aletheia.Unreadable)):
        aletheia.collect(store, lambda: lines)
    assert stake.read(store) == ({}, {})


def test_the_feed_is_listed_with_its_health(store):
    assert not [f for f in feedhealth.feeds(store) if f["publisher"] == "aletheia"]
    aletheia.collect(store, lambda: snapshot())
    (f,) = [f for f in feedhealth.feeds(store) if f["publisher"] == "aletheia"]
    assert f["feed"] == "risk" and f["scope"] == aletheia.SCOPE and f["stale"] is False


def test_an_exposure_is_never_an_asset_of_a_system():
    assert "Exposure" in systems.NOT_ASSETS


def test_the_command_reads_a_file(store, tmp_path, capsys, monkeypatch):
    from tests.conftest import TEST_DSN

    path = tmp_path / "risk.jsonl"
    path.write_text("".join(json.dumps(x) + "\n" for x in snapshot(system(1, SYS))))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "aletheia", "--file", str(path)]) == 0
    assert "1 systems and 0 obligations of 1 records" in capsys.readouterr().out
    assert cli.main(["collect", "aletheia"]) == 2


def test_a_finding_shows_what_is_at_stake_and_its_severity_is_unchanged(store, failing, issuer):  # noqa: F811
    shop_ = systems.listing(store)[0]["identifier"]
    before = severity.of_findings(store, [failing])[failing]
    (f,) = use(store, issuer, "ana", "list_findings")["findings"]
    assert "at_stake" not in f  # the feed was never read: nothing is said

    aletheia.collect(
        store, lambda: snapshot(system(1, shop_, breach=True), obligation(2, shop_, met=False))
    )
    (f,) = use(store, issuer, "ana", "list_findings")["findings"]
    at = f["at_stake"]
    assert at["system"] == shop_ and at["known"] and at["band"] == "medium"
    assert at["band_if_failed"] == "high" and at["breach_open"] is True
    assert at["sub_controls"] == [{"sub_control": "CC-1", "met": False, "band_if_failed": "high"}]
    assert at["stale"] is False
    assert severity.of_findings(store, [failing])[failing] == before
    assert f["severity"] == before


def test_findings_can_be_ordered_by_what_is_at_stake(store, failing, issuer):  # noqa: F811
    low = {"band": "low", "band_if_failed": None, "breach_open": False}
    severe = {"band": "low", "band_if_failed": "severe", "breach_open": False}
    assert stake.rank(severe) > stake.rank(low) > stake.rank(None)
    assert stake.rank(low | {"breach_open": True}) > stake.rank(low)
    shop_ = systems.listing(store)[0]["identifier"]
    aletheia.collect(store, lambda: snapshot(system(1, shop_, band="low")))
    found = use(store, issuer, "ana", "list_findings", order="at_stake")["findings"]
    assert [x["at_stake"]["band"] for x in found] == ["low"]
    bad = use(store, issuer, "ana", "list_findings", order="price")
    assert bad["error"] == "invalid_input"
