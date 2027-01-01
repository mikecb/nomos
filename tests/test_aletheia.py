"""Reading Aletheia's risk feed (collect/aletheia.py) and what is at stake on
a finding (stake.py, STACK 111)."""

from __future__ import annotations

import json

import pytest

from nomos import cli, feedhealth, severity, stake, systems
from nomos.collect import aletheia
from tests.test_answers import w2  # noqa: F401
from tests.test_auth import issuer  # noqa: F401
from tests.test_controls import shop  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_severity import failing, use  # noqa: F401
from tests.test_system_tools import attribute, confirmed  # noqa: F401
from tests.test_tools import world  # noqa: F401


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


def third_party(n, ent, band="high", **more):
    record = {"kind": "third_party", "name": "Acme Payments Ltd", "active_risks": 5, "named": 1,
              "through_systems": 3, "through_subsidiaries": 1, "subsidiaries": ["ent_acme_eu"],
              "scopes": ["scp_payments", "scp_finance"], "band": band, "breach_open": False,
              "figures": {"currency": "GBP", "expected_loss": 182000,
                          "expected_shortfall_95": 1240000}} | more  # fmt: skip
    return line(n, {"third_party": ent}, record)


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


def test_a_third_party_is_read_as_an_exposure_and_figures_never_kept(store):
    lines = snapshot(
        third_party(1, "ent_acme"),
        third_party(
            2,
            "ent_acme_eu",
            band=None,
            active_risks=0,
            named=0,
            through_systems=0,
            through_subsidiaries=0,
            subsidiaries=[],
            scopes=[],
        ),  # fmt: skip
        line(3, {"third_party": "acme"}, {"kind": "third_party"}),  # not Pallas's identifier
        line(4, {"scope": "scp_a"}, {"kind": "something_new"}),  # a kind Nomos does not know
        system(5, SYS),
    )
    stats, reading = aletheia.collect(store, lambda: lines)
    assert (reading.third_parties, reading.systems, len(reading.skipped)) == (2, 1, 2)
    assert not any(a.p in ("figures", "name") for a in reading.assertions)
    assert not any("182000" in str(a.o) or "1240000" in str(a.o) for a in reading.assertions)
    at = stake.of_third_parties(store)
    assert at["ent_acme"].pop("read_at") and at["ent_acme"] == {
        "band": "high", "active_risks": 5, "named": 1, "through_systems": 3,
        "through_subsidiaries": 1, "breach_open": False, "subsidiaries": ["ent_acme_eu"],
        "scopes": ["scp_finance", "scp_payments"], "stale": False,
    }  # fmt: skip
    # Nothing reaches the subsidiary: no band, and its zeros are zeros said.
    eu = at["ent_acme_eu"]
    assert (eu["band"], eu["active_risks"], eu["subsidiaries"]) == (None, 0, [])
    # The system records are read as before, and a third party is not one.
    by_system, _ = stake.read(store)
    assert set(by_system) == {SYS}

    # A field Aletheia leaves out is unknown, never zero.
    bare = line(6, {"third_party": "ent_acme"}, {"kind": "third_party", "band": "low"})
    aletheia.collect(store, lambda: snapshot(bare))
    at = stake.of_third_parties(store)
    assert set(at) == {"ent_acme"}  # the ended one is retired: its facts close
    assert at["ent_acme"]["band"] == "low"
    assert at["ent_acme"]["active_risks"] is None and at["ent_acme"]["breach_open"] is None

    # A retired line says nothing.
    gone = third_party(7, "ent_acme") | {"op": "retire"}
    aletheia.collect(store, lambda: snapshot(gone))
    assert stake.of_third_parties(store) == {}


def test_nothing_is_said_of_third_parties_before_the_feed_is_read(store):
    assert stake.of_third_parties(store) is None


def evidence(since, asserted="tier_3", suggests="tier_1", outages=3):
    return {"asserted": asserted, "suggests": suggests, "outages": outages, "since": since,
            "cost": 90000}  # fmt: skip


def test_tier_evidence_is_shown_where_the_owner_asserts_the_tier(store, confirmed, issuer):  # noqa: F811
    got = attribute(store, issuer, "bob", confirmed, "criticality", "tier_3")
    since = got["since"]
    aletheia.collect(store, lambda: snapshot(system(1, confirmed)))
    assert "tier_evidence" not in use(store, issuer, "bob", "get_system", system=confirmed)
    assert use(store, issuer, "bob", "list_my_actions")["tiers_to_review"] == []

    # Aletheia gives the time as it writes times; it is the same moment.
    zulu = since.replace("+00:00", "Z")
    stats, reading = aletheia.collect(
        store, lambda: snapshot(system(2, confirmed, tier_evidence=evidence(zulu)))
    )
    assert not any("90000" in str(a.o) for a in reading.assertions)  # only what is known is kept
    shown = use(store, issuer, "bob", "get_system", system=confirmed)
    ev = shown["tier_evidence"]
    assert (ev["asserted"], ev["suggests"], ev["outages"]) == ("tier_3", "tier_1", 3)
    assert ev["since"] == zulu and ev["stale"] is False and ev["read_at"]
    assert "criticality_tiers" in shown
    actions = use(store, issuer, "bob", "list_my_actions")
    (waiting,) = actions["tiers_to_review"]
    assert waiting["system"] == confirmed and waiting["tier_evidence"] == ev
    assert "criticality_tiers" in actions
    # It is the owner's to look at: nobody else is asked, and it is no finding.
    assert use(store, issuer, "cy", "list_my_actions")["tiers_to_review"] == []
    assert not store.conn.execute("SELECT 1 FROM finding WHERE norm LIKE '%tier%'").fetchall()

    # The owner asserts again, the same tier: that answers it at once, before
    # Aletheia is read again.
    attribute(store, issuer, "bob", confirmed, "criticality", "tier_3", k="again")
    assert "tier_evidence" not in use(store, issuer, "bob", "get_system", system=confirmed)
    assert use(store, issuer, "bob", "list_my_actions")["tiers_to_review"] == []


@pytest.mark.parametrize(
    "said",
    [None, "tier_1", {"asserted": "tier_9", "suggests": "tier_1"}, {"suggests": "tier_1"}],
)
def test_tier_evidence_that_is_null_or_unreadable_is_nothing_said(store, said):
    aletheia.collect(store, lambda: snapshot(system(1, SYS, tier_evidence=said)))
    assert stake.tier_evidence(store, {SYS: {"value": "tier_3", "since": None}}) == {}
