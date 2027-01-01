"""What is at stake on a finding, as Aletheia says (STACK 111).

Aletheia's `risk` feed, read by `collect aletheia` into `observed/aletheia`,
gives each Nomos system the band its exposure is in, and each obligation
(system and sub-control) the band the system's exposure would be in if the
controls meeting it failed. Beside a finding Nomos shows the band of its
system and, where the finding's norm is bound to sub-controls expected of
that system, the worst band if those failed.

It is shown, and may order a list of findings when someone asks. It never
changes a finding's severity or who is told of it: severity stays Nomos's
fixed and visible rule (DESIGN 7.2), and nothing here prices anything.
Nothing read is not low: a system Aletheia has said nothing of is `known`
false.

Two more things the feed says are shown, and change nothing either:

- `tier_evidence` on a system: that its confirmed outages since its owner
  last asserted its criticality tier have cost what a system of another tier
  does (Aletheia DESIGN 10.10). The tier is the owner's assertion, made
  here, so it is shown to them where they assert it. It stands only while
  the assertion it counts from is the one in force: once the owner asserts
  again, the same tier or another, it is no longer shown.
- what is at stake at a third party (Aletheia DESIGN 10.11), by Pallas's
  identifier, shown beside the supplier wherever Pallas's register is shown.
"""

from __future__ import annotations

import json
from datetime import datetime

from nomos import controls, feedhealth, systems
from nomos.collect import aletheia
from nomos.store import Store

# From least to most at stake; None (not known, or no budget) sorts last.
ORDER = aletheia.BANDS


def _rank(band: str | None) -> int:
    return ORDER.index(band) if band in ORDER else -1


def read(store: Store) -> tuple[dict[str, dict], dict[tuple[str, str], dict]]:
    """What the feed holds now, as read: by system, and by (system,
    sub-control)."""
    items = store.select_items(aletheia.GRAPH, aletheia.CLASS)
    preds = ["kind", "system", "band", "active_risks", "breach_open", "sub_control", "met",
             "band_if_failed"]  # fmt: skip
    facts = store.attributes([i[0] for i in items], preds)
    by_system: dict[str, dict] = {}
    by_obligation: dict[tuple[str, str], dict] = {}
    for id_, *_ in items:
        f = facts.get(id_, {})
        rec = {p: (json.loads(f[p][0][0]) if f.get(p) else None) for p in preds}
        if rec["kind"] == "system" and rec["system"]:
            by_system[rec["system"]] = rec
        elif rec["kind"] == "obligation" and rec["system"] and rec["sub_control"]:
            by_obligation[(rec["system"], rec["sub_control"])] = rec
    return by_system, by_obligation


def _multi(store: Store, kind: str, one: list[str], many: list[str]) -> list[dict]:
    """Each Exposure item of one kind, with its single and repeated values."""
    items = store.select_items(aletheia.GRAPH, aletheia.CLASS)
    facts = store.attributes([i[0] for i in items], ["kind", *one, *many])
    out = []
    for id_, *_ in items:
        f = facts.get(id_, {})
        if not f.get("kind") or json.loads(f["kind"][0][0]) != kind:
            continue
        rec = {p: (json.loads(f[p][0][0]) if f.get(p) else None) for p in one}
        out.append(rec | {p: sorted(json.loads(v[0]) for v in f.get(p) or []) for p in many})
    return out


def _health(store: Store) -> dict | None:
    health = feedhealth.of(store, aletheia.GRAPH, aletheia.SCOPE)
    return None if health["read_at"] is None else health


def _same_time(a, b) -> bool:
    try:
        return datetime.fromisoformat(str(a).replace("Z", "+00:00")) == datetime.fromisoformat(
            str(b).replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return a == b


def tier_evidence(store: Store, asserted: dict[str, dict]) -> dict[str, dict]:
    """{system: Aletheia's evidence against its asserted tier}, for the
    systems whose criticality is given in `asserted` ({system: the catalog's
    `criticality` attribute}). Only evidence about the assertion in force: it
    names the tier now asserted, and counts from when that was asserted
    (Aletheia takes `since` from the catalog). Evidence about an earlier
    assertion was answered by the later one and is left out, though Aletheia
    has not been read again yet."""
    health = _health(store) if asserted else None
    if health is None:
        return {}
    out = {}
    for rec in _multi(store, "system", ["system", "tier_evidence"], []):
        ev, now = rec["tier_evidence"], asserted.get(rec["system"]) or {}
        if not isinstance(ev, dict) or ev.get("asserted") != now.get("value"):
            continue
        if ev.get("since") and now.get("since") and not _same_time(ev["since"], now["since"]):
            continue
        out[rec["system"]] = {
            "asserted": ev["asserted"],
            "suggests": ev.get("suggests"),
            "outages": ev.get("outages"),
            "since": ev.get("since"),
            "read_at": health["read_at"],
            "stale": health["stale"],
        }
    return out


def of_third_parties(store: Store) -> dict[str, dict] | None:
    """{third party, by Pallas's identifier: what is at stake there, as
    Aletheia says}. None where the feed was never read. A third party
    Aletheia said nothing of is absent, which is unknown and not low. Bands
    and counts only: the money is never read."""
    health = _health(store)
    if health is None:
        return None
    one = ["third_party", "band", "active_risks", "named", "through_systems",
           "through_subsidiaries", "breach_open"]  # fmt: skip
    return {
        rec["third_party"]: {p: rec[p] for p in one[1:]}
        | {
            "subsidiaries": rec["subsidiary"],
            "scopes": rec["scope"],
            "read_at": health["read_at"],
            "stale": health["stale"],
        }
        for rec in _multi(store, "third_party", one, ["subsidiary", "scope"])
        if rec["third_party"]
    }


def of_findings(store: Store, findings: list[int]) -> dict[int, dict]:
    """{finding: what is at stake on it}. Empty where the feed was never read."""
    if not findings:
        return {}
    health = feedhealth.of(store, aletheia.GRAPH, aletheia.SCOPE)
    if health["read_at"] is None:
        return {}
    by_system, by_obligation = read(store)
    bears_on = controls.sub_controls_of(store)
    rows = store.conn.execute(
        "SELECT f.id, f.norm, i.class, "
        "  (SELECT min(m.system) FROM system_member m WHERE m.view = f.item) "
        "FROM finding f JOIN item i ON i.id = f.item WHERE f.id = ANY(%s)",
        (list(findings),),
    ).fetchall()
    out = {}
    for fid, norm, class_, sid in rows:
        system = systems.identifier(store, sid) if sid else None
        here = by_system.get(system) if system else None
        subs = bears_on.get((system, class_, norm), []) if system else []
        obligations = [by_obligation[(system, s)] for s in subs if (system, s) in by_obligation]
        worst = max((o["band_if_failed"] for o in obligations), key=_rank, default=None)
        out[fid] = {
            "system": system,
            "known": here is not None,
            "band": (here or {}).get("band"),
            "breach_open": bool((here or {}).get("breach_open")),
            "band_if_failed": worst if _rank(worst) >= 0 else None,
            "sub_controls": [
                {
                    "sub_control": o["sub_control"],
                    "met": o["met"],
                    "band_if_failed": o["band_if_failed"],
                }
                for o in obligations
            ],  # fmt: skip
            "read_at": health["read_at"],
            "stale": health["stale"],
        }
    return out


def rank(at_stake: dict | None) -> tuple[int, int]:
    """How much is at stake, for ordering, most first when sorted in
    reverse: the band if what the finding bears on failed, else the
    system's band; then an open breach."""
    if not at_stake:
        return (-1, 0)
    band = at_stake["band_if_failed"] or at_stake["band"]
    return (_rank(band), int(at_stake["breach_open"]))
