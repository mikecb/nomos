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
"""

from __future__ import annotations

import json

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
