"""Effective severity: a norm's base severity, raised by a fixed and visible
rule (DESIGN 7.2, FEEDS 5).

A finding's severity is raised

    for an outside obligation   when its norm is bound, for its item's class,
                                to a sub-control Pallas expects of its system
                                and says rests on an outside obligation
                                (basis `obligation` or `both`)
    for a tier 1 system         when its system's asserted criticality is tier 1

each by a number of steps up low < medium < high < critical, never past
critical. How many steps each reason gives is a Nomos owner's decision
(`decide.set_severity_rule`), recorded in the ledger. DESIGN 16 leaves the
amount open; until someone decides, each reason raises one step.

It is an ordering, not a price: nothing here is read from Aletheia.
"""

from __future__ import annotations

from nomos import controls, systems
from nomos.store import Store

LEVELS = ("low", "medium", "high", "critical")
REASONS = ("outside_obligation", "tier_1_system")
DEFAULT_STEPS = 1


def rule(store: Store) -> dict[str, int]:
    """{reason: steps}, as decided, or the default."""
    set_ = dict(store.conn.execute("SELECT reason, steps FROM severity_rule").fetchall())
    return {r: set_.get(r, DEFAULT_STEPS) for r in REASONS}


def set_rule(store: Store, reason: str, steps: int, by: str) -> None:
    if reason not in REASONS:
        raise ValueError(f"a reason is one of {', '.join(REASONS)}")
    if not 0 <= steps <= 3:
        raise ValueError("a reason raises by 0 to 3 steps")
    store.conn.execute(
        "INSERT INTO severity_rule (reason, steps, set_by, set_at) VALUES (%s, %s, %s, %s) "
        "ON CONFLICT (reason) DO UPDATE SET steps = EXCLUDED.steps, set_by = EXCLUDED.set_by, "
        "set_at = EXCLUDED.set_at",
        (reason, steps, by, store.clock()),
    )


def raise_(base: str, reasons: list[str], steps: dict[str, int]) -> str:
    n = LEVELS.index(base) + sum(steps[r] for r in reasons)
    return LEVELS[min(n, len(LEVELS) - 1)]


class Rater:
    """Works out effective severities, reading the rule and Pallas once."""

    def __init__(self, store: Store):
        self.store = store
        self.steps = rule(store)
        self.obligations: set[tuple[str, str]] = set()  # (system, sub-control)
        for e in controls.expected(store):
            if e["basis"] in ("obligation", "both"):
                self.obligations.add((e["system"], e["sub_control"]))
        self.bears_on = controls.sub_controls_of(store)
        self.tier_1 = {
            s["identifier"]
            for s in systems.listing(store)
            if s["identifier"]
            and s["state"] == "confirmed"
            and (s["attributes"].get("criticality") or {}).get("value") == "tier_1"
        }

    def rate(self, base: str, system: str | None, class_: str, norm: str) -> dict:
        reasons = []
        subs = self.bears_on.get((system, class_, norm), [])
        if any((system, s) in self.obligations for s in subs):
            reasons.append("outside_obligation")
        if system in self.tier_1:
            reasons.append("tier_1_system")
        reasons = [r for r in reasons if self.steps[r]]
        return {
            "base": base,
            "effective": raise_(base, reasons, self.steps),
            "raised_for": reasons,
        }


def of_findings(store: Store, findings: list[int]) -> dict[int, dict]:
    """{finding: {base, effective, raised_for}}."""
    if not findings:
        return {}
    rater = Rater(store)
    rows = store.conn.execute(
        "SELECT f.id, f.severity, f.norm, i.class, "
        "  (SELECT min(m.system) FROM system_member m WHERE m.view = f.item) "
        "FROM finding f JOIN item i ON i.id = f.item WHERE f.id = ANY(%s)",
        (list(findings),),
    ).fetchall()
    return {
        fid: rater.rate(base, systems.identifier(store, sid) if sid else None, class_, norm)
        for fid, base, norm, class_, sid in rows
    }
