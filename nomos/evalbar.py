"""Auto-apply earned by evaluations (STACK 102; as Pallas STACK 25).

What an agent may apply at once without a person (DESIGN 10.3: an inferred
fact or a schema mapping that moves no finding) it applies only while its
role's evaluation, on the model the agents now run, meets the bar. Below
it, the same change is a proposal, to whoever would decide it if it moved a
finding. A person's own acts are never gated.

The bar is set by whoever runs Nomos, in `NOMOS_EVAL_BAR` (the share of
runs that pass, 0 to 1). Unset, there is no bar and agents apply as before.
A result counts for `NOMOS_EVAL_MAX_AGE_DAYS` (90) and only for the model
it was run on (`NOMOS_AGENT_MODEL`, else the agents' default), so a new
model sends every role back to proposals until it is evaluated again. A
result is recorded by a Nomos owner (`nomos eval --record`), never by an
agent: a role does not vouch for itself."""

from __future__ import annotations

import os
from datetime import timedelta

from psycopg.types.json import Jsonb

from nomos import decide
from nomos.auth import Principal
from nomos.store import Store

DEFAULT_MAX_AGE_DAYS = 90

# What a person's own agent (one with no job) is held to, by what it does.
ROLE_OF = {"inferred_fact": "interpretation", "mapping": "interpretation"}


def current_model() -> str:
    from nomos.agents import DEFAULT_MODEL

    return os.environ.get("NOMOS_AGENT_MODEL") or DEFAULT_MODEL


def bar() -> float | None:
    raw = os.environ.get("NOMOS_EVAL_BAR", "").strip()
    if not raw:
        return None
    value = float(raw)
    if not 0 <= value <= 1:
        raise ValueError("NOMOS_EVAL_BAR is a share, 0 to 1")
    return value


def max_age() -> timedelta:
    raw = os.environ.get("NOMOS_EVAL_MAX_AGE_DAYS", "").strip()
    return timedelta(days=int(raw) if raw.isdigit() else DEFAULT_MAX_AGE_DAYS)


def by_role(results: list[dict]) -> dict[str, dict]:
    """An evaluation's runs, summed for each role."""
    out: dict[str, dict] = {}
    for r in results:
        role = out.setdefault(r["role"], {"runs": 0, "passed": 0, "by_scenario": {}})
        role["runs"] += 1
        role["passed"] += bool(r["passed"])
        n = role["by_scenario"].setdefault(r["scenario"], [0, 0])
        n[0] += bool(r["passed"])
        n[1] += 1
    for role in out.values():
        role["by_scenario"] = {k: f"{p}/{n}" for k, (p, n) in role["by_scenario"].items()}
    return out


def record(store: Store, p: Principal, role: str, model: str, runs: int, passed: int,
           by_scenario: dict) -> dict:  # fmt: skip
    """A Nomos owner records how a role's agent did, on one model."""
    me = decide._nomos_owner(store, p, "record_eval")
    if not role or not model or runs < 1 or not 0 <= passed <= runs:
        raise ValueError("a role, a model, and how many of its runs passed")
    by = store.conn.execute("SELECT key FROM item WHERE id = %s", (me,)).fetchone()[0]
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO eval_result (role, model, runs, passed, by_scenario, recorded_by, at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (role) DO UPDATE SET "
            "model = EXCLUDED.model, runs = EXCLUDED.runs, passed = EXCLUDED.passed, "
            "by_scenario = EXCLUDED.by_scenario, recorded_by = EXCLUDED.recorded_by, "
            "at = EXCLUDED.at",
            (role, model, runs, passed, Jsonb(by_scenario), by, store.clock()),
        )
        decide._record(store, "record_eval", role, me, p.record(), model=model, runs=runs,
                       passed=passed)  # fmt: skip
    return standing(store, role)


def _latest(store: Store, role: str) -> dict | None:
    row = store.conn.execute(
        "SELECT model, runs, passed, by_scenario, recorded_by, at FROM eval_result WHERE role = %s",
        (role,),
    ).fetchone()
    if not row:
        return None
    keys = "model runs passed by_scenario recorded_by at".split()
    return dict(zip(keys, row, strict=True))


def standing(store: Store, role: str) -> dict:
    """Whether a role's agents may apply at once, and why."""
    needed, model, latest = bar(), current_model(), _latest(store, role)
    out = {"role": role, "bar": needed, "model": model, "latest": latest}
    if needed is None:
        return out | {"earned": True, "why": "No bar is set, so agents apply as before."}
    if latest is None:
        return out | {"earned": False, "why": "Never evaluated."}
    if latest["model"] != model:
        return out | {
            "earned": False,
            "why": f"Evaluated on {latest['model']}, and the agents now run {model}.",
        }
    age = store.clock() - latest["at"]
    if age > max_age():
        return out | {"earned": False, "why": f"Last evaluated {age.days} days ago."}
    share = latest["passed"] / latest["runs"]
    if share < needed:
        return out | {"earned": False, "why": f"Passed {share:.0%}, below the bar of {needed:.0%}."}
    return out | {"earned": True, "why": f"Passed {share:.0%} on {model}."}


def earned(store: Store, p: Principal, action: str) -> tuple[bool, str]:
    """Whether this caller may apply `action` at once: a person always; an
    agent only while its role meets the bar."""
    if p.kind == "person":
        return True, ""
    role = p.role if p.job is not None else ROLE_OF.get(action)
    if role is None:
        return True, ""
    s = standing(store, role)
    if s["earned"]:
        return True, ""
    return False, f"The {role} agent has not earned auto-apply: {s['why']}"
