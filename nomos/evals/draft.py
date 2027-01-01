"""Drafting a case from a proposal a person declined (the family's
AGENTS-CONVENTION 8, rule 5; STACK 119). The drafting itself is the family's
kit, `casedraft.py`, copied whole from Pallas; this is what Nomos knows that
the kit does not: where its decisions are, what a job looked like, and where
cases are kept.

A draft is a file under `NOMOS_EVAL_DRAFTS`. A confirmed one is a file under
`NOMOS_EVAL_CASES`, which `load_scenarios` reads beside the cases that come
with Nomos. Both are a deployment's own: a case drawn from a real decision is
about that estate, and is not sent anywhere.

A person starts each draft. Nothing in Nomos queues or schedules one.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import fields
from importlib import resources
from pathlib import Path
from typing import Any

from nomos import auth, authority, jobs, proposals, tools
from nomos.evals import casedraft
from nomos.store import Store

DRAFTS = "NOMOS_EVAL_DRAFTS"
CASES = "NOMOS_EVAL_CASES"


def folder(variable: str) -> Path | None:
    value = os.environ.get(variable)
    return Path(value) if value else None


def kept(variable: str, role: str | None = None) -> list[tuple[Path, dict[str, Any]]]:
    """The cases or drafts a deployment keeps, as files that parse."""
    root = folder(variable)
    if root is None or not root.is_dir():
        return []
    out = []
    for f in sorted(root.glob(f"{role or '*'}/*.toml")):
        try:
            out.append((f, tomllib.loads(f.read_text())))
        except tomllib.TOMLDecodeError:
            continue
    return out


def decisions(store: Store) -> list[dict[str, Any]]:
    """Every proposal of a job that a person declined, oldest first. Nomos
    has no amending: a person accepts a proposal or declines it."""
    rows = store.conn.execute(
        "SELECT p.id, j.role, p.kind FROM proposal p JOIN agent_job j ON j.id = p.job "
        "WHERE p.state = 'declined' ORDER BY p.id"
    ).fetchall()
    return [
        {"id": proposals.ident(pid), "role": role, "change": kind, "state": "rejected"}
        for pid, role, kind in rows
    ]


def waiting(store: Store) -> list[dict[str, Any]]:
    """Declined proposals with no case or draft drawn from them yet."""
    have = [c for _, c in kept(CASES) + kept(DRAFTS)]
    return casedraft.undrawn(decisions(store), have)


def bundle(store: Store, proposal: str) -> tuple[str, dict[str, Any], Any]:
    """The role, the decision and the job the role was given."""
    row = store.conn.execute(
        "SELECT j.id, j.role, p.kind, p.state, p.payload, p.note FROM proposal p "
        "JOIN agent_job j ON j.id = p.job WHERE p.id = %s",
        (proposals.number(proposal),),
    ).fetchone()
    if row is None:
        raise casedraft.DraftFailed(f"no proposal of a job called {proposal}")
    job, role, kind, state, payload, note = row
    if state != "declined":
        raise casedraft.DraftFailed(f"{proposal} is {state}, not declined")
    decision = {
        "id": proposal,
        "state": "rejected",
        "what": {"kind": kind} | (payload or {}),
        "untrusted_reason": note,
    }
    try:
        # The job's own view, read past the check that its identity has
        # lapsed: nothing is done as the job, and what it shows is the
        # estate as it stands now, which may have moved on since.
        who = auth.job_principal(job, role)
        view = tools.get_job(store, who, authority.scope(store, who), {})
        view.pop("earlier_decisions", None)
    except Exception:  # noqa: BLE001 - what the job was asked is enough to draft from
        view = {"question": (jobs.get(store, job) or {}).get("question")}
    return role, decision, view


def examples(role: str) -> list[str]:
    found = resources.files(__package__).joinpath("scenarios", role)
    return [
        f.read_text()
        for f in sorted(found.iterdir(), key=lambda f: f.name)
        if f.name.endswith(".toml")
    ]


def fits(text: str) -> list[str]:
    """Nomos's own reading of a draft: it is a scenario, and says what it
    expects."""
    from nomos.evals import Scenario

    case = tomllib.loads(text)
    known = {f.name for f in fields(Scenario)}
    problems = [f"{key} is not part of a scenario" for key in sorted(set(case) - known)]
    if not case.get("expect"):
        problems.append("the case does not say what it expects")
    if not case.get("about"):
        problems.append("the case does not say what it is about")
    return problems


def draft(store: Store, proposal: str, ask) -> Path:
    """Draft one case and keep it as a file for a person to read."""
    root = folder(DRAFTS)
    if root is None:
        raise casedraft.DraftFailed(f"set {DRAFTS} to the folder drafts are kept in")
    role, decision, job = bundle(store, proposal)
    text = casedraft.draft(ask, role, decision, job, examples(role), fits)
    out = root / role / f"{proposal}.toml"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    return out


def confirm(path: Path, held_out: bool = False) -> Path:
    """A person has read a draft: it becomes one of the deployment's cases."""
    root = folder(CASES)
    if root is None:
        raise casedraft.DraftFailed(f"set {CASES} to the folder confirmed cases are kept in")
    text = casedraft.confirm(path.read_text(), held_out)
    out = root / tomllib.loads(text)["role"] / path.name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    path.unlink()
    return out
