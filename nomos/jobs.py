"""Platform agents' jobs (DESIGN 10.1 and 10.2, STACK 77).

A job is one assignment to an agent in a named role: a question in Nomos's
own words and a bounded context. The agent acts under an identity tied to the
job (`auth.job_principal`), which reads only that context, holds only its
role's tools, and lapses when the job ends or passes its deadline. Whatever
the agent does, it does through those tools, each call in the ledger under
the job.

The scheduler makes jobs; a runner (nomos.agents) hands each to a model.
"""

from __future__ import annotations

from datetime import timedelta

from psycopg.types.json import Jsonb

from nomos import authority
from nomos.feeds import b32, unb32
from nomos.store import Store

TIMEOUT = timedelta(minutes=30)  # how long a job's identity lasts once started
BATCH = 25  # findings in one triage job


class JobError(ValueError):
    """The job is not in a state that allows this."""


def ident(job: int) -> str:
    return f"job_{b32(job)}"


def job_id(text: str | int) -> int:
    """A job named by its number or its `job_` identifier."""
    if isinstance(text, int):
        return text
    if text.startswith("job_"):
        return unb32(text.removeprefix("job_"))
    return int(text.lstrip("#"))


def queue(store: Store, role: str, question: str, findings: list[int]) -> int:
    (job,) = store.conn.execute(
        "INSERT INTO agent_job (role, question, created_at) VALUES (%s, %s, %s) RETURNING id",
        (role, question, store.clock()),
    ).fetchone()
    with store.conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO agent_job_finding (job, finding) VALUES (%s, %s)",
            [(job, f) for f in findings],
        )
    return job


def queue_triage(store: Store, batch: int = BATCH) -> list[int]:
    """A triage job for each batch of open findings no triage job has had.
    Findings about a person's use are left out: no agent reads those."""
    rows = store.conn.execute(
        "SELECT f.id, f.deviations FROM finding f WHERE f.state = 'open' AND NOT EXISTS ("
        "  SELECT 1 FROM agent_job_finding jf JOIN agent_job j ON j.id = jf.job "
        "  WHERE jf.finding = f.id AND j.role = 'triage') "
        "ORDER BY f.opened_at, f.id"
    ).fetchall()
    fresh = [f for f, deviations in rows if not authority.personal(deviations)]
    jobs = []
    for i in range(0, len(fresh), batch):
        chunk = fresh[i : i + batch]
        jobs.append(
            queue(
                store,
                "triage",
                f"{len(chunk)} new findings. Group those that share a cause, name the "
                "cause, explain each group to the owner of what it is on, and complete "
                "the job.",
                chunk,
            )
        )
    return jobs


def get(store: Store, job: int) -> dict | None:
    row = store.conn.execute(
        "SELECT id, role, question, status, created_at, started_at, deadline, finished_at, "
        "backend, report, failure FROM agent_job WHERE id = %s",
        (job,),
    ).fetchone()
    if row is None:
        return None
    keys = (
        "id role question status created_at started_at deadline finished_at backend report failure"
    ).split()
    return dict(zip(keys, row, strict=True))


def findings(store: Store, job: int) -> list[int]:
    return [
        f
        for (f,) in store.conn.execute(
            "SELECT finding FROM agent_job_finding WHERE job = %s ORDER BY finding", (job,)
        ).fetchall()
    ]


def queued(store: Store, limit: int | None = None) -> list[int]:
    return [
        j
        for (j,) in store.conn.execute(
            "SELECT id FROM agent_job WHERE status = 'queued' ORDER BY id LIMIT %s", (limit,)
        ).fetchall()
    ]


def start(store: Store, job: int, backend: str, timeout: timedelta = TIMEOUT) -> dict:
    now = store.clock()
    row = store.conn.execute(
        "UPDATE agent_job SET status = 'running', started_at = %s, deadline = %s, backend = %s "
        "WHERE id = %s AND status = 'queued' RETURNING id",
        (now, now + timeout, backend, job),
    ).fetchone()
    if row is None:
        raise JobError(f"{ident(job)} is not queued")
    return get(store, job)


def running(store: Store, job: int) -> bool:
    """Whether the job's identity holds now: started, not ended, not past due."""
    row = store.conn.execute(
        "SELECT status, deadline FROM agent_job WHERE id = %s", (job,)
    ).fetchone()
    return bool(row and row[0] == "running" and store.clock() < row[1])


def complete(store: Store, job: int, report: dict) -> None:
    row = store.conn.execute(
        "UPDATE agent_job SET status = 'completed', finished_at = %s, report = %s "
        "WHERE id = %s AND status = 'running' RETURNING id",
        (store.clock(), Jsonb(report), job),
    ).fetchone()
    if row is None:
        raise JobError(f"{ident(job)} is not running")


def fail(store: Store, job: int, reason: str) -> None:
    """End a job that did not complete. Its identity lapses with it."""
    store.conn.execute(
        "UPDATE agent_job SET status = 'failed', finished_at = %s, failure = %s "
        "WHERE id = %s AND status IN ('queued', 'running')",
        (store.clock(), reason[:2000], job),
    )


def listing(store: Store, limit: int = 50) -> list[dict]:
    """The latest jobs, with what each left in the ledger."""
    rows = store.conn.execute(
        "SELECT j.id, j.role, j.status, j.created_at, j.finished_at, j.backend, j.report, "
        "j.failure, "
        "(SELECT count(*) FROM agent_job_finding WHERE job = j.id), "
        "(SELECT count(*) FROM tool_call WHERE subject = 'job:' || j.id), "
        "(SELECT count(*) FROM finding_group WHERE job = j.id), "
        "(SELECT count(*) FROM briefing WHERE job = j.id) "
        "FROM agent_job j ORDER BY j.id DESC LIMIT %s",
        (limit,),
    ).fetchall()
    keys = (
        "id role status created_at finished_at backend report failure findings calls groups "
        "briefings"
    ).split()
    return [dict(zip(keys, r, strict=True)) for r in rows]
