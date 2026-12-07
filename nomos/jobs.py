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

from datetime import datetime, timedelta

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


def queue(
    store: Store, role: str, question: str, findings: list[int], why: dict | None = None
) -> int:
    """A job for a role over findings, each with why it is there."""
    (job,) = store.conn.execute(
        "INSERT INTO agent_job (role, question, created_at) VALUES (%s, %s, %s) RETURNING id",
        (role, question, store.clock()),
    ).fetchone()
    with store.conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO agent_job_finding (job, finding, why) VALUES (%s, %s, %s)",
            [(job, f, (why or {}).get(f)) for f in findings],
        )
    return job


def _batches(store: Store, role: str, question, why: dict[int, str], batch: int) -> list[int]:
    fs = list(why)
    return [
        queue(store, role, question(len(fs[i : i + batch])), fs[i : i + batch], why)
        for i in range(0, len(fs), batch)
    ]


def _given(store: Store, role: str) -> set[tuple[int, str | None]]:
    """(finding, why) pairs a role has already been given."""
    return {
        (f, w)
        for f, w in store.conn.execute(
            "SELECT jf.finding, jf.why FROM agent_job_finding jf JOIN agent_job j ON j.id = jf.job "
            "WHERE j.role = %s",
            (role,),
        )
    }


def queue_triage(store: Store, batch: int = BATCH) -> list[int]:
    """A triage job for each batch of open findings no triage job has had.
    Findings about a person's use are left out: no agent reads those."""
    rows = store.conn.execute(
        "SELECT f.id, f.deviations FROM finding f WHERE f.state = 'open' AND NOT EXISTS ("
        "  SELECT 1 FROM agent_job_finding jf JOIN agent_job j ON j.id = jf.job "
        "  WHERE jf.finding = f.id AND j.role = 'triage') "
        "ORDER BY f.opened_at, f.id"
    ).fetchall()
    fresh = {f: "new" for f, deviations in rows if not authority.personal(deviations)}
    return _batches(
        store,
        "triage",
        lambda n: (
            f"{n} new findings. Group those that share a cause, name the cause, explain "
            "each group to the owner of what it is on, and complete the job."
        ),
        fresh,
        batch,
    )


def queue_remediation(store: Store, batch: int = BATCH) -> list[int]:
    """A remediation job for open findings that an enabled action remedies,
    where none has been asked for and no remediation job has had them."""
    from nomos import actuate, answers

    on = actuate.enabled(store)
    if not on:
        return []
    given = {f for f, _ in _given(store, "remediation")}
    rows = store.conn.execute(
        "SELECT f.id, f.deviations FROM finding f WHERE f.state = 'open' "
        "AND NOT EXISTS (SELECT 1 FROM remediation r WHERE r.finding = f.id) "
        "ORDER BY f.opened_at, f.id"
    ).fetchall()
    candidates = [f for f, d in rows if f not in given and not authority.personal(d)]
    standing = answers.standing(store, candidates)
    why = {}
    for f in candidates:
        if standing[f]["state"] == "waived":
            continue
        names = [a.name for a in actuate.applicable(store, f) if a.name in on]
        if names:
            why[f] = f"enabled action {', '.join(names)} remedies it; none asked for"
    return _batches(
        store,
        "remediation",
        lambda n: (
            f"{n} open findings that an enabled action remedies. For each, decide "
            "whether to ask for it, ask where it is safe, and complete the job."
        ),
        why,
        batch,
    )


WAIVER_NOTICE = timedelta(days=14)  # how soon before a waiver ends its owner is told


def briefing_reasons(store: Store) -> dict[int, str]:
    """Findings whose state has changed, or whose deadline is near, that the
    owner should hear about: resolved, a waiver ending or lapsed, a
    remediation waiting for their approval."""
    from nomos import answers

    now = store.clock()
    why: dict[int, str] = {}
    for f, at, deviations in store.conn.execute(
        "SELECT id, resolved_at, deviations FROM finding WHERE state = 'resolved' "
        "AND resolved_at IS NOT NULL ORDER BY resolved_at"
    ):
        if not authority.personal(deviations):
            why[f] = f"resolved {at:%Y-%m-%d}"
    for f, at in store.conn.execute(
        "SELECT finding, at FROM finding_answer WHERE kind = 'waiver_lapsed' ORDER BY seq"
    ):
        why.setdefault(f, f"its waiver lapsed {at:%Y-%m-%d}")
    waived = [
        f
        for (f,) in store.conn.execute(
            "SELECT DISTINCT finding FROM finding_answer WHERE kind = 'waiver_approved'"
        )
    ]
    for f, s in answers.standing(store, waived).items():
        if s["state"] == "waived":
            until = datetime.fromisoformat(s["waiver"]["until"])
            if until <= now + WAIVER_NOTICE:
                why.setdefault(f, f"its waiver ends {until:%Y-%m-%d}")
    for f, rid in store.conn.execute(
        "SELECT finding, id FROM remediation WHERE state = 'requested' ORDER BY id"
    ):
        why.setdefault(f, f"remediation {rid} waits for the owner's approval")
    personal = {
        f
        for f, d in store.conn.execute(
            "SELECT id, deviations FROM finding WHERE id = ANY(%s)", (list(why),)
        )
        if authority.personal(d)
    }
    return {f: w for f, w in why.items() if f not in personal}


def queue_briefing(store: Store, batch: int = BATCH) -> list[int]:
    """A briefing job for each batch of changes owners have not been told of."""
    given = _given(store, "briefing")
    why = {f: w for f, w in briefing_reasons(store).items() if (f, w) not in given}
    return _batches(
        store,
        "briefing",
        lambda n: (
            f"{n} findings whose state has changed or whose deadline is near. Tell "
            "each owner what changed, what it means for them and what, if anything, they "
            "must do and by when, and complete the job."
        ),
        why,
        batch,
    )


QUEUES = {
    "triage": queue_triage,
    "remediation": queue_remediation,
    "briefing": queue_briefing,
}


def queue_all(store: Store) -> dict[str, list[int]]:
    """Every role's new jobs."""
    return {role: q(store) for role, q in QUEUES.items()}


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


def reasons(store: Store, job: int) -> dict[int, str | None]:
    return dict(
        store.conn.execute(
            "SELECT finding, why FROM agent_job_finding WHERE job = %s", (job,)
        ).fetchall()
    )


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
