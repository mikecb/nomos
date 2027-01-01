"""What Nomos's agents did, as a record and a feed (the family's
AGENTS-CONVENTION 2 to 4, STACK 118).

A job keeps what drove it (`run`: the model, a digest of the words and
tools it was given, the tokens it used). The `agent-work` feed publishes
every job and every change a job made or proposed, with what became of it.
And a job is told what became of its role's recent proposals.

The feed holds no free text and nothing about a person: identifiers, fixed
words, times and digests only, so that a reader which is itself an agent can
be handed it whole. Everything in it is read from the job, proposal and
tool-call tables; the feed log keeps only the lines.
"""

from __future__ import annotations

import hashlib
from typing import Any

from psycopg.types.json import Jsonb

from nomos.store import Store

FEED = "agent-work"
USAGE = (
    "requests",
    "input_tokens",
    "output_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
)
EARLIER = 5  # decisions a job is told of
BRIEF = 200  # the longest string kept in `what`
# Nomos's word for a proposal's end, and the convention's.
# Whether a remediation that was applied has since been reversed.
UNDONE = {"applied": False, "verified": False, "undone": True, "reverted": True}
STATES = {"open": "open", "applied": "applied", "accepted": "accepted", "declined": "rejected"}


# -- what a run used ---------------------------------------------------------------


def prompt_digest(instructions: str, tools: Any) -> str:
    """One name for what a run was told: its words and the tools it held."""
    body = instructions + "\n\x00" + "\n".join(sorted(tools))
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def clean_run(run: dict[str, Any]) -> dict[str, Any]:
    """A run as it is kept: every field present, null where not held."""
    usage = run.get("usage")
    if isinstance(usage, dict):
        usage = {
            k: usage[k] if type(usage.get(k)) is int and usage[k] >= 0 else None for k in USAGE
        }
    else:
        usage = None
    cost, model, prompt = run.get("cost_usd"), run.get("model"), run.get("prompt")
    return {
        "model": model if isinstance(model, str) and model else None,
        "prompt": prompt if isinstance(prompt, str) else None,
        "usage": usage,
        "cost_usd": float(cost) if isinstance(cost, int | float) and cost >= 0 else None,
    }


def count(seen: dict[str, Any], response: Any) -> None:
    """Add one reply's token counts to a run's, and note which model gave
    it: a request the model declines may be answered by a fallback."""
    usage = getattr(response, "usage", None)
    seen["usage"]["requests"] += 1
    for name in USAGE[1:]:
        value = getattr(usage, name, None)
        if type(value) is int:
            seen["usage"][name] += value
    model = getattr(response, "model", None)
    if isinstance(model, str) and model:
        seen["model"] = model


def _field(thing: Any, name: str) -> Any:
    return thing.get(name) if isinstance(thing, dict) else getattr(thing, name, None)


def session_usage(usage: Any) -> dict[str, Any]:
    """A Managed Agents session's usage as a run keeps it. The session does
    not count requests; its list cost is whole cents in a string."""
    if usage is None:
        return {}
    made = _field(usage, "cache_creation")
    written = [_field(made, k) for k in ("ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens")]
    cost = _field(_field(usage, "list_cost"), "amount")
    try:
        cost_usd = int(cost) / 100 if cost is not None else None
    except (TypeError, ValueError):
        cost_usd = None
    return {
        "usage": {
            "requests": None,
            "input_tokens": _field(usage, "input_tokens"),
            "output_tokens": _field(usage, "output_tokens"),
            "cache_read_input_tokens": _field(usage, "cache_read_input_tokens"),
            "cache_creation_input_tokens": sum(w for w in written if type(w) is int)
            if made is not None
            else None,
        },
        "cost_usd": cost_usd,
    }


def reported(stdout: str, model: str | None) -> dict[str, Any]:
    """What Claude Code's JSON result says a run used. Anything it leaves
    out, or a result that is not JSON, is simply not held."""
    import json

    try:
        said = json.loads(stdout)
    except ValueError:
        said = None
    if not isinstance(said, dict):
        return {"model": model}
    usage = said.get("usage") if isinstance(said.get("usage"), dict) else None
    named = said.get("modelUsage")
    models: dict = named if isinstance(named, dict) else {}
    return {
        "model": model or (next(iter(models)) if len(models) == 1 else None),
        "usage": usage and {"requests": said.get("num_turns"), **usage},
        "cost_usd": said.get("total_cost_usd"),
    }


def record_run(store: Store, job: int, run: dict[str, Any]) -> None:
    """Keep what drove a job beside it. The job may have ended already."""
    store.conn.execute("UPDATE agent_job SET run = %s WHERE id = %s", (Jsonb(clean_run(run)), job))


# -- what a job is told ------------------------------------------------------------


def brief(payload: Any) -> Any:
    """The identifiers and fixed words of a change, without its long text:
    enough to see what was proposed."""
    if isinstance(payload, dict):
        kept = {k: brief(v) for k, v in payload.items()}
        return {k: v for k, v in kept.items() if v is not None}
    if isinstance(payload, list):
        return [brief(v) for v in payload] if len(payload) <= 20 else None
    if isinstance(payload, str):
        # A word, not a sentence: an id, a predicate, a class.
        return payload if len(payload) <= BRIEF and " " not in payload.strip() else None
    return payload


def earlier_decisions(store: Store, role: str, but: int | None = None) -> list[dict]:
    """The role's most recent decided proposals, newest first, for the job
    to weigh (AGENTS-CONVENTION 4). The decider's note is a person's words:
    it is given as untrusted."""
    from nomos import feeds, proposals

    rows = store.conn.execute(
        "SELECT p.id, p.kind, p.state, p.decided_at, p.payload, p.note FROM proposal p "
        "JOIN agent_job j ON j.id = p.job WHERE j.role = %s AND p.job IS DISTINCT FROM %s "
        "AND p.state IN ('accepted', 'declined') "
        "ORDER BY p.decided_at DESC NULLS LAST, p.id DESC LIMIT %s",
        (role, but, EARLIER),
    ).fetchall()
    return [
        {
            "id": proposals.ident(pid),
            "change": kind,
            "state": STATES[state],
            "decided_at": feeds._t(at),
            # Only a person decides a proposal in Nomos (DESIGN 10.3).
            "decided_by": "person",
            "what": brief(payload),
            "untrusted_reason": note,
        }
        for pid, kind, state, at, payload, note in rows
    ]


# -- the agent-work feed -----------------------------------------------------------


def records(store: Store) -> dict[str, tuple[dict, dict, Any]]:
    """{key text: (key, record, effective_at)} for every job, every proposal
    a job made, and everything else a job wrote that took effect at once."""
    from nomos import feeds, jobs, proposals

    t = feeds._t
    out: dict[str, tuple[dict, dict, Any]] = {}

    def put(kind: str, ident: str, record: dict, at) -> None:
        key = {"kind": kind, "id": ident}
        out[feeds._key_text(key)] = (key, key | record, at)

    roles: dict[int, str] = {}
    for job, role, status, created, started, finished, backend, run in store.conn.execute(
        "SELECT id, role, status, created_at, started_at, finished_at, backend, run "
        "FROM agent_job ORDER BY id"
    ):
        roles[job] = role
        run = run or {}
        put(
            "job",
            jobs.ident(job),
            {
                "role": role,
                "state": status,
                "backend": backend,
                "model": run.get("model"),
                "prompt": run.get("prompt"),
                "queued_at": t(created),
                "started_at": t(started),
                "ended_at": t(finished),
                "usage": run.get("usage"),
                "cost_usd": run.get("cost_usd"),
            },
            finished or started or created,
        )
    for pid, kind, job, state, at, decided_at in store.conn.execute(
        "SELECT id, kind, job, state, at, decided_at FROM proposal WHERE job IS NOT NULL "
        "ORDER BY id"
    ):
        auto = state == "applied"
        put(
            "change",
            proposals.ident(pid),
            {
                "role": roles[job],
                "job": jobs.ident(job),
                "change": kind,
                "tier": "auto" if auto else "proposal",
                "state": STATES[state],
                "opened_at": t(at),
                "decided_at": t(at if auto else decided_at),
                # Applied at once by Nomos's rule; otherwise a person decides.
                "decided_by": "service" if auto else ("person" if decided_at else None),
                "undone": None,
            },
            decided_at or at,
        )
    # A remediation a job asked for: the owner's to approve, or the automatic
    # tier's (DESIGN 9). It is the one change Nomos can say was undone.
    for rid, state, automatic, job, asked, decided, by in store.conn.execute(
        "SELECT r.id, r.state, r.automatic, c.subject, c.at, d.at, d.by_item "
        "FROM tool_call c JOIN remediation r ON r.id::text = c.result->>'remediation' "
        "LEFT JOIN LATERAL (SELECT x.at, x.by_item FROM remediation_step x "
        "  WHERE x.remediation = r.id AND x.state IN ('approved', 'refused') "
        "  ORDER BY x.seq LIMIT 1) d ON true "
        "WHERE c.tool = 'request_remediation' AND c.subject LIKE 'job:%%' AND c.outcome = 'ok' "
        "AND c.idem_key IS NOT NULL ORDER BY r.id"
    ):
        job = _job(job)
        if job not in roles:
            continue
        if automatic:
            said = "applied"
        elif state in ("requested", "refused"):
            said = "open" if state == "requested" else "rejected"
        else:
            said = "expired" if state == "not_needed" and not decided else "accepted"
        put(
            "change",
            f"rem_{rid}",
            {
                "role": roles[job],
                "job": jobs.ident(job),
                "change": "remediation",
                "tier": "auto" if automatic else "proposal",
                "state": said,
                "opened_at": t(asked),
                "decided_at": t(decided or (asked if automatic else None)),
                "decided_by": ("service" if automatic or by is None else "person")
                if automatic or decided
                else None,
                "undone": UNDONE.get(state),
            },
            decided or asked,
        )
    # What else a job wrote through a tool that made no proposal and took
    # effect at once: a group of findings, a briefing, a request for a run.
    for seq, at, tool, subject in store.conn.execute(
        "SELECT seq, at, tool, subject FROM tool_call WHERE subject LIKE 'job:%%' "
        "AND outcome = 'ok' AND idem_key IS NOT NULL "
        "AND tool NOT IN ('complete_job', 'request_remediation') "
        "AND result IS NOT NULL AND NOT (result ? 'proposal') "
        "AND result->>'outcome' IS DISTINCT FROM 'drafted' ORDER BY seq"
    ):
        job = _job(subject)
        if job not in roles:
            continue
        put(
            "change",
            f"call_{feeds.b32(seq)}",
            {
                "role": roles[job],
                "job": jobs.ident(job),
                "change": tool,
                "tier": "auto",
                "state": "applied",
                "opened_at": t(at),
                "decided_at": t(at),
                "decided_by": "service",
                "undone": None,
            },
            at,
        )
    return out


def _job(subject: str) -> int | None:
    number = subject.removeprefix("job:")
    return int(number) if number.isdigit() else None


def publish(store: Store) -> int:
    """Append a line for every record that differs from the last line
    published for its key. Nothing in this feed is ever retired."""
    from nomos import feeds

    conn, now, written = store.conn, store.clock(), 0
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('nomos.feeds'))")
        before: dict[str, dict] = dict(
            conn.execute(
                "SELECT DISTINCT ON (key_text) key_text, record FROM feed_log "
                "WHERE feed = %s ORDER BY key_text, cursor DESC",
                (FEED,),
            ).fetchall()
        )
        for ident, (key, record, at) in records(store).items():
            if before.get(ident) == record:
                continue
            conn.execute(
                "INSERT INTO feed_log (feed, v, op, key, key_text, record, recorded_at, "
                "effective_at) VALUES (%s, %s, 'upsert', %s, %s, %s, %s, %s)",
                (FEED, feeds.V, Jsonb(key), ident, Jsonb(record), now, at or now),
            )
            written += 1
    return written
