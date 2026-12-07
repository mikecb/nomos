"""Telling people what is not a finding, and a digest (DESIGN 8.3, 9.3; STACK 89).

Findings are sent one by one by routing (route.py), since each has its own
deadline. Everything else a person ought to know is gathered here as a
message, from what Nomos has already recorded:

    a briefing                      to the person it was written for
    a remediation undone, failed    to the owner of the item
      or reverted
    one handed back to its owner    to the owner of the item
    one applied or verified         to the owner of the item
      automatically
    an action stopped on an item    to the owner of the item
      by its reversals
    a scheduled task failing        to each of Nomos's owners
      several times in a row

Each event is one message to each person, once. How it reaches them is
theirs to choose (`notify_pref`): a channel, and whether each message goes
at once or in a digest, daily or weekly. A digest carries the messages
since the last one and what is waiting on the person: findings to answer,
remediations to approve, proposals to decide. There is no choice of
nothing: an owner always has visibility over their assets.

Like routing, this reaches outside Nomos, so it is its own step
(`nomos notify`), and `--dry-run` says what it would send.
"""

from __future__ import annotations

from datetime import timedelta

from psycopg.types.json import Jsonb

from nomos import route
from nomos.store import Store

CADENCES = ("now", "daily", "weekly")
PERIOD = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}
DEFAULT_CADENCE = "daily"
# Events older than this when first gathered are history, not news.
LOOKBACK = timedelta(days=14)
CHANNELS = ("print", "github-issues", "email")


# -- preferences ---------------------------------------------------------------------


def preference(store: Store, person: int) -> dict:
    row = store.conn.execute(
        "SELECT channel, cadence, at FROM notify_pref WHERE person = %s", (person,)
    ).fetchone()
    if not row:
        return {"channel": None, "cadence": DEFAULT_CADENCE, "set": None}
    return {"channel": row[0], "cadence": row[1], "set": row[2]}


def prefer(store: Store, person: int, channel: str | None, cadence: str) -> dict:
    if cadence not in CADENCES:
        raise ValueError(f"cadence is one of {', '.join(CADENCES)}")
    if channel is not None and channel not in CHANNELS:
        raise ValueError(f"channel is one of {', '.join(CHANNELS)}")
    store.conn.execute(
        "INSERT INTO notify_pref (person, channel, cadence, at) VALUES (%s, %s, %s, %s) "
        "ON CONFLICT (person) DO UPDATE SET channel = EXCLUDED.channel, "
        "cadence = EXCLUDED.cadence, at = EXCLUDED.at",
        (person, channel, cadence, store.clock()),
    )
    return preference(store, person)


def channel_for(store: Store, person: int, channels: dict, default: str):
    """The channel a person is told through: theirs, if this run has it."""
    want = preference(store, person)["channel"]
    return channels.get(want) or channels[default]


# -- gathering -----------------------------------------------------------------------


def _owner(store: Store, item: int) -> int | None:
    to = route.recipients(store, [item])[item]
    return to.item if to else None


def _label(store: Store, item: int) -> str:
    from nomos import graph

    return graph.describe(store, [item])[item]["label"]


_STEP = {
    "undone": "Remediation {rid} ({action}) on {item} was undone: {why}.",
    "failed": "Remediation {rid} ({action}) on {item} failed: {why}.",
    "reverted": "Remediation {rid} ({action}) on {item} held, then something put the item back "
    "as it was. It will not be applied again.",
    "handed_back": "Remediation {rid} ({action}) on {item} is no longer automatic ({why}), "
    "and waits for you to approve or refuse it.",
    "applied": "Remediation {rid} ({action}) was applied to {item} automatically, as a standard "
    "change. It is undone if a collector does not see the item conform in time.",
    "verified": "Remediation {rid} ({action}) on {item}, applied automatically, is seen to "
    "have worked.",
}


def gather(store: Store) -> int:
    """Turn what has happened into messages. Returns how many are new."""
    since = store.clock() - LOOKBACK
    made = 0

    def add(person, kind, source, subject, body, at):
        nonlocal made
        made += store.conn.execute(
            "INSERT INTO message (person, kind, source, subject, body, at) "
            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (person, source) DO NOTHING",
            (person, kind, source, subject, body, at),
        ).rowcount

    with store.conn.transaction():
        for bid, person, subject, body, at in store.conn.execute(
            "SELECT id, to_person, subject, body, at FROM briefing WHERE at >= %s ORDER BY id",
            (since,),
        ).fetchall():
            # An agent's words: said to be, wherever they are shown.
            add(person, "briefing", f"briefing:{bid}", f"Briefing: {subject}",
                f"Written by a Nomos agent, from what Nomos holds:\n\n{body}", at)  # fmt: skip
        owners: dict[int, int | None] = {}
        for seq, rid, state, detail, at, action, item in store.conn.execute(
            "SELECT s.seq, r.id, s.state, s.detail, s.at, r.action, r.item "
            "FROM remediation_step s JOIN remediation r ON r.id = s.remediation "
            "WHERE s.at >= %s AND (s.state IN ('undone', 'failed', 'reverted') "
            "  OR (s.state = 'requested' AND s.by_item IS NULL) "
            "  OR (s.state IN ('applied', 'verified') AND r.automatic)) ORDER BY s.seq",
            (since,),
        ).fetchall():
            kind = "handed_back" if state == "requested" else state
            if item not in owners:
                owners[item] = _owner(store, item)
            if owners[item] is None:
                continue
            why = detail.get("why") or detail.get("not_automatic") or "no reason was recorded"
            text = _STEP[kind].format(rid=rid, action=action, item=_label(store, item), why=why)
            add(owners[item], f"remediation_{kind}", f"step:{seq}",
                f"Remediation {rid} {kind.replace('_', ' ')}", text, at)  # fmt: skip
        for sid, item, action, why, at in store.conn.execute(
            "SELECT id, item, action, why, at FROM action_stop WHERE scope = 'item' "
            "AND by_item IS NULL AND at >= %s ORDER BY id",
            (since,),
        ).fetchall():
            owner = _owner(store, item)
            if owner is not None:
                add(owner, "stopped", f"stop:{sid}", f"{action} stopped on {_label(store, item)}",
                    f"{action} will not be applied to {_label(store, item)} again until you "
                    f"lift stop {sid}: {why}.", at)  # fmt: skip
        _failing(store, add)
    return made


def _failing(store: Store, add) -> None:
    """A scheduled task that keeps failing means Nomos has stopped reading,
    judging or telling something: its owners hear of it (schedule.py)."""
    from nomos import decide, schedule

    owners = decide.holders(store)
    for f in schedule.failing(store):
        command = "nomos " + " ".join(f["argv"])
        tail = f["output"].strip()[-1500:] or "(it printed nothing)"
        body = (f"`{command}` ({f['task']}) has not worked the last {schedule.FAILING} times "
                f"it ran; the last {f['outcome'].replace('_', ' ')} at {f['at']:%Y-%m-%d %H:%M} "
                f"UTC. Until it works, what it does is not being done. The end of what it "
                f"printed:\n\n{tail}")  # fmt: skip
        for person in owners:
            add(person, "schedule_failing", f"schedule:{f['since']}",
                f"Nomos: {f['task']} is failing", body, f["at"])  # fmt: skip


# -- what is waiting -----------------------------------------------------------------


def waiting(store: Store, person: int) -> dict:
    """What waits on the person, by kind, as their digest counts it."""
    from nomos import answers

    findings = [
        f
        for (f,) in store.conn.execute(
            "SELECT f.id FROM finding f WHERE f.state = 'open' AND ("
            "  SELECT recipient FROM route_log r WHERE r.finding = f.id AND r.event = 'sent' "
            "  AND coalesce(r.detail->>'occasion', 'open') = 'open' "
            "  ORDER BY seq DESC LIMIT 1) = %s",
            (person,),
        )
    ]
    standing = answers.standing(store, findings) if findings else {}
    remediations = [
        rid
        for rid, f in store.conn.execute(
            "SELECT id, finding FROM remediation WHERE state = 'requested' ORDER BY id"
        ).fetchall()
        if answers.item_owner(store, f) == person
    ]
    (proposals,) = store.conn.execute(
        "SELECT count(*) FROM proposal WHERE state = 'open' AND to_person = %s", (person,)
    ).fetchone()
    return {
        "findings_to_answer": sum(1 for f in findings if standing[f]["state"] == "open"),
        "remediations_to_approve": len(remediations),
        "proposals_to_decide": proposals,
    }


# -- sending -------------------------------------------------------------------------


def _unsent(store: Store) -> dict[int, list[tuple]]:
    out: dict[int, list[tuple]] = {}
    for row in store.conn.execute(
        "SELECT id, person, kind, subject, body, at FROM message WHERE sent_at IS NULL ORDER BY id"
    ).fetchall():
        out.setdefault(row[1], []).append(row)
    return out


def _digest_body(messages: list[tuple], wait: dict) -> str:
    lines = ["Waiting on you:", ""]
    lines += [f"- {n} {what.replace('_', ' ')}" for what, n in wait.items()]
    if messages:
        lines += ["", "Since the last digest:", ""]
        for _, _, _, subject, body, at in messages:
            lines += [f"## {subject} ({at:%Y-%m-%d %H:%M} UTC)", "", body, ""]
    lines += ["", "Change how you are told with set_notifications."]
    return "\n".join(lines)


def _people_waited_on(store: Store) -> set[int]:
    return {
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT recipient FROM route_log WHERE event = 'sent' AND recipient "
            "IS NOT NULL UNION SELECT to_person FROM proposal WHERE state = 'open' "
            "AND to_person IS NOT NULL"
        )
    }


def send(store: Store, channels: dict, default: str, dry_run: bool = False) -> dict:
    """Send each person what is due them, through their channel: each
    message at once, or a digest if theirs is due."""
    gather(store)  # inside Nomos: a dry run gathers too, and sends nothing
    now = store.clock()
    counts = {"messages": 0, "digests": 0, "failed": 0, "not_due": 0}
    plan = []
    unsent = _unsent(store)
    for person in sorted(set(unsent) | _people_waited_on(store)):
        pref = preference(store, person)
        mine = unsent.get(person, [])
        if pref["cadence"] == "now":
            plan += [("message", person, m) for m in mine]
            continue
        (last,) = store.conn.execute(
            "SELECT max(at) FROM digest WHERE person = %s", (person,)
        ).fetchone()
        if last is not None and now - last < PERIOD[pref["cadence"]]:
            counts["not_due"] += 1 if mine else 0
            continue
        wait = waiting(store, person)
        if mine or any(wait.values()):
            plan.append(("digest", person, (mine, wait)))
    if dry_run:
        for kind, *_ in plan:
            counts["messages" if kind == "message" else "digests"] += 1
        return counts | {"plan": plan}
    for kind, person, what in plan:
        channel = channel_for(store, person, channels, default)
        to = route._who(store, person, "owner")
        try:
            if kind == "message":
                ref = channel.deliver(to, what[3], what[4])
                store.conn.execute(
                    "UPDATE message SET sent_at = %s, channel = %s, ref = %s, failed = NULL "
                    "WHERE id = %s",
                    (now, channel.name, ref, what[0]),
                )
                counts["messages"] += 1
            else:
                mine, wait = what
                ref = channel.deliver(to, f"Nomos digest, {now:%Y-%m-%d}",
                                      _digest_body(mine, wait))  # fmt: skip
                (did,) = store.conn.execute(
                    "INSERT INTO digest (person, at, channel, ref, messages, waiting) "
                    "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                    (person, now, channel.name, ref, [m[0] for m in mine], Jsonb(wait)),
                ).fetchone()
                store.conn.execute(
                    "UPDATE message SET sent_at = %s, channel = %s, ref = %s, digest = %s, "
                    "failed = NULL WHERE id = ANY(%s)",
                    (now, channel.name, ref, did, [m[0] for m in mine]),
                )
                counts["digests"] += 1
        except Exception as e:  # noqa: BLE001 - a channel's failure is kept and tried again
            ids = [what[0]] if kind == "message" else [m[0] for m in what[0]]
            store.conn.execute(
                "UPDATE message SET failed = %s WHERE id = ANY(%s)", (str(e)[:500], ids)
            )
            counts["failed"] += 1
    return counts


def sent_to(store: Store, person: int, limit: int = 50) -> list[dict]:
    """The person's messages, newest first, sent or not."""
    rows = store.conn.execute(
        "SELECT id, kind, subject, body, at, sent_at, channel, digest, failed FROM message "
        "WHERE person = %s ORDER BY at DESC, id DESC LIMIT %s",
        (person, limit),
    ).fetchall()
    cols = "id kind subject body at sent_at channel digest failed".split()
    return [dict(zip(cols, r, strict=True)) for r in rows]
