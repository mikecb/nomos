"""Sending each finding to whoever can act on it (DESIGN 6.6).

A finding goes to the owner of its item: the item's own owner, or the owner
of what it is part of, which for a placed item is its system's owner. An
owner that is not a person (an account, a team) is followed to the person
who owns it, where that is known. With no owner, a finding goes to a named
default, or is held until one is found.

What happened is written to `route_log`, which is append-only. A finding is
sent once to each recipient: again only if its recipient changes. When it
resolves, the channel is told, so an issue opened for it is closed.
Nothing is sent by evaluation; routing is its own step, because it reaches
outside Nomos.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Protocol, TextIO

from psycopg.types.json import Jsonb

from nomos import graph
from nomos.feeds import b32
from nomos.store import Store

_CLIMB = 3  # how far to follow owners from a non-person to a person


@dataclass
class Recipient:
    item: int
    key: str
    label: str
    class_: str
    basis: str  # 'owner' or 'default'
    via: list[str] = field(default_factory=list)  # labels walked to reach them
    login: str | None = None
    email: str | None = None
    name: str | None = None


@dataclass
class Notice:
    finding: int
    key: str
    norm: str
    title: str
    severity: str
    item: str
    deviations: list[dict]
    opened_at: object
    why_opened: str
    again: bool  # a finding like it, on the same item, was resolved before
    to: Recipient | None = None
    resolved_at: object = None
    why_resolved: str | None = None


class Channel(Protocol):
    name: str

    def send(self, notice: Notice, previous: str | None) -> str | None: ...

    def close(self, ref: str | None, notice: Notice) -> None: ...


# -- who ---------------------------------------------------------------------------


def _value(facts: dict, pred: str):
    got = facts.get(pred)
    if not got:
        return None
    try:
        return json.loads(got[0][0])
    except (ValueError, TypeError):
        return got[0][0]


def recipients(store: Store, items, default: int | None = None) -> dict[int, Recipient | None]:
    """{view item: who its findings go to}, or None where nobody is known."""
    items = list(items)
    sight = graph.Sight(store, store.clock())
    found = graph.owners(store, sight, items)
    who = graph.describe(
        store, {n for o, path, _ in found.values() for n in [*path, o] if n is not None}
    )
    out: dict[int, Recipient | None] = {}
    for item in items:
        owner, path, _ = found[item]
        if owner is None:
            out[item] = None
            continue
        owner, passed = graph.person_behind(store, sight, owner, _CLIMB)
        who |= graph.describe(store, [owner, *passed])
        via = [who[p]["label"] for p in [*path, *passed]]
        out[item] = _recipient(store, owner, "owner", via, who[owner])
    if default is not None:
        d = graph.describe(store, [default])[default]
        for item, r in out.items():
            if r is None:
                out[item] = _recipient(store, default, "default", [], d)
    return out


def _recipient(store, item, basis, via, described) -> Recipient:
    facts = store.attributes([item], ["login", "verified_email", "name"]).get(item, {})
    return Recipient(
        item=item,
        key=described["key"],
        label=described["label"],
        class_=described["class"],
        basis=basis,
        via=via,
        login=_value(facts, "login"),
        email=_value(facts, "verified_email"),
        name=_value(facts, "name"),
    )


# -- what --------------------------------------------------------------------------


_SELECT = (
    "SELECT f.id, f.norm, n.title, f.severity, f.item, f.deviations, f.opened_at, f.why_opened, "
    "  f.state, f.resolved_at, f.why_resolved, "
    "  coalesce((SELECT r.key FROM view_anchor a JOIN item r ON r.id = a.anchor "
    "            WHERE a.view = f.item), i.key), "
    "  EXISTS (SELECT 1 FROM finding p WHERE p.norm = f.norm AND p.item = f.item "
    "          AND p.id < f.id), "
    "  l.event, l.recipient, l.ref, "
    "  (SELECT s.ref FROM route_log s WHERE s.finding = f.id AND s.event = 'sent' "
    "   ORDER BY s.seq DESC LIMIT 1), "
    "  (SELECT s.recipient FROM route_log s WHERE s.finding = f.id AND s.event = 'sent' "
    "   ORDER BY s.seq DESC LIMIT 1) "
    "FROM finding f JOIN item i ON i.id = f.item "
    "JOIN norm n ON n.name = f.norm AND n.version = f.norm_version "
    "LEFT JOIN LATERAL (SELECT event, recipient, ref FROM route_log r WHERE r.finding = f.id "
    "                   ORDER BY seq DESC LIMIT 1) l ON true "
)


def _pending(store: Store) -> list[tuple]:
    """Open findings, and resolved ones that were sent and not yet closed."""
    return store.conn.execute(
        _SELECT + "WHERE f.state = 'open' OR (l.event IS DISTINCT FROM 'closed' AND EXISTS "
        "(SELECT 1 FROM route_log s WHERE s.finding = f.id AND s.event = 'sent')) ORDER BY f.id"
    ).fetchall()


def _notice(row) -> Notice:
    (id_, norm, title, severity, _, deviations, opened_at, why_opened, _, resolved_at,
     why_resolved, label, again, *_) = row  # fmt: skip
    return Notice(
        finding=id_,
        key=f"fnd_{b32(id_)}",
        norm=norm,
        title=title,
        severity=severity,
        item=label,
        deviations=deviations,
        opened_at=opened_at,
        why_opened=why_opened,
        again=again,
        resolved_at=resolved_at,
        why_resolved=why_resolved,
    )


# -- doing it -----------------------------------------------------------------------


def route(
    store: Store, channel: Channel, default: int | None = None, dry_run: bool = False
) -> dict[str, int]:
    """Send what has not been sent, close what has resolved, and hold what
    has nobody to go to. With `dry_run`, decide and write nothing."""
    counts = {"sent": 0, "closed": 0, "held": 0, "failed": 0, "unchanged": 0}
    rows = _pending(store)
    who = recipients(store, {r[4] for r in rows if r[8] == "open"}, default)
    plan = []
    for row in rows:
        notice = _notice(row)
        state, item = row[8], row[4]
        last_event, sent_ref, sent_to = row[13], row[16], row[17]
        if state == "resolved":
            plan.append(("closed", notice, sent_to, None, sent_ref))
            continue
        to = who[item]
        notice.to = to
        if to is None:
            if last_event != "held":
                plan.append(("held", notice, None, None, None))
            else:
                counts["unchanged"] += 1
        elif sent_to == to.item and last_event != "failed":
            counts["unchanged"] += 1
        else:
            plan.append(("sent", notice, to.item, to.basis, sent_ref))
    if dry_run:
        for event, *_ in plan:
            counts[event] += 1
        return counts | {"plan": plan}
    for event, notice, recipient, basis, ref in plan:
        detail: dict = {}
        try:
            if event == "sent":
                if notice.again:
                    detail["again"] = True
                if notice.to.via:
                    detail["via"] = notice.to.via
                ref = channel.send(notice, ref)
            elif event == "closed":
                channel.close(ref, notice)
            elif event == "held":
                detail["why"] = "no owner is known, and no default is named"
        except Exception as e:  # noqa: BLE001 - any failure of a channel is logged and retried
            detail = {"tried": event, "error": str(e)[:500]}
            event = "failed"
        store.conn.execute(
            "INSERT INTO route_log (finding, at, event, recipient, basis, channel, ref, detail) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                notice.finding,
                store.clock(),
                event,
                recipient,
                basis,
                channel.name,
                ref,
                Jsonb(detail),
            ),
        )
        counts[event] += 1
    return counts


def routing(store: Store) -> list[dict]:
    """Every finding's routing as it stands: its latest line."""
    rows = store.conn.execute(
        "SELECT f.id, f.state, l.event, l.at, i.key, l.basis, l.channel, l.ref, l.detail "
        "FROM finding f JOIN LATERAL (SELECT * FROM route_log r WHERE r.finding = f.id "
        "  ORDER BY seq DESC LIMIT 1) l ON true LEFT JOIN item i ON i.id = l.recipient ORDER BY f.id"
    )
    cols = "finding state event at recipient basis channel ref detail".split()
    return [dict(zip(cols, r, strict=True)) for r in rows]


# -- channels ----------------------------------------------------------------------


def describe(notice: Notice) -> str:
    lines = [f"{notice.title}", "", f"On `{notice.item}`, severity {notice.severity}:", ""]
    lines += [f"- {d['reason']}" for d in notice.deviations]
    lines += [
        "",
        f"Opened {notice.opened_at:%Y-%m-%d %H:%M} UTC because {notice.why_opened}.",
    ]
    if notice.again:
        lines.append("This deviated before, was resolved, and has come back.")
    if notice.to:
        how = "the owner" if notice.to.basis == "owner" else "the default recipient"
        path = f", found through {' → '.join(notice.to.via)}" if len(notice.to.via) > 1 else ""
        lines.append(f"Sent to {how}{path}.")
    lines += ["", f"Finding `{notice.key}`, norm `{notice.norm}`."]
    return "\n".join(lines)


class Printed:
    """Writes each notice to a stream. For looking, and for trying routing out."""

    name = "print"

    def __init__(self, out: TextIO = sys.stdout):
        self.out = out

    def send(self, notice: Notice, previous: str | None) -> str | None:
        to = notice.to
        print(
            f"→ {to.label} ({to.basis}{', ' + to.email if to.email else ''}): "
            f"[{notice.severity}] {notice.title} on {notice.item}",
            file=self.out,
        )
        return None

    def close(self, ref: str | None, notice: Notice) -> None:
        print(f"✓ resolved ({notice.why_resolved}): {notice.title} on {notice.item}", file=self.out)


def gh_call(method: str, path: str, body: dict | None = None) -> dict:
    p = subprocess.run(
        ["gh", "api", "-X", method, path, "--input", "-"],
        input=json.dumps(body or {}),
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"gh api {method} {path}: {p.stderr.strip()[:300]}")
    return json.loads(p.stdout) if p.stdout.strip() else {}


class GitHubIssues:
    """An issue per finding in one repository, assigned to the recipient's
    GitHub login where they have one, and closed when the finding resolves.
    Labelled so a person can find them all."""

    name = "github-issues"
    LABEL = "nomos"

    def __init__(self, repository: str, call=gh_call):
        self.repository, self.call = repository, call

    def send(self, notice: Notice, previous: str | None) -> str:
        base = f"repos/{self.repository}/issues"
        if previous:
            number = previous.rsplit("#", 1)[1]
            self.call(
                "POST",
                f"{base}/{number}/comments",
                {"body": "Routed again.\n\n" + describe(notice)},
            )
        else:
            made = self.call(
                "POST",
                base,
                {
                    "title": f"[{notice.severity}] {notice.title}: {notice.item}",
                    "body": describe(notice),
                    "labels": [self.LABEL],
                },
            )
            number = made["number"]
        if notice.to and notice.to.login:
            # GitHub ignores an assignee who cannot be assigned, rather than failing.
            self.call("POST", f"{base}/{number}/assignees", {"assignees": [notice.to.login]})
        return f"{self.repository}#{number}"

    def close(self, ref: str | None, notice: Notice) -> None:
        if not ref:
            return
        number = ref.rsplit("#", 1)[1]
        base = f"repos/{self.repository}/issues/{number}"
        self.call("POST", f"{base}/comments", {"body": f"Resolved: {notice.why_resolved}."})
        self.call("PATCH", base, {"state": "closed", "state_reason": "completed"})
