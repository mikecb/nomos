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
from datetime import timedelta
from typing import Protocol, TextIO

from psycopg.types.json import Jsonb

from nomos import graph, severity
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
    # Why this notice: opened, escalated, waiver_requested, disputed,
    # waiver_approved, waiver_refused, dispute_upheld, dispute_accepted, waiver_lapsed.
    reason: str = "opened"
    answer: dict = field(default_factory=dict)


class Channel(Protocol):
    name: str

    def send(self, notice: Notice, previous: str | None) -> str | None: ...

    def close(self, ref: str | None, notice: Notice) -> None: ...

    def deliver(self, to: Recipient, subject: str, body: str) -> str | None:
        """Anything else a person is told (notify.py): a message or a digest."""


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
        owner, left = graph.stand_in(store, owner)
        passed += left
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

# How long a finding may go unanswered before it is reported one step further
# up the ownership path (DESIGN 8.3). Each further step waits as long again.
ESCALATE_AFTER = {
    "critical": timedelta(days=1),
    "high": timedelta(days=7),
    "medium": timedelta(days=30),
    "low": timedelta(days=90),
}
# Answers that go to the norm's owner, and decisions that go back to the asker.
_TO_NORM_OWNER = ("waiver_requested", "disputed")
_TO_ASKER = ("waiver_approved", "waiver_refused", "dispute_upheld", "dispute_accepted")


def _who(store: Store, item: int, basis: str) -> Recipient:
    return _recipient(store, item, basis, [], graph.describe(store, [item])[item])


def _personal(row) -> bool:
    return any(d.get("personal") for d in row[5] or [])


def _what_grants_are_on(store: Store, grants) -> dict[int, int]:
    """{grant: what it is on}, for grants that are on one thing."""
    out = {}
    for g, targets in graph.edges(store, list(grants), ["on"], "out").items():
        if len(set(targets)) == 1:
            out[g] = targets[0]
    return out


def _due(store: Store, rows, default):
    """Everything that ought to have been said about each open finding:
    (notice, recipient or None, occasion). An occasion is said once to each
    recipient; the route log is checked for it before anything is sent."""
    from nomos import answers

    now = store.clock()
    open_rows = [r for r in rows if r[8] == "open"]
    # Notices carry, and deadlines follow, the effective severity (DESIGN 7.2).
    rated = severity.of_findings(store, [r[0] for r in open_rows])
    open_rows = [(*r[:3], rated[r[0]]["effective"], *r[4:]) for r in open_rows]
    who = recipients(store, {r[4] for r in open_rows}, default)
    standing = answers.standing(store, [r[0] for r in open_rows])
    sight = graph.Sight(store, now)
    first_sent = dict(
        store.conn.execute(
            "SELECT finding, min(at) FROM route_log WHERE event = 'sent' "
            "AND coalesce(detail->>'occasion', 'open') = 'open' AND finding = ANY(%s) "
            "GROUP BY finding",
            ([r[0] for r in open_rows],),
        ).fetchall()
    )
    out = []
    on = _what_grants_are_on(store, [r[4] for r in open_rows if _personal(r)])
    theirs = recipients(store, set(on.values()))
    for row in open_rows:
        fid, item = row[0], row[4]
        to = who[item]
        notice = _notice(row)
        if _personal(row):
            # A person's use is read by the owner of what the grant is on
            # (DESIGN 6.8): it goes to them alone, once. Not to a default,
            # a norm's owner, or up a chain of owners; answers to it are
            # not sent on.
            owner = theirs.get(on.get(item))
            notice.to = owner
            out.append((notice, owner, "open"))
            continue
        notice.to = to
        out.append((notice, to, "open"))
        said = answers.history(store, fid)
        for a in said:
            n = _notice(row)
            n.reason, n.answer = a["kind"], a["detail"] | {"at": a["at"]}
            if a["kind"] in _TO_NORM_OWNER:
                owner = answers.norm_owner(store, row[1])
                if owner is not None:
                    n.to = _who(store, owner, "norm owner")
                elif default is not None:
                    n.to = _who(store, default, "default")
            elif a["kind"] in _TO_ASKER:
                asked = a["detail"].get("request", a["detail"].get("dispute"))
                n.to = _who(store, next(x["by"] for x in said if x["seq"] == asked), "asker")
            elif a["kind"] == "waiver_lapsed":
                n.to = to
            else:
                continue  # an acknowledgement tells nobody anything
            out.append((n, n.to, f"{a['kind']}:{a['seq']}"))
        # Unanswered for too long: one step further up for each deadline passed.
        s = standing[fid]
        since = first_sent.get(fid)
        if to is None or since is None or s["state"] != "open" or s["request"] or s["dispute"]:
            continue
        since = max(since, s["since"])  # a lapsed waiver starts the clock again
        steps = int((now - since) / ESCALATE_AFTER[row[3]])
        chain = graph.owner_chain(store, sight, item)
        above = chain[chain.index(to.item) + 1 :] if to.item in chain else chain
        for k, up in enumerate(above[:steps], start=1):
            n = _notice(row)
            n.reason, n.answer = "escalated", {"step": k, "owner": to.label}
            n.to = _who(store, up, "escalation")
            out.append((n, n.to, f"escalated:{k}"))
    return out


def route(
    store: Store,
    channel: Channel,
    default: int | None = None,
    dry_run: bool = False,
    channels: dict[str, Channel] | None = None,
) -> dict[str, int]:
    """Send what has not been sent, close what has resolved, and hold what
    has nobody to go to. With `dry_run`, decide and write nothing. With
    `channels`, each recipient is sent through the channel they chose
    (notify.py) where the run has it, and a finding is closed through the
    channel it was sent through."""
    from nomos import notify

    channels = {channel.name: channel} | (channels or {})
    counts = {"sent": 0, "closed": 0, "held": 0, "failed": 0, "unchanged": 0}
    rows = _pending(store)
    log = store.conn.execute(
        "SELECT finding, event, recipient, coalesce(detail->>'occasion', 'open') "
        "FROM route_log WHERE event IN ('sent', 'held') AND finding = ANY(%s)",
        ([r[0] for r in rows],),
    ).fetchall()
    sent = {(f, r, o) for f, e, r, o in log if e == "sent"}
    held = {(f, o) for f, e, _, o in log if e == "held"}
    plan = []
    for row in rows:
        if row[8] == "resolved":
            n = _notice(row)
            # Who it was sent to, for a channel that closes by telling them.
            n.to = _who(store, row[17], "owner") if row[17] is not None else None
            plan.append(("closed", n, row[17], None, row[16], "open"))
    refs = {r[0]: r[16] for r in rows}
    for notice, to, occasion in _due(store, rows, default):
        if to is None:
            if (notice.finding, occasion) in held:
                counts["unchanged"] += 1
            else:
                plan.append(("held", notice, None, None, None, occasion))
        elif (notice.finding, to.item, occasion) in sent:
            counts["unchanged"] += 1
        else:
            plan.append(("sent", notice, to.item, to.basis, refs[notice.finding], occasion))
    if dry_run:
        for event, *_ in plan:
            counts[event] += 1
        return counts | {"plan": plan}
    through = dict(
        store.conn.execute(
            "SELECT DISTINCT ON (finding) finding, channel FROM route_log WHERE event = 'sent' "
            "AND finding = ANY(%s) ORDER BY finding, seq DESC",
            ([p[1].finding for p in plan],),
        ).fetchall()
    )
    latest: dict[int, str | None] = {}  # what a send in this run made, e.g. a new issue
    for event, notice, recipient, basis, ref, occasion in plan:
        ref = latest.get(notice.finding, ref)
        detail: dict = {"occasion": occasion}
        used = channels.get(through.get(notice.finding), channel)
        try:
            if event == "sent":
                used = notify.channel_for(store, recipient, channels, channel.name)
                if through.get(notice.finding) != used.name:
                    ref = None  # what another channel called it means nothing here
                if notice.again:
                    detail["again"] = True
                if notice.to.via:
                    detail["via"] = notice.to.via
                ref = used.send(notice, ref) or ref
                latest[notice.finding] = ref
                through[notice.finding] = used.name
            elif event == "closed":
                used.close(ref, notice)
            elif event == "held":
                detail["why"] = (
                    "no owner of the norm is named"
                    if notice.reason in _TO_NORM_OWNER
                    else "no owner is known, and no default is named"
                )
        except Exception as e:  # noqa: BLE001 - any failure of a channel is logged and retried
            detail |= {"tried": event, "error": str(e)[:500]}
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
                used.name,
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


_LEAD = {
    "escalated": "Nobody has answered this finding, which {owner} owns. It is step {step} up.",
    "waiver_requested": "A waiver is asked for, until {until}. Why: {why}. Instead: {instead}.",
    "disputed": "The owner disputes the norm for this item: {why}.",
    "waiver_approved": "The waiver asked for is approved.",
    "waiver_refused": "The waiver asked for is refused.",
    "dispute_upheld": "The dispute is answered: the norm stands. {note}",
    "dispute_accepted": "The dispute is accepted: the norm will change. {note}",
    "waiver_lapsed": "The waiver ended on {until}, and the finding is open again.",
}


def lead(notice: Notice) -> str | None:
    text = _LEAD.get(notice.reason)
    if text is None:
        return None
    return text.format_map({"note": "", "until": "", "why": "", "instead": ""} | notice.answer)


def describe(notice: Notice) -> str:
    lines = [lead(notice), ""] if lead(notice) else []
    lines += [f"{notice.title}", "", f"On `{notice.item}`, severity {notice.severity}:", ""]
    lines += [f"- {d['reason']}" for d in notice.deviations]
    lines += [
        "",
        f"Opened {notice.opened_at:%Y-%m-%d %H:%M} UTC because {notice.why_opened}.",
    ]
    if notice.again:
        lines.append("This deviated before, was resolved, and has come back.")
    if notice.to:
        how = {
            "owner": "the owner",
            "default": "the default recipient",
            "norm owner": "the owner of the norm",
            "asker": "whoever asked",
            "escalation": "the next owner up",
        }[notice.to.basis]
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
        why = "" if notice.reason == "opened" else f" {notice.reason}:"
        print(
            f"→ {to.label} ({to.basis}{', ' + to.email if to.email else ''}):{why} "
            f"[{notice.severity}] {notice.title} on {notice.item}",
            file=self.out,
        )
        return None

    def close(self, ref: str | None, notice: Notice) -> None:
        print(f"✓ resolved ({notice.why_resolved}): {notice.title} on {notice.item}", file=self.out)

    def deliver(self, to: Recipient, subject: str, body: str) -> str | None:
        print(f"✉ {to.label}{' (' + to.email + ')' if to.email else ''}: {subject}", file=self.out)
        print("  " + body.replace("\n", "\n  "), file=self.out)
        return None


def gh_call(method: str, path: str, body: dict | None = None) -> dict:
    args = ["gh", "api", "-X", method, path]
    if body is not None:
        args += ["--input", "-"]
    p = subprocess.run(
        args, input=json.dumps(body) if body is not None else None, capture_output=True, text=True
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
                {"body": describe(notice)},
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

    def deliver(self, to: Recipient, subject: str, body: str) -> str:
        """An issue for the person, labelled apart from findings' issues."""
        base = f"repos/{self.repository}/issues"
        made = self.call("POST", base, {"title": subject, "body": body,
                                        "labels": [f"{self.LABEL}-message"]})  # fmt: skip
        if to.login:
            self.call("POST", f"{base}/{made['number']}/assignees", {"assignees": [to.login]})
        return f"{self.repository}#{made['number']}"


# -- email --------------------------------------------------------------------------


def answer_link(notice: Notice) -> str | None:
    """Where the finding is answered: its page in the web view."""
    import os

    base = os.environ.get("NOMOS_PUBLIC_URL", "").rstrip("/")
    return f"{base}/findings/{notice.key}" if base else None


class SMTP:
    """Sends a message by SMTP, from `NOMOS_SMTP_URL`: `smtps://HOST[:465]`,
    or `smtp://HOST[:587]`, which must offer STARTTLS. A user goes in the URL
    (`smtps://USER@HOST`) and the password in `NOMOS_SMTP_PASSWORD`. Without
    TLS (`smtp+insecure://`) only to this machine, for a development mailbox."""

    def __init__(self, url: str, password: str | None = None):
        from urllib.parse import unquote, urlsplit

        u = urlsplit(url)
        if u.scheme not in ("smtps", "smtp", "smtp+insecure"):
            raise ValueError("NOMOS_SMTP_URL is smtps://, smtp:// (with STARTTLS) or, to "
                             "this machine only, smtp+insecure://")  # fmt: skip
        if u.scheme == "smtp+insecure" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("smtp+insecure:// is for a mailbox on this machine only")
        self.scheme, self.host = u.scheme, u.hostname
        self.port = u.port or {"smtps": 465, "smtp": 587, "smtp+insecure": 25}[u.scheme]
        self.user, self.password = (unquote(u.username) if u.username else None), password

    def __call__(self, msg) -> None:
        import smtplib
        import ssl

        context = ssl.create_default_context()
        if self.scheme == "smtps":
            server = smtplib.SMTP_SSL(self.host, self.port, context=context, timeout=30)
        else:
            server = smtplib.SMTP(self.host, self.port, timeout=30)
        with server:
            if self.scheme == "smtp":
                server.ehlo()
                if not server.has_extn("starttls"):
                    raise RuntimeError(f"{self.host} offers no STARTTLS; not sending in the clear")
                server.starttls(context=context)
                server.ehlo()
            if self.user:
                server.login(self.user, self.password or "")
            server.send_message(msg)

    @classmethod
    def from_env(cls):
        import os

        url = os.environ.get("NOMOS_SMTP_URL")
        return cls(url, os.environ.get("NOMOS_SMTP_PASSWORD")) if url else None


class Email:
    """A mail per finding to the recipient's verified email, and what follows
    (escalation, answers, its resolution) as replies in the same thread.
    The mail says where to answer: the finding's page in the web view.
    Nomos does not read replies to its mail; an answer by mail is not one."""

    name = "email"

    def __init__(self, sender: str, send, domain: str = "nomos.invalid"):
        self.sender, self.send_mail, self.domain = sender, send, domain

    def _mail(self, to: str, subject: str, body: str, thread: str | None = None):
        from email.message import EmailMessage
        from email.utils import formatdate, make_msgid

        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, to, subject
        msg["Date"] = formatdate(usegmt=True)
        msg["Message-ID"] = make_msgid("nomos", self.domain)
        msg["Auto-Submitted"] = "auto-generated"
        if thread:
            msg["In-Reply-To"] = msg["References"] = thread
        msg.set_content(body)
        self.send_mail(msg)
        return msg["Message-ID"]

    @staticmethod
    def _address(to: Recipient) -> str:
        if not to.email:
            raise RuntimeError(f"{to.label} has no verified email to send to")
        return to.email

    def send(self, notice: Notice, previous: str | None) -> str:
        body = describe(notice)
        link = answer_link(notice)
        body += (f"\n\nAnswer it (acknowledge, ask for a waiver, or dispute the norm) at "
                 f"{link}" if link else "\n\nAnswer it in Nomos: `nomos answer "
                 f"{notice.key} acknowledge`, or the answer_finding tool.")  # fmt: skip
        body += "\nReplies to this mail are not read."
        subject = f"[{notice.severity}] {notice.title}: {notice.item}"
        sent = self._mail(self._address(notice.to), ("Re: " if previous else "") + subject, body,
                          previous)  # fmt: skip
        return previous or sent

    def close(self, ref: str | None, notice: Notice) -> None:
        if not ref or notice.to is None or not notice.to.email:
            return
        self._mail(notice.to.email, f"Re: [{notice.severity}] {notice.title}: {notice.item}",
                   f"Resolved: {notice.why_resolved}.", ref)  # fmt: skip

    def deliver(self, to: Recipient, subject: str, body: str) -> str:
        return self._mail(self._address(to), subject, body + "\n\nReplies to this mail are "
                          "not read.")  # fmt: skip

    @classmethod
    def from_env(cls):
        import os

        transport = SMTP.from_env()
        sender = os.environ.get("NOMOS_EMAIL_FROM")
        if transport is None or not sender:
            return None
        return cls(sender, transport, sender.rsplit("@", 1)[-1].strip("> "))
