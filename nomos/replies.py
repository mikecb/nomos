"""Answering a finding where it was sent (DESIGN 8.3; STACK 93).

A finding sent as a GitHub issue can be answered on the issue: a comment
whose first line is a command, by a person Nomos knows by that GitHub
login, is recorded as that person's answer, as if they had given it in
Nomos.

    /nomos acknowledge [a note]
    /nomos dispute <why the norm is wrong for this item>
    /nomos waive <YYYY-MM-DD> <why>
    instead: <what is done instead>

Only an owner's answers: acknowledging, disputing, asking for a waiver.
Deciding a waiver or a dispute needs the norm's owner signed in to Nomos
(DESIGN 8.3), so it is not taken from a comment. Who may answer is decided
as in Nomos: the comment's author is the person, and whether that person
may say it of this finding is Nomos's rule, not the issue's.

GitHub vouches for who wrote a comment. Nomos matches the login to a person
from what its sources say (a directory's GitHub attribute, GitHub's own
members), and refuses a login that is no one's or more than one person's.
Each command is answered on the issue, recorded or refused with the reason,
and kept (`channel_reply`) so it is read once.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from nomos import api, auth, reconcile
from nomos.store import Store

COMMAND = re.compile(r"^\s*/nomos\s+(\w+)\b(.*)$", re.IGNORECASE)
SAYS = api.OWNER_SAYS  # acknowledge, dispute, waive
PAGE = 100


class Unanswerable(ValueError):
    pass


def parse(body: str) -> tuple[str, dict] | None:
    """A comment's command and what goes with it, or None if it has none."""
    lines = (body or "").strip().splitlines()
    if not lines:
        return None
    m = COMMAND.match(lines[0])
    if not m:
        return None
    verb, rest = m.group(1).lower(), m.group(2).strip()
    more = [ln for ln in lines[1:]]
    instead = [ln.split(":", 1)[1].strip() for ln in more if ln.lower().startswith("instead:")]
    text = "\n".join([rest, *[ln for ln in more if not ln.lower().startswith("instead:")]])
    text = text.strip()
    if verb == "acknowledge":
        return verb, {"note": text or None}
    if verb == "dispute":
        if not text:
            raise Unanswerable("a dispute says why the norm is wrong for this item")
        return verb, {"why": text}
    if verb == "waive":
        first, _, why = text.partition(" ")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", first):
            raise Unanswerable("a waiver starts with the date it ends: /nomos waive YYYY-MM-DD why")
        if not why.strip() or not instead:
            raise Unanswerable("a waiver says why, and on a line `instead:` what is done instead")
        return verb, {"until": first, "why": why.strip(), "instead": " ".join(instead)}
    raise Unanswerable(f"/nomos {verb}: say acknowledge, dispute or waive")


def person_by_login(store: Store, login: str) -> int:
    """The one person whose GitHub login, as Nomos's sources state it, this is."""
    people = [i[0] for i in store.select_items(reconcile.VIEW, "Person")]
    facts = store.attributes(people, ["login"])
    found = []
    for person, f in facts.items():
        for value, *_ in f.get("login", []):
            try:
                value = json.loads(value)
            except (TypeError, ValueError):
                pass
            if isinstance(value, str) and value.lower() == login.lower():
                found.append(person)
    if len(set(found)) != 1:
        raise Unanswerable(
            f"@{login} is not a person Nomos knows by that login"
            if not found
            else f"@{login} is the login of more than one person in Nomos"
        )
    return found[0]


def _issues(store: Store) -> list[tuple[int, str]]:
    """Open findings whose latest sending was an issue: (finding, ref)."""
    return store.conn.execute(
        "SELECT f.id, l.ref FROM finding f JOIN LATERAL (SELECT channel, ref FROM route_log r "
        "  WHERE r.finding = f.id AND r.event = 'sent' ORDER BY seq DESC LIMIT 1) l ON true "
        "WHERE f.state = 'open' AND l.channel = 'github-issues' AND l.ref IS NOT NULL "
        "ORDER BY f.id"
    ).fetchall()


def _comments(call, repository: str, number: str) -> list[dict]:
    out, page = [], 1
    while True:
        got = call("GET", f"repos/{repository}/issues/{number}/comments"
                          f"?per_page={PAGE}&page={page}")  # fmt: skip
        out += got
        if len(got) < PAGE:
            return out
        page += 1


def read(store: Store, call, dry_run: bool = False) -> dict:
    """Read the commands on the issues Nomos sent findings as, record each
    as an answer, and say on the issue what came of it."""
    counts = {"recorded": 0, "refused": 0, "seen": 0}
    plan = []
    seen = {r[0] for r in store.conn.execute("SELECT comment FROM channel_reply")}
    for finding, ref in _issues(store):
        repository, _, number = ref.rpartition("#")
        for c in _comments(call, repository, number):
            cid = str(c["id"])
            if cid in seen:
                continue
            try:
                got = parse(c.get("body") or "")
            except Unanswerable as e:
                got = ("refused", str(e))
            if got is None:
                continue
            plan.append((finding, ref, c, got))
    if dry_run:
        return counts | {"plan": plan}
    for finding, ref, c, got in plan:
        repository, _, number = ref.rpartition("#")
        login = (c.get("user") or {}).get("login") or ""
        where = {"kind": "github-comment", "url": c.get("html_url"), "issue": ref}
        person = None
        try:
            if got[0] == "refused":
                raise Unanswerable(got[1])
            verb, body = got
            person = person_by_login(store, login)
            p = auth.Principal(issuer="github", subject=f"login:{login}", kind="person",
                               person=person, channel=where)  # fmt: skip
            state = api.answer(store, p, finding, verb, body)["state"]
            outcome, said = "recorded", f"Recorded for @{login}: {verb}. The finding is {state}."
        except (Unanswerable, auth.Forbidden, ValueError, KeyError) as e:
            outcome, said = "refused", f"Not recorded for @{login}: {e}"
        store.conn.execute(
            "INSERT INTO channel_reply (channel, comment, ref, finding, login, person, outcome, "
            "said, at, written_at) VALUES ('github-issues', %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (channel, comment) DO NOTHING",
            (str(c["id"]), ref, finding, login, person, outcome, said, store.clock(),
             _when(c.get("created_at"))),
        )  # fmt: skip
        counts[outcome] += 1
        try:
            call("POST", f"repos/{repository}/issues/{number}/comments", {"body": said})
        except Exception:  # noqa: BLE001 - the answer stands; saying so is best effort
            pass
    counts["seen"] = len(plan)
    return counts


def _when(text: str | None):
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)
