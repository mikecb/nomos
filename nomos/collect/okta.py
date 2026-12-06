"""The Okta collector: an Okta org's people, groups, and which applications
each is assigned, read through Okta's management API.

A directory, as the SCIM, Workspace and Entra readers are, and also a
record of access: an application assigned in Okta is one a person can sign
in to through it. Each org is its own source, asserting into
`observed/okta/<name>`.

What a person is read as:

- `verified_email`: their profile's `email`, which the org issues and
  which links them across sources.
- `user_name` (their login), `name`, `title`, `department`.
- `active`: false if Okta has suspended or deactivated (deprovisioned)
  them. Okta's user list leaves deactivated people out unless asked, so
  they are asked for separately: someone who has left is the person the
  leaver norm is about.
- `member_of`: each group they are in. Okta groups do not nest.

A group is a Team with its `name` and Okta's `group_type` (OKTA_GROUP,
APP_GROUP for one imported from another directory, BUILT_IN for Everyone).

An application is an Application with its `name` (its label), `app_name`
(Okta's name for the integration), `sign_on_mode` and `app_status`. Each
assignment of it is a grant (an Entitlement, `okta_app_assignment`) `on`
the application, `grants_to` the user or group. A user assigned through a
group is not read as an assignment of their own: the path through the
group finds them.

Scopes: the org's people and groups are `okta:<name>`; each application
and its assignments are `okta:<name>/app:<id>`, so that a refused list of
one application's assignments leaves that application's answers unknown
and no other's (`^on`, STACK 38). An application no longer listed has its
scope read as empty, so what was said of it closes (STACK 41).

The collector is given a `fetch`, not a token. `okta_fetch` reads with an
API token (`SSWS`) or an OAuth access token; `file_fetch` reads a
recording.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote

from nomos.collect import NotSignedIn, close_gone, lit
from nomos.store import Assertion, RunStats, Store

__all__ = ["collect", "dict_fetch", "file_fetch", "okta_fetch", "read"]

USERS = "api/v1/users?limit=200"
LEFT = "api/v1/users?limit=200&filter=" + quote('status eq "DEPROVISIONED"')
GROUPS = "api/v1/groups?limit=200"
APPS = "api/v1/apps?limit=200"
PERSON = ["user_name", "name", "verified_email", "active", "title", "department"]
APP = ["name", "app_name", "sign_on_mode", "app_status"]
GRANT = ["member_type", "grants_to", "on"]
# Refused: what is assigned on the application is unknown, and nothing else.
REFUSED_GRANTS = ["member_type", "grants_to", "^on"]
GONE = {"SUSPENDED", "DEPROVISIONED"}


class Refused(Exception):
    """Okta refused the call to this token."""


class Missing(Exception):
    """Okta answered that the thing asked for does not exist."""


# fetch(path) -> the whole response: every page of a list joined.
Fetch = Callable[[str], object]

# opener(url, headers) -> (status, response headers, body)
Opener = Callable[[str, dict], tuple[int, dict, bytes]]


def _urlopen(url: str, headers: dict) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - the org's own host
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), b""


def _next(headers: dict) -> str | None:
    """The `rel="next"` URL of a Link header, which Okta pages by."""
    link = next((v for k, v in headers.items() if k.lower() == "link"), "")
    for part in link.split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def okta_fetch(domain: str, token: str, oauth: bool = False, opener: Opener | None = None) -> Fetch:
    """Read every page from `https://<domain>/`. `opener` stands in for
    the network in the tests. Not run against Okta itself from here."""
    opener = opener or _urlopen
    auth = f"Bearer {token}" if oauth else f"SSWS {token}"
    headers = {"Authorization": auth, "Accept": "application/json"}

    def one(url, path):
        status, got, body = opener(url, headers)
        if status == 401:
            raise NotSignedIn("Okta", path)
        if status == 403:
            raise Refused(path)
        if status == 404:
            raise Missing(path)
        if status != 200:
            raise RuntimeError(f"{path}: HTTP {status}")
        return (json.loads(body) if body else None), _next(got)

    def fetch(path: str):
        out, nxt = one(f"https://{domain}/{path}", path)
        while nxt and isinstance(out, list):
            page, nxt = one(nxt, path)
            out.extend(page or [])
        return out

    return fetch


def dict_fetch(recorded: dict) -> Fetch:
    """Responses keyed by path. A recorded {"errorCode": ..., "status": 404}
    is Missing, any other error refused; a call not recorded is refused."""

    def fetch(path: str):
        if path not in recorded:
            raise Refused(path)
        got = recorded[path]
        if isinstance(got, dict) and "errorCode" in got:
            raise Missing(path) if got.get("status") == 404 else Refused(path)
        return got

    return fetch


def file_fetch(path: str) -> Fetch:
    with open(path) as f:
        return dict_fetch(json.load(f))


def graph_of(name: str) -> str:
    return f"observed/okta/{name}"


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    people: int = 0
    groups: int = 0
    apps: int = 0
    grants: int = 0


def read(fetch: Fetch, name: str) -> list[Reading]:
    """The org's people and groups, then one reading per application. An
    empty list of applications after the first reading means the list was
    refused, and nothing is said of any application."""
    org = Reading(f"okta:{name}")

    def say(out, subject, cls, typ, pred, value, is_item=False):
        if value is None or value == "":
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, out.scope, pred, is_item, o))

    def get(out, path, preds):
        try:
            return fetch(path)
        except (Refused, Missing):
            out.uncovered.update(preds)
            out.refused.append(path)
            return None

    def user_key(uid):
        return f"okta:{name}:user:{uid}"

    def group_key(gid):
        return f"okta:{name}:group:{gid}"

    current = get(org, USERS, PERSON + ["member_of"])
    if current is None:
        return [org]  # nothing is known of anyone; the run closes nothing
    left = get(org, LEFT, PERSON)
    users = {u["id"]: u for u in [*current, *(left or [])] if u.get("id")}
    for uid, u in users.items():
        key = user_key(uid)
        p = u.get("profile") or {}
        org.people += 1

        def person(pred, value, key=key):
            say(org, key, "Person", "okta_user", pred, value)

        whole = " ".join(x for x in (p.get("firstName"), p.get("lastName")) if x)
        person("user_name", (p.get("login") or "").lower() or None)
        person("verified_email", (p.get("email") or "").strip().lower() or None)
        person("name", p.get("displayName") or whole or None)
        person("active", u.get("status") not in GONE)
        person("title", p.get("title"))
        person("department", p.get("department"))

    groups = get(org, GROUPS, ["member_of", "name"])
    for g in groups or []:
        gkey = group_key(g["id"])
        org.groups += 1
        say(org, gkey, "Team", "okta_group", "name", (g.get("profile") or {}).get("name"))
        say(org, gkey, "Team", "okta_group", "group_type", g.get("type"))
        members = get(org, f"api/v1/groups/{g['id']}/users?limit=200", ["member_of"])
        for m in members or []:
            if m.get("id"):
                say(org, user_key(m["id"]), "Person", "okta_user", "member_of", gkey, True)

    out = [org]
    apps = get(org, APPS, [])
    if apps is None:
        # Which applications there are is unknown, so none is said to have
        # gone; each keeps what was last read of it until it goes stale.
        return out
    for a in apps:
        r = Reading(f"okta:{name}/app:{a['id']}")
        akey = f"okta:{name}:app:{a['id']}"
        out.append(r)
        org.apps += 1
        for pred, value in (
            ("name", a.get("label")),
            ("app_name", a.get("name")),
            ("sign_on_mode", a.get("signOnMode")),
            ("app_status", a.get("status")),
        ):
            say(r, akey, "Application", "okta_app", pred, value)

        def grant(kind, pid, target, r=r, akey=akey, app=a["id"]):
            gkey = f"okta:{name}:assign:{app}:{kind.lower()}:{pid}"
            r.grants += 1
            say(r, gkey, "Entitlement", "okta_app_assignment", "member_type", kind)
            say(r, gkey, "Entitlement", "okta_app_assignment", "on", akey, True)
            say(r, gkey, "Entitlement", "okta_app_assignment", "grants_to", target, True)

        assigned = get(r, f"api/v1/apps/{a['id']}/users?limit=200", REFUSED_GRANTS)
        for u in assigned or []:
            # Assigned through a group: the group's own assignment says so.
            # Someone not in the lists of people read is still named: a path
            # through them ends at a lead, and is unknown.
            if u.get("scope", "USER") == "USER" and u.get("id"):
                grant("USER", u["id"], user_key(u["id"]))
        by_group = get(r, f"api/v1/apps/{a['id']}/groups?limit=200", REFUSED_GRANTS)
        for g in by_group or []:
            if g.get("id"):
                grant("GROUP", g["id"], group_key(g["id"]))
    return out


def collect(
    store: Store, fetch: Fetch, name: str
) -> tuple[list[tuple[RunStats, Reading]], list[str]]:
    """Each reading, and the scopes of applications no longer listed, read
    as empty."""
    out = []
    readings = read(fetch, name)
    for reading in readings:
        stats = store.collect(
            graph_of(name), [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
        out.append((stats, reading))
    gone = []
    if USERS not in readings[0].refused and APPS not in readings[0].refused:
        gone = close_gone(store, graph_of(name), f"okta:{name}/app:", [r.scope for r in readings])
    return out, gone
