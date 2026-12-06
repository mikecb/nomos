"""The directory collector: the company's people and groups, read through
SCIM 2.0 (RFC 7643, 7644), or from a file in the same shape.

SCIM is what most directories and identity providers speak or export to,
so one reader serves many. Each directory is its own source: it asserts
into `observed/directory/<name>`, in one scope, and every run is full, so a
person who has left the directory has their facts closed.

What a person is read as:

- `verified_email`: the directory's primary email. The directory is where a
  work address is issued, so its word on it is taken as verification. This
  is the key that links a person across sources, and that sign-in finds
  them by.
- `user_name`, `name`, `active`, `title`, `department`, `employee_number`.
- `reports_to`: their manager, from the enterprise extension.
- `github_login`: where the directory records one (name the attribute with
  `github_attribute`). It is what links a directory person to the GitHub
  user that GitHub's collector reads, by the identity rule of that name.
- `member_of`: each group they are in. A group is a Team, and a group
  within a group is `member_of` it (and `part_of` it) too.

Nothing about a person beyond this is read. In particular nothing that
FEEDS 2.5 keeps out of feeds is asked for.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import NotSignedIn, lit
from nomos.store import Assertion, RunStats, Store

ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
PAGE = 100

# (status, body) for a path relative to the SCIM base, as in the GitHub collector.
Fetch = Callable[[str], tuple[int, object]]


def graph_of(name: str) -> str:
    return f"observed/directory/{name}"


def scim_fetch(base: str, token: str | None = None) -> Fetch:
    """Read a SCIM service over HTTPS with a bearer token
    (NOMOS_SCIM_TOKEN if none is given)."""
    token = token or os.environ.get("NOMOS_SCIM_TOKEN")

    def fetch(path: str) -> tuple[int, object]:
        req = urllib.request.Request(
            base.rstrip("/") + "/" + path,
            headers={"Accept": "application/scim+json", "Authorization": f"Bearer {token}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 - a configured URL
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise NotSignedIn("The SCIM service", path) from e
            return e.code, None

    return fetch


def file_fetch(path: str) -> Fetch:
    """A SCIM export on disk: {"Users": [...], "Groups": [...]}, each a list
    of SCIM resources. Served as one page of each."""
    with open(path) as f:
        data = json.load(f)

    def fetch(p: str) -> tuple[int, object]:
        kind = p.split("?", 1)[0]
        if kind not in ("Users", "Groups"):
            return 404, None
        start = int(urllib.parse.parse_qs(p.partition("?")[2]).get("startIndex", ["1"])[0])
        items = data.get(kind, [])
        return 200, {
            "totalResults": len(items),
            "startIndex": start,
            "Resources": items[start - 1 : start - 1 + PAGE],
        }

    return fetch


def _pages(fetch: Fetch, kind: str) -> tuple[list[dict] | None, int]:
    """Every resource of a kind, or None if the service refused."""
    out: list[dict] = []
    start = 1
    while True:
        status, body = fetch(f"{kind}?startIndex={start}&count={PAGE}")
        if status != 200:
            return None, status
        got = body.get("Resources") or []
        out.extend(got)
        start += len(got)
        if not got or start > int(body.get("totalResults", 0)):
            return out, 200


def _find(resource: dict, attribute: str):
    """An attribute at the top of a resource or in any of its extensions."""
    if attribute in resource:
        return resource[attribute]
    for k, v in resource.items():
        if k.startswith("urn:") and isinstance(v, dict) and attribute in v:
            return v[attribute]
    return None


def _primary(emails: list[dict] | None) -> str | None:
    emails = [e for e in emails or [] if e.get("value")]
    chosen = next((e for e in emails if e.get("primary")), None)
    chosen = chosen or next((e for e in emails if e.get("type") == "work"), None)
    return chosen["value"].strip().lower() if chosen else None


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    people: int = 0
    groups: int = 0


def read(fetch: Fetch, name: str, github_attribute: str | None = None) -> Reading:
    scope = f"directory:{name}"
    out = Reading(scope=scope)

    def user_key(id_):
        return f"directory:{name}:user:{id_}"

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    users, status = _pages(fetch, "Users")
    if users is None:
        # Nothing is known of anyone; the run closes nothing.
        out.refused.append(f"Users ({status})")
        out.uncovered |= {
            "user_name", "name", "verified_email", "active", "title", "department",
            "employee_number", "reports_to", "github_login", "member_of",
        }  # fmt: skip
        return out
    known = {u["id"] for u in users if u.get("id")}
    for u in users:
        if not u.get("id"):
            continue
        key = user_key(u["id"])
        out.people += 1

        def person(pred, value, is_item=False, key=key):
            if value is not None and value != "":
                say(key, "Person", "directory_user", pred, value, is_item)

        person("user_name", u.get("userName"))
        n = u.get("name") or {}
        full = u.get("displayName") or n.get("formatted")
        full = full or " ".join(x for x in (n.get("givenName"), n.get("familyName")) if x)
        person("name", full or None)
        person("verified_email", _primary(u.get("emails")))
        person("active", bool(u.get("active", True)))
        person("title", u.get("title"))
        ext = u.get(ENTERPRISE) or {}
        person("department", ext.get("department"))
        person("employee_number", ext.get("employeeNumber"))
        manager = (ext.get("manager") or {}).get("value")
        if manager and manager in known and manager != u["id"]:
            person("reports_to", user_key(manager), is_item=True)
        if github_attribute:
            login = _find(u, github_attribute)
            person("github_login", login.strip().lower() if isinstance(login, str) else None)

    groups, status = _pages(fetch, "Groups")
    if groups is None:
        out.refused.append(f"Groups ({status})")
        out.uncovered.add("member_of")
        return out
    for g in groups:
        if not g.get("id"):
            continue
        out.groups += 1
        gkey = f"directory:{name}:group:{g['id']}"
        say(gkey, "Team", "directory_group", "name", g.get("displayName") or g["id"])
        for m in g.get("members") or []:
            if m.get("value") in known and m.get("type", "User") == "User":
                say(user_key(m["value"]), "Person", "directory_user", "member_of", gkey, True)
            elif m.get("type") == "Group":
                # A group within a group is part of it, and its members are
                # members of the outer group too, which `member_of` says.
                inner = f"directory:{name}:group:{m['value']}"
                say(inner, "Team", "directory_group", "part_of", gkey, True)
                say(inner, "Team", "directory_group", "member_of", gkey, True)
    return out


def collect(
    store: Store, fetch: Fetch, name: str, github_attribute: str | None = None
) -> tuple[RunStats, Reading]:
    reading = read(fetch, name, github_attribute)
    stats = store.collect(
        graph_of(name), [reading.scope], reading.assertions, uncovered=reading.uncovered
    )
    return stats, reading
