"""The Google Workspace collector: the company's people and groups, read
through the Admin SDK Directory API.

A directory, as the SCIM reader is one, but Google Workspace does not speak
SCIM outward, and its groups carry the addresses that GCP's IAM policies
grant roles to. Each Workspace account is its own source: it asserts into
`observed/workspace/<name>`, in one scope, and every run is full, so a
person who has left the account has their facts closed.

What a person is read as:

- `verified_email`: their primary email, issued by Workspace. It is what
  links them across sources, as for the SCIM reader.
- `user_name`, `name`, `title`, `department`.
- `active`: false if Workspace has suspended or archived them.
- `reports_to`: their manager, from the `manager` relation, where that is
  someone in the account.
- `member_of`: each group they are in, directly. A group within a group is
  `member_of` it too, so that a path along `member_of` reaches everyone
  in a group however deep. A group that has the whole account as a member
  has every person as a member.

A group is a Team with its `email` and `name`; the identity rule on email
makes it the group a cloud grants roles to. Members outside the account are
counted on the group as `external_members` and are not read as people:
Workspace does not say whether someone elsewhere still works there. A
Google Cloud service account in a group is not a person, and is read as the
account it is (`service_account_email`), `member_of` the group.

Nothing else about a person is read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import quote

from nomos.collect import lit
from nomos.collect.gcp import Fetch, Missing, Refused, dict_fetch, file_fetch, google_fetch
from nomos.store import Assertion, RunStats, Store

__all__ = ["collect", "dict_fetch", "file_fetch", "read", "workspace_fetch"]

API = "admin/directory/v1"
PERSON = [
    "user_name", "name", "verified_email", "active", "title", "department", "reports_to",
]  # fmt: skip
SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.group.readonly",
]


def graph_of(name: str) -> str:
    return f"observed/workspace/{name}"


def workspace_fetch(session=None) -> Fetch:
    """Read with google-auth, as an administrator's credentials allow. Not
    run against Google itself from here."""
    return google_fetch(session, SCOPES)


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    people: int = 0
    groups: int = 0


def read(fetch: Fetch, name: str, customer: str = "my_customer") -> Reading:
    scope = f"workspace:{name}"
    out = Reading(scope=scope)

    def say(subject, cls, typ, pred, value, is_item=False):
        if value is None or value == "":
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    def get(path, preds):
        try:
            return fetch(path)
        except (Refused, Missing):
            out.uncovered.update(preds)
            out.refused.append(path)
            return None

    def user_key(id_):
        return f"workspace:{name}:user:{id_}"

    def group_key(id_):
        return f"workspace:{name}:group:{id_}"

    users = get(f"{API}/users?customer={customer}&projection=full", PERSON + ["member_of"])
    if users is None:
        return out  # nothing is known of anyone; the run closes nothing
    users = [u for u in users.get("users", []) if u.get("id")]
    by_email = {u["primaryEmail"].lower(): u["id"] for u in users if u.get("primaryEmail")}
    ids = {u["id"] for u in users}
    for u in users:
        key = user_key(u["id"])
        out.people += 1

        def person(pred, value, is_item=False, key=key):
            say(key, "Person", "workspace_user", pred, value, is_item)

        email = (u.get("primaryEmail") or "").lower() or None
        person("user_name", email)
        person("verified_email", email)
        person("name", (u.get("name") or {}).get("fullName"))
        person("active", not (u.get("suspended") or u.get("archived")))
        orgs = u.get("organizations") or []
        org = next((o for o in orgs if o.get("primary")), orgs[0] if orgs else {})
        person("title", org.get("title"))
        person("department", org.get("department"))
        for r in u.get("relations") or []:
            boss = by_email.get((r.get("value") or "").lower())
            if r.get("type") == "manager" and boss and boss != u["id"]:
                person("reports_to", user_key(boss), is_item=True)

    groups = get(f"{API}/groups?customer={customer}", ["member_of", "email"])
    for g in groups.get("groups", []) if groups else []:
        gkey = group_key(g["id"])
        out.groups += 1
        say(gkey, "Team", "workspace_group", "email", (g.get("email") or "").lower() or None)
        say(gkey, "Team", "workspace_group", "name", g.get("name") or g.get("email"))
        members = get(f"{API}/groups/{quote(g['id'])}/members", ["member_of"])
        if members is None:
            continue
        external = 0
        for m in members.get("members", []):
            kind = m.get("type")
            if kind == "CUSTOMER":  # the whole account
                for u in users:
                    say(user_key(u["id"]), "Person", "workspace_user", "member_of", gkey, True)
            elif kind == "GROUP" and m.get("id"):
                say(group_key(m["id"]), "Team", "workspace_group", "member_of", gkey, True)
            elif kind == "USER" and m.get("id") in ids:
                say(user_key(m["id"]), "Person", "workspace_user", "member_of", gkey, True)
            elif (email := (m.get("email") or "").lower()).endswith(".gserviceaccount.com"):
                # A Google Cloud service account: not a person, and known by
                # its email to GCP's reader and to usage (collect/usage.py).
                skey = f"gcp:service_account:{email}"
                say(skey, "Account", "gcp_service_account", "service_account_email", email)
                say(skey, "Account", "gcp_service_account", "member_of", gkey, True)
            else:
                external += 1
        say(gkey, "Team", "workspace_group", "external_members", external)
    return out


def collect(
    store: Store, fetch: Fetch, name: str, customer: str = "my_customer"
) -> tuple[RunStats, Reading]:
    reading = read(fetch, name, customer)
    stats = store.collect(
        graph_of(name), [reading.scope], reading.assertions, uncovered=reading.uncovered
    )
    return stats, reading
