"""The Entra ID collector: a tenant's people and groups, read through
Microsoft Graph.

A directory, as the SCIM and Workspace readers are, and the one Azure's
role assignments name their principals in. Each tenant is its own source,
asserting into `observed/entra/<name>`, in one scope, every run full.

What a person is read as:

- `entra_object_id`: `<tenant>/<object id>`, which the identity rule of
  that name links to the principal of an Azure role assignment.
- `verified_email`: their `mail`, or failing that their user principal
  name, for members of the tenant. Not for guests: a guest's address is
  their own, not one the tenant issued, and is not verified by it.
- `user_name` (the user principal name), `name`, `title`, `department`.
- `active`: whether the account is enabled.
- `reports_to`: their manager, where that is someone in the tenant.
- `member_of`: each group they are in, directly; a group within a group is
  `member_of` it too.

A group is a Team with its `entra_object_id`, `name`, and its `email` if it
has one. Members that are neither people nor groups (service principals,
devices, contacts) are counted on the group as `other_members`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from nomos.collect import lit
from nomos.collect.azure import Fetch, Missing, Refused, azure_fetch, dict_fetch, file_fetch
from nomos.store import Assertion, RunStats, Store

__all__ = ["azure_fetch", "collect", "dict_fetch", "file_fetch", "read"]

USERS = (
    "graph/v1.0/users?$select=id,userPrincipalName,mail,displayName,accountEnabled,jobTitle,"
    "department,userType&$expand=manager($select=id)"
)
GROUPS = "graph/v1.0/groups?$select=id,displayName,mail"
PERSON = [
    "entra_object_id", "user_name", "name", "verified_email", "active", "title",
    "department", "reports_to",
]  # fmt: skip


def graph_of(name: str) -> str:
    return f"observed/entra/{name}"


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    people: int = 0
    groups: int = 0


def read(fetch: Fetch, name: str) -> Reading:
    scope = f"entra:{name}"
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

    org = get("graph/v1.0/organization?$select=id", PERSON + ["member_of"])
    tenant = (org or {}).get("value", [{}])[0].get("id") if org else None
    users = get(USERS, PERSON + ["member_of"]) if tenant else None
    if users is None:
        out.uncovered.update(PERSON + ["member_of"])
        return out  # nothing is known of anyone; the run closes nothing

    def user_key(oid):
        return f"entra:{name}:user:{oid}"

    def group_key(oid):
        return f"entra:{name}:group:{oid}"

    users = [u for u in users.get("value", []) if u.get("id")]
    ids = {u["id"] for u in users}
    for u in users:
        key = user_key(u["id"])
        out.people += 1

        def person(pred, value, is_item=False, key=key):
            say(key, "Person", "entra_user", pred, value, is_item)

        upn = (u.get("userPrincipalName") or "").lower() or None
        person("entra_object_id", f"{tenant}/{u['id']}")
        person("user_name", upn)
        if u.get("userType") != "Guest":
            person("verified_email", (u.get("mail") or "").lower() or upn)
        person("name", u.get("displayName"))
        person("active", bool(u.get("accountEnabled", True)))
        person("title", u.get("jobTitle"))
        person("department", u.get("department"))
        boss = (u.get("manager") or {}).get("id")
        if boss in ids and boss != u["id"]:
            person("reports_to", user_key(boss), is_item=True)

    groups = get(GROUPS, ["member_of", "email"])
    for g in groups.get("value", []) if groups else []:
        gkey = group_key(g["id"])
        out.groups += 1
        say(gkey, "Team", "entra_group", "entra_object_id", f"{tenant}/{g['id']}")
        say(gkey, "Team", "entra_group", "name", g.get("displayName"))
        say(gkey, "Team", "entra_group", "email", (g.get("mail") or "").lower() or None)
        members = get(f"graph/v1.0/groups/{g['id']}/members?$select=id", ["member_of"])
        if members is None:
            continue
        other = 0
        for m in members.get("value", []):
            kind = m.get("@odata.type")
            if kind == "#microsoft.graph.user" and m.get("id") in ids:
                say(user_key(m["id"]), "Person", "entra_user", "member_of", gkey, True)
            elif kind == "#microsoft.graph.group" and m.get("id"):
                say(group_key(m["id"]), "Team", "entra_group", "member_of", gkey, True)
            else:
                other += 1
        say(gkey, "Team", "entra_group", "other_members", other)
    return out


def collect(store: Store, fetch: Fetch, name: str) -> tuple[RunStats, Reading]:
    reading = read(fetch, name)
    stats = store.collect(
        graph_of(name), [reading.scope], reading.assertions, uncovered=reading.uncovered
    )
    return stats, reading
