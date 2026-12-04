"""The AWS IAM Identity Center collector: who may sign in to which AWS
account, and as what.

Most AWS estates give people access through Identity Center, not IAM users:
a person, or a group they are in, is assigned a permission set on an
account. This reads, for one Identity Center instance:

    people          each user in its identity store, with their user name,
                    name and primary email as `verified_email`, which links
                    them to the directory's person. Identity Center does not
                    say whether someone has left.
    groups          each group, a Team, and who is in it (`member_of`).
    assignments     for each account a permission set is provisioned to,
                    each assignment there: a grant (an Entitlement) of the
                    permission set's name, `on` the account, `grants_to`
                    the user or group.

It asserts into `observed/aws`, the account reader's graph. The identity
store is one scope, `aws:sso:<instance>`, and each account's assignments
another, `aws:sso:<instance>/account:<id>`. That scope keeps its own record
of the account, `aws:sso_account:<instance>:<id>`, with its `account_id`,
which links it to the account reader's (`aws-account-by-id`). So a refused
list of one account's assignments is said of that account (`^on` uncovered
on its record here) and leaves its leaver answer unknown and no other
(STACK 40). An account no longer assigned to has its scope read as empty,
so that what was said of it closes (STACK 41).

The `fetch` is the AWS reader's: `aws.boto3_fetch` or a recording.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from nomos.collect import close_gone, lit
from nomos.collect.aws import GRAPH, Fetch, Missing, Refused, call_key
from nomos.store import Assertion, RunStats, Store

__all__ = ["GRAPH", "collect", "read"]

PERSON = ["user_name", "name", "verified_email"]
GRANT = ["role", "grants_to", "on"]
REFUSED_GRANTS = ["role", "grants_to", "^on"]


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    people: int = 0
    groups: int = 0
    grants: int = 0


def read(fetch: Fetch) -> list[Reading]:
    """The instance's identity store, then one reading per account."""
    try:
        instances = fetch("sso-admin", "ListInstances").get("Instances", [])
    except (Refused, Missing):
        # Which instance, and so whose assignments, is unknown: `on` is.
        r = Reading("aws:sso", uncovered={"on", "active", *PERSON})
        r.refused.append("sso-admin:ListInstances")
        return [r]
    if not instances:
        return []
    inst = instances[0]
    arn, store_id = inst["InstanceArn"], inst["IdentityStoreId"]
    name = arn.rsplit("/", 1)[-1]
    scope = f"aws:sso:{name}"
    ids = Reading(scope)
    # An identity store holds whom it is told to; whether they still work
    # here is the directory's to say.
    ids.uncovered.add("active")

    def say(out, subject, cls, typ, pred, value, is_item=False):
        if value is None or value == "":
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, out.scope, pred, is_item, o))

    def get(out, preds, service, operation, **params):
        try:
            return fetch(service, operation, **params)
        except (Refused, Missing):
            out.uncovered.update(preds)
            out.refused.append(call_key(service, operation, **params))
            return None

    def user_key(uid):
        return f"aws:sso_user:{store_id}:{uid}"

    def group_key(gid):
        return f"aws:sso_group:{store_id}:{gid}"

    users = get(ids, PERSON + ["member_of"], "identitystore", "ListUsers", IdentityStoreId=store_id)
    known = set()
    for u in (users or {}).get("Users", []):
        key = user_key(u["UserId"])
        known.add(u["UserId"])
        ids.people += 1
        emails = [e for e in u.get("Emails") or [] if e.get("Value")]
        email = next((e for e in emails if e.get("Primary")), emails[0] if emails else {})
        say(ids, key, "Person", "aws_sso_user", "user_name", u.get("UserName"))
        say(ids, key, "Person", "aws_sso_user", "name", u.get("DisplayName"))
        say(ids, key, "Person", "aws_sso_user", "verified_email",
            (email.get("Value") or "").strip().lower() or None)  # fmt: skip

    groups = get(
        ids, ["member_of", "name"], "identitystore", "ListGroups", IdentityStoreId=store_id
    )
    for g in (groups or {}).get("Groups", []):
        gkey = group_key(g["GroupId"])
        ids.groups += 1
        say(ids, gkey, "Team", "aws_sso_group", "name", g.get("DisplayName") or g["GroupId"])
        members = get(ids, ["member_of"], "identitystore", "ListGroupMemberships",
                      IdentityStoreId=store_id, GroupId=g["GroupId"])  # fmt: skip
        for m in (members or {}).get("GroupMemberships", []):
            uid = (m.get("MemberId") or {}).get("UserId")
            if uid in known:
                say(ids, user_key(uid), "Person", "aws_sso_user", "member_of", gkey, True)

    # Which permission sets are on which accounts.
    out = [ids]
    sets = get(ids, ["on"], "sso-admin", "ListPermissionSets", InstanceArn=arn)
    names, where = {}, {}
    for ps in (sets or {}).get("PermissionSets", []):
        d = get(ids, ["role"], "sso-admin", "DescribePermissionSet",
                InstanceArn=arn, PermissionSetArn=ps)  # fmt: skip
        names[ps] = ((d or {}).get("PermissionSet") or {}).get("Name") or ps.rsplit("/", 1)[-1]
        accts = get(ids, ["on"], "sso-admin", "ListAccountsForProvisionedPermissionSet",
                    InstanceArn=arn, PermissionSetArn=ps)  # fmt: skip
        for a in (accts or {}).get("AccountIds", []):
            where.setdefault(a, []).append(ps)
    # Not knowing where a permission set is provisioned, Nomos cannot say
    # which account to mark unknown: `on` is left unknown, which makes every
    # answer that walks it unknown until the next full read.

    for account in sorted(where):
        acct = Reading(f"{scope}/account:{account}")
        akey = f"aws:sso_account:{name}:{account}"
        out.append(acct)
        # This scope's own record of the account, so that what it cannot see
        # is said of the account; the account reader's record keeps its own.
        say(acct, akey, "Account", "aws_account", "account_id", account)
        say(acct, akey, "Account", "aws_account", "sso_instance", name)
        for ps in where[account]:
            got = get(acct, REFUSED_GRANTS, "sso-admin", "ListAccountAssignments",
                      InstanceArn=arn, AccountId=account, PermissionSetArn=ps)  # fmt: skip
            for a in (got or {}).get("AccountAssignments", []):
                kind, pid = a.get("PrincipalType"), a.get("PrincipalId")
                grant = f"aws:sso_grant:{account}:{names[ps]}:{kind}:{pid}"
                acct.grants += 1
                for pred, value, is_item in (
                    ("role", names[ps], False),
                    ("member_type", kind, False),
                    ("on", akey, True),
                    ("grants_to", user_key(pid) if kind == "USER" else group_key(pid), True),
                ):
                    say(acct, grant, "Entitlement", "aws_sso_assignment", pred, value, is_item)
    return out


def collect(store: Store, fetch: Fetch) -> tuple[list[tuple[RunStats, Reading]], list[str]]:
    """Each reading, and the scopes of accounts no longer assigned to, read
    as empty so that their assignments close (STACK 41)."""
    out = []
    readings = read(fetch)
    for reading in readings:
        stats = store.collect(
            GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
        out.append((stats, reading))
    gone = []
    ids = readings[0] if readings else None
    # Only when where every permission set is provisioned was read whole.
    if ids and ids.scope != "aws:sso" and "on" not in ids.uncovered:
        gone = close_gone(store, GRAPH, f"{ids.scope}/account:", [r.scope for r in readings])
    return out, gone
