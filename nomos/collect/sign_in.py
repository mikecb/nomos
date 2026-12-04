"""The directories' own account of whether each person uses their account
at all: the day they last signed in (DESIGN 6.8, "the summary, read
first"; level 1, whether a grant is used at all).

Entra, Okta and Google Workspace each keep the last time a person signed
in. That is a person's use, so it is read only when asked (`--people`),
held against the grants the person holds, not against the person, and read
only by the owner of what a grant is on, the person and audit
(authority.py). It is kept as a day and nothing finer: not the time, the
application, the address, or whether the sign-in was interactive.

    the summary     for each person with an address, a `UsageSummary` `of`
                    them, marked `personal`: the directory it is from
                    (`source`), the day it was read (`reported`), the day
                    they last signed in (`last_sign_in`, none if never), and
                    the day their account was made (`account_created`).

Where to read it from:

    entra       `signInActivity` on each user (it needs AuditLog.Read.All
                and Entra ID P1): the latest of the interactive,
                non-interactive and last successful sign-in
    okta        `lastLogin` on each user
    workspace   `lastLoginTime` on each user (the epoch, where they never
                have)

It asserts into `observed/usage`, in one scope per directory read,
`usage:sign_in:<source>:<name>`, read whole. Each person carries their
`verified_email`, by which the identity rule links them to the directory's
own record (schema.sql). A person the directory gives no address for, or
a guest, is not read. Refused, the scope's predicates are uncovered.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from nomos.collect import azure, gcp, lit, okta
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/usage"
SOURCES = ("entra", "okta", "workspace")
ENTRA = "graph/v1.0/users?$select=id,userPrincipalName,mail,userType,createdDateTime,signInActivity"
OKTA = "api/v1/users?limit=200"
PREDICATES = ["of", "source", "reported", "last_sign_in", "account_created", "personal"]
_EPOCH = "1970-01-01"
_REFUSED = (
    azure.Refused, azure.Missing, okta.Refused, okta.Missing, gcp.Refused, gcp.Missing,
)  # fmt: skip


def workspace_path(customer: str) -> str:
    return f"admin/directory/v1/users?customer={customer}&projection=basic"


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    people: int = 0
    never: int = 0


def _day(text) -> str | None:
    if not text:
        return None
    day = str(text)[:10]
    return None if day == _EPOCH else day


def people(source: str, doc: dict) -> list[tuple[str, str | None, str | None]]:
    """(email, last sign-in day, account made day) of each person a
    directory's list of users names."""
    out = []
    if source == "entra":
        for u in doc.get("value", []):
            if u.get("userType") == "Guest":
                continue
            email = (u.get("mail") or u.get("userPrincipalName") or "").lower()
            activity = u.get("signInActivity") or {}
            seen = [
                d
                for k in (
                    "lastSignInDateTime",
                    "lastNonInteractiveSignInDateTime",
                    "lastSuccessfulSignInDateTime",
                )
                if (d := _day(activity.get(k)))
            ]
            out.append((email, max(seen, default=None), _day(u.get("createdDateTime"))))
    elif source == "okta":
        for u in doc if isinstance(doc, list) else doc.get("users", []):
            email = ((u.get("profile") or {}).get("email") or "").strip().lower()
            out.append((email, _day(u.get("lastLogin")), _day(u.get("created"))))
    elif source == "workspace":
        for u in doc.get("users", []):
            email = (u.get("primaryEmail") or "").lower()
            out.append((email, _day(u.get("lastLoginTime")), _day(u.get("creationTime"))))
    return [p for p in out if "@" in p[0]]


def read(
    fetch,
    source: str,
    name: str,
    customer: str = "my_customer",
    reported: date | None = None,
) -> Reading:
    if source not in SOURCES:
        raise ValueError(f"sign-in is read from {', '.join(SOURCES)}, not {source}")
    scope = f"usage:sign_in:{source}:{name}"
    r = Reading(scope)
    reported = reported or datetime.now(UTC).date()
    path = {"entra": ENTRA, "okta": OKTA, "workspace": workspace_path(customer)}[source]
    try:
        doc = fetch(path)
    except _REFUSED:
        r.uncovered.update(PREDICATES)
        r.refused.append(path)
        return r

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        r.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    for email, last, created in people(source, doc):
        r.people += 1
        person = f"{scope}:person:{email}"
        say(person, "Person", f"{source}_user", "verified_email", email)
        key = f"{scope}:{email}"

        def s(pred, value, is_item=False, key=key):
            say(key, "UsageSummary", "sign_in", pred, value, is_item)

        s("of", person, True)
        s("personal", True)
        s("source", source)
        s("reported", reported.isoformat())
        if last:
            s("last_sign_in", last)
        else:
            r.never += 1
        if created:
            s("account_created", created)
    return r


def collect(
    store: Store,
    fetch,
    source: str,
    name: str,
    customer: str = "my_customer",
    reported: date | None = None,
) -> tuple[RunStats, Reading]:
    reading = read(fetch, source, name, customer, reported)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered)
    return stats, reading
