"""The usage collector: what principals did with what they are granted, read
from petrify's account of a log (DESIGN 6.8).

petrify reads an audit log where it lands and writes what each principal
did as data (`petrify show --json`): each permission used and refused, on
what, how often and when first and last. Only that summary reaches Nomos,
and this keeps less of it:

    the window      for the project, folder or organisation whose log was
                    read, the days it covers,
                    and what that log cannot show: the permissions each of
                    petrify's limits hides, as globs (`unrecorded`), unless
                    the person reading says the log was set up to record
                    them (`recorded`). A limit that cannot say which
                    permissions it hides hides them all (`*`).
    profiles        for each service account that acted, a usage profile
                    `of` it, `on` what the log is of: the permissions it used, the
                    day each was last used (`last_used`, [permission, day]),
                    the resources each was used on (`used_on`, [permission,
                    resource]), and what it was refused (`refused`), kept
                    apart, since a refusal is not use.

Counts, times of day, and everything else petrify says are dropped before
anything is written. People's use is not read: DESIGN 6.8 admits it only
where it is read by the grant's owner, the person and audit, and Nomos does
not limit reading so yet. They are counted and left out, as is anyone the
log names who is not a service account.

A file is the log of one project, folder or organisation over one window,
as the person reading says. Google keeps audit log entries where the call
was made: a project's calls in the project's log, and calls on a folder
itself (making a project in it, changing its policy) in the folder's. And
petrify does not say which project a resource is in (a bucket's name does
not). Each is one scope, `usage:gcp:<project>`, `usage:gcp:folders/<id>` or
`usage:gcp:organizations/<id>`, read whole: a later file for it replaces
what an earlier one said, and the profiles of accounts that did not act in
it close. The two clocks keep what was used in an earlier window.

It asserts into `observed/usage`. What the log is of carries its
`project_id`, `folder_id` or `organization_id`, and each account its
`service_account_email`, by which the identity rules link them to GCP's
reader's (schema.sql), so a grant's norm finds the usage of whom it grants
to, on what it grants on. Only Google Cloud's usage is read so far.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime

from nomos.collect import lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/usage"
SHAPE = 1  # the version of petrify's saved behaviour this reads
PROVIDERS = {"gcp"}


class Unreadable(ValueError):
    """Not petrify's saved behaviour, or not of what was said."""


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    accounts: int = 0
    people: int = 0
    others: int = 0
    unrecorded: list[str] = field(default_factory=list)


def _day(text: str | None) -> date | None:
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).date()


def limits_of(doc: dict) -> dict[str, list[str] | None]:
    """Each of petrify's limits by its id: the permissions it hides, or None
    when it cannot say which."""
    return {limit["id"]: limit.get("permissions") for limit in doc.get("limits", [])}


def node(target: str) -> tuple[str, str, str, str]:
    """(key, type, identifying predicate, ID) of what a log is of: a project
    ID, `folders/<id>` or `organizations/<id>`, as GCP's reader keys them."""
    kind, _, ident = target.partition("/")
    if kind in ("folders", "organizations") and ident.isdigit():
        single = kind.removesuffix("s")
        return f"gcp:{single}:{ident}", f"gcp_{single}", f"{single}_id", ident
    if not ident and target:
        return f"gcp:project:{target}", "gcp_project", "project_id", target
    raise Unreadable(f"not a project ID, folders/ID or organizations/ID: {target}")


def read(doc: dict, target: str, since: date, until: date, recorded: list[str] = ()) -> Reading:
    """The window and the profiles of the log of one project, folder or
    organisation."""
    if doc.get("petrify") != "behavior":
        raise Unreadable('not petrify\'s saved behaviour (no "petrify": "behavior")')
    if not isinstance(doc.get("version"), int) or doc["version"] > SHAPE:
        raise Unreadable(f"saved behaviour of version {doc.get('version')}; this reads {SHAPE}")
    if doc.get("provider") not in PROVIDERS:
        raise Unreadable(f"usage of {doc.get('provider')} is not read yet; only Google Cloud's is")
    if since > until:
        raise Unreadable(f"the window ends ({until}) before it starts ({since})")
    first, last = _day(doc.get("first")), _day(doc.get("last"))
    if (first and first < since) or (last and last > until):
        raise Unreadable(
            f"the log has use from {first} to {last}, outside the window {since} to {until}"
        )
    limits = limits_of(doc)
    unknown = sorted(set(recorded) - set(limits))
    if unknown:
        raise Unreadable(
            f"no such limit of this log: {', '.join(unknown)}; "
            f"it has {', '.join(sorted(limits)) or 'none'}"
        )

    pkey, ptype, pred, ident = node(target)
    scope = f"usage:gcp:{target}"
    r = Reading(scope)

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        r.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    say(pkey, "Account", ptype, pred, ident)
    window = scope
    say(window, "UsageWindow", "gcp_usage_window", "on", pkey, True)
    say(window, "UsageWindow", "gcp_usage_window", "window_from", since.isoformat())
    say(window, "UsageWindow", "gcp_usage_window", "window_to", until.isoformat())
    hidden = set()
    for lid, permissions in limits.items():
        if lid in recorded:
            continue
        hidden.update(["*"] if permissions is None else permissions)
    r.unrecorded = sorted(hidden)
    for glob in r.unrecorded:
        say(window, "UsageWindow", "gcp_usage_window", "unrecorded", glob)

    for entry in doc.get("subjects", []):
        subject = str(entry.get("subject", "")).lower()
        if not subject.endswith(".gserviceaccount.com"):
            if "@" in subject:
                r.people += 1
            else:
                r.others += 1
            continue
        r.accounts += 1
        akey = f"gcp:service_account:{subject}"
        say(akey, "Account", "gcp_service_account", "service_account_email", subject)
        profile = f"{scope}:{subject}"

        def p(pred, value, is_item=False, profile=profile):
            say(profile, "Usage", "gcp_usage", pred, value, is_item)

        p("of", akey, True)
        p("on", pkey, True)
        for used in entry.get("allowed", []):
            permission = used["permission"]
            p("used", permission)
            days = [_day(res.get("last")) for res in used.get("resources", [])]
            known = [d for d in days if d]
            if known:
                p("last_used", [permission, max(known).isoformat()])
            for res in used.get("resources", []):
                if res.get("resource") and res["resource"] != "*":
                    p("used_on", [permission, res["resource"]])
        for refused in entry.get("denied", []):
            p("refused", refused["permission"])
    return r


def collect(
    store: Store, doc: dict, target: str, since: date, until: date, recorded: list[str] = ()
) -> tuple[RunStats, Reading]:
    reading = read(doc, target, since, until, recorded)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered)
    return stats, reading
