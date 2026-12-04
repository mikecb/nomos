"""The usage collector: what principals did with what they are granted, read
from petrify's account of a log (DESIGN 6.8).

petrify reads an audit log where it lands and writes what each principal
did as data (`petrify show --json`): each permission used and refused, on
what, how often and when first and last. Only that summary reaches Nomos,
and this keeps less of it:

    the window      for the project, folder, organisation or account whose
                    log was read, the days it covers, and what that log
                    cannot show: the permissions each of petrify's limits
                    hides, as globs (`unrecorded`), unless the person
                    reading says the log was set up to record them
                    (`recorded`). A limit that cannot say which permissions
                    it hides hides them all (`*`).
    profiles        for each service account or workload role that acted,
                    a usage profile `of` it, `on` what the log is of: the
                    permissions it used, the day each was last used
                    (`last_used`, [permission, day]), the resources each was
                    used on (`used_on`, [permission, resource]), and what it
                    was refused (`refused`), kept apart, since a refusal is
                    not use.

Counts, times of day, and everything else petrify says are dropped before
anything is written. People's use is read only when asked (`people`), and
only on GCP: DESIGN 6.8 admits it where it is read by the owner of what the
grant is on, the person and audit, and authority.py limits it so. Their
profile is narrower: the permissions used and the day each last was, no
resources and nothing refused, marked `personal`. Otherwise people are
counted and left out, as is anyone the log names who is not known not to
be a person.

On GCP that is a service account. On AWS it is a workload's role: one its
trust policy lets only workloads assume (AWS services, GitHub Actions, an
EKS cluster's service accounts, another workload's role), as the AWS reader
found it (`workload`, nomos/collect/aws.py). A role may be assumed by anyone it
trusts, and CloudTrail names the role, not who assumed it, so any other
role, an IAM user and the root user are counted and left out. The AWS
reader must have read the account first; a role it has not described is
not read.

A file is the log of one GCP project, folder or organisation, or one AWS
account, over one window, as the person reading says. Google keeps audit
log entries where the call was made: a project's calls in the project's
log, and calls on a folder itself (making a project in it, changing its
policy) in the folder's. And petrify does not say which project a resource
is in (a bucket's name does not). Each is one scope,
`usage:gcp:<project>`, `usage:gcp:folders/<id>`,
`usage:gcp:organizations/<id>` or `usage:aws:<account>`, read whole: a
later file for it replaces what an earlier one said, and the profiles of
those who did not act in it close. The two clocks keep what was used in
an earlier window.

It asserts into `observed/usage`. What the log is of carries its
`project_id`, `folder_id`, `organization_id` or `account_id`, each service
account its `service_account_email`, and each role its `iam_role`
(`<account>/<name>`), by which the identity rules link them to the
readers' own (schema.sql), so a grant's norm finds the usage of whom it
grants to, on what it grants on.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time

from nomos.collect import lit
from nomos.collect.aws import GRAPH as aws_graph
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/usage"
SHAPE = 1  # the version of petrify's saved behaviour this reads
PROVIDERS = {"gcp", "aws"}
_ROLE = re.compile(r"^arn:[^:]+:iam::(\d{12}):role/(?:.*/)?([^/]+)$")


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
    not_workloads: int = 0
    # Whence what the log could not show: the log's own limits and the
    # person reading ("declared"), or the account's trails ("trails").
    coverage: str = "declared"
    people_read: int = 0


@dataclass
class Trails:
    """What an AWS account's trails recorded, through the whole of a window,
    as far as Nomos has held: whether a trail that was logging recorded
    every region's management events, and the services whose data events
    such a trail recorded whole."""

    every_region: bool
    services: set[str]
    unrecorded: list[str] = field(default_factory=list)


def _day(text: str | None) -> date | None:
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).date()


def limits_of(doc: dict) -> dict[str, list[str] | None]:
    """Each of petrify's limits by its id: the permissions it hides, or None
    when it cannot say which."""
    return {limit["id"]: limit.get("permissions") for limit in doc.get("limits", [])}


def node(target: str, provider: str = "gcp") -> tuple[str, str, str, str]:
    """(key, type, identifying predicate, ID) of what a log is of: a project
    ID, `folders/<id>` or `organizations/<id>`, as GCP's reader keys them,
    or an AWS account's ID, as AWS's does."""
    if provider == "aws":
        if len(target) == 12 and target.isdigit():
            return f"aws:account:{target}", "aws_account", "account_id", target
        raise Unreadable(f"not an AWS account ID: {target}")
    kind, _, ident = target.partition("/")
    if kind in ("folders", "organizations") and ident.isdigit():
        single = kind.removesuffix("s")
        return f"gcp:{single}:{ident}", f"gcp_{single}", f"{single}_id", ident
    if not ident and target:
        return f"gcp:project:{target}", "gcp_project", "project_id", target
    raise Unreadable(f"not a project ID, folders/ID or organizations/ID: {target}")


def principal(subject: str, provider: str, workloads: set[str]):
    """(key, type, identifying predicate, ID) of a principal whose use is
    read, or why it is not: "person", "not a workload", or "other"."""
    if provider == "gcp":
        subject = subject.lower()
        if subject.endswith(".gserviceaccount.com"):
            return (
                f"gcp:service_account:{subject}",
                "gcp_service_account",
                "service_account_email",
                subject,
            )
        return "person" if "@" in subject else "other"
    role = _ROLE.match(subject)
    if not role:
        return "not a workload"
    ref = f"{role[1]}/{role[2]}"
    if ref not in workloads:
        return "not a workload"
    return f"aws:iam_role:{role[1]}:{role[2]}", "aws_iam_role", "iam_role", ref


def read(
    doc: dict,
    target: str,
    since: date,
    until: date,
    recorded: list[str] = (),
    workloads: set[str] = frozenset(),
    trails: Trails | None = None,
    people: bool = False,
) -> Reading:
    """The window and the profiles of the log of one project, folder,
    organisation or AWS account. `workloads` are the AWS roles, as
    `<account>/<name>`, known to be workloads' (none, for GCP). `trails` is
    what the account's trails recorded for the whole window, where known.
    `people` reads people's use too, on GCP, for those 6.8 lets read it."""
    if doc.get("petrify") != "behavior":
        raise Unreadable('not petrify\'s saved behaviour (no "petrify": "behavior")')
    if not isinstance(doc.get("version"), int) or doc["version"] > SHAPE:
        raise Unreadable(f"saved behaviour of version {doc.get('version')}; this reads {SHAPE}")
    if doc.get("provider") not in PROVIDERS:
        raise Unreadable(f"usage of {doc.get('provider')} is not read yet; only GCP's and AWS's is")
    provider = doc["provider"]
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

    pkey, ptype, pred, ident = node(target, provider)
    scope = f"usage:{provider}:{target}"
    r = Reading(scope)

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        r.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    say(pkey, "Account", ptype, pred, ident)
    window = scope
    wtype, utype = f"{provider}_usage_window", f"{provider}_usage"
    say(window, "UsageWindow", wtype, "on", pkey, True)
    say(window, "UsageWindow", wtype, "window_from", since.isoformat())
    say(window, "UsageWindow", wtype, "window_to", until.isoformat())
    hidden = set()
    for lid, permissions in limits.items():
        if trails is not None and lid == "data-events":
            continue  # the trails say, below
        if lid in recorded:
            continue
        hidden.update(["*"] if permissions is None else permissions)
    if trails is not None:
        r.coverage = "trails"
        globs = limits.get("data-events") or []
        missed = [g for g in globs if g.split(":")[0] not in trails.services]
        if "data-events" in recorded and (missed or not trails.every_region):
            raise Unreadable(
                f"the account's trails have not recorded every data event since {since}; "
                "the log cannot have"
            )
        hidden.update(missed if trails.every_region else ["*"])
    say(window, "UsageWindow", wtype, "coverage", r.coverage)
    # Whether a person's absence from this log is known: only where their
    # use was read. On AWS, CloudTrail names the role a person assumed, not
    # the person, so it never is.
    people = people and provider == "gcp"
    say(window, "UsageWindow", wtype, "people_read", people)
    r.unrecorded = sorted(hidden)
    for glob in r.unrecorded:
        say(window, "UsageWindow", wtype, "unrecorded", glob)

    for entry in doc.get("subjects", []):
        who = principal(str(entry.get("subject", "")), provider, workloads)
        if who == "person" and people:
            # Held against the grant, read only by the owner of what it is
            # on, the person and audit (authority.py), and as narrow as the
            # check needs: what was used and the day it last was, no
            # resources and nothing refused.
            r.people_read += 1
            email = str(entry["subject"]).lower()
            pkey_ = f"gcp:person:{email}"
            say(pkey_, "Person", "gcp_user", "verified_email", email)
            profile = f"{scope}:{email}"
            for pred, value, is_item in (
                ("of", pkey_, True),
                ("on", pkey, True),
                ("personal", True, False),
            ):
                say(profile, "Usage", "gcp_personal_usage", pred, value, is_item)
            for used in entry.get("allowed", []):
                say(profile, "Usage", "gcp_personal_usage", "used", used["permission"])
                days = [d for res in used.get("resources", []) if (d := _day(res.get("last")))]
                if days:
                    say(profile, "Usage", "gcp_personal_usage", "last_used",
                        [used["permission"], max(days).isoformat()])  # fmt: skip
            continue
        if who == "person":
            r.people += 1
            continue
        if who == "not a workload":
            r.not_workloads += 1
            continue
        if who == "other":
            r.others += 1
            continue
        r.accounts += 1
        akey, atype, apred, aid = who
        say(akey, "Account", atype, apred, aid)
        profile = f"{scope}:{aid}"

        def p(pred, value, is_item=False, profile=profile):
            say(profile, "Usage", utype, pred, value, is_item)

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


def workloads_of(store: Store, doc: dict) -> set[str]:
    """The roles named in an AWS log that AWS's reader found to be
    workloads', as `<account>/<name>`: read from the store, so the account
    must have been read first. A role it has not read is not known to be a
    workload's, and its use is not read."""
    if doc.get("provider") != "aws":
        return set()
    accounts = {
        m[1] for e in doc.get("subjects", []) if (m := _ROLE.match(str(e.get("subject", ""))))
    }
    out = set()
    for account in accounts:
        for held in store.scope_facts(aws_graph, f"aws:account:{account}/iam").values():
            said = {(f.predicate, f.o) for f in held if not f.o_is_item}
            if ("workload", lit(True)) in said:
                out.update(json.loads(o) for pred, o in said if pred == "iam_role")
    return out


def trails_of(store: Store, account: str, since: date) -> Trails | None:
    """What the account's trails recorded from `since` on, as the AWS reader
    found them: a fact counts only if Nomos has held it since before the
    window began. None where Nomos has held nothing of the account's trails
    for that long."""
    held = store.scope_facts(aws_graph, f"aws:account:{account}/cloudtrail")
    start = datetime.combine(since, time.min, UTC)
    if not any(f.valid_from <= start for facts in held.values() for f in facts):
        return None
    every, services = False, set()
    for facts in held.values():
        old: dict[str, set] = {}
        for f in facts:
            if not f.o_is_item and f.valid_from <= start:
                old.setdefault(f.predicate, set()).add(json.loads(f.o))
        # A trail that is not delivering records nothing a log reader sees.
        # Trails read before delivery was read say nothing of it either way.
        delivers = old.get("delivering", {True}) == {True}
        if delivers and all(
            old.get(p) == {True} for p in ("logging", "multi_region", "records_management")
        ):
            every = True
            services |= old.get("records_data", set())
    return Trails(every, services)


def collect(
    store: Store,
    doc: dict,
    target: str,
    since: date,
    until: date,
    recorded: list[str] = (),
    people: bool = False,
) -> tuple[RunStats, Reading]:
    trails = trails_of(store, target, since) if doc.get("provider") == "aws" else None
    reading = read(doc, target, since, until, recorded, workloads_of(store, doc), trails, people)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered)
    return stats, reading
