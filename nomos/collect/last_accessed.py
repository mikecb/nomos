"""AWS IAM's own account of what each role used: service last accessed
(DESIGN 6.8, "the summary, read first").

IAM keeps, for each role, the last day it was authorised to call each
service its policies allow, for the last 400 days. It is the provider's
summary of its own authorisation, not of a log, so it needs no trail and no
data events, and it sees an S3 object read as it sees any other call. But
it is coarser than the log: a service, not an action, and the role as a
whole, not each policy. A service a role was allowed and never called is
listed with no day; one it is not allowed is not listed. Nothing else is
kept: not the region, not which session or which of IAM's entities, no
counts.

    the summary     for each role, a `UsageSummary` `of` the role, `on` the
                    account: the day IAM made it (`reported`), each service
                    it listed (`service_reported`), and the day each was
                    last used (`service_last_used`, [namespace, day]).

Whose use: a workload's role, as the AWS reader found it (aws.py), always.
Any other role may be assumed by people, and its use is theirs, so it is
read only when asked (`people`), and its summary is marked `personal`: read
by the owner of what the grant is on, the person and audit (authority.py).
A role AWS made for itself is not read. The account must have been read by
the AWS reader first; a role it has not described is not read.

It asserts into `observed/usage`, in one scope per account,
`usage:aws:<account>/last_accessed`, read whole: a role whose summary IAM
did not give this time has none. Each role carries its `iam_role`, by which
the identity rule links it to the AWS reader's (schema.sql).

IAM makes a summary as a job: asked for one, it answers later. Every
role's job is asked for first, and then all are asked after together.
`wait` is how to pass the time between rounds of asking; a job not done
after `attempts` rounds is left unread, as one IAM refused is.
"""

from __future__ import annotations

import json
import time as _time
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import lit
from nomos.collect.aws import GRAPH as aws_graph
from nomos.collect.aws import Fetch, Missing, Refused, _date, call_key
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/usage"


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    roles: int = 0
    people_read: int = 0
    people: int = 0
    unread: list[str] = field(default_factory=list)


@dataclass
class Role:
    name: str
    arn: str
    workload: bool
    service_linked: bool


def roles_of(store: Store, account: str) -> list[Role]:
    """The account's roles as the AWS reader last found them."""
    out = []
    held = store.scope_facts(aws_graph, f"aws:account:{account}/iam")
    for key, facts in sorted(held.items()):
        if not key.startswith("aws:iam_role:"):
            continue
        said = {f.predicate: json.loads(f.o) for f in facts if not f.o_is_item}
        if "arn" not in said:
            continue
        out.append(
            Role(
                said.get("name", key.rsplit(":", 1)[-1]),
                said["arn"],
                said.get("workload") is True,
                said.get("service_linked") is True,
            )
        )
    return out


def _pages(fetch: Fetch, job: str, got: dict) -> dict:
    services = list(got.get("ServicesLastAccessed", []))
    while got.get("IsTruncated"):
        got = fetch("iam", "GetServiceLastAccessedDetails", JobId=job, Marker=got["Marker"])
        services += got.get("ServicesLastAccessed", [])
    return {"completed": got.get("JobCompletionDate"), "services": services}


def summaries(
    fetch: Fetch, arns: list[str], wait: Callable[[float], None], attempts: int
) -> dict[str, dict | None]:
    """IAM's summary of each role's use, every page of it, or None where
    refused, failed or not done in time. Every job is asked for first and
    then all are polled together, so the wait is about the slowest job's,
    not the sum of them all."""
    out: dict[str, dict | None] = {}
    pending: dict[str, str] = {}
    for arn in arns:
        try:
            pending[arn] = fetch("iam", "GenerateServiceLastAccessedDetails", Arn=arn)["JobId"]
        except (Refused, Missing, KeyError):
            out[arn] = None
    for attempt in range(attempts):
        for arn, job in list(pending.items()):
            try:
                got = fetch("iam", "GetServiceLastAccessedDetails", JobId=job)
                status = got.get("JobStatus")
                if status == "COMPLETED":
                    out[arn] = _pages(fetch, job, got)
                elif status == "FAILED":
                    out[arn] = None
                else:
                    continue
            except (Refused, Missing, KeyError):
                out[arn] = None
            del pending[arn]
        if not pending:
            break
        if attempt + 1 < attempts:
            wait(2.0)
    return out | dict.fromkeys(pending)


def read(
    fetch: Fetch,
    account: str,
    roles: list[Role],
    people: bool = False,
    wait: Callable[[float], None] = _time.sleep,
    attempts: int = 30,
) -> Reading:
    scope = f"usage:aws:{account}/last_accessed"
    r = Reading(scope)
    akey = f"aws:account:{account}"

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        r.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    say(akey, "Account", "aws_account", "account_id", account)
    asked = []
    for role in roles:
        if role.service_linked:
            continue
        if not role.workload and not people:
            r.people += 1
            continue
        asked.append(role)
    got_all = summaries(fetch, [role.arn for role in asked], wait, attempts)
    for role in asked:
        got = got_all[role.arn]
        if got is None:
            r.unread.append(call_key("iam", "GenerateServiceLastAccessedDetails", Arn=role.arn))
            continue
        rkey = f"aws:iam_role:{account}:{role.name}"
        say(rkey, "Account", "aws_iam_role", "iam_role", f"{account}/{role.name}")
        profile = f"{scope}:{role.name}"

        def p(pred, value, is_item=False, profile=profile):
            say(profile, "UsageSummary", "aws_last_accessed", pred, value, is_item)

        p("of", rkey, True)
        p("on", akey, True)
        p("reported", _date(got["completed"]))
        if not role.workload:
            p("personal", True)
            r.people_read += 1
        else:
            r.roles += 1
        for s in got["services"]:
            ns = str(s.get("ServiceNamespace", "")).lower()
            if not ns:
                continue
            p("service_reported", ns)
            day = _date(s.get("LastAuthenticated"))
            if day:
                p("service_last_used", [ns, day])
    return r


def collect(
    store: Store,
    fetch: Fetch,
    people: bool = False,
    wait: Callable[[float], None] = _time.sleep,
    attempts: int = 30,
) -> tuple[RunStats, Reading]:
    """Read IAM's summary of each role's use in the account the credentials
    (or the recording) are for."""
    account = fetch("sts", "GetCallerIdentity")["Account"]
    reading = read(fetch, account, roles_of(store, account), people, wait, attempts)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions)
    return stats, reading
