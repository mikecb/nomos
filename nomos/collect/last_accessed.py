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

IAM makes a summary as a job: asked for one, it answers later. Jobs are
asked for in batches of `batch` a round, and every job asked for is asked
after in each round, so the time taken is about the slowest job's, not the
sum of them all. `wait` is how to pass the time between rounds; a job not
done after `attempts` looks is left unread, as one IAM refused is.

At thousands of roles IAM may throttle these calls, and boto3's own
retries may not be enough. A round that is throttled stops asking, and the
next waits longer (doubling, up to `MAX_WAIT`); a role whose job IAM would
not start after `STARTS` tries is left unread, and the rest are read.
"""

from __future__ import annotations

import json
import time as _time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import lit
from nomos.collect.aws import GRAPH as aws_graph
from nomos.collect.aws import Fetch, Missing, Refused, Throttled, _date, call_key
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/usage"
BATCH = 100  # jobs asked for in a round
STARTS = 5  # tries at starting one role's job, throttled, before it is left unread
WAIT = 2.0  # seconds between rounds
MAX_WAIT = 60.0  # the longest wait after rounds throttled one after another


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
    fetch: Fetch,
    arns: list[str],
    wait: Callable[[float], None],
    attempts: int,
    batch: int = BATCH,
) -> dict[str, dict | None]:
    """IAM's summary of each role's use, every page of it, or None where
    refused, failed, not done in time, or never started for throttling.

    Each round asks for up to `batch` new jobs, then asks after every job
    not yet done. Throttled, a round stops where it is and the next waits
    twice as long; a round that is not resets the wait. Every round either
    starts or gives up on a role, or looks once more at a job, so it ends."""
    out: dict[str, dict | None] = {}
    queue = deque(arns)
    pending: dict[str, str] = {}
    looks: dict[str, int] = {}
    starts: dict[str, int] = {}
    pause = WAIT
    while queue or pending:
        throttled = False
        for _ in range(min(batch, len(queue))):
            arn = queue[0]
            try:
                pending[arn] = fetch("iam", "GenerateServiceLastAccessedDetails", Arn=arn)["JobId"]
                looks[arn] = 0
            except Throttled:
                # To the back of the queue, so one role IAM keeps refusing
                # to start does not hold up the rest.
                throttled = True
                starts[arn] = starts.get(arn, 0) + 1
                queue.popleft()
                if starts[arn] >= STARTS:
                    out[arn] = None
                else:
                    queue.append(arn)
                break
            except (Refused, Missing, KeyError):
                out[arn] = None
            queue.popleft()
        for arn, job in list(pending.items()):
            looks[arn] += 1
            try:
                got = fetch("iam", "GetServiceLastAccessedDetails", JobId=job)
                status = got.get("JobStatus")
                if status == "COMPLETED":
                    out[arn] = _pages(fetch, job, got)
                elif status == "FAILED":
                    out[arn] = None
                elif looks[arn] < attempts:
                    continue
                else:
                    out[arn] = None
            except Throttled:
                throttled = True
                if looks[arn] < attempts:
                    break
                out[arn] = None
            except (Refused, Missing, KeyError):
                out[arn] = None
            del pending[arn]
        if not (queue or pending):
            break
        pause = min(pause * 2, MAX_WAIT) if throttled else WAIT
        wait(pause)
    return out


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
