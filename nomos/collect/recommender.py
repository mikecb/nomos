"""Google's own account of what each role binding used: IAM's policy
insights and the IAM Recommender's recommendations (DESIGN 6.8, "the
summary, read first").

For each role a member holds on a project, folder or organisation, IAM
keeps which of the role's permissions the member exercised over the last 90
days (`exercisedPermissions`), and which it infers they will need
(`inferredPermissions`), as a policy insight. It is Google's account of its
own authorisation, not of a log, so it needs no Data Access logs and no
petrify run, and it is of the binding itself: this role, this member, held
here. The Recommender may then recommend removing the role or replacing it
with smaller ones, which this reads too, as what Google would put in its
place. Nothing else is kept: not the insight's text, its etag, or its
priority.

    the insight     for each binding, a `UsageSummary` `on` what it is held
                    on, naming the `role` and `member`: the day Google last
                    refreshed it (`reported`), the days observed
                    (`observed_days`), the permissions `exercised` and
                    `inferred`, whether the binding is `conditional`, and
                    the Recommender's change, where it gives one
                    (`recommended`: REMOVE_ROLE, REPLACE_ROLE, ...) and the
                    roles it would grant instead (`recommended_role`).

Whose use: a service account's, always. A person's, or a group's (whose
members are people, or may be), only when asked (`people`), marked
`personal`: read by the owner of what the grant is on, the person and audit
(authority.py). Any other member (a domain, all users, a workforce pool) is
left out.

It asserts into `observed/usage`, in one scope per project, folder or
organisation, `usage:gcp:<target>/recommender`, read whole. What it is of
carries its `project_id`, `folder_id` or `organization_id`, by which the
identity rules link it to GCP's reader's (schema.sql). Refused, the scope's
summaries are left unknown, never taken as nothing used.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from nomos.collect import lit
from nomos.collect.gcp import Fetch, Missing, Refused
from nomos.collect.usage import node
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/usage"
INSIGHTS = "insightTypes/google.iam.policy.Insight/insights"
RECOMMENDATIONS = "recommenders/google.iam.policy.Recommender/recommendations"
PREDICATES = [
    "role", "member", "on", "reported", "observed_days", "exercised", "inferred",
    "conditional", "personal", "recommended", "recommended_role",
]  # fmt: skip


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    bindings: int = 0
    people_read: int = 0
    people: int = 0
    others: int = 0


def parent(target: str) -> str:
    """The resource the Recommender is asked of: projects/<id>, folders/<id>
    or organizations/<id>."""
    return target if target.startswith(("folders/", "organizations/")) else f"projects/{target}"


def _days(period: str | None) -> int | None:
    if not period or not period.endswith("s"):
        return None
    return int(float(period[:-1])) // 86400


def _changes(recommendations: list[dict]) -> dict[str, tuple[str, list[str]]]:
    """What the Recommender would do, by the insight it rests on: its kind,
    and the roles it would grant instead."""
    out = {}
    for rec in recommendations:
        if (rec.get("stateInfo") or {}).get("state", "ACTIVE") != "ACTIVE":
            continue
        roles = sorted({
            op["pathFilters"]["/iamPolicy/bindings/*/role"]
            for group in (rec.get("content") or {}).get("operationGroups", [])
            for op in group.get("operations", [])
            if op.get("action") == "add"
            and "/iamPolicy/bindings/*/role" in (op.get("pathFilters") or {})
        })  # fmt: skip
        for assoc in rec.get("associatedInsights", []):
            out[assoc.get("insight", "")] = (rec.get("recommenderSubtype", ""), roles)
    return out


def read(fetch: Fetch, target: str, people: bool = False) -> Reading:
    pkey, ptype, pred, ident = node(target)
    scope = f"usage:gcp:{target}/recommender"
    r = Reading(scope)

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        r.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    say(pkey, "Account", ptype, pred, ident)
    base = f"recommender/v1/{parent(target)}/locations/global"
    try:
        insights = fetch(f"{base}/{INSIGHTS}").get("insights", [])
    except (Refused, Missing):
        r.uncovered.update(PREDICATES)
        r.refused.append(f"{base}/{INSIGHTS}")
        return r
    try:
        changes = _changes(fetch(f"{base}/{RECOMMENDATIONS}").get("recommendations", []))
    except (Refused, Missing):
        r.uncovered.update(["recommended", "recommended_role"])
        r.refused.append(f"{base}/{RECOMMENDATIONS}")
        changes = {}

    for insight in insights:
        if insight.get("insightSubtype", "PERMISSIONS_USAGE") != "PERMISSIONS_USAGE":
            continue
        content = insight.get("content") or {}
        role, member = content.get("role"), str(content.get("member", ""))
        if not role or not member:
            continue
        kind = member.split(":", 1)[0]
        personal = kind in ("user", "group")
        if personal and not people:
            r.people += 1
            continue
        if not personal and kind != "serviceAccount":
            r.others += 1
            continue
        key = f"{scope}:{role}:{member}"
        if personal:
            r.people_read += 1
        else:
            r.bindings += 1

        def s(pred, value, is_item=False, key=key):
            say(key, "UsageSummary", "gcp_policy_insight", pred, value, is_item)

        s("on", pkey, True)
        s("role", role)
        s("member", member)
        s("conditional", bool(content.get("condition")))
        refreshed = insight.get("lastRefreshTime")
        if refreshed:
            s("reported", str(refreshed)[:10])
        days = _days(insight.get("observationPeriod"))
        if days is not None:
            s("observed_days", days)
        for permission in content.get("exercisedPermissions", []):
            s("exercised", permission["permission"])
        for permission in content.get("inferredPermissions", []):
            s("inferred", permission["permission"])
        if personal:
            s("personal", True)
        change = changes.get(insight.get("name", ""))
        if change:
            s("recommended", change[0])
            for role_ in change[1]:
                s("recommended_role", role_)
    return r


def collect(
    store: Store, fetch: Fetch, target: str, people: bool = False
) -> tuple[RunStats, Reading]:
    reading = read(fetch, target, people)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered)
    return stats, reading
