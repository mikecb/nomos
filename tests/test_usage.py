from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from nomos import reconcile, rules
from nomos.collect import aws, gcp, usage, workspace
from tests.test_auth import issuer  # noqa: F401
from tests.test_aws import ACCT, APP_POLICY, trails
from tests.test_aws import TRAIL as AWS_TRAIL
from tests.test_aws import recorded as aws_recorded
from tests.test_gcp import NORMS, SA, P
from tests.test_gcp import recorded as project_recorded
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401
from tests.test_workspace import API, account

SINCE, UNTIL = date(2026, 11, 1), date(2026, 11, 30)
EDITOR = ["storage.buckets.get", "storage.objects.get", "run.services.get"]
ROLES = {
    "iam/v1/roles/editor": {"name": "roles/editor", "includedPermissions": EDITOR},
    "iam/v1/roles/owner": {"name": "roles/owner", "includedPermissions": ["resourcemanager.projects.delete"]},
}  # fmt: skip


def resource(name, last, count=3):
    return {"resource": name, "count": count, "first": "2026-11-02T08:00:00Z", "last": last}


def behaviour(used=("storage.buckets.get",), **over):
    """What `petrify show --json` writes of the project's audit log: the
    deploy account read a bucket's metadata, and was refused deleting a
    service; ana and a system principal acted too."""
    doc = {
        "petrify": "behavior", "version": 1, "provider": "gcp", "formats": ["gcp-audit"],
        "first": "2026-11-02T08:00:00Z", "last": "2026-11-20T09:30:00Z",
        "subjects": [
            {"subject": SA, "events": 7,
             "allowed": [{"permission": p, "calls": 3, "resources": [
                 resource("projects/_/buckets/site", "2026-11-20T09:30:00Z"),
                 resource("*", "2026-11-12T23:59:00Z")]} for p in used],
             "denied": [{"permission": "run.services.delete", "calls": 1,
                         "resources": [resource("projects/shop-prod/services/api", "2026-11-03T12:00:00Z", 1)]}]},
            {"subject": "ana@example.org", "events": 2,
             "allowed": [{"permission": "resourcemanager.projects.delete", "calls": 1, "resources": []}]},
            {"subject": "system:anonymous", "events": 1, "allowed": [], "denied": []},
        ],
        "limits": [{"format": "gcp-audit", "id": "data-access", "permissions": None,
                    "text": "Data Access audit logs ... are off by default"}],
        "notes": [{"note": "skipped an audit entry", "count": 4}],
    }  # fmt: skip
    doc.update(over)
    return doc


def test_the_log_is_kept_as_usage_and_no_more():
    r = usage.read(behaviour(), P, SINCE, UNTIL)
    assert r.scope == f"usage:gcp:{P}" and (r.accounts, r.people, r.others) == (1, 1, 1)
    window = said(r, f"usage:gcp:{P}")
    # Data Access logs were not said to be on: no permission can be called unused.
    assert window == {
        "on": [f"gcp:project:{P}"], "window_from": ["2026-11-01"], "window_to": ["2026-11-30"],
        "unrecorded": ["*"], "coverage": ["declared"], "people_read": [False]}  # fmt: skip
    assert said(r, f"gcp:project:{P}") == {"project_id": [P]}
    assert said(r, f"gcp:service_account:{SA}") == {"service_account_email": [SA]}
    profile = said(r, f"usage:gcp:{P}:{SA}")
    # The day last used, never the time or how often; a refusal kept apart.
    assert profile == {
        "of": [f"gcp:service_account:{SA}"], "on": [f"gcp:project:{P}"],
        "used": ["storage.buckets.get"],
        "last_used": [["storage.buckets.get", "2026-11-20"]],
        "used_on": [["storage.buckets.get", "projects/_/buckets/site"]],
        "refused": ["run.services.delete"]}  # fmt: skip
    # People's use is not read at all.
    assert not any("ana" in a.s_key for a in r.assertions)

    r = usage.read(behaviour(), P, SINCE, UNTIL, recorded=["data-access"])
    assert "unrecorded" not in said(r, f"usage:gcp:{P}")


@pytest.mark.parametrize(
    ("over", "since", "said_"),
    [
        ({"version": 2}, SINCE, "version 2"),
        ({"provider": "azure"}, SINCE, "only GCP.s and AWS.s"),
        ({"petrify": None}, SINCE, "not petrify"),
        ({}, date(2026, 11, 10), "outside the window"),
    ],
)
def test_what_is_refused(over, since, said_):
    with pytest.raises(usage.Unreadable, match=said_):
        usage.read(behaviour(**over), P, since, UNTIL)
    with pytest.raises(usage.Unreadable, match="no such limit of this log: data"):
        usage.read(behaviour(), P, SINCE, UNTIL, recorded=["data"])


def results(store, opa, *docs, recorded=("data-access",), project=None, people=None):  # noqa: F811
    """Each grant the norm selects, and its result. A doc is the project's
    log, or (target, doc) for another's; `project` changes what GCP says,
    and `people` has Workspace read too, with those changes."""
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(project_recorded(**ROLES, **(project or {}))), P)
    if people is not None:
        workspace.collect(store, workspace.dict_fetch(account(**people)), "corp")
    for doc in docs:
        target, doc = doc if isinstance(doc, tuple) else (P, doc)
        usage.collect(store, doc, target, SINCE, UNTIL, list(recorded))
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {
        k: (r, u)
        for n, k, r, u in rules.results(store)
        if n == "nomos.norms.usage.unused_permissions"
    }


EDITOR_GRANT = f"gcp:grant:{P}:roles/editor:serviceAccount:{SA}"
GROUP_GRANT = f"gcp:grant:{P}:roles/editor:group:ops@example.org"
ORG_GRANT = f"gcp:grant:organizations/1:roles/editor:serviceAccount:{SA}"


def only(found):
    """The deploy account's editor role on the project."""
    return found[EDITOR_GRANT]


def test_an_unused_permission_of_a_role_is_excess(store, opa):  # noqa: F811
    result, unknown = only(results(store, opa, behaviour()))
    assert (result, unknown) == ("deviates", [])
    finding = store.conn.execute("SELECT kind FROM finding").fetchall()
    assert finding == [("excess",)]


def test_a_role_used_whole_conforms(store, opa):  # noqa: F811
    assert only(results(store, opa, behaviour(used=EDITOR))) == ("conforms", [])


def test_what_the_log_does_not_record_is_unknown_not_unused(store, opa):  # noqa: F811
    result, unknown = only(results(store, opa, behaviour(), recorded=()))
    assert result == "unknown"
    assert unknown == ["undecided: 2 of the role's permissions are ones the log does not record"]


def test_a_project_whose_log_was_not_read_is_unknown(store, opa):  # noqa: F811
    result, unknown = only(results(store, opa))
    assert result == "unknown"
    assert unknown == [
        "undecided: the audit logs of 1 of the 1 places the role holds on have not been read"
    ]


def test_a_later_window_replaces_the_earlier(store, opa):  # noqa: F811
    assert only(results(store, opa, behaviour(), behaviour(used=EDITOR)))[0] == "conforms"
    held = store.conn.execute(
        "SELECT count(*) FROM item i JOIN dict_graph g ON g.id = i.g "
        "WHERE g.name = %s AND i.class = 'Usage'",
        (usage.GRAPH,),
    ).fetchone()
    assert held == (1,)


def test_the_command_reads_petrifys_file(store, tmp_path, monkeypatch, capsys):
    import json

    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    path = tmp_path / "behaviour.json"
    path.write_text(json.dumps(behaviour()))
    args = ["collect", "usage", P, "--file", str(path), "--since", "2026-11-01"]
    assert cli.main([*args, "--until", "2026-11-30"]) == 0
    out = capsys.readouterr().out
    assert f"usage:gcp:{P}: 1 service accounts" in out
    assert "not recorded by the log: *" in out and "1 people's use not read" in out
    assert cli.main([*args, "--until", "2026-11-30", "--recorded", "data-access"]) == 0
    assert "not recorded" not in capsys.readouterr().out
    # Without the window, and with use outside it.
    assert cli.main(args) == 2
    assert cli.main([*args, "--until", "2026-11-05"]) == 2
    assert "outside the window" in capsys.readouterr().err


def nobody():
    """A log in which nobody did anything."""
    return behaviour(subjects=[], first=None, last=None)


def test_a_role_on_the_organisation_needs_every_log_under_it(store, opa):  # noqa: F811
    on_org = {"cloudresourcemanager/v3/organizations/1:getIamPolicy": {"bindings": [
        {"role": "roles/editor", "members": [f"serviceAccount:{SA}"]}]}}  # fmt: skip
    # Only the project's log: the organisation's and the folder's are not read.
    found = results(store, opa, behaviour(), project=on_org)
    assert found[ORG_GRANT] == (
        "unknown",
        ["undecided: the audit logs of 2 of the 3 places the role holds on have not been read"],
    )


def test_a_role_on_the_organisation_counts_use_anywhere_under_it(store, opa):  # noqa: F811
    on_org = {"cloudresourcemanager/v3/organizations/1:getIamPolicy": {"bindings": [
        {"role": "roles/editor", "members": [f"serviceAccount:{SA}"]}]}}  # fmt: skip
    logs = [behaviour(), ("folders/77", nobody()), ("organizations/1", nobody())]
    found = results(store, opa, *logs, project=on_org)
    assert found[ORG_GRANT] == ("deviates", [])
    reasons = [
        d["reason"]
        for (ds,) in store.conn.execute(
            "SELECT deviations FROM evaluation WHERE result = 'deviates'"
        )
        for d in ds
    ]
    assert any(
        "used 1 of the 3 permissions of roles/editor here and the 2 under it from "
        "2026-11-01 to 2026-11-30" in r
        for r in reasons
    ), reasons


def test_a_groups_service_accounts_are_its_use(store, opa):  # noqa: F811
    only_accounts = {
        f"{API}/groups/g-ops/members": {"members": [{"id": "g-eng", "type": "GROUP"}]},
        f"{API}/groups/g-eng/members": {"members": [
            {"id": "77", "type": "USER", "email": SA}]},
    }  # fmt: skip
    found = results(store, opa, behaviour(), people=only_accounts)
    assert found[GROUP_GRANT] == ("deviates", [])
    found = results(store, opa, behaviour(used=EDITOR), people=only_accounts)
    assert found[GROUP_GRANT] == ("conforms", [])


def test_a_group_with_people_in_it_is_unknown(store, opa):  # noqa: F811
    # ana, and deploy through eng; and pat, from outside.
    found = results(store, opa, behaviour(), people={})
    assert found[GROUP_GRANT] == (
        "unknown",
        [
            "undecided: 3 of those it grants to are people or outside the directory, "
            "whose use is not read"
        ],
    )


def test_a_group_nobody_has_read_is_unknown(store, opa):  # noqa: F811
    result, unknown = results(store, opa, behaviour())[GROUP_GRANT]
    assert result == "unknown" and "needs.members" in unknown


def test_a_log_may_be_a_folders_or_the_organisations():
    r = usage.read(nobody(), "folders/77", SINCE, UNTIL)
    assert r.scope == "usage:gcp:folders/77"
    assert said(r, "gcp:folder:77") == {"folder_id": ["77"]}
    assert said(r, "usage:gcp:folders/77")["on"] == ["gcp:folder:77"]
    r = usage.read(nobody(), "organizations/1", SINCE, UNTIL)
    assert said(r, "gcp:organization:1") == {"organization_id": ["1"]}
    for bad in ("folders/x", "projects/p", ""):
        with pytest.raises(usage.Unreadable, match="not a project ID"):
            usage.read(nobody(), bad, SINCE, UNTIL)


ROLE_ARN = f"arn:aws:iam::{ACCT}:role/service-role/app"
BEFORE = datetime(2026, 10, 1, tzinfo=UTC)
APP_GRANT = f"aws:role_policy:{ACCT}:app:{APP_POLICY}"
QUEUE_GRANT = f"aws:role_policy:{ACCT}:app:inline:queue"


def cloudtrail(used=("sqs:SendMessage", "ec2:DescribeInstances")):
    """What `petrify show --json` writes of the account's CloudTrail: the app
    role's calls; and an administrator's and a user's, which are people's
    or may be."""
    return {
        "petrify": "behavior", "version": 1, "provider": "aws", "formats": ["cloudtrail"],
        "first": "2026-11-02T08:00:00Z", "last": "2026-11-20T09:30:00Z",
        "subjects": [
            {"subject": ROLE_ARN, "events": 9, "allowed": [
                {"permission": p, "calls": 3, "resources": [resource("*", "2026-11-20T09:30:00Z")]}
                for p in used], "denied": []},
            {"subject": f"arn:aws:iam::{ACCT}:role/admin", "events": 2,
             "allowed": [{"permission": "iam:CreateUser", "calls": 1, "resources": []}]},
            {"subject": f"arn:aws:iam::{ACCT}:user/ana", "events": 1, "allowed": []},
        ],
        "limits": [
            {"format": "cloudtrail", "id": "data-events", "permissions": ["s3:*Object*", "lambda:InvokeFunction"],
             "text": "Data events ... are recorded only if the trail is set to record them"},
            {"format": "cloudtrail", "id": "no-call-of-its-own", "permissions": ["iam:PassRole"],
             "text": "iam:PassRole above all, are never recorded"}],
        "notes": [],
    }  # fmt: skip


def aws_results(store, opa, *docs, read_account=True, recorded=(), **over):  # noqa: F811
    """`over` changes what AWS says; read before the window began, so its
    trails speak for it."""
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    if read_account:
        aws.collect(store, aws.dict_fetch(aws_recorded(**over)), observed_at=BEFORE)
        aws.collect(store, aws.dict_fetch(aws_recorded(**over)))
    readings = [usage.collect(store, doc, ACCT, SINCE, UNTIL, list(recorded))[1] for doc in docs]
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    found = {
        k: (r, u) for n, k, r, u in rules.results(store) if n == "nomos.norms.usage.unused_actions"
    }
    return found, readings


def test_an_aws_workload_role_is_read_and_no_one_else():
    r = usage.read(cloudtrail(), ACCT, SINCE, UNTIL, workloads={f"{ACCT}/app"})
    assert r.scope == f"usage:aws:{ACCT}" and (r.accounts, r.not_workloads) == (1, 2)
    assert said(r, f"aws:account:{ACCT}") == {"account_id": [ACCT]}
    assert said(r, f"aws:iam_role:{ACCT}:app") == {"iam_role": [f"{ACCT}/app"]}
    profile = said(r, f"usage:aws:{ACCT}:{ACCT}/app")
    assert sorted(profile["used"]) == ["ec2:DescribeInstances", "sqs:SendMessage"]
    assert profile["of"] == [f"aws:iam_role:{ACCT}:app"]
    assert said(r, f"usage:aws:{ACCT}")["unrecorded"] == [
        "iam:PassRole",
        "lambda:InvokeFunction",
        "s3:*Object*",
    ]
    assert not any("admin" in a.s_key or "ana" in a.s_key for a in r.assertions)
    # Not known to be a workload's, the role is not read either.
    assert usage.read(cloudtrail(), ACCT, SINCE, UNTIL).accounts == 0
    with pytest.raises(usage.Unreadable, match="not an AWS account ID"):
        usage.read(cloudtrail(), P, SINCE, UNTIL)


def test_an_unused_action_of_a_workload_role_is_excess(store, opa):  # noqa: F811
    found, (reading,) = aws_results(store, opa, cloudtrail())
    assert reading.accounts == 1
    assert found[APP_GRANT] == ("deviates", [])
    assert found[QUEUE_GRANT] == ("conforms", [])
    # Roles people may assume are not judged at all.
    assert not any(":admin:" in k for k in found)
    (reason,) = [
        d["reason"]
        for (ds,) in store.conn.execute(
            "SELECT deviations FROM evaluation WHERE result = 'deviates'"
        )
        for d in ds
        if "app-policy" in d["reason"]
    ]
    assert reason == (
        "role app used 1 of the 2 actions and patterns policy app-policy allows, "
        "from 2026-11-01 to 2026-11-30; unused: s3:getbuckettagging"
    )


def test_an_aws_role_whose_log_was_not_read_is_unknown(store, opa):  # noqa: F811
    found, _ = aws_results(store, opa)
    assert found[APP_GRANT] == (
        "unknown",
        ["undecided: the audit log of the account the role is in has not been read"],
    )


def test_a_role_aws_has_not_described_is_not_read(store, opa):  # noqa: F811
    _, (reading,) = aws_results(store, opa, cloudtrail(), read_account=False)
    assert (reading.accounts, reading.not_workloads) == (0, 3)


def test_the_command_reads_an_aws_accounts_log(store, tmp_path, monkeypatch, capsys):
    import json

    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    aws.collect(store, aws.dict_fetch(aws_recorded()))
    path = tmp_path / "cloudtrail.json"
    path.write_text(json.dumps(cloudtrail()))
    args = ["collect", "usage", ACCT, "--file", str(path), "--since", "2026-11-01"]
    assert cli.main([*args, "--until", "2026-11-30", "--recorded", "data-events"]) == 0
    out = capsys.readouterr().out
    assert f"usage:aws:{ACCT}: 1 workload roles" in out
    assert "not recorded by the log: iam:PassRole" in out
    assert "2 users and roles not known to be workloads', not read" in out


def test_the_trails_say_what_the_log_could_show(store, opa):  # noqa: F811
    _, (reading,) = aws_results(store, opa, cloudtrail())
    # Every bucket's object events are recorded; Lambda's are not.
    assert reading.coverage == "trails"
    assert reading.unrecorded == ["iam:PassRole", "lambda:InvokeFunction"]


def test_a_trail_in_one_region_shows_no_absence(store, opa):  # noqa: F811
    found, (reading,) = aws_results(store, opa, cloudtrail(), **trails(multi_region=False))
    assert "*" in reading.unrecorded
    assert found[APP_GRANT][0] == "unknown"


def test_a_trail_that_does_not_deliver_shows_no_absence(store, opa):  # noqa: F811
    status = {f"cloudtrail:GetTrailStatus Name={AWS_TRAIL}": {
        "IsLogging": True, "LatestDeliveryError": "NoSuchBucket"}}  # fmt: skip
    found, (reading,) = aws_results(store, opa, cloudtrail(), **status)
    assert "*" in reading.unrecorded
    assert found[APP_GRANT][0] == "unknown"


def test_what_the_trails_did_not_record_cannot_be_declared(store, opa):  # noqa: F811
    with pytest.raises(usage.Unreadable, match="have not recorded every data event"):
        aws_results(store, opa, cloudtrail(), recorded=["data-events"])


def test_trails_seen_only_since_the_window_began_do_not_speak_for_it(store):
    aws.collect(store, aws.dict_fetch(aws_recorded()))  # now: after the window
    _, reading = usage.collect(store, cloudtrail(), ACCT, SINCE, UNTIL, ["data-events"])
    assert reading.coverage == "declared" and reading.unrecorded == ["iam:PassRole"]


def test_the_narrower_grant_is_proposed(store, opa, capsys, monkeypatch):  # noqa: F811
    from nomos import cli, narrow
    from tests.conftest import TEST_DSN

    aws_results(store, opa, cloudtrail())
    rows = store.conn.execute("SELECT id, norm, deviations FROM finding").fetchall()
    ((ident, norm_, deviations),) = [r for r in rows if "app-policy" in str(r[2])]
    (p,) = narrow.proposals(norm_, deviations, narrow.namer(store))
    assert p["change"] == "replace" and p["drop"] == 1
    assert p["keep"] == ["ec2:DescribeInstances"] and p["keep_unseen"] == []
    assert p["write_with"] == "petrify generate LOG --subject app"
    assert p["approved_by"] == f"the owner of aws:account:{ACCT}"
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["narrower", str(ident)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"Replace app-policy held by app on aws:account:{ACCT} with a policy")
    assert "  keep ec2:DescribeInstances" in out and "Nomos does not apply it" in out
    assert narrow.proposals("nomos.norms.aws.root_account", deviations) == []


def test_a_grant_nothing_of_was_used_is_proposed_for_removal():
    from nomos import narrow

    n = {"grant": "roles/editor", "to": "group:ops@x.org", "on": "gcp:project:p",
         "keep": [], "keep_unseen": [], "drop": 3}  # fmt: skip
    (p,) = narrow.proposals("nomos.norms.usage.unused_permissions", [{"narrower": n}])
    assert p["change"] == "remove" and "write_with" not in p
    n |= {"keep": ["a.b.get"]}
    (p,) = narrow.proposals("nomos.norms.usage.unused_permissions", [{"narrower": n}])
    assert p["write_with"].endswith("once for each account in the group")


def test_a_persons_use_is_read_only_where_asked_and_kept_narrow():
    r = usage.read(behaviour(), P, SINCE, UNTIL, people=True)
    assert (r.people_read, r.people) == (1, 0)
    assert said(r, f"usage:gcp:{P}")["people_read"] == [True]
    # What was used and the day it last was: no resources, nothing refused.
    assert said(r, f"usage:gcp:{P}:ana@example.org") == {
        "of": ["gcp:person:ana@example.org"], "on": [f"gcp:project:{P}"],
        "personal": [True], "used": ["resourcemanager.projects.delete"]}  # fmt: skip
    # Not on AWS: CloudTrail names the role a person assumed, not them.
    aws_doc = cloudtrail()
    assert said(usage.read(aws_doc, ACCT, SINCE, UNTIL, people=True), f"usage:aws:{ACCT}")[
        "people_read"
    ] == [False]


def test_a_persons_use_is_read_by_the_owner_the_person_and_audit(store, opa, issuer):  # noqa: F811
    from nomos import authority, feeds, route, tools
    from tests.test_auth import principal

    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    # dana owns the project; ana is its owner in IAM, and used nothing of it.
    labelled = {f"cloudresourcemanager/v3/projects/{P}": {"labels": {"owner": "dana"}}}
    fetch = gcp.dict_fetch(project_recorded(**ROLES, **labelled))
    gcp.collect(store, fetch, P, owner_domain="example.org")
    doc = behaviour()
    doc["subjects"][1]["allowed"] = []
    usage.collect(store, doc, P, SINCE, UNTIL, ["data-access"], people=True)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    ((fid, item, deviations),) = [
        r
        for r in store.conn.execute("SELECT id, item, deviations FROM finding")
        if authority.personal(r[2]) and r[2][0]["reason"].startswith("user:Ana@")
    ]
    assert deviations[0]["reason"].startswith("user:Ana@Example.org used 0 of the 1")

    def scope(name):
        return authority.scope(store, principal(store, issuer, email=f"{name}@example.org"))

    bo = principal(store, issuer, email="bo@example.org").person
    cy = principal(store, issuer, email="cy@example.org").person
    now = store.clock()
    store.conn.execute("INSERT INTO role VALUES (%s, 'nomos_owner', %s)", (bo, now))
    store.conn.execute("INSERT INTO role VALUES (%s, 'auditor', %s)", (cy, now))
    (profile,) = [
        r[0]
        for r in store.conn.execute(
            "SELECT id FROM item WHERE type = 'gcp_personal_usage' AND g = %s",
            (store.graph(reconcile.VIEW),),
        )
    ]
    for name, sees in (("dana", True), ("ana", True), ("cy", True), ("bo", False)):
        s = scope(name)
        assert s.sees_finding(item, "nomos.norms.usage.unused_permissions", True) is sees, name
        assert s.sees(profile) is sees, name
    # A Nomos owner sees everything else, and is told the finding is not there.
    assert scope("bo").everything
    p = principal(store, issuer, email="bo@example.org")
    with pytest.raises(tools.ToolError):
        tools.call(store, p, "get_finding", {"finding": f"fnd_{feeds.b32(fid)}"})
    listed = tools.call(store, p, "list_findings", {"state": "all"})["findings"]
    assert f"fnd_{feeds.b32(fid)}" not in [f["id"] for f in listed]
    # Never in a feed; sent to the owner of what the grant is on, and no one else.
    assert f"fnd_{feeds.b32(fid)}" not in feeds._findings(store)
    plan = route.route(store, route.Printed(), dry_run=True)["plan"]
    (sent,) = [(e, n.to) for e, n, *_ in plan if n.finding == fid]
    assert sent[0] == "sent" and sent[1].label.endswith("dana@example.org")
