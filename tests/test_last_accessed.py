from __future__ import annotations

from nomos import reconcile, rules
from nomos.collect import aws, last_accessed
from tests.test_aws import ACCT, APP_POLICY
from tests.test_aws import readings as aws_readings
from tests.test_aws import recorded as aws_recorded
from tests.test_gcp import NORMS
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

APP = f"arn:aws:iam::{ACCT}:role/service-role/app"
ADMIN = f"arn:aws:iam::{ACCT}:role/admin"
APP_GRANT = f"aws:role_policy:{ACCT}:app:{APP_POLICY}"
QUEUE_GRANT = f"aws:role_policy:{ACCT}:app:inline:queue"
ADMIN_GRANT = f"aws:role_policy:{ACCT}:admin:{APP_POLICY}"
NORM = "nomos.norms.usage.unused_services"


def service(ns, last=None, **more):
    out = {"ServiceName": ns.upper(), "ServiceNamespace": ns, "TotalAuthenticatedEntities": 2}
    if last:
        out |= {
            "LastAuthenticated": last,
            "LastAuthenticatedEntity": "x",
            "LastAuthenticatedRegion": "eu-west-1",
        }
    return out | more


def jobs(**summaries):
    """IAM's summary of each role named, by role ARN: a job asked for and
    done. app called sqs and ec2 lately and s3 never; admin called nothing."""
    summaries = {
        APP: [service("s3"), service("sqs", "2026-11-20T09:30:00Z"), service("ec2", "2026-11-02T08:00:00Z")],
        ADMIN: [service("s3"), service("ec2")],
    } | summaries  # fmt: skip
    out = {}
    for n, (arn, services) in enumerate(summaries.items()):
        out[f"iam:GenerateServiceLastAccessedDetails Arn={arn}"] = {"JobId": f"j{n}"}
        out[f"iam:GetServiceLastAccessedDetails JobId=j{n}"] = {
            "JobStatus": "COMPLETED",
            "JobCompletionDate": "2026-11-30T12:00:00Z",
            "ServicesLastAccessed": services,
        }
    return out


def admin_attached():
    """admin, which people in the account may assume, with app-policy too."""
    return {"iam:ListAttachedRolePolicies RoleName=admin": {"AttachedPolicies": [
        {"PolicyName": "app-policy", "PolicyArn": APP_POLICY}]}}  # fmt: skip


def read(store, people=False, **over):
    recording = aws_recorded(**admin_attached(), **jobs(), **over)
    aws.collect(store, aws.dict_fetch(recording))
    return last_accessed.collect(store, aws.dict_fetch(recording), people)[1]


def test_iams_account_of_a_workload_role_is_kept_and_no_more(store):
    r = read(store)
    assert r.scope == f"usage:aws:{ACCT}/last_accessed"
    assert (r.roles, r.people, r.people_read) == (1, 1, 0)
    assert said(r, f"aws:iam_role:{ACCT}:app") == {"iam_role": [f"{ACCT}/app"]}
    profile = said(r, f"{r.scope}:app")
    assert profile.pop("service_reported") == ["s3", "sqs", "ec2"]
    assert profile == {
        "of": [f"aws:iam_role:{ACCT}:app"],
        "on": [f"aws:account:{ACCT}"],
        "reported": ["2026-11-30"],
        "service_last_used": [["sqs", "2026-11-20"], ["ec2", "2026-11-02"]],
    }
    # No region, entity or count; nothing of admin, which people may
    # assume, nor of the role AWS made for itself.
    assert not any("admin" in a.s_key or "Support" in a.s_key for a in r.assertions)


def test_a_role_people_may_assume_is_read_only_when_asked_and_is_theirs(store):
    r = read(store, people=True)
    assert (r.roles, r.people, r.people_read) == (1, 0, 1)
    assert said(r, f"{r.scope}:admin")["personal"] == [True]
    assert "personal" not in said(r, f"{r.scope}:app")


def test_a_job_refused_failed_or_not_done_is_not_read():
    roles = [last_accessed.Role("app", APP, True, False)]
    refused = {
        f"iam:GenerateServiceLastAccessedDetails Arn={APP}": {"Error": {"Code": "AccessDenied"}}
    }
    failed = jobs()
    failed["iam:GetServiceLastAccessedDetails JobId=j0"] = {"JobStatus": "FAILED"}
    pending = jobs()
    pending["iam:GetServiceLastAccessedDetails JobId=j0"] = {"JobStatus": "IN_PROGRESS"}
    waited = []
    for recording in (refused, failed, pending):
        r = last_accessed.read(
            aws.dict_fetch(recording), ACCT, roles, wait=waited.append, attempts=3
        )
        assert r.roles == 0 and r.unread == [f"iam:GenerateServiceLastAccessedDetails Arn={APP}"]
        assert not any(a.s_key.endswith(":app") for a in r.assertions)
    assert waited == [2.0, 2.0]


def test_a_job_is_waited_for_and_read_to_its_last_page():
    roles = [last_accessed.Role("app", APP, True, False)]
    answers = iter([
        {"JobStatus": "IN_PROGRESS"},
        {"JobStatus": "COMPLETED", "JobCompletionDate": "2026-11-30T12:00:00Z",
         "ServicesLastAccessed": [service("s3")], "IsTruncated": True, "Marker": "m"},
    ])  # fmt: skip

    def fetch(service_, operation, **params):
        if operation == "GenerateServiceLastAccessedDetails":
            return {"JobId": "j"}
        if params.get("Marker") == "m":
            return {"JobStatus": "COMPLETED", "JobCompletionDate": "2026-11-30T12:00:00Z",
                    "ServicesLastAccessed": [service("sqs", "2026-11-01T00:00:00Z")]}  # fmt: skip
        return next(answers)

    r = last_accessed.read(fetch, ACCT, roles, wait=lambda s: None)
    assert said(r, f"{r.scope}:app")["service_reported"] == ["s3", "sqs"]


def results(store, opa, people=False):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    read(store, people)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {k: (r, u) for n, k, r, u in rules.results(store) if n == NORM}


def test_a_service_the_role_did_not_call_is_excess(store, opa):  # noqa: F811
    found = results(store, opa)
    assert found[APP_GRANT] == ("deviates", [])  # s3 never called
    assert found[QUEUE_GRANT] == ("conforms", [])  # sqs called
    (u,) = found[ADMIN_GRANT][1]
    assert found[ADMIN_GRANT][0] == "unknown" and "with their use" in u
    ((deviations,),) = store.conn.execute(
        "SELECT deviations FROM finding WHERE norm = %s", (NORM,)
    ).fetchall()
    (d,) = deviations
    assert d["level"] == "service" and d["personal"] is False
    assert d["reason"].endswith("by IAM's account of its use; not called: s3")


def test_a_role_people_may_assume_gives_a_personal_finding(store, opa):  # noqa: F811
    found = results(store, opa, people=True)
    assert found[ADMIN_GRANT] == ("deviates", [])
    rows = store.conn.execute("SELECT deviations FROM finding WHERE norm = %s", (NORM,)).fetchall()
    personal = sorted(d["personal"] for (ds,) in rows for d in ds)
    assert personal == [False, True]


def test_the_narrower_grant_drops_the_services_not_called(store, opa, capsys, monkeypatch):  # noqa: F811
    from nomos import cli, narrow
    from tests.conftest import TEST_DSN

    results(store, opa)
    ((ident, deviations),) = store.conn.execute(
        "SELECT id, deviations FROM finding WHERE norm = %s", (NORM,)
    ).fetchall()
    (p,) = narrow.proposals(NORM, deviations, narrow.namer(store))
    assert p["change"] == "replace" and p["drop_services"] == ["s3"]
    assert p["keep"] == ["ec2:describe*"]
    assert p["write_with"].startswith("remove the actions of s3 from app-policy")
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["narrower", str(ident)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"Narrow app-policy held by app on aws:account:{ACCT} to the services")


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    import json

    from nomos import cli
    from tests.conftest import TEST_DSN

    path = tmp_path / "aws.json"
    path.write_text(json.dumps(aws_recorded(**admin_attached(), **jobs())))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "aws", "--file", str(path)]) == 0
    assert cli.main(["collect", "aws-last-accessed", "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"usage:aws:{ACCT}/last_accessed: 1 workload roles" in out
    assert "1 roles people may assume not read (DESIGN 6.8; --people)" in out


def test_every_job_is_asked_for_first_and_waited_for_together():
    worker = f"arn:aws:iam::{ACCT}:role/worker"
    roles = [last_accessed.Role("app", APP, True, False),
             last_accessed.Role("worker", worker, True, False)]  # fmt: skip
    calls, rounds = [], {"j0": 0, "j1": 0}

    def fetch(service_, operation, **params):
        calls.append(operation)
        if operation == "GenerateServiceLastAccessedDetails":
            return {"JobId": "j0" if params["Arn"] == APP else "j1"}
        job = params["JobId"]
        rounds[job] += 1
        # app's job is done at once; worker's on the third look.
        if job == "j1" and rounds[job] < 3:
            return {"JobStatus": "IN_PROGRESS"}
        return {"JobStatus": "COMPLETED", "JobCompletionDate": "2026-11-30T12:00:00Z",
                "ServicesLastAccessed": [service("s3")]}  # fmt: skip

    waited = []
    r = last_accessed.read(fetch, ACCT, roles, wait=waited.append)
    assert calls[:2] == ["GenerateServiceLastAccessedDetails"] * 2
    assert r.roles == 2 and waited == [2.0, 2.0] and rounds == {"j0": 1, "j1": 3}


def test_a_service_linked_role_is_not_judged(store, opa):  # noqa: F811
    # AWS's Support role, given app-policy too: AWS made it and defines it,
    # and no one in the account can narrow it, so it is neither excess nor
    # unknown, though its use is never read.
    linked = {"iam:ListAttachedRolePolicies RoleName=AWSServiceRoleForSupport": {
        "AttachedPolicies": [{"PolicyName": "app-policy", "PolicyArn": APP_POLICY}]}}  # fmt: skip
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    read(store, **linked)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    found = {k: (r, u) for n, k, r, u in rules.results(store) if n == NORM}
    assert found[f"aws:role_policy:{ACCT}:AWSServiceRoleForSupport:{APP_POLICY}"] == (
        "conforms",
        [],
    )
    assert found[APP_GRANT] == ("deviates", [])


def done(services=()):
    return {"JobStatus": "COMPLETED", "JobCompletionDate": "2026-11-30T12:00:00Z",
            "ServicesLastAccessed": list(services) or [service("s3")]}  # fmt: skip


def many(n):
    return [last_accessed.Role(f"r{i}", f"arn:aws:iam::{ACCT}:role/r{i}", True, False)
            for i in range(n)]  # fmt: skip


def test_throttled_the_rest_are_read_and_the_roles_left_are_named():
    roles = many(4)
    # IAM throttles every start of r1's job, and r2's first two starts and
    # one look at its job; the rest it answers.
    tries = {"r1": 0, "r2": 0, "look": 0}

    def fetch(service_, operation, **params):
        if operation == "GenerateServiceLastAccessedDetails":
            name = params["Arn"].rsplit("/", 1)[-1]
            if name in ("r1", "r2"):
                tries[name] += 1
                if name == "r1" or tries[name] <= 2:
                    raise aws.Throttled(name)
            return {"JobId": f"j-{name}"}
        if params["JobId"] == "j-r2" and tries["look"] == 0:
            tries["look"] += 1
            raise aws.Throttled("look")
        return done()

    waited = []
    r = last_accessed.read(fetch, ACCT, roles, wait=waited.append)
    assert r.roles == 3
    assert r.unread == [f"iam:GenerateServiceLastAccessedDetails Arn=arn:aws:iam::{ACCT}:role/r1"]
    assert tries["r1"] == last_accessed.STARTS
    # Each throttled round waits twice as long as the one before, up to a limit.
    assert waited == [4.0, 8.0, 16.0, 32.0, 60.0, 60.0]


def test_a_round_not_throttled_goes_back_to_the_shortest_wait():
    roles = many(2)
    starts, looks = [], []

    def fetch(service_, operation, **params):
        if operation == "GenerateServiceLastAccessedDetails":
            starts.append(params["Arn"])
            if len(starts) == 1:
                raise aws.Throttled("once")
            return {"JobId": params["Arn"]}
        looks.append(params["JobId"])
        return done() if len(looks) >= 4 else {"JobStatus": "IN_PROGRESS"}

    waited = []
    r = last_accessed.read(fetch, ACCT, roles, wait=waited.append)
    # r0 is throttled and goes behind r1, which IAM starts next round.
    assert starts == [roles[0].arn, roles[1].arn, roles[0].arn] and r.roles == 2
    assert waited[0] == 4.0 and waited[1:] == [2.0] * (len(waited) - 1)


def test_a_recorded_throttle_is_unread_not_fatal():
    roles = many(1)
    recording = {f"iam:GenerateServiceLastAccessedDetails Arn={roles[0].arn}":
                 {"Error": {"Code": "ThrottlingException"}}}  # fmt: skip
    r = last_accessed.read(aws.dict_fetch(recording), ACCT, roles, wait=lambda s: None)
    assert r.unread == [f"iam:GenerateServiceLastAccessedDetails Arn={roles[0].arn}"]
    # Throttled is a kind of refusal: every AWS reader leaves it unread.
    _, iam, _ = aws_readings(**{"iam:ListRoles": {"Error": {"Code": "Throttling"}}})
    assert "workload" in iam.uncovered and iam.refused == ["iam:ListRoles"]


def test_unthrottled_the_time_is_about_the_slowest_jobs():
    roles = many(250)
    looks: dict[str, int] = {}

    def fetch(service_, operation, **params):
        if operation == "GenerateServiceLastAccessedDetails":
            return {"JobId": params["Arn"]}
        looks[params["JobId"]] = looks.get(params["JobId"], 0) + 1
        # Every job is done on the third look.
        return done() if looks[params["JobId"]] >= 3 else {"JobStatus": "IN_PROGRESS"}

    waited = []
    r = last_accessed.read(fetch, ACCT, roles, wait=waited.append)
    assert r.roles == 250 and not r.unread
    # Three batches of at most 100, a round apart: two rounds more than one
    # job alone would take, however many roles there are past that.
    assert waited == [2.0] * 4 and set(looks.values()) == {3}
