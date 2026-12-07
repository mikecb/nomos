from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

import pytest

from nomos import rules
from nomos.collect import aws
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

NORMS = Path(__file__).parents[1] / "norms" / "aws"
ACCT = "111122223333"
KEY = f"aws:account:{ACCT}"
TLS_ONLY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::logs", "arn:aws:s3:::logs/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
    ],
}  # fmt: skip
NO_BLOCK = {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}
ON = {"PublicAccessBlockConfiguration": dict.fromkeys(
    ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"], True)}  # fmt: skip


APP_POLICY = f"arn:aws:iam::{ACCT}:policy/app-policy"


def trust(**principal):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}  # fmt: skip


def role(name, path="/", **principal):
    return {"RoleName": name, "Path": path, "Arn": f"arn:aws:iam::{ACCT}:role{path}{name}",
            "AssumeRolePolicyDocument": trust(**principal)}  # fmt: skip


def roles():
    """app, a workload's role (EC2 assumes it), with a managed policy and an
    inline one; admin, which people in the account may assume; and a role
    AWS made for itself."""
    return {
        "iam:ListRoles": {"Roles": [
            role("app", "/service-role/", Service="ec2.amazonaws.com"),
            role("admin", AWS=f"arn:aws:iam::{ACCT}:root"),
            role("AWSServiceRoleForSupport", "/aws-service-role/support.amazonaws.com/",
                 Service="support.amazonaws.com")]},
        "iam:ListAttachedRolePolicies RoleName=app": {"AttachedPolicies": [
            {"PolicyName": "app-policy", "PolicyArn": APP_POLICY}]},
        "iam:ListRolePolicies RoleName=app": {"PolicyNames": ["queue"]},
        "iam:GetRolePolicy PolicyName=queue RoleName=app": {"PolicyDocument": quote(json.dumps(
            {"Statement": {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "*"}}))},
        "iam:ListAttachedRolePolicies RoleName=admin": {"AttachedPolicies": []},
        "iam:ListRolePolicies RoleName=admin": {"PolicyNames": []},
        "iam:ListAttachedRolePolicies RoleName=AWSServiceRoleForSupport": {"AttachedPolicies": []},
        "iam:ListRolePolicies RoleName=AWSServiceRoleForSupport": {"PolicyNames": []},
        f"iam:GetPolicy PolicyArn={APP_POLICY}": {"Policy": {
            "PolicyName": "app-policy", "DefaultVersionId": "v2"}},
        f"iam:GetPolicyVersion PolicyArn={APP_POLICY} VersionId=v2": {"PolicyVersion": {"Document": {
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetBucketTagging", "ec2:Describe*"], "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]}}},
    }  # fmt: skip


TRAIL = f"arn:aws:cloudtrail:us-east-1:{ACCT}:trail/org"
S3_DATA = {"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}


def trails(*selectors, multi_region=True, logging=True):
    """The organisation's trail, in every region, recording management
    events and every bucket's object events."""
    selectors = selectors or ({"ReadWriteType": "All", "IncludeManagementEvents": True,
                               "DataResources": [S3_DATA]},)  # fmt: skip
    return {
        "cloudtrail:DescribeTrails": {"trailList": [
            {"Name": "org", "TrailARN": TRAIL, "HomeRegion": "us-east-1",
             "IsMultiRegionTrail": multi_region, "IsOrganizationTrail": True}]},
        f"cloudtrail:GetTrailStatus Name={TRAIL}": {"IsLogging": logging},
        f"cloudtrail:GetEventSelectors TrailName={TRAIL}": {"EventSelectors": list(selectors)},
    }  # fmt: skip


def recorded(**over):
    """One account as AWS would describe it: root has a key and no MFA, the
    password policy is short, the account blocks public access.

    ana signs in without MFA and has an old key; cy signs in with MFA; the
    deploy user cannot sign in and has a new key and an old inactive one.
    `logs` refuses plain HTTP; `public` has no policy and no block of its own.
    """
    out = {
        "sts:GetCallerIdentity": {"Account": ACCT},
        "iam:GetAccountSummary": {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}},
        "iam:GetAccountPasswordPolicy": {"PasswordPolicy": {"MinimumPasswordLength": 8}},
        f"s3control:GetPublicAccessBlock AccountId={ACCT}": ON,
        "iam:ListUsers": {"Users": [
            {"UserName": n, "Arn": f"arn:aws:iam::{ACCT}:user/{n}"} for n in ("ana", "cy", "deploy")]},
        "iam:GetLoginProfile UserName=ana": {"LoginProfile": {"UserName": "ana"}},
        "iam:GetLoginProfile UserName=cy": {"LoginProfile": {"UserName": "cy"}},
        "iam:GetLoginProfile UserName=deploy": {"Error": {"Code": "NoSuchEntity"}},
        "iam:ListMFADevices UserName=ana": {"MFADevices": []},
        "iam:ListMFADevices UserName=cy": {"MFADevices": [{"SerialNumber": "x"}]},
        "iam:ListMFADevices UserName=deploy": {"MFADevices": []},
        "iam:ListAccessKeys UserName=ana": {"AccessKeyMetadata": [
            {"AccessKeyId": "AKIAOLD", "Status": "Active", "CreateDate": "2026-06-01T10:00:00Z"}]},
        "iam:ListAccessKeys UserName=cy": {"AccessKeyMetadata": []},
        "iam:ListAccessKeys UserName=deploy": {"AccessKeyMetadata": [
            {"AccessKeyId": "AKIANEW", "Status": "Active", "CreateDate": "2026-11-20T10:00:00Z"},
            {"AccessKeyId": "AKIADEAD", "Status": "Inactive", "CreateDate": "2025-01-01T10:00:00Z"}]},
        "iam:ListUserTags UserName=ana": {"Tags": [{"Key": "Owner", "Value": "Ana@Example.org"}]},
        "iam:ListUserTags UserName=cy": {"Tags": [{"Key": "owner", "Value": "platform team"}]},
        "iam:ListUserTags UserName=deploy": {"Tags": []},
        "s3:ListBuckets": {"Buckets": [{"Name": "logs"}, {"Name": "public"}]},
        "s3:GetBucketTagging Bucket=logs": {"TagSet": [{"Key": "owner", "Value": "dana@example.org"}]},
        "s3:GetBucketTagging Bucket=public": {"Error": {"Code": "NoSuchTagSet"}},
        "s3:GetPublicAccessBlock Bucket=logs": ON,
        "s3:GetPublicAccessBlock Bucket=public": NO_BLOCK,
        "s3:GetBucketPolicy Bucket=logs": {"Policy": json.dumps(TLS_ONLY)},
        "s3:GetBucketPolicy Bucket=public": {"Error": {"Code": "NoSuchBucketPolicy"}},
        **roles(),
        **trails(),
    }  # fmt: skip
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def readings(**over):
    settings, iam, s3, *_ = aws.read_account(aws.dict_fetch(recorded(**over)))
    return settings, iam, s3


def test_an_account_is_read_as_facts():
    settings, iam, s3 = readings()
    assert [r.scope for r in (settings, iam, s3)] == [KEY, f"{KEY}/iam", f"{KEY}/s3"]
    assert said(settings, KEY) == {
        "account_id": [ACCT], "root_mfa": [False], "root_has_access_keys": [True],
        "password_policy": [True], "password_minimum_length": [8],
        "password_reuse_prevention": [0],  # not set: nothing is remembered
        "block_public_acls": [True], "ignore_public_acls": [True],
        "block_public_policy": [True], "restrict_public_buckets": [True],
    }  # fmt: skip
    ana = said(iam, f"aws:iam_user:{ACCT}:ana")
    assert (ana["console_access"], ana["mfa_devices"], ana["part_of"]) == ([True], [0], [KEY])
    assert said(iam, f"aws:iam_user:{ACCT}:deploy")["console_access"] == [False]
    old = said(iam, f"aws:access_key:{ACCT}:AKIAOLD")
    assert old == {"key_id": ["AKIAOLD"], "status": ["Active"], "created": ["2026-06-01"],
                   "part_of": [f"aws:iam_user:{ACCT}:ana"]}  # fmt: skip
    assert (iam.users, s3.buckets) == (3, 2)
    public = said(s3, "aws:s3_bucket:public")
    assert public["block_public_acls"] == [False] and public["has_policy"] == [False]
    assert said(s3, "aws:s3_bucket:logs")["denies_insecure_transport"] == [True]
    # Nothing refused; only whether a tag's person has left is not AWS's to say.
    assert not settings.uncovered and iam.uncovered == s3.uncovered == {"active"}


def test_what_aws_says_is_not_there_is_an_answer():
    settings, _, _ = readings(
        **{"iam:GetAccountPasswordPolicy": {"Error": {"Code": "NoSuchEntity"}}}
    )
    assert said(settings, KEY)["password_policy"] == [False] and not settings.uncovered
    assert "password_minimum_length" not in said(settings, KEY)


def test_what_is_refused_is_uncovered_in_its_own_scope_only():
    settings, iam, s3 = readings(**{"s3:ListBuckets": {"Error": {"Code": "AccessDenied"}},
                                    "iam:ListMFADevices UserName=cy": None})  # fmt: skip
    assert "name" in s3.uncovered and "block_public_acls" in s3.uncovered
    assert s3.refused == ["s3:ListBuckets"] and not settings.uncovered
    # Not recorded is refused too; it leaves only what that call would show,
    # and only of the user it was about.
    assert iam.uncovered == {"active"}
    assert iam.uncovered_items == {f"aws:iam_user:{ACCT}:cy": {"mfa_devices"}}
    assert "mfa_devices" not in said(iam, f"aws:iam_user:{ACCT}:cy")


@pytest.mark.parametrize(
    "statement, denies",
    [
        (TLS_ONLY["Statement"][0], True),
        (TLS_ONLY["Statement"][0] | {"Principal": {"AWS": "*"}, "Action": ["s3:*"]}, True),
        (TLS_ONLY["Statement"][0] | {"Condition": {"Bool": {"aws:SecureTransport": False}}}, True),
        (TLS_ONLY["Statement"][0] | {"Effect": "Allow"}, False),
        (TLS_ONLY["Statement"][0] | {"Action": "s3:GetObject"}, False),  # only some requests
        (TLS_ONLY["Statement"][0] | {"Principal": {"AWS": "arn:aws:iam::1:root"}}, False),
        (TLS_ONLY["Statement"][0] | {"Condition": {}}, False),
        # As IAM reads them: a list of everyone, a value as a list, any case.
        (TLS_ONLY["Statement"][0] | {"Principal": {"AWS": ["*"]}}, True),
        (TLS_ONLY["Statement"][0] | {"Condition": {"Bool": {"aws:SecureTransport": ["false"]}}}, True),
        (TLS_ONLY["Statement"][0] | {"Condition": {"Bool": {"AWS:securetransport": "FALSE"}}}, True),
        (TLS_ONLY["Statement"][0] | {"Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}}}, True),
        (TLS_ONLY["Statement"][0] | {"Action": ["S3:*"]}, True),
        # Narrower than every insecure request: none of these is counted.
        (TLS_ONLY["Statement"][0] | {"Condition": {
            "Bool": {"aws:SecureTransport": "false"},
            "StringEquals": {"aws:SourceVpc": "vpc-1"}}}, False),
        (TLS_ONLY["Statement"][0] | {"Condition": {"Bool": {
            "aws:SecureTransport": "false", "aws:ViaAWSService": "false"}}}, False),
        (TLS_ONLY["Statement"][0] | {"Condition": {"Bool": {"aws:SecureTransport": ["false", "true"]}}}, False),
        (TLS_ONLY["Statement"][0] | {"Resource": "arn:aws:s3:::logs"}, False),  # the bucket, no object
        (TLS_ONLY["Statement"][0] | {"Resource": "arn:aws:s3:::other/*"}, False),
        (TLS_ONLY["Statement"][0] | {"Resource": "*"}, True),
        (TLS_ONLY["Statement"][0] | {"NotPrincipal": {"AWS": "arn:aws:iam::1:root"}}, False),
        ({k: v for k, v in TLS_ONLY["Statement"][0].items() if k != "Action"}
         | {"NotAction": "s3:GetObject"}, False),
        ("not a statement", False),
    ],
)  # fmt: skip
def test_refusing_plain_http_is_read_from_the_policy(statement, denies):
    assert aws.denies_insecure_transport({"Statement": [statement]}, "logs") is denies


def by_norm(store):
    out = {}
    for n, k, r, _ in rules.results(store):
        if n.startswith("nomos.norms.aws."):
            out.setdefault(n.removeprefix("nomos.norms.aws."), {})[k] = r
    return out


def test_the_norms_on_one_account(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    aws.collect(store, aws.dict_fetch(recorded()))
    # Every policy read is kept whole, by its hash.
    (kept,) = store.conn.execute(
        "SELECT count(*) FROM document WHERE media_type = 'application/json'"
    ).fetchone()
    assert kept >= 2
    rules.evaluate(store, opa)
    got = by_norm(store)
    assert got["root_account"] == {KEY: "deviates"}
    assert got["password_policy"] == {KEY: "deviates"}
    # Only users who can sign in to the console are asked for MFA.
    assert got["console_mfa"] == {f"aws:iam_user:{ACCT}:ana": "deviates",
                                  f"aws:iam_user:{ACCT}:cy": "conforms"}  # fmt: skip
    # Only active keys; the clock is at 2026-12-01.
    assert got["access_key_age"] == {f"aws:access_key:{ACCT}:AKIAOLD": "deviates",
                                     f"aws:access_key:{ACCT}:AKIANEW": "conforms"}  # fmt: skip
    assert got["bucket_transport"] == {"aws:s3_bucket:logs": "conforms",
                                       "aws:s3_bucket:public": "deviates"}  # fmt: skip
    # `public` has no block of its own, and the account's covers it.
    assert got["bucket_public_access"] == {"aws:s3_bucket:logs": "conforms",
                                           "aws:s3_bucket:public": "conforms"}  # fmt: skip
    assert got["cloudtrail_all_regions"] == {KEY: "conforms"}
    assert got["trail_delivers"] == {f"aws:trail:{TRAIL}": "conforms"}
    titles = {f["norm"]: f for f in rules.findings(store)}
    assert titles["nomos.norms.aws.root_account"]["severity"] == "critical"
    reasons = [d["reason"] for d in titles["nomos.norms.aws.password_policy"]["deviations"]]
    assert sorted(reasons) == ["only the last 0 passwords are refused, fewer than 24",
                               "passwords may be 8 characters, fewer than 14"]  # fmt: skip

    # The account's block is turned off: `public` is now open.
    off = {"PublicAccessBlockConfiguration": {}}
    aws.collect(store, aws.dict_fetch(recorded(**{f"s3control:GetPublicAccessBlock AccountId={ACCT}": off})))  # fmt: skip
    rules.evaluate(store, opa)
    assert by_norm(store)["bucket_public_access"]["aws:s3_bucket:public"] == "deviates"

    # The trail's bucket is deleted: it logs, delivers nothing, and records
    # nothing anyone can read.
    gone = {f"cloudtrail:GetTrailStatus Name={TRAIL}": {
        "IsLogging": True, "LatestDeliveryError": "NoSuchBucket"}}  # fmt: skip
    aws.collect(store, aws.dict_fetch(recorded(**gone)))
    rules.evaluate(store, opa)
    got = by_norm(store)
    assert got["trail_delivers"] == {f"aws:trail:{TRAIL}": "deviates"}
    assert got["cloudtrail_all_regions"] == {KEY: "deviates"}


def test_a_refused_read_is_unknown_and_keeps_what_was_known(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    aws.collect(store, aws.dict_fetch(recorded()))
    rules.evaluate(store, opa)
    refused = {"Error": {"Code": "AccessDenied"}}
    aws.collect(store, aws.dict_fetch(recorded(**{
        "iam:GetAccountPasswordPolicy": refused, "s3:GetBucketPolicy Bucket=logs": refused})))  # fmt: skip
    rules.evaluate(store, opa)
    got = by_norm(store)
    assert got["password_policy"][KEY] == "unknown"
    assert got["bucket_transport"]["aws:s3_bucket:logs"] == "unknown"
    # Refused is not changed: the policy that was read is still held.
    from nomos import reconcile

    view = reconcile.view_item(store, aws.GRAPH, KEY)
    facts = store.attributes([view], ["password_minimum_length"])[view]
    assert [json.loads(v) for v, *_ in facts["password_minimum_length"]] == [8]
    # A finding already open stays open while unknown.
    assert any(f["norm"] == "nomos.norms.aws.password_policy" for f in rules.findings(store))


def test_one_bucket_out_of_reach_leaves_only_that_bucket_unknown(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    aws.collect(store, aws.dict_fetch(recorded()))
    rules.evaluate(store, opa)
    out_of_reach = aws.dict_fetch(recorded())

    def fetch(service, operation, **params):
        if params.get("Bucket") == "logs":
            raise aws.Unreachable(f"{service}:{operation}")
        return out_of_reach(service, operation, **params)

    s3 = [r for _, r in aws.collect(store, fetch)][2]
    assert any(r.startswith("s3:GetBucketPolicy Bucket=logs") for r in s3.refused)
    rules.evaluate(store, opa)
    got = by_norm(store)
    # `public` is still judged; `logs` alone is unknown, naming what was not read.
    assert got["bucket_transport"] == {"aws:s3_bucket:logs": "unknown",
                                       "aws:s3_bucket:public": "deviates"}  # fmt: skip
    assert got["bucket_public_access"] == {"aws:s3_bucket:logs": "unknown",
                                           "aws:s3_bucket:public": "conforms"}  # fmt: skip
    unknown = {k: u for n, k, r, u in rules.results(store)
               if n == "nomos.norms.aws.bucket_transport" and r == "unknown"}  # fmt: skip
    assert any("denies_insecure_transport" in u for u in unknown["aws:s3_bucket:logs"])
    # What was known of `logs` is kept, not closed.
    from nomos import reconcile

    view = reconcile.view_item(store, aws.GRAPH, "aws:s3_bucket:logs")
    facts = store.attributes([view], ["denies_insecure_transport", "owned_by"])[view]
    assert facts["denies_insecure_transport"] and facts["owned_by"]

    # Read again in reach: known again.
    aws.collect(store, aws.dict_fetch(recorded()))
    rules.evaluate(store, opa)
    assert by_norm(store)["bucket_transport"]["aws:s3_bucket:logs"] == "conforms"


def test_responses_recorded_to_a_file(tmp_path):
    path = tmp_path / "account.json"
    path.write_text(json.dumps(recorded()))
    settings, iam, s3, *_ = aws.read_account(aws.file_fetch(str(path)))
    assert (iam.users, s3.buckets) == (3, 2) and said(settings, KEY)["root_mfa"] == [False]


def test_every_aws_norm_names_its_reference(opa):  # noqa: F811
    for n in rules.load_norms(NORMS, opa):
        # Nomos's own norms name no benchmark; a benchmark's name its number.
        if n.meta.get("origin") != "cis":
            assert n.name == "nomos.norms.aws.trail_delivers" and not n.meta.get("references")
            continue
        refs = n.meta["references"]
        assert refs
        for r in refs:
            assert r["benchmark"] == "CIS Amazon Web Services Foundations Benchmark"
            assert r["version"] == "3.0.0" and r["recommendation"]


def test_boto3_reads_every_page_and_says_what_was_refused():
    import boto3
    from botocore.stub import Stubber

    session = boto3.Session(
        aws_access_key_id="x", aws_secret_access_key="x", region_name="us-east-1"
    )
    iam, s3 = session.client("iam"), session.client("s3")
    fetch = aws.boto3_fetch(clients={"iam": iam, "s3": s3})
    user = {"Path": "/", "UserId": "AIDAEXAMPLE000000001", "CreateDate": "2026-01-01T00:00:00Z"}
    with Stubber(iam) as si, Stubber(s3) as ss:
        si.add_response("list_users", {"Users": [user | {"UserName": "a", "Arn": "arn:aws:iam::1:user/a"}],
                                       "IsTruncated": True, "Marker": "m"})  # fmt: skip
        si.add_response("list_users", {"Users": [user | {"UserName": "b", "Arn": "arn:aws:iam::1:user/b"}],
                                       "IsTruncated": False}, {"Marker": "m"})  # fmt: skip
        si.add_client_error("get_login_profile", "NoSuchEntity", http_status_code=404)
        ss.add_client_error("get_bucket_policy", "AccessDenied", http_status_code=403)
        ss.add_client_error("get_bucket_location", "NoSuchBucket", http_status_code=404)

        got = fetch("iam", "ListUsers")
        assert [u["UserName"] for u in got["Users"]] == ["a", "b"]  # both pages
        with pytest.raises(aws.Missing):
            fetch("iam", "GetLoginProfile", UserName="b")
        with pytest.raises(aws.Refused):
            fetch("s3", "GetBucketPolicy", Bucket="logs")
        # Anything else is an error, not an answer.
        from botocore.exceptions import ClientError

        with pytest.raises(ClientError):
            fetch("s3", "GetBucketLocation", Bucket="gone")


def test_buckets_are_reached_at_the_regional_host_not_their_own():
    import boto3

    session = boto3.Session(
        aws_access_key_id="x", aws_secret_access_key="x", region_name="us-east-1"
    )
    s3 = aws.s3_ready_client(session, "s3")
    sent = []

    def stop(request, **_):
        sent.append(request.url)
        raise RuntimeError("not sent")

    s3.meta.events.register("before-send.s3.GetBucketPolicy", stop)
    with pytest.raises(RuntimeError):
        s3.get_bucket_policy(Bucket="logs")
    assert sent == ["https://s3.amazonaws.com/logs?policy"]


def test_a_bucket_in_a_region_the_network_does_not_allow_is_uncovered():
    import boto3
    from botocore.exceptions import EndpointConnectionError

    session = boto3.Session(
        aws_access_key_id="x", aws_secret_access_key="x", region_name="us-east-1"
    )
    s3 = aws.s3_ready_client(session, "s3")

    def blocked(request, **_):
        # As the proxy answers S3's redirect to the bucket's own region.
        raise EndpointConnectionError(endpoint_url="https://s3.eu-west-1.amazonaws.com/far")

    s3.meta.events.register("before-send.s3.GetBucketPolicy", blocked)
    fetch = aws.boto3_fetch(clients={"s3": s3})
    with pytest.raises(aws.Unreachable):
        fetch("s3", "GetBucketPolicy", Bucket="far")

    # The rest of the account is read; only what was not reached is unknown.
    recorded_ = aws.dict_fetch(recorded())

    def far_away(service, operation, **params):
        if params.get("Bucket") == "public":
            raise aws.Unreachable(f"{service}:{operation}") from EndpointConnectionError(
                endpoint_url="https://s3.eu-west-1.amazonaws.com/public"
            )
        return recorded_(service, operation, **params)

    settings, iam, s3_reading, *_ = aws.read_account(far_away)
    assert s3_reading.buckets == 2 and s3_reading.uncovered == {"active"}
    assert s3_reading.uncovered_items == {
        "aws:s3_bucket:public": {*aws.BLOCKS, *aws.TRANSPORT, *aws.OWNER}}  # fmt: skip
    assert any("public" in r and "unreachable" in r for r in s3_reading.refused)
    assert not iam.refused and said(s3_reading, "aws:s3_bucket:logs")["name"] == ["logs"]


@pytest.mark.parametrize(
    "tags, got",
    [
        ([{"Key": "Owner", "Value": " Ana@Example.org "}], ("Ana@Example.org", "ana@example.org")),
        ([{"Key": "OWNER", "Value": "platform team"}], ("platform team", None)),
        ([{"Key": "owner", "Value": "ana @example.org"}], ("ana @example.org", None)),
        ([{"Key": "owner", "Value": ""}], (None, None)),
        ([{"Key": "team", "Value": "ana@example.org"}], (None, None)),
        ([], (None, None)),
    ],
)
def test_the_owner_tag_is_read_without_regard_to_case(tags, got):
    assert aws.owner_of(tags) == got


def test_an_owner_tag_with_an_email_names_a_person():
    _, iam, s3 = readings()
    person = f"aws:person:{KEY}/iam:ana@example.org"
    ana = said(iam, f"aws:iam_user:{ACCT}:ana")
    assert ana["owned_by"] == [person] and ana["owner_tag"] == ["Ana@Example.org"]
    assert said(iam, person) == {"verified_email": ["ana@example.org"]}
    # Anything else is kept as written, and owns nothing.
    cy = said(iam, f"aws:iam_user:{ACCT}:cy")
    assert cy["owner_tag"] == ["platform team"] and "owned_by" not in cy
    assert "owner_tag" not in said(iam, f"aws:iam_user:{ACCT}:deploy")
    assert said(s3, "aws:s3_bucket:logs")["owned_by"] == [f"aws:person:{KEY}/s3:dana@example.org"]
    # No tags at all is an answer, not a refusal.
    assert "owned_by" not in said(s3, "aws:s3_bucket:public") and "owned_by" not in s3.uncovered


def test_a_refused_tag_read_leaves_the_owner_unknown():
    _, iam, s3 = readings(**{"s3:GetBucketTagging Bucket=logs": {"Error": {"Code": "AccessDenied"}},
                             "iam:ListUserTags UserName=ana": None})  # fmt: skip
    assert s3.uncovered_items == {"aws:s3_bucket:logs": {"owned_by", "owner_tag"}}
    assert iam.uncovered_items == {f"aws:iam_user:{ACCT}:ana": {"owned_by", "owner_tag"}}
    assert "owned_by" not in said(s3, "aws:s3_bucket:logs")


def test_another_tag_name_can_be_read():
    _, iam, *_ = aws.read_account(aws.dict_fetch(recorded(**{"iam:ListUserTags UserName=cy": {"Tags": [
        {"Key": "Contact", "Value": "cy@example.org"}]}})), owner_tag="contact")  # fmt: skip
    assert said(iam, f"aws:iam_user:{ACCT}:cy")["owner_tag"] == ["cy@example.org"]
    assert "owner_tag" not in said(iam, f"aws:iam_user:{ACCT}:ana")


def test_a_tagged_bucket_goes_to_the_directory_person(store, tmp_path, opa):  # noqa: F811
    from nomos import reconcile, route
    from nomos.collect import directory
    from tests.test_directory import CORP, export, user

    rules.adopt(store, rules.load_norms(NORMS.parent / "inventory", opa), "ana")
    aws.collect(store, aws.dict_fetch(recorded()))
    fetch = export(tmp_path, [user("dana", "Dana@Example.org", active=False, manager="boss"),
                              user("boss", "boss@example.org")])  # fmt: skip
    directory.collect(store, fetch, "corp")
    reconcile.reconcile(store)
    dana = reconcile.view_item(store, CORP, "directory:corp:user:dana")
    boss = reconcile.view_item(store, CORP, "directory:corp:user:boss")
    # The tag's person and the directory's are one person, by the email.
    assert reconcile.view_item(store, aws.GRAPH, f"aws:person:{KEY}/s3:dana@example.org") == dana
    logs = reconcile.view_item(store, aws.GRAPH, "aws:s3_bucket:logs")
    public = reconcile.view_item(store, aws.GRAPH, "aws:s3_bucket:public")
    to = route.recipients(store, [logs, public])
    # The directory says dana has left, so her manager stands in.
    assert to[logs].item == boss and to[public] is None
    # ana is in no directory: her findings go to the address on the tag.
    ana = reconcile.view_item(store, aws.GRAPH, f"aws:iam_user:{ACCT}:ana")
    assert route.recipients(store, [ana])[ana].email == "ana@example.org"

    rules.evaluate(store, opa)
    owned = {k: r for n, k, r, _ in rules.results(store) if n == "nomos.norms.inventory.owned"}
    assert owned["aws:s3_bucket:logs"] == "conforms"
    assert owned["aws:s3_bucket:public"] == "deviates"


def test_roles_and_what_their_policies_allow():
    *_, policy = aws.read_account(aws.dict_fetch(recorded()))
    _, iam, _ = readings()
    assert iam.roles == 3
    app = said(iam, f"aws:iam_role:{ACCT}:app")
    assert app["iam_role"] == [f"{ACCT}/app"] and app["workload"] == [True]
    assert app["trusted"] == ["Service:ec2.amazonaws.com"]
    # People may assume admin; AWS's own role is not a workload's.
    assert said(iam, f"aws:iam_role:{ACCT}:admin")["workload"] == [False]
    support = said(iam, f"aws:iam_role:{ACCT}:AWSServiceRoleForSupport")
    assert support["workload"] == [False] and support["service_linked"] == [True]
    grant = said(iam, f"aws:role_policy:{ACCT}:app:{APP_POLICY}")
    assert grant == {"policy": ["app-policy"], "grants_to": [f"aws:iam_role:{ACCT}:app"],
                     "on": [KEY], "member_type": ["workload_role"],
                     "defined_by": [f"aws:policy:{APP_POLICY}"]}  # fmt: skip
    # A managed policy is read in a scope of its own; a Deny is not read.
    assert policy.scope == f"aws:policy:{APP_POLICY}"
    got = said(policy, f"aws:policy:{APP_POLICY}")
    (h,) = got.pop("policy_document")
    assert got == {
        "policy_name": ["app-policy"], "allows": ["ec2:Describe*", "s3:GetBucketTagging"],
        "allows_except": [False]}  # fmt: skip
    # The policy is kept whole, by the hash of its canonical text.
    assert h.startswith("sha256:") and json.loads(policy.documents[h])["Statement"]
    # An inline policy, URL-encoded as the API gives it.
    inline = said(iam, f"aws:inline_policy:{ACCT}:app:queue")
    assert inline["allows"] == ["sqs:SendMessage"]


def test_a_refused_policy_is_unknown():
    *_, policy = aws.read_account(
        aws.dict_fetch(recorded(**{f"iam:GetPolicy PolicyArn={APP_POLICY}": None}))
    )
    assert "allows" in policy.uncovered and not said(policy, f"aws:policy:{APP_POLICY}")
    _, iam, _ = readings(**{"iam:ListRoles": {"Error": {"Code": "AccessDenied"}}})
    assert {"workload", "grants_to", "allows"} <= iam.uncovered


@pytest.mark.parametrize(
    "statement, who",
    [
        ({"Principal": {"Service": ["lambda.amazonaws.com", "edgelambda.amazonaws.com"]}},
         ["Service:edgelambda.amazonaws.com", "Service:lambda.amazonaws.com"]),
        ({"Principal": "*"}, ["AWS:*"]),
        ({"Principal": {"Federated": "arn:aws:iam::1:oidc-provider/x"}},
         ["Federated:arn:aws:iam::1:oidc-provider/x"]),
        ({"Principal": {"AWS": "arn:aws:iam::1:root"}, "Effect": "Deny"}, []),
        # Only a statement that lets them assume the role trusts anyone.
        ({"Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": "sts:TagSession"}, []),
        ({"Principal": {"AWS": "arn:aws:iam::1:root"},
          "Action": ["sts:TagSession", "STS:AssumeRole"]}, ["AWS:arn:aws:iam::1:root"]),
        ({"Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": "sts:Assume*"},
         ["AWS:arn:aws:iam::1:root"]),
        ({"Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": "*"}, ["AWS:arn:aws:iam::1:root"]),
        ({"Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": None,
          "NotAction": "sts:TagSession"}, ["AWS:arn:aws:iam::1:root"]),
        ({"Principal": {"AWS": "arn:aws:iam::1:root"}, "Action": None,
          "NotAction": "sts:Assume*"}, []),
    ],
)  # fmt: skip
def test_who_may_assume_a_role(statement, who):
    s = {"Effect": "Allow", "Action": "sts:AssumeRole"} | statement
    doc = {"Statement": [{k: v for k, v in s.items() if v is not None}]}
    assert aws.trusted(doc) == who


GH_SUB = "token.actions.githubusercontent.com:sub"


@pytest.mark.parametrize(
    "condition, action, subjects",
    [
        ({"StringLike": {GH_SUB: ["repo:acme/site:*", "repo:acme/api:*"]}},
         "sts:AssumeRoleWithWebIdentity", [f"{GH_SUB}=repo:acme/api:*", f"{GH_SUB}=repo:acme/site:*"]),
        ({"StringEquals": {GH_SUB.upper(): "repo:acme/site:ref:refs/heads/main"}},
         "sts:AssumeRoleWithWebIdentity", [f"{GH_SUB.upper()}=repo:acme/site:ref:refs/heads/main"]),
        # Keeping one repository out lets every other one in.
        ({"StringNotLike": {GH_SUB: "repo:acme/fork:*"}}, "sts:AssumeRoleWithWebIdentity",
         [f"{GH_SUB}=*"]),
        ({"ForAllValues:StringNotEquals": {GH_SUB: "x"}}, "sts:AssumeRoleWithWebIdentity",
         [f"{GH_SUB}=*"]),
        # A statement that assumes nothing names no subject that may.
        ({"StringLike": {GH_SUB: "repo:acme/site:*"}}, "sts:TagSession", []),
    ],
)  # fmt: skip
def test_the_subjects_a_trust_policy_lets_assume_a_role(condition, action, subjects):
    doc = {"Statement": [{"Effect": "Allow", "Action": action, "Condition": condition,
                          "Principal": {"Federated": GITHUB.removeprefix("Federated:")}}]}  # fmt: skip
    assert aws.web_subjects(doc) == subjects


GITHUB = f"Federated:arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com"
EKS = f"Federated:arn:aws:iam::{ACCT}:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/ABC"
SAML = f"Federated:arn:aws:iam::{ACCT}:saml-provider/okta"


def as_role(name):
    return f"AWS:arn:aws:iam::{ACCT}:role/ci/{name}"


@pytest.mark.parametrize(
    "trust, issuers, found",
    [
        ({"gh": [GITHUB], "eks": [EKS]}, aws.WORKLOAD_ISSUERS, {"gh", "eks"}),
        # People sign in through SAML, and through Cognito's identity pools.
        ({"saml": [SAML], "pool": ["Federated:cognito-identity.amazonaws.com"]},
         aws.WORKLOAD_ISSUERS, set()),
        # Another issuer only when named.
        ({"gl": [f"Federated:arn:aws:iam::{ACCT}:oidc-provider/gitlab.com"]},
         aws.WORKLOAD_ISSUERS, set()),
        ({"gl": [f"Federated:arn:aws:iam::{ACCT}:oidc-provider/gitlab.com"]},
         [*aws.WORKLOAD_ISSUERS, "gitlab.com"], {"gl"}),
        # A role only a workload's role may assume, however deep; not one a
        # person's may, nor one that trusts only itself and its twin.
        ({"gh": [GITHUB], "deploy": [as_role("gh")], "prod": [as_role("deploy")],
          "admin": [f"AWS:arn:aws:iam::{ACCT}:root"], "break": [as_role("admin")],
          "a": [as_role("b")], "b": [as_role("a")]},
         aws.WORKLOAD_ISSUERS, {"gh", "deploy", "prod"}),
        # Another account's role is not known here.
        ({"x": ["AWS:arn:aws:iam::444455556666:role/gh"]}, aws.WORKLOAD_ISSUERS, set()),
        ({"mixed": ["Service:lambda.amazonaws.com", SAML], "none": [], "unread": None},
         aws.WORKLOAD_ISSUERS, set()),
    ],
)  # fmt: skip
def test_which_roles_only_workloads_may_assume(trust, issuers, found):
    assert aws.workloads(trust, ACCT, issuers) == found


def test_a_role_github_actions_assumes_is_a_workloads():
    deploy = {
        "RoleName": "deploy", "Path": "/", "Arn": f"arn:aws:iam::{ACCT}:role/deploy",
        "AssumeRolePolicyDocument": {"Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
            "Principal": {"Federated": GITHUB.removeprefix("Federated:")},
            "Condition": {
                "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/site:*"}}}]},
    }  # fmt: skip
    _, iam, _ = readings(**{
        "iam:ListRoles": {"Roles": [deploy]},
        "iam:ListAttachedRolePolicies RoleName=deploy": {"AttachedPolicies": []},
        "iam:ListRolePolicies RoleName=deploy": {"PolicyNames": []},
    })  # fmt: skip
    role = said(iam, f"aws:iam_role:{ACCT}:deploy")
    assert role["workload"] == [True]
    assert role["trusted_subject"] == ["token.actions.githubusercontent.com:sub=repo:acme/site:*"]


def test_the_trails_that_record_the_account():
    trail_reading = aws.read_account(aws.dict_fetch(recorded()))[3]
    assert trail_reading.scope == f"aws:account:{ACCT}/cloudtrail"
    assert said(trail_reading, f"aws:trail:{TRAIL}") == {
        "trail_name": ["org"], "part_of": [KEY], "home_region": ["us-east-1"],
        "multi_region": [True], "organization_trail": [True], "logging": [True],
        "delivering": [True], "records_management": [True], "records_data": ["s3"]}  # fmt: skip
    # Logging, and nothing delivered: the bucket it writes to is gone.
    gone = {f"cloudtrail:GetTrailStatus Name={TRAIL}": {
        "IsLogging": True, "LatestDeliveryError": "NoSuchBucket"}}  # fmt: skip
    failing = said(aws.read_account(aws.dict_fetch(recorded(**gone)))[3], f"aws:trail:{TRAIL}")
    assert failing["delivering"] == [False] and failing["delivery_error"] == ["NoSuchBucket"]
    refused = aws.read_account(aws.dict_fetch(recorded(**{"cloudtrail:DescribeTrails": None})))[3]
    assert "records_data" in refused.uncovered and not refused.assertions


def advanced(*fields):
    return {"AdvancedEventSelectors": [{"FieldSelectors": [
        {"Field": f, "Equals": v} for f, v in fields]}]}  # fmt: skip


@pytest.mark.parametrize(
    "selectors, got",
    [
        ({"EventSelectors": [{"ReadWriteType": "All", "DataResources": [S3_DATA,
          {"Type": "AWS::Lambda::Function", "Values": ["arn:aws:lambda"]}]}]}, (True, ["lambda", "s3"])),
        # One bucket, or only writes, is not every object event.
        ({"EventSelectors": [{"ReadWriteType": "All", "DataResources": [
          {"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::site/"]}]}]}, (True, [])),
        ({"EventSelectors": [{"ReadWriteType": "WriteOnly", "DataResources": [S3_DATA]}]}, (False, [])),
        ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]}, (False, [])),
        ({"EventSelectors": [{"ReadWriteType": "All", "ExcludeManagementEventSources": ["kms.amazonaws.com"]}]},
         (False, [])),
        (advanced(("eventCategory", ["Management"])), (True, [])),
        (advanced(("eventCategory", ["Data"]), ("resources.type", ["AWS::DynamoDB::Table"])),
         (False, ["dynamodb"])),
        (advanced(("eventCategory", ["Management"]), ("readOnly", ["false"])), (False, [])),
        (advanced(("eventCategory", ["Data"]), ("resources.type", ["AWS::S3::Object"]),
                  ("resources.ARN", ["arn:aws:s3:::site/"])), (False, [])),
    ],
)  # fmt: skip
def test_what_a_trail_records_whole(selectors, got):
    assert aws.data_recorded(selectors) == got


def test_policies_of_many_statements_as_accounts_write_them():
    # A website bucket: CloudFront may read, a VPC-only deny, and the TLS deny
    # on the bucket and its objects. Only the last refuses all plain HTTP.
    site = {"Version": "2012-10-17", "Statement": [
        {"Sid": "CloudFront", "Effect": "Allow",
         "Principal": {"Service": "cloudfront.amazonaws.com"}, "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::site/*"},
        {"Sid": "VpcOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::site", "arn:aws:s3:::site/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"},
                       "StringNotEquals": {"aws:SourceVpce": "vpce-1"}}},
    ]}  # fmt: skip
    assert not aws.denies_insecure_transport(site, "site")
    site["Statement"].append(
        {"Sid": "TlsOnly", "Effect": "Deny", "Principal": {"AWS": ["*"]}, "Action": ["s3:*"],
         "Resource": ["arn:aws:s3:::site", "arn:aws:s3:::site/*"],
         "Condition": {"Bool": {"aws:SecureTransport": ["false"]}}})  # fmt: skip
    assert aws.denies_insecure_transport(site, "site")

    # A deploy role: GitHub Actions on main may assume it, the account's
    # admins may tag its sessions, and nobody else.
    trust_ = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Federated": GITHUB.removeprefix("Federated:")},
         "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
         "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                       "StringLike": {GH_SUB: "repo:acme/site:ref:refs/heads/main"}}},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:role/admin"},
         "Action": "sts:TagSession"},
        {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"},
    ]}  # fmt: skip
    assert aws.trusted(trust_) == [GITHUB]
    assert aws.web_subjects(trust_) == [f"{GH_SUB}=repo:acme/site:ref:refs/heads/main"]
    assert aws.workloads({"deploy": aws.trusted(trust_)}, ACCT, aws.WORKLOAD_ISSUERS) == {"deploy"}
