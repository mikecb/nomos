from __future__ import annotations

import json
from pathlib import Path

from nomos import reconcile, rules
from nomos.collect import aws, aws_sso
from tests.test_aws import recorded as account_recording
from tests.test_directory import export, user
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

NORMS = Path(__file__).parents[1] / "norms"
ARN = "arn:aws:sso:::instance/ssoins-1"
STORE = "d-123"
PS_ADMIN = "arn:aws:sso:::permissionSet/ssoins-1/ps-admin"
PS_READ = "arn:aws:sso:::permissionSet/ssoins-1/ps-read"
PROD, DEV = "111122223333", "444455556666"
INST = "aws:sso:ssoins-1"
REFUSED = {"Error": {"Code": "AccessDenied"}}


def k(op, **params):
    return aws.call_key(op.split(":")[0], op.split(":")[1], **params)


def recorded(**over):
    """ana and bo; bo is in ops. ops has AdministratorAccess on prod; ana
    has ReadOnly on prod and dev."""
    out = {
        "sso-admin:ListInstances": {"Instances": [{"InstanceArn": ARN, "IdentityStoreId": STORE}]},
        k("identitystore:ListUsers", IdentityStoreId=STORE): {"Users": [
            {"UserId": "u-ana", "UserName": "ana", "DisplayName": "Ana",
             "Emails": [{"Value": "Ana@Example.org", "Primary": True}]},
            {"UserId": "u-bo", "UserName": "bo", "Emails": [{"Value": "bo@example.org"}]}]},
        k("identitystore:ListGroups", IdentityStoreId=STORE): {"Groups": [
            {"GroupId": "g-ops", "DisplayName": "ops"}]},
        k("identitystore:ListGroupMemberships", IdentityStoreId=STORE, GroupId="g-ops"): {
            "GroupMemberships": [{"MemberId": {"UserId": "u-bo"}}]},
        k("sso-admin:ListPermissionSets", InstanceArn=ARN): {"PermissionSets": [PS_ADMIN, PS_READ]},
        k("sso-admin:DescribePermissionSet", InstanceArn=ARN, PermissionSetArn=PS_ADMIN): {
            "PermissionSet": {"Name": "AdministratorAccess"}},
        k("sso-admin:DescribePermissionSet", InstanceArn=ARN, PermissionSetArn=PS_READ): {
            "PermissionSet": {"Name": "ReadOnly"}},
        k("sso-admin:ListAccountsForProvisionedPermissionSet", InstanceArn=ARN,
          PermissionSetArn=PS_ADMIN): {"AccountIds": [PROD]},
        k("sso-admin:ListAccountsForProvisionedPermissionSet", InstanceArn=ARN,
          PermissionSetArn=PS_READ): {"AccountIds": [PROD, DEV]},
        k("sso-admin:ListAccountAssignments", InstanceArn=ARN, AccountId=PROD,
          PermissionSetArn=PS_ADMIN): {"AccountAssignments": [
            {"AccountId": PROD, "PrincipalType": "GROUP", "PrincipalId": "g-ops"}]},
        k("sso-admin:ListAccountAssignments", InstanceArn=ARN, AccountId=PROD,
          PermissionSetArn=PS_READ): {"AccountAssignments": [
            {"AccountId": PROD, "PrincipalType": "USER", "PrincipalId": "u-ana"}]},
        k("sso-admin:ListAccountAssignments", InstanceArn=ARN, AccountId=DEV,
          PermissionSetArn=PS_READ): {"AccountAssignments": [
            {"AccountId": DEV, "PrincipalType": "USER", "PrincipalId": "u-ana"}]},
    }  # fmt: skip
    out.update(over)
    return {key: v for key, v in out.items() if v is not None}


def readings(**over):
    return aws_sso.read(aws.dict_fetch(recorded(**over)))


def test_an_instance_is_read_as_facts():
    ids, prod, dev = readings()
    assert [r.scope for r in (ids, prod, dev)] == [
        INST, f"{INST}/account:{PROD}", f"{INST}/account:{DEV}"]  # fmt: skip
    ana = said(ids, f"aws:sso_user:{STORE}:u-ana")
    assert ana == {"user_name": ["ana"], "name": ["Ana"], "verified_email": ["ana@example.org"]}
    assert said(ids, f"aws:sso_user:{STORE}:u-bo")["member_of"] == [f"aws:sso_group:{STORE}:g-ops"]
    admin = said(prod, f"aws:sso_grant:{PROD}:AdministratorAccess:GROUP:g-ops")
    assert admin == {"role": ["AdministratorAccess"], "member_type": ["GROUP"],
                     "on": [f"aws:sso_account:ssoins-1:{PROD}"],
                     "grants_to": [f"aws:sso_group:{STORE}:g-ops"]}  # fmt: skip
    assert said(prod, f"aws:sso_account:ssoins-1:{PROD}") == {
        "account_id": [PROD], "sso_instance": ["ssoins-1"]}  # fmt: skip
    assert (ids.people, ids.groups, prod.grants, dev.grants) == (2, 1, 2, 1)
    assert ids.uncovered == {"active"} and not prod.uncovered


def test_a_refused_account_is_unknown_there_only():
    ids, prod, dev = readings(**{k("sso-admin:ListAccountAssignments", InstanceArn=ARN,
                                   AccountId=PROD, PermissionSetArn=PS_ADMIN): REFUSED})  # fmt: skip
    assert prod.uncovered == {"role", "grants_to", "^on"} and not dev.uncovered
    (only,) = readings(**{"sso-admin:ListInstances": REFUSED})
    assert "on" in only.uncovered and only.refused == ["sso-admin:ListInstances"]


def leavers(store, opa, tmp_path, **over):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    aws.collect(store, aws.dict_fetch(account_recording()))  # prod's own settings too
    aws_sso.collect(store, aws.dict_fetch(recorded(**over)))
    people = [user("ana", "ana@example.org"), user("bo", "bo@example.org", active=False)]
    from nomos.collect import directory

    directory.collect(store, export(tmp_path, people), "corp")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {key: r for n, key, r, _ in rules.results(store) if n.endswith("leaver_access")}


def test_someone_who_has_left_and_is_in_an_admin_group(store, opa, tmp_path):  # noqa: F811
    got = leavers(store, opa, tmp_path)
    assert (
        got[f"aws:account:{PROD}"] == "deviates"
        and got[f"aws:sso_account:ssoins-1:{DEV}"] == "conforms"
    )
    (reason,) = [d["reason"] for f in rules.findings(store) if f["norm"].endswith("leaver_access")
                 for d in f["deviations"]]  # fmt: skip
    assert reason.endswith(f"-> aws:sso_group:{STORE}:g-ops -> "
                           f"aws:sso_grant:{PROD}:AdministratorAccess:GROUP:g-ops -> "
                           f"aws:account:{PROD}")  # fmt: skip


def test_a_refused_account_leaves_it_unknown_and_no_other(store, opa, tmp_path):  # noqa: F811
    # bo's group is all prod refuses to show; dev, read whole, still conforms.
    refused = {k("sso-admin:ListAccountAssignments", InstanceArn=ARN, AccountId=DEV,
                 PermissionSetArn=PS_READ): REFUSED}  # fmt: skip
    got = leavers(store, opa, tmp_path, **refused)
    assert got[f"aws:sso_account:ssoins-1:{DEV}"] == "unknown"
    assert got[f"aws:account:{PROD}"] == "deviates"  # the path found there is there


def test_the_account_reader_seeing_it_does_not_hide_a_refusal(store, opa, tmp_path):  # noqa: F811
    # prod is read whole by the account reader as well. Its assignments
    # being refused must still leave it unknown: that reader states no
    # grants, so what it sees says nothing of them. Only the refused
    # permission set is on prod, so no grant read there makes it unknown
    # instead; and with nothing refused, the same estate conforms.
    only_admin = {k("sso-admin:ListAccountsForProvisionedPermissionSet", InstanceArn=ARN,
                    PermissionSetArn=PS_READ): {"AccountIds": [DEV]},
                  k("identitystore:ListGroupMemberships", IdentityStoreId=STORE,
                    GroupId="g-ops"): {"GroupMemberships": []}}  # fmt: skip
    refused = {k("sso-admin:ListAccountAssignments", InstanceArn=ARN, AccountId=PROD,
                 PermissionSetArn=PS_ADMIN): REFUSED}  # fmt: skip
    got = leavers(store, opa, tmp_path, **only_admin, **refused)
    assert got[f"aws:account:{PROD}"] == "unknown"


def test_the_same_estate_unrefused_conforms(store, opa, tmp_path):  # noqa: F811
    only_admin = {k("sso-admin:ListAccountsForProvisionedPermissionSet", InstanceArn=ARN,
                    PermissionSetArn=PS_READ): {"AccountIds": [DEV]},
                  k("identitystore:ListGroupMemberships", IdentityStoreId=STORE,
                    GroupId="g-ops"): {"GroupMemberships": []}}  # fmt: skip
    got = leavers(store, opa, tmp_path, **only_admin)
    assert got[f"aws:account:{PROD}"] == "conforms"


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    path = tmp_path / "sso.json"
    path.write_text(json.dumps(recorded()))
    assert cli.main(["collect", "aws-sso", "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"{INST}: 2 people, 1 groups, 0 assignments" in out
    assert f"{INST}/account:{PROD}: 0 people, 0 groups, 2 assignments" in out
