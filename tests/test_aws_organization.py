"""Reading every account of an AWS organisation through a read-only role in
each (STACK 95)."""

from __future__ import annotations

import pytest

from nomos import sources
from nomos.collect import aws
from tests.test_aws import ACCT, recorded

OTHER, GONE, SHUT = "444455556666", "777788889999", "000011112222"


def org():
    return aws.dict_fetch(
        {
            "organizations:ListAccounts": {
                "Accounts": [
                    {"Id": OTHER, "Status": "ACTIVE"},
                    {"Id": ACCT, "Status": "ACTIVE"},
                    {"Id": GONE, "Status": "ACTIVE"},
                    {"Id": SHUT, "Status": "SUSPENDED"},
                ]
            }
        }
    )


def fetch_for(account):
    if account == GONE:  # the StackSet did not reach it: its role is not there
        raise aws.Refused(f"sts:AssumeRole arn:aws:iam::{account}:role/NomosReadOnly")
    if account == ACCT:
        return aws.dict_fetch(recorded())
    return aws.dict_fetch({"sts:GetCallerIdentity": {"Account": account}})


def test_the_organisations_active_accounts_are_listed():
    assert aws.organization_accounts(org()) == [ACCT, OTHER, GONE]
    with pytest.raises(aws.Refused):
        aws.organization_accounts(aws.dict_fetch({}))


def test_each_account_is_read_and_one_out_of_reach_is_reported_not_guessed(store):
    runs = aws.collect_accounts(store, aws.organization_accounts(org()), fetch_for)
    assert [(r.account, r.refused is None) for r in runs] == [
        (ACCT, True), (OTHER, True), (GONE, False)
    ]  # fmt: skip
    assert "AssumeRole" in runs[2].refused
    seen = sources.seen(store, aws.GRAPH)
    assert f"aws:account:{ACCT}/iam" in seen and f"aws:account:{OTHER}" in seen
    assert not any(GONE in scope for scope in seen)
    # The account read with almost nothing allowed is read, and what was
    # refused is uncovered rather than empty.
    other = [r for r in runs if r.account == OTHER][0]
    assert all(reading.refused for _, reading in other.results)


@pytest.mark.parametrize(
    "text, account",
    [
        ("444455556666", OTHER),
        (f"aws:account:{OTHER}", OTHER),
        (f"aws:account:{OTHER}/iam", OTHER),
        (f" aws:account:{OTHER}/cloudtrail ", OTHER),
    ],
)
def test_a_run_request_names_the_account_by_its_scope(text, account):
    assert aws.account_of(text) == account


@pytest.mark.parametrize(
    "text", ["4444", "aws:account:4444555566667", "--profile=x", "aws:account:x/iam", ""]
)
def test_anything_else_is_not_an_account(text):
    with pytest.raises(ValueError):
        aws.account_of(text)


def test_an_assumed_role_is_checked_before_anything_is_asked_of_aws():
    with pytest.raises(ValueError, match="account ID"):
        aws.assumed_fetch("1234", "NomosReadOnly")
    with pytest.raises(ValueError, match="role name"):
        aws.assumed_fetch(OTHER, "Nomos ReadOnly")


def test_no_credentials_is_said_plainly_not_as_a_trace(monkeypatch, tmp_path):
    # boto3 with nothing to read with: no keys, no profile, no instance role.
    pytest.importorskip("boto3")
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    fetch = aws.boto3_fetch()
    with pytest.raises(aws.NoCredentials, match="no AWS credentials"):
        aws.organization_accounts(fetch)
    with pytest.raises(aws.NoCredentials, match="no AWS credentials"):
        aws.assumed_fetch(OTHER, "NomosReadOnly")
    with pytest.raises(aws.NoCredentials, match="profile"):
        aws.boto3_fetch("no-such-profile")
