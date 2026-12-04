from __future__ import annotations

import json
from pathlib import Path

import pytest

from nomos import reconcile, rules
from nomos.collect import aws, aws_sso, okta
from tests.test_aws_sso import PROD, k
from tests.test_aws_sso import recorded as sso
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

NORMS = Path(__file__).parents[1] / "norms"
G = okta.graph_of("corp")
ORG = "okta:corp"


def user(i, email, status="ACTIVE", **profile):
    return {"id": i, "status": status,
            "profile": {"login": email, "email": email, **profile}}  # fmt: skip


def recorded(**over):
    """ana and dee are here; bo is suspended; cy has been deactivated.
    eng (ana, bo) is assigned the wiki; cy is assigned payroll herself;
    ops (dee) is assigned chat, and ana chat herself."""
    out = {
        okta.USERS: [
            user("u-ana", "Ana@Example.org", firstName="Ana", lastName="E", title="Engineer",
                 department="Eng"),
            user("u-bo", "bo@example.org", "SUSPENDED", displayName="Bo"),
            user("u-dee", "dee@example.org"),
        ],
        okta.LEFT: [user("u-cy", "cy@example.org", "DEPROVISIONED")],
        okta.GROUPS: [
            {"id": "g-eng", "type": "OKTA_GROUP", "profile": {"name": "eng"}},
            {"id": "g-ops", "type": "APP_GROUP", "profile": {"name": "ops"}},
        ],
        "api/v1/groups/g-eng/users?limit=200": [{"id": "u-ana"}, {"id": "u-bo"}],
        "api/v1/groups/g-ops/users?limit=200": [{"id": "u-dee"}],
        okta.APPS: [
            {"id": "a-wiki", "label": "Wiki", "name": "confluence", "status": "ACTIVE",
             "signOnMode": "SAML_2_0"},
            {"id": "a-pay", "label": "Payroll", "name": "payroll", "status": "ACTIVE"},
            {"id": "a-chat", "label": "Chat", "name": "slack", "status": "ACTIVE"},
        ],
        "api/v1/apps/a-wiki/users?limit=200": [
            {"id": "u-ana", "scope": "GROUP"}, {"id": "u-bo", "scope": "GROUP"}],
        "api/v1/apps/a-wiki/groups?limit=200": [{"id": "g-eng"}],
        "api/v1/apps/a-pay/users?limit=200": [{"id": "u-cy", "scope": "USER"}],
        "api/v1/apps/a-pay/groups?limit=200": [],
        "api/v1/apps/a-chat/users?limit=200": [
            {"id": "u-ana", "scope": "USER"}, {"id": "u-dee", "scope": "GROUP"}],
        "api/v1/apps/a-chat/groups?limit=200": [{"id": "g-ops"}],
    }  # fmt: skip
    out.update(over)
    return {key: v for key, v in out.items() if v is not None}


REFUSED = {"errorCode": "E0000006", "status": 403}


def readings(**over):
    return okta.read(okta.dict_fetch(recorded(**over)), "corp")


def test_an_org_is_read_as_facts():
    org, wiki, pay, chat = readings()
    assert [r.scope for r in (wiki, pay, chat)] == [
        f"{ORG}/app:a-wiki", f"{ORG}/app:a-pay", f"{ORG}/app:a-chat"]  # fmt: skip
    assert said(org, "okta:corp:user:u-ana") == {
        "user_name": ["ana@example.org"], "verified_email": ["ana@example.org"],
        "name": ["Ana E"], "active": [True], "title": ["Engineer"], "department": ["Eng"],
        "member_of": ["okta:corp:group:g-eng"]}  # fmt: skip
    assert said(org, "okta:corp:user:u-bo")["active"] == [False]
    assert said(org, "okta:corp:user:u-cy")["active"] == [False]  # asked for separately
    assert said(org, "okta:corp:group:g-ops") == {"name": ["ops"], "group_type": ["APP_GROUP"]}
    assert said(wiki, "okta:corp:app:a-wiki") == {
        "name": ["Wiki"], "app_name": ["confluence"], "sign_on_mode": ["SAML_2_0"],
        "app_status": ["ACTIVE"]}  # fmt: skip
    assert said(wiki, "okta:corp:assign:a-wiki:group:g-eng") == {
        "member_type": ["GROUP"], "on": ["okta:corp:app:a-wiki"],
        "grants_to": ["okta:corp:group:g-eng"]}  # fmt: skip
    # Those assigned through a group are not assignments of their own.
    assert (wiki.grants, pay.grants, chat.grants) == (1, 1, 2)
    assert (org.people, org.groups, org.apps) == (4, 2, 3)
    assert not org.uncovered and not wiki.uncovered


def test_what_is_refused_is_unknown_there_only():
    org, wiki, pay, chat = readings(**{"api/v1/apps/a-wiki/groups?limit=200": REFUSED})
    assert wiki.uncovered == {"member_type", "grants_to", "^on"}
    assert not pay.uncovered and not chat.uncovered
    (org,) = readings(**{okta.USERS: REFUSED})
    assert org.people == 0 and "active" in org.uncovered and not org.assertions
    org, *apps = readings(**{okta.LEFT: REFUSED})
    assert "active" in org.uncovered and len(apps) == 3
    (org,) = readings(**{okta.APPS: REFUSED})
    assert org.refused == [okta.APPS]


def leavers(store, opa, **over):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    okta.collect(store, okta.dict_fetch(recorded(**over)), "corp")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {key: r for n, key, r, _ in rules.results(store) if n.endswith("leaver_access")}


def test_who_has_left_and_can_still_sign_in(store, opa):  # noqa: F811
    got = leavers(store, opa)
    assert got["okta:corp:app:a-wiki"] == "deviates"  # bo, through eng
    assert got["okta:corp:app:a-pay"] == "deviates"  # cy, deactivated, herself
    assert got["okta:corp:app:a-chat"] == "conforms"
    reasons = sorted(d["reason"] for f in rules.findings(store)
                     if f["norm"].endswith("leaver_access") for d in f["deviations"])  # fmt: skip
    assert len(reasons) == 2 and reasons[0].endswith(
        "okta:corp:user:u-bo -> okta:corp:group:g-eng -> okta:corp:assign:a-wiki:group:g-eng "
        "-> okta:corp:app:a-wiki"
    )


def test_a_refused_application_is_unknown_and_no_other(store, opa):  # noqa: F811
    got = leavers(store, opa, **{"api/v1/apps/a-chat/groups?limit=200": REFUSED})
    assert got["okta:corp:app:a-chat"] == "unknown"
    assert got["okta:corp:app:a-wiki"] == "deviates" and got["okta:corp:app:a-pay"] == "deviates"


def test_someone_not_read_assigned_an_application_leaves_it_unknown(store, opa):  # noqa: F811
    # cy is named by payroll but in neither list of people (made between
    # the calls, say): no one Nomos has read, who may have left.
    got = leavers(store, opa, **{okta.LEFT: []})
    assert got["okta:corp:app:a-pay"] == "unknown"
    # And if who has been deactivated is refused, whether anyone has left is.
    got = leavers(store, opa, **{okta.LEFT: REFUSED})
    assert got["okta:corp:app:a-pay"] == "unknown"


def test_an_application_no_longer_listed_is_closed(store):
    okta.collect(store, okta.dict_fetch(recorded()), "corp")
    apps = [a for a in recorded()[okta.APPS] if a["id"] != "a-wiki"]
    runs, gone = okta.collect(store, okta.dict_fetch(recorded(**{okta.APPS: apps})), "corp")
    assert gone == [f"{ORG}/app:a-wiki"] and len(runs) == 3
    assert store.scope_facts(G, f"{ORG}/app:a-wiki") == {}
    # Not when the list itself is refused: nothing is said to have gone.
    _, gone = okta.collect(store, okta.dict_fetch(recorded(**{okta.APPS: REFUSED})), "corp")
    assert gone == []
    assert store.scope_facts(G, f"{ORG}/app:a-pay")


def test_okta_is_the_directory_for_aws(store, opa):  # noqa: F811
    # Identity Center's bo, in the admin group, is Okta's suspended bo.
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    aws_sso.collect(store, aws.dict_fetch(sso()))
    okta.collect(store, okta.dict_fetch(recorded()), "corp")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    got = {key: r for n, key, r, _ in rules.results(store) if n.endswith("leaver_access")}
    assert got[f"aws:sso_account:ssoins-1:{PROD}"] == "deviates"


def test_the_live_path_pages_and_refuses():
    calls = []
    pages = {
        "https://corp.okta.com/api/v1/users?limit=200": (
            200, {"Link": '<https://corp.okta.com/api/v1/users?limit=200>; rel="self", '
                          '<https://corp.okta.com/api/v1/users?after=u2&limit=200>; rel="next"'},
            b'[{"id": "u1"}]'),
        "https://corp.okta.com/api/v1/users?after=u2&limit=200": (200, {}, b'[{"id": "u2"}]'),
        "https://corp.okta.com/api/v1/groups?limit=200": (403, {}, b""),
        "https://corp.okta.com/api/v1/apps/x": (404, {}, b""),
        "https://corp.okta.com/api/v1/apps?limit=200": (429, {}, b""),
    }  # fmt: skip

    def opener(url, headers):
        calls.append(headers["Authorization"])
        return pages[url]

    fetch = okta.okta_fetch("corp.okta.com", "t0k", opener=opener)
    assert fetch(okta.USERS) == [{"id": "u1"}, {"id": "u2"}]
    assert calls == ["SSWS t0k", "SSWS t0k"]
    with pytest.raises(okta.Refused):
        fetch(okta.GROUPS)
    with pytest.raises(okta.Missing):
        fetch("api/v1/apps/x")
    with pytest.raises(RuntimeError):
        fetch(okta.APPS)
    okta.okta_fetch("corp.okta.com", "t0k", oauth=True, opener=opener)(okta.USERS)
    assert calls[-1] == "Bearer t0k"


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    path = tmp_path / "okta.json"
    path.write_text(json.dumps(recorded()))
    assert cli.main(["collect", "okta", "corp", "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"{ORG}: 4 people, 2 groups, 3 apps" in out
    assert f"{ORG}/app:a-chat: 2 assignments" in out
    assert cli.main(["collect", "okta", "corp"]) == 2


def test_an_account_no_longer_assigned_to_is_closed(store):
    aws_sso.collect(store, aws.dict_fetch(sso()))
    only_prod = {k("sso-admin:ListAccountsForProvisionedPermissionSet",
                   InstanceArn="arn:aws:sso:::instance/ssoins-1",
                   PermissionSetArn="arn:aws:sso:::permissionSet/ssoins-1/ps-read"): {
                       "AccountIds": [PROD]}}  # fmt: skip
    _, gone = aws_sso.collect(store, aws.dict_fetch(sso(**only_prod)))
    assert gone == ["aws:sso:ssoins-1/account:444455556666"]
    assert store.scope_facts(aws.GRAPH, gone[0]) == {}
