from __future__ import annotations

import json

from nomos import graph, reconcile, rules
from nomos.collect import gcp, workspace
from tests.test_gcp import KEY as PROJECT
from tests.test_gcp import NORMS, P, by_norm
from tests.test_gcp import recorded as project
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

API = workspace.API
WS = workspace.graph_of("corp")


def account(**over):
    """ana runs ops; bo, who reports to her, is suspended; cy is archived; dee
    is in eng, which is in ops. ops also has someone from elsewhere."""
    out = {
        f"{API}/users?customer=my_customer&projection=full": {"users": [
            {"id": "1", "primaryEmail": "Ana@Example.org", "name": {"fullName": "Ana E"},
             "organizations": [{"title": "Head of Ops", "department": "Ops", "primary": True}]},
            {"id": "2", "primaryEmail": "bo@example.org", "suspended": True,
             "relations": [{"type": "manager", "value": "ana@example.org"}]},
            {"id": "3", "primaryEmail": "cy@example.org", "archived": True},
            {"id": "4", "primaryEmail": "dee@example.org",
             "relations": [{"type": "manager", "value": "someone@elsewhere.org"}]},
        ]},
        f"{API}/groups?customer=my_customer": {"groups": [
            {"id": "g-ops", "email": "Ops@Example.org", "name": "Ops"},
            {"id": "g-eng", "email": "eng@example.org", "name": "Eng"},
            {"id": "g-all", "email": "all@example.org", "name": "Everyone"},
        ]},
        f"{API}/groups/g-ops/members": {"members": [
            {"id": "1", "type": "USER"}, {"id": "g-eng", "type": "GROUP"},
            {"id": "99", "type": "USER", "email": "pat@partner.org"}]},
        f"{API}/groups/g-eng/members": {"members": [
            {"id": "4", "type": "USER"},
            {"id": "77", "type": "USER", "email": "Deploy@shop-prod.iam.gserviceaccount.com"}]},
        f"{API}/groups/g-all/members": {"members": [{"id": "C01", "type": "CUSTOMER"}]},
    }  # fmt: skip
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def reading(**over):
    return workspace.read(workspace.dict_fetch(account(**over)), "corp")


def user(i):
    return f"workspace:corp:user:{i}"


def group(i):
    return f"workspace:corp:group:{i}"


def test_people_and_groups_are_read_as_facts():
    r = reading()
    assert (r.people, r.groups, r.scope) == (4, 3, "workspace:corp")
    ana = said(r, user("1"))
    assert ana["verified_email"] == ["ana@example.org"] and ana["active"] == [True]
    assert (ana["name"], ana["title"], ana["department"]) == (["Ana E"], ["Head of Ops"], ["Ops"])
    assert sorted(ana["member_of"]) == [group("g-all"), group("g-ops")]
    bo = said(r, user("2"))
    assert bo["active"] == [False] and bo["reports_to"] == [user("1")]
    assert said(r, user("3"))["active"] == [False]  # archived has left too
    # A manager outside the account is not linked.
    assert "reports_to" not in said(r, user("4"))
    assert sorted(said(r, user("4"))["member_of"]) == [group("g-all"), group("g-eng")]
    eng = said(r, group("g-eng"))
    assert eng == {"email": ["eng@example.org"], "name": ["Eng"], "member_of": [group("g-ops")],
                   "external_members": [0]}  # fmt: skip
    assert said(r, group("g-ops"))["external_members"] == [1]
    # A service account in a group is the account, not someone outside.
    sa = "deploy@shop-prod.iam.gserviceaccount.com"
    assert said(r, f"gcp:service_account:{sa}") == {
        "service_account_email": [sa], "member_of": [group("g-eng")]}  # fmt: skip
    assert not r.uncovered and not r.refused


def test_what_is_refused_is_unknown():
    r = reading(**{f"{API}/groups/g-eng/members": {"error": {"code": 403}}})
    assert r.uncovered == {"member_of"} and r.refused == [f"{API}/groups/g-eng/members"]
    r = reading(**{f"{API}/users?customer=my_customer&projection=full": None})
    assert not r.assertions and {"active", "verified_email", "member_of"} <= r.uncovered


def setup(store, opa, workspace_too=True, **over):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(project(**over)), P)
    if workspace_too:
        workspace.collect(store, workspace.dict_fetch(account()), "corp")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return by_norm(store, "nomos.norms.people.")["leaver_access"]


def policy(*bindings):
    return {f"cloudresourcemanager/v1/projects/{P}:getIamPolicy": {"bindings": list(bindings)}}


def leaver_reasons(store):
    return [
        d["reason"]
        for f in rules.findings(store)
        if f["norm"] == "nomos.norms.people.leaver_access"
        for d in f["deviations"]
    ]


def test_a_leaver_in_a_group_within_a_group_is_found(store, opa):  # noqa: F811
    # eng is in ops, and ops is an editor. dee is in eng; then dee is suspended.
    over = policy({"role": "roles/editor", "members": ["group:ops@example.org"]})
    leavers = setup(store, opa, **over)
    assert leavers[PROJECT] == "conforms"
    ops = reconcile.view_item(store, WS, group("g-ops"))
    assert reconcile.view_item(store, gcp.GRAPH, "gcp:group:ops@example.org") == ops

    users = account()[f"{API}/users?customer=my_customer&projection=full"]["users"]
    users[3] = users[3] | {"suspended": True}
    workspace.collect(store, workspace.dict_fetch(account(**{
        f"{API}/users?customer=my_customer&projection=full": {"users": users}})), "corp")  # fmt: skip
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    assert by_norm(store, "nomos.norms.people.")["leaver_access"][PROJECT] == "deviates"
    (reason,) = leaver_reasons(store)
    # dee, through eng, through ops (as GCP names it), through ops's grant.
    assert reason == (f"{user('4')} has left and can still reach it: {user('4')} -> "
                      f"{group('g-eng')} -> gcp:group:ops@example.org -> "
                      f"gcp:grant:{P}:roles/editor:group:ops@example.org -> {PROJECT}")  # fmt: skip


def test_a_group_nobody_has_read_leaves_it_unknown(store, opa):  # noqa: F811
    over = policy({"role": "roles/editor", "members": ["group:ops@example.org"]})
    leavers = setup(store, opa, workspace_too=False, **over)
    # GCP names the group and cannot say who is in it.
    assert leavers[PROJECT] == "unknown"


def test_the_whole_account_as_a_member(store, opa):  # noqa: F811
    over = policy({"role": "roles/viewer", "members": ["group:all@example.org"]})
    setup(store, opa, **over)
    reasons = leaver_reasons(store)
    # bo is suspended and cy archived; both are in everyone, as is the
    # whole account.
    assert sorted(r.split(" has left")[0] for r in reasons) == [user("2"), user("3")]


def test_a_manager_stands_in_for_someone_who_has_left(store):
    workspace.collect(store, workspace.dict_fetch(account()), "corp")
    reconcile.reconcile(store)
    bo = reconcile.view_item(store, WS, user("2"))
    ana = reconcile.view_item(store, WS, user("1"))
    # Someone who has left is stood in for by their manager.
    assert graph.stand_in(store, bo)[0] == ana


def test_responses_recorded_to_a_file(tmp_path):
    path = tmp_path / "corp.json"
    path.write_text(json.dumps(account()))
    r = workspace.read(workspace.file_fetch(str(path)), "corp")
    assert (r.people, r.groups) == (4, 3)


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    path = tmp_path / "corp.json"
    path.write_text(json.dumps(account(**{f"{API}/groups/g-all/members": None})))
    assert cli.main(["collect", "workspace", "corp", "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert "corp: 4 people, 3 groups" in out and f"  refused: {API}/groups/g-all/members" in out
