from __future__ import annotations

import json
from pathlib import Path

import pytest

from nomos import reconcile, route, rules
from nomos.collect import azure, entra
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

NORMS = Path(__file__).parents[1] / "norms"
S = "11111111-aaaa"
T = "tenant-1"
KEY = f"azure:subscription:{S}"
BASE = f"management/subscriptions/{S}"
AUTH = f"{BASE}/providers/Microsoft.Authorization"
ASSIGNED = f"{AUTH}/roleAssignments?api-version=2022-04-01&$filter=atScope()"
OWNER_ID, READER_ID, CUSTOM_ID = "8e3af657", "acdd72a7", "c0ffee"
REFUSED = {"error": {"code": 403}}


def assignment(name, role, kind, oid, scope=f"/subscriptions/{S}", **more):
    return {"name": name, "properties": {
        "roleDefinitionId": f"/subscriptions/{S}/{AUTH}/roleDefinitions/{role}",
        "principalType": kind, "principalId": oid, "scope": scope, **more}}  # fmt: skip


def recorded(**over):
    """One subscription. ana (u-ana) is Owner, inherited from the root
    management group; the ops group (g-ops) is Reader; a service principal
    holds the custom role. `logs` is as CIS would have it; `old` is not."""
    out = {
        f"{BASE}?api-version=2022-12-01": {
            "displayName": "Shop", "tenantId": T, "tags": {"Owner": "ana@example.org"}},
        f"{AUTH}/roleDefinitions?api-version=2022-04-01": {"value": [
            {"name": OWNER_ID, "properties": {"roleName": "Owner", "type": "BuiltInRole"}},
            {"name": READER_ID, "properties": {"roleName": "Reader", "type": "BuiltInRole"}},
            {"name": CUSTOM_ID, "properties": {
                "roleName": "Deployer", "type": "CustomRole",
                "permissions": [{"actions": ["*"]}], "assignableScopes": [f"/subscriptions/{S}"]}},
        ]},
        ASSIGNED: {"value": [
            assignment("a1", OWNER_ID, "User", "u-ana", scope="/providers/Microsoft.Management/managementGroups/root"),
            assignment("a2", READER_ID, "Group", "g-ops"),
            assignment("a3", CUSTOM_ID, "ServicePrincipal", "sp-ci", condition="@Resource[x] == 1"),
            assignment("a4", READER_ID, "ForeignGroup", "fg-1"),
        ]},
        f"{BASE}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01": {"value": [
            {"name": "logs", "tags": {"owner": "dana@example.org"}, "properties": {
                "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2",
                "publicNetworkAccess": "Disabled", "networkAcls": {"defaultAction": "Deny"},
                "keyCreationTime": {"key1": "2026-11-01T00:00:00Z", "key2": "2026-11-02T00:00:00Z"}}},
            {"name": "old", "properties": {"supportsHttpsTrafficOnly": False,
                                           "keyCreationTime": {"key1": None, "key2": None}}},
        ]},
    }  # fmt: skip
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def readings(**over):
    return azure.read_subscription(azure.dict_fetch(recorded(**over)), S)


def test_a_subscription_is_read_as_facts():
    sub, people, roles, storage = readings()
    assert [r.scope for r in (sub, people, roles, storage)] == [
        KEY, f"{KEY}/principals", f"{KEY}/roles", f"{KEY}/storage"]  # fmt: skip
    me = said(sub, KEY)
    assert (me["name"], me["tenant_id"], me["owner_tag"]) == (["Shop"], [T], ["ana@example.org"])
    owner = said(sub, f"azure:grant:{S}:a1")
    assert owner == {
        "role": ["Owner"], "member": ["User:u-ana"], "member_type": ["User"],
        "assigned_at": ["/providers/Microsoft.Management/managementGroups/root"],
        "conditional": [False], "on": [KEY], "grants_to": [f"azure:principal:{T}:u-ana"]}  # fmt: skip
    assert said(sub, f"azure:grant:{S}:a3")["conditional"] == [True]
    assert "grants_to" not in said(sub, f"azure:grant:{S}:a4")  # a group in another tenant
    assert said(people, f"azure:principal:{T}:g-ops") == {"entra_object_id": [f"{T}/g-ops"]}
    kinds = {a.s_key: a.s_class for a in people.assertions}
    assert kinds == {f"azure:principal:{T}:u-ana": "Person", f"azure:principal:{T}:g-ops": "Team",
                     f"azure:principal:{T}:sp-ci": "Account"}  # fmt: skip
    deployer = said(roles, f"azure:role:{S}:{CUSTOM_ID}")
    assert deployer["actions"] == ["*"] and deployer["assignable_scopes"] == [f"/subscriptions/{S}"]
    assert len({a.s_key for a in roles.assertions}) == 1  # built-in roles are not items
    logs, old = (said(storage, f"azure:storage_account:{S}:{n}") for n in ("logs", "old"))
    assert logs["key1_created"] == ["2026-11-01"] and logs["owned_by"] == [
        f"azure:person:{KEY}/storage:dana@example.org"]  # fmt: skip
    assert old["minimum_tls_version"] == ["TLS1_0"] and old["default_action"] == ["Allow"]
    assert old["public_network_access"] == ["Enabled"] and "key1_created" not in old
    assert people.uncovered == {"active", "^member_of"} and sub.uncovered == {"active"}
    assert not roles.uncovered


def test_what_is_refused_is_unknown_there_only():
    sub, people, roles, storage = readings(**{ASSIGNED: REFUSED})
    assert {"grants_to", "^on"} <= sub.uncovered and "on" not in sub.uncovered
    assert not storage.refused
    *_, storage = readings(
        **{f"{BASE}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01": None}
    )
    assert {"https_only", "minimum_tls_version"} <= storage.uncovered


def by_norm(store, prefix):
    out = {}
    for n, k, r, _ in rules.results(store):
        if n.startswith(prefix):
            out.setdefault(n.removeprefix(prefix), {})[k] = r
    return out


def test_the_norms_on_one_subscription(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "azure", opa), "ana")
    azure.collect(store, azure.dict_fetch(recorded()), S)
    rules.evaluate(store, opa)
    got = by_norm(store, "nomos.norms.azure.")
    logs, old = (f"azure:storage_account:{S}:{n}" for n in ("logs", "old"))
    for norm in ("storage_https", "storage_key_age", "storage_public_network",
                 "storage_default_deny", "storage_tls"):  # fmt: skip
        assert got[norm] == {logs: "conforms", old: "deviates"}, norm
    assert got["custom_owner_role"] == {f"azure:role:{S}:{CUSTOM_ID}": "deviates"}


def test_every_azure_norm_names_its_reference(opa):  # noqa: F811
    for n in rules.load_norms(NORMS / "azure", opa):
        (ref,) = n.meta["references"]
        assert n.meta["origin"] == "cis"
        assert ref["benchmark"] == "CIS Microsoft Azure Foundations Benchmark"
        assert ref["version"] == "3.0.0" and ref["recommendation"]


# Entra: the tenant the subscription's principals live in.

USERS, GROUPS = entra.USERS, entra.GROUPS


def tenant(**over):
    """ana; bo, a member who has been disabled, reports to ana; gail, a
    guest; ops holds bo and the eng group; eng holds cy."""
    out = {
        "graph/v1.0/organization?$select=id": {"value": [{"id": T}]},
        USERS: {"value": [
            {"id": "u-ana", "userPrincipalName": "ana@example.org", "displayName": "Ana",
             "accountEnabled": True, "mail": "Ana@Example.org"},
            {"id": "u-bo", "userPrincipalName": "bo@example.org", "accountEnabled": False,
             "manager": {"id": "u-ana"}},
            {"id": "u-cy", "userPrincipalName": "cy@example.org", "accountEnabled": True},
            {"id": "u-gail", "userPrincipalName": "gail_x.org#EXT#@example.org",
             "mail": "gail@x.org", "userType": "Guest", "accountEnabled": True},
        ]},
        GROUPS: {"value": [{"id": "g-ops", "displayName": "Ops", "mail": "ops@example.org"},
                           {"id": "g-eng", "displayName": "Eng"}]},
        "graph/v1.0/groups/g-ops/members?$select=id": {"value": [
            {"@odata.type": "#microsoft.graph.user", "id": "u-bo"},
            {"@odata.type": "#microsoft.graph.group", "id": "g-eng"},
            {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-ci"}]},
        "graph/v1.0/groups/g-eng/members?$select=id": {"value": [
            {"@odata.type": "#microsoft.graph.user", "id": "u-cy"}]},
    }  # fmt: skip
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def test_a_tenant_is_read_as_facts():
    r = entra.read(entra.dict_fetch(tenant()), "corp")
    assert (r.people, r.groups) == (4, 2) and not r.uncovered
    ana, bo = said(r, "entra:corp:user:u-ana"), said(r, "entra:corp:user:u-bo")
    assert ana["verified_email"] == ["ana@example.org"] and ana["entra_object_id"] == [f"{T}/u-ana"]
    assert bo["active"] == [False] and bo["reports_to"] == ["entra:corp:user:u-ana"]
    assert bo["verified_email"] == ["bo@example.org"]  # no mail: the user principal name
    assert "verified_email" not in said(r, "entra:corp:user:u-gail")  # a guest's own address
    ops = said(r, "entra:corp:group:g-ops")
    assert ops["email"] == ["ops@example.org"] and ops["other_members"] == [1]
    assert said(r, "entra:corp:group:g-eng")["member_of"] == ["entra:corp:group:g-ops"]


def test_a_refused_tenant_says_nothing_and_closes_nothing():
    r = entra.read(entra.dict_fetch(tenant(**{USERS: REFUSED})), "corp")
    assert not r.assertions and {"active", "entra_object_id", "member_of"} <= r.uncovered
    r = entra.read(entra.dict_fetch(tenant(**{"graph/v1.0/groups/g-eng/members?$select=id": None})), "corp")  # fmt: skip
    assert r.uncovered == {"member_of"}


def leavers(store, opa, with_entra=True, **over):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    azure.collect(store, azure.dict_fetch(recorded(**over)), S)
    if with_entra:
        entra.collect(store, entra.dict_fetch(tenant()), "corp")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {k: r for n, k, r, _ in rules.results(store) if n.endswith("leaver_access")}


def test_a_disabled_member_of_a_group_that_holds_a_role(store, opa):  # noqa: F811
    got = leavers(store, opa)
    # The principal Azure names and the person Entra reads are one, by object ID.
    assert reconcile.view_item(store, azure.GRAPH, f"azure:principal:{T}:g-ops") == \
        reconcile.view_item(store, entra.graph_of("corp"), "entra:corp:group:g-ops")  # fmt: skip
    assert got[KEY] == "deviates"
    (reason,) = [d["reason"] for f in rules.findings(store) if f["norm"].endswith("leaver_access")
                 for d in f["deviations"]]  # fmt: skip
    assert reason.startswith("entra:corp:user:u-bo has left") and reason.endswith(f"-> {KEY}")
    # The subscription's owner tag routes to the Entra person by email.
    sub = reconcile.view_item(store, azure.GRAPH, KEY)
    ana = reconcile.view_item(store, entra.graph_of("corp"), "entra:corp:user:u-ana")
    assert route.recipients(store, [sub])[sub].item == ana


def test_without_entra_who_holds_a_role_is_unknown(store, opa):  # noqa: F811
    assert leavers(store, opa, with_entra=False)[KEY] == "unknown"


def test_nobody_who_has_left(store, opa):  # noqa: F811
    no_ops = {ASSIGNED: {"value": [assignment("a1", OWNER_ID, "User", "u-ana")]}}
    assert leavers(store, opa, **no_ops)[KEY] == "conforms"


def test_responses_recorded_to_a_file(tmp_path):
    path = tmp_path / "sub.json"
    path.write_text(json.dumps(recorded()))
    sub, *_, storage = azure.read_subscription(azure.file_fetch(str(path)), S)
    assert (sub.grants, storage.accounts) == (4, 2)


class Session:
    def __init__(self, pages):
        self.pages, self.asked = pages, []

    def request(self, method, url, json=None):
        self.asked.append(url)
        status, body = self.pages[url]

        class R:
            status_code = status

            def json(self):
                return body

        return R()


def test_azure_fetch_reads_every_page_of_either_api():
    arm = f"https://management.azure.com/subscriptions/{S}/x?api-version=1"
    graph = "https://graph.microsoft.com/v1.0/users"
    s = Session({
        arm: (200, {"value": [1], "nextLink": arm + "&page=2"}),
        arm + "&page=2": (200, {"value": [2]}),
        graph: (200, {"value": ["a"], "@odata.nextLink": graph + "?skip=1"}),
        graph + "?skip=1": (200, {"value": ["b"]}),
        "https://graph.microsoft.com/v1.0/no": (403, None),
        "https://graph.microsoft.com/v1.0/gone": (404, None),
        "https://graph.microsoft.com/v1.0/bad": (500, None),
    })  # fmt: skip
    fetch = azure.azure_fetch(s)
    assert fetch(f"management/subscriptions/{S}/x?api-version=1") == {"value": [1, 2]}
    assert fetch("graph/v1.0/users") == {"value": ["a", "b"]}
    with pytest.raises(azure.Refused):
        fetch("graph/v1.0/no")
    with pytest.raises(azure.Missing):
        fetch("graph/v1.0/gone")
    with pytest.raises(RuntimeError):
        fetch("graph/v1.0/bad")


def test_the_commands_read_recordings(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    sub, ten = tmp_path / "sub.json", tmp_path / "tenant.json"
    sub.write_text(json.dumps(recorded(**{ASSIGNED: REFUSED})))
    ten.write_text(json.dumps(tenant()))
    assert cli.main(["collect", "azure", S, "--file", str(sub)]) == 0
    assert f"  refused: {ASSIGNED}" in capsys.readouterr().out
    assert cli.main(["collect", "entra", "corp", "--file", str(ten)]) == 0
    assert "corp: 4 people, 2 groups" in capsys.readouterr().out
