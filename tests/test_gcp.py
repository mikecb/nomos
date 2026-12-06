from __future__ import annotations

import json
from pathlib import Path

import pytest

from nomos import reconcile, route, rules
from nomos.collect import directory, gcp
from tests.test_directory import CORP, export, user
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

NORMS = Path(__file__).parents[1] / "norms"
P = "shop-prod"
KEY = f"gcp:project:{P}"
SA = "deploy@shop-prod.iam.gserviceaccount.com"
REFUSED = {"error": {"code": 403}}


def recorded(**over):
    """One project as Google would describe it.

    ana is an owner and bo, who has left, an editor; the deploy service
    account is an editor and holds a key made in June and a disabled one;
    cy may act as every service account. `site` is public and uses ACLs;
    `data` is private and uniform.
    """
    out = {
        f"cloudresourcemanager/v3/projects/{P}": {
            "displayName": "Shop (prod)", "labels": {"owner": "ana", "env": "prod"}},
        f"cloudresourcemanager/v1/projects/{P}:getIamPolicy": {"bindings": [
            {"role": "roles/owner", "members": ["user:Ana@Example.org"]},
            {"role": "roles/editor", "members": ["user:bo@example.org", f"serviceAccount:{SA}",
                                                 "group:ops@example.org"]},
            {"role": "roles/iam.serviceAccountUser", "members": ["user:cy@example.org"],
             "condition": {"title": "weekdays", "expression": "true"}},
            {"role": "roles/viewer", "members": ["domain:example.org",
                                                 "deleted:user:old@example.org?uid=1"]},
        ]},
        # In folder 77, in organisation 1, neither granting anything yet.
        f"cloudresourcemanager/v1/projects/{P}:getAncestry": {"ancestor": [
            {"resourceId": {"type": "project", "id": P}},
            {"resourceId": {"type": "folder", "id": "77"}},
            {"resourceId": {"type": "organization", "id": "1"}}]},
        "cloudresourcemanager/v3/folders/77": {"displayName": "Shop"},
        "cloudresourcemanager/v3/projects?parent=folders/77": {"projects": [
            {"projectId": P, "state": "ACTIVE"}, {"projectId": "old", "state": "DELETE_REQUESTED"}]},
        "cloudresourcemanager/v3/folders?parent=folders/77": {},
        "cloudresourcemanager/v3/projects?parent=organizations/1": {},
        "cloudresourcemanager/v3/folders?parent=organizations/1": {"folders": [{"name": "folders/77"}]},
        "cloudresourcemanager/v3/folders/77:getIamPolicy": {},
        "cloudresourcemanager/v3/organizations/1": {"displayName": "example.org"},
        "cloudresourcemanager/v3/organizations/1:getIamPolicy": {"bindings": []},
        f"iam/v1/projects/{P}/serviceAccounts": {"accounts": [
            {"email": SA, "displayName": "deploy"}]},
        f"iam/v1/projects/{P}/serviceAccounts/{SA}/keys?keyTypes=USER_MANAGED": {"keys": [
            {"name": f"projects/{P}/serviceAccounts/{SA}/keys/k1",
             "validAfterTime": "2026-06-01T10:00:00Z"},
            {"name": f"projects/{P}/serviceAccounts/{SA}/keys/k2",
             "validAfterTime": "2025-01-01T10:00:00Z", "disabled": True}]},
        f"storage/v1/b?project={P}&projection=full": {"items": [
            {"name": "site", "labels": {"owner": "dana"},
             "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}},
             "acl": [{"entity": "allUsers", "role": "READER"},
                     {"entity": "project-owners-1", "role": "OWNER"}]},
            {"name": "data", "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": True},
                "publicAccessPrevention": "enforced"}}]},
        "storage/v1/b/site/iam": {"bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]}]},
        "storage/v1/b/data/iam": {"bindings": [
            {"role": "roles/storage.admin", "members": ["user:ana@example.org"]}]},
    }  # fmt: skip
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def readings(domain=None, **over):
    return gcp.read_project(gcp.dict_fetch(recorded(**over)), P, owner_domain=domain)


def places(**over):
    """The readings of the project and what is above it, not of roles."""
    return [r for r in readings(**over) if not r.scope.startswith("gcp:role:")]


def grant(role, member):
    return f"gcp:grant:{P}:{role}:{member}"


def test_a_project_is_read_as_facts():
    proj, iam, gcs, groups, *_ = readings()
    assert [r.scope for r in (proj, iam, gcs, groups)] == [
        KEY, f"{KEY}/iam", f"{KEY}/storage", f"{KEY}/groups"]  # fmt: skip
    assert said(proj, KEY) == {"project_id": [P], "name": ["Shop (prod)"], "owner_label": ["ana"],
                               "inherits_from": ["gcp:folder:77"], "part_of": ["gcp:folder:77"]}  # fmt: skip
    owner = said(proj, grant("roles/owner", "user:Ana@Example.org"))
    person = f"gcp:person:{KEY}:ana@example.org"
    assert owner == {"role": ["roles/owner"], "member": ["user:Ana@Example.org"],
                     "member_type": ["user"], "conditional": [False], "on": [KEY],
                     "grants_to": [person], "defined_by": ["gcp:role:roles/owner"]}  # fmt: skip
    assert said(proj, person) == {"verified_email": ["ana@example.org"]}
    sa = said(proj, grant("roles/editor", f"serviceAccount:{SA}"))
    assert sa["grants_to"] == [f"gcp:service_account:{SA}"]
    # Named by a grant, the account carries its email even if its own
    # project is never read.
    assert said(proj, f"gcp:service_account:{SA}") == {"service_account_email": [SA]}
    assert said(groups, "gcp:group:ops@example.org") == {"email": ["ops@example.org"]}
    assert said(proj, grant("roles/iam.serviceAccountUser", "user:cy@example.org"))["conditional"] == [True]  # fmt: skip
    # Members that name no one are kept on the grant, and lead nowhere.
    for m in ("domain:example.org", "deleted:user:old@example.org?uid=1"):
        assert "grants_to" not in said(proj, grant("roles/viewer", m))
    assert proj.grants == 7

    assert said(iam, f"gcp:service_account:{SA}") == {
        "name": ["deploy"], "email": [SA], "service_account_email": [SA], "disabled": [False],
        "part_of": [KEY]}  # fmt: skip
    assert said(iam, f"gcp:service_account_key:{P}:k1") == {
        "key_id": ["k1"], "created": ["2026-06-01"], "disabled": [False],
        "part_of": [f"gcp:service_account:{SA}"]}  # fmt: skip

    site, data = said(gcs, "gcp:bucket:site"), said(gcs, "gcp:bucket:data")
    assert site["uniform_access"] == [False] and data["uniform_access"] == [True]
    assert sorted(site["public_to"]) == [
        "allUsers READER (ACL)",
        "allUsers roles/storage.objectViewer",
    ]
    assert "public_to" not in data and data["public_access_prevention"] == ["enforced"]
    assert site["owner_label"] == ["dana"] and "owned_by" not in site
    # Nothing refused; only whether a person has left is not Google's to say.
    # Nor who is in a group the policy names: said of the groups alone.
    assert proj.uncovered == gcs.uncovered == {"active"} and groups.uncovered == {"^member_of"}
    assert not iam.uncovered


def test_a_label_names_a_person_only_with_a_domain():
    proj, _, gcs, *_ = readings(domain="Example.org")
    assert said(gcs, "gcp:bucket:site")["owned_by"] == [f"gcp:person:{KEY}/storage:dana@example.org"]  # fmt: skip
    assert said(proj, KEY)["owned_by"] == [f"gcp:person:{KEY}:ana@example.org"]
    # Not a name a person could have: kept, names nobody.
    _, _, gcs, *_ = readings(domain="example.org", **{f"storage/v1/b?project={P}&projection=full": {
        "items": [{"name": "x", "labels": {"owner": "team ops"}}]}})  # fmt: skip
    assert "owned_by" not in said(gcs, "gcp:bucket:x")


def test_what_is_refused_is_uncovered_in_its_own_scope_only():
    proj, iam, gcs, *_ = readings(**{
        f"iam/v1/projects/{P}/serviceAccounts": REFUSED,
        "storage/v1/b/site/iam": None,
    })  # fmt: skip
    assert {"email", "disabled", "created"} <= iam.uncovered and not iam.assertions
    assert iam.refused == [f"iam/v1/projects/{P}/serviceAccounts"]
    # A bucket's policy refused leaves that bucket alone unknown.
    assert gcs.uncovered == {"active"} and proj.uncovered == {"active"}
    assert gcs.uncovered_items == {"gcp:bucket:site": {"public_to"}}


def test_an_acl_not_shown_leaves_public_unknown():
    _, _, gcs, *_ = readings(**{f"storage/v1/b?project={P}&projection=full": {"items": [
        {"name": "site", "iamConfiguration": {}}]}, "storage/v1/b/site/iam": {"bindings": []}})  # fmt: skip
    assert gcs.uncovered_items == {"gcp:bucket:site": {"public_to"}}
    assert gcs.refused == ["storage/v1/b/site (acl)"]


@pytest.mark.parametrize(
    "member, got",
    [
        ("user:Ana@Example.org", ("user", "ana@example.org")),
        (
            "serviceAccount:a@p.iam.gserviceaccount.com",
            ("serviceAccount", "a@p.iam.gserviceaccount.com"),
        ),
        ("deleted:user:a@b.org?uid=1", ("deleted", None)),
        ("allUsers", ("allUsers", None)),
    ],
)
def test_members(member, got):
    assert gcp.member_kind(member) == got


def by_norm(store, prefix="nomos.norms.gcp."):
    out = {}
    for n, k, r, _ in rules.results(store):
        if n.startswith(prefix):
            out.setdefault(n.removeprefix(prefix), {})[k] = r
    return out


def test_the_norms_on_one_project(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "gcp", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(recorded()), P)
    rules.evaluate(store, opa)
    got = by_norm(store)
    k1 = f"gcp:service_account_key:{P}:k1"
    # The disabled key is not checked.
    assert got["service_account_keys"] == {k1: "deviates"}
    assert got["service_account_key_age"] == {k1: "deviates"}  # the clock is at 2026-12-01
    assert got["service_account_admin"] == {grant("roles/editor", f"serviceAccount:{SA}"): "deviates"}  # fmt: skip
    user_role = got["service_account_user"]
    assert user_role[grant("roles/iam.serviceAccountUser", "user:cy@example.org")] == "deviates"
    assert sum(r == "deviates" for r in user_role.values()) == 1 and len(user_role) == 7
    assert got["bucket_public"] == {"gcp:bucket:site": "deviates", "gcp:bucket:data": "conforms"}
    assert got["bucket_uniform_access"] == {"gcp:bucket:site": "deviates",
                                            "gcp:bucket:data": "conforms"}  # fmt: skip


def test_one_bucket_refused_leaves_the_others_judged(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "gcp", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(recorded(**{"storage/v1/b/data/iam": REFUSED})), P)
    rules.evaluate(store, opa)
    assert by_norm(store)["bucket_public"] == {"gcp:bucket:site": "deviates",
                                               "gcp:bucket:data": "unknown"}  # fmt: skip


def test_every_gcp_norm_names_its_reference(opa):  # noqa: F811
    for n in rules.load_norms(NORMS / "gcp", opa):
        assert n.meta["origin"] == "cis"
        (ref,) = n.meta["references"]
        assert ref["benchmark"] == "CIS Google Cloud Platform Foundation Benchmark"
        assert ref["version"] == "3.0.0" and ref["recommendation"]


def test_someone_who_has_left_and_holds_a_role_on_the_project(store, tmp_path, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(recorded()), P, owner_domain="example.org")
    people = [user("ana", "ana@example.org"), user("bo", "bo@example.org", active=False),
              user("cy", "cy@example.org")]  # fmt: skip
    directory.collect(store, export(tmp_path, people), "corp")
    reconcile.reconcile(store)
    project = reconcile.view_item(store, gcp.GRAPH, KEY)
    bo = reconcile.view_item(store, CORP, "directory:corp:user:bo")
    # The member and the directory's person are one, by the email.
    assert reconcile.view_item(store, gcp.GRAPH, f"gcp:person:{KEY}:bo@example.org") == bo
    # The project's owner label, with the domain, routes to ana.
    ana = reconcile.view_item(store, CORP, "directory:corp:user:ana")
    assert route.recipients(store, [project])[project].item == ana

    rules.evaluate(store, opa)
    found = {f["norm"]: f for f in rules.findings(store)}["nomos.norms.people.leaver_access"]
    reasons = [d["reason"] for d in found["deviations"]]
    leavers = by_norm(store, "nomos.norms.people.")["leaver_access"]
    # Selected too, with no grants read into it: known to have no path.
    assert leavers[f"gcp:service_account:{SA}"] == "conforms"
    assert len(reasons) == 1 and "bo@example.org has left" in reasons[0]
    assert reasons[0].endswith(f"-> {grant('roles/editor', 'user:bo@example.org')} -> {KEY}")


def test_responses_recorded_to_a_file(tmp_path):
    path = tmp_path / "project.json"
    path.write_text(json.dumps(recorded()))
    proj, iam, gcs, *_ = gcp.read_project(gcp.file_fetch(str(path)), P)
    assert (proj.grants, iam.accounts, gcs.buckets) == (7, 1, 2)


class Session:
    """Answers as Google's REST APIs would, a page at a time."""

    def __init__(self, pages):
        self.pages, self.asked = pages, []

    def request(self, method, url, json=None):
        self.asked.append((method, url))
        status, body = self.pages[url]

        class R:
            status_code = status

            def json(self):
                return body

        return R()


def test_google_fetch_reads_every_page_and_says_what_was_refused():
    base = f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts"
    s = Session({
        base: (200, {"accounts": [{"email": "a@x"}], "nextPageToken": "t2"}),
        base + "?pageToken=t2": (200, {"accounts": [{"email": "b@x"}]}),
        "https://storage.googleapis.com/storage/v1/b/x/iam": (403, None),
        "https://storage.googleapis.com/storage/v1/b/y/iam": (404, None),
        "https://storage.googleapis.com/storage/v1/b/z/iam": (500, None),
    })  # fmt: skip
    fetch = gcp.google_fetch(s)
    got = fetch(f"iam/v1/projects/{P}/serviceAccounts")
    assert [a["email"] for a in got["accounts"]] == ["a@x", "b@x"] and "nextPageToken" not in got
    with pytest.raises(gcp.Refused):
        fetch("storage/v1/b/x/iam")
    with pytest.raises(gcp.Missing):
        fetch("storage/v1/b/y/iam")
    with pytest.raises(RuntimeError):
        fetch("storage/v1/b/z/iam")
    assert s.asked[0] == ("GET", base)
    # A body makes it a POST, as getIamPolicy is.
    policy = f"https://cloudresourcemanager.googleapis.com/v1/projects/{P}:getIamPolicy"
    s.pages[policy] = (200, {"bindings": []})
    assert fetch(f"cloudresourcemanager/v1/projects/{P}:getIamPolicy", {}) == {"bindings": []}
    assert s.asked[-1] == ("POST", policy)


def test_the_commands_read_a_recording_and_say_what_was_refused(
    store, tmp_path, monkeypatch, capsys
):  # noqa: E501
    from nomos import cli
    from tests.conftest import TEST_DSN
    from tests.test_aws import recorded as aws_recorded

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    path = tmp_path / "project.json"
    path.write_text(json.dumps(recorded(**{"storage/v1/b/data/iam": REFUSED})))
    assert (
        cli.main(["collect", "gcp", P, "--file", str(path), "--owner-domain", "example.org"]) == 0
    )  # noqa: E501
    out = capsys.readouterr().out
    assert f"{KEY}/storage:" in out and "  refused: storage/v1/b/data/iam" in out
    assert store.item_id(gcp.GRAPH, "gcp:bucket:data")

    path = tmp_path / "account.json"
    path.write_text(json.dumps(aws_recorded(**{"iam:ListUserTags UserName=cy": None})))
    assert cli.main(["collect", "aws", "--file", str(path), "--owner-tag", "Owner"]) == 0
    assert "  refused: iam:ListUserTags UserName=cy" in capsys.readouterr().out


def test_each_role_granted_is_read_for_its_permissions():
    roles = {r.scope: r for r in readings(**{
        "iam/v1/roles/editor": {"name": "roles/editor",
                                "includedPermissions": ["storage.buckets.get", "run.services.get"]},
        "iam/v1/roles/owner": {"name": "roles/owner", "includedPermissions": ["resourcemanager.projects.delete"]},
    }) if r.scope.startswith("gcp:role:")}  # fmt: skip
    # The roles the project's policy grants (the buckets' policies are not grants here).
    assert sorted(roles) == [
        "gcp:role:roles/editor", "gcp:role:roles/iam.serviceAccountUser",
        "gcp:role:roles/owner", "gcp:role:roles/viewer"]  # fmt: skip
    editor = roles["gcp:role:roles/editor"]
    assert said(editor, "gcp:role:roles/editor") == {
        "role_name": ["roles/editor"], "permission": ["storage.buckets.get", "run.services.get"]}  # fmt: skip
    assert not editor.uncovered
    # Not recorded, so refused: what that role allows is unknown, and only that.
    viewer = roles["gcp:role:roles/viewer"]
    assert viewer.uncovered == {"permission"} and not viewer.assertions


ORG_POLICY = "cloudresourcemanager/v3/organizations/1:getIamPolicy"
ANCESTRY = f"cloudresourcemanager/v1/projects/{P}:getAncestry"


def test_the_folders_and_organisation_above_are_read():
    *_, folder, org = places(**{ORG_POLICY: {"bindings": [
        {"role": "roles/owner", "members": ["user:bo@example.org"]}]}})  # fmt: skip
    assert (folder.scope, org.scope) == ("gcp:folder:77", "gcp:organization:1")
    assert said(folder, "gcp:folder:77") == {
        "resource_id": ["77"], "folder_id": ["77"], "name": ["Shop"],
        "contains": [KEY], "inherits_from": ["gcp:organization:1"],
        "part_of": ["gcp:organization:1"]}  # fmt: skip
    assert said(org, "gcp:organization:1")["contains"] == ["gcp:folder:77"]
    grant_ = said(org, "gcp:grant:organizations/1:roles/owner:user:bo@example.org")
    assert grant_["on"] == ["gcp:organization:1"]
    assert grant_["grants_to"] == ["gcp:person:gcp:organization:1:bo@example.org"]
    assert org.grants == 1 and org.uncovered == folder.uncovered == {"active"}
    # Not listed, what is in it is unknown.
    *_, org = places(**{"cloudresourcemanager/v3/folders?parent=organizations/1": REFUSED})
    assert "contains" in org.uncovered


def test_a_refused_ancestry_or_policy_is_unknown_there_only():
    proj, *rest = places(**{ANCESTRY: REFUSED})
    assert "inherits_from" in proj.uncovered and len(rest) == 3  # no folder, no organisation
    *_, org = places(**{ORG_POLICY: REFUSED})
    # Unknown what is granted on it; not every grant's `on`, everywhere.
    assert "^on" in org.uncovered and "on" not in org.uncovered


def leaver_results(store, opa, tmp_path, **over):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "people", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(recorded(**over)), P)
    people = [user("ana", "ana@example.org"), user("bo", "bo@example.org", active=False),
              user("cy", "cy@example.org")]  # fmt: skip
    directory.collect(store, export(tmp_path, people), "corp")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return by_norm(store, "nomos.norms.people.")["leaver_access"]


# bo is not on the project's own policy; only ana and cy are, and both are current.
CURRENT_ONLY = {f"cloudresourcemanager/v1/projects/{P}:getIamPolicy": {"bindings": [
    {"role": "roles/owner", "members": ["user:ana@example.org"]},
    {"role": "roles/viewer", "members": ["user:cy@example.org"]}]}}  # fmt: skip


def test_a_leaver_who_holds_a_role_on_the_organisation(store, tmp_path, opa):  # noqa: F811
    got = leaver_results(store, opa, tmp_path, **CURRENT_ONLY, **{ORG_POLICY: {"bindings": [
        {"role": "roles/owner", "members": ["user:bo@example.org"]}]}})  # fmt: skip
    # Found on the organisation, the folder in it and the project in that.
    assert got[KEY] == got["gcp:folder:77"] == got["gcp:organization:1"] == "deviates"
    found = {f["item"]: f for f in rules.findings(store)
             if f["norm"] == "nomos.norms.people.leaver_access"}  # fmt: skip
    reasons = [d["reason"] for f in found.values() for d in f["deviations"]]
    assert any(r.endswith("-> gcp:organization:1 -> gcp:folder:77 -> " + KEY) for r in reasons)


def test_inheritance_known_and_unknown(store, tmp_path, opa):  # noqa: F811
    # Nothing granted above: known, and conforms.
    assert leaver_results(store, opa, tmp_path, **CURRENT_ONLY)[KEY] == "conforms"


def test_a_refused_organisation_policy_leaves_the_project_unknown(store, tmp_path, opa):  # noqa: F811
    got = leaver_results(store, opa, tmp_path, **CURRENT_ONLY, **{ORG_POLICY: REFUSED})
    assert got[KEY] == "unknown"


def test_a_refused_ancestry_leaves_the_project_unknown(store, tmp_path, opa):  # noqa: F811
    assert (
        leaver_results(store, opa, tmp_path, **CURRENT_ONLY, **{ANCESTRY: REFUSED})[KEY]
        == "unknown"
    )


def test_a_refused_policy_says_nothing_of_other_projects(store, tmp_path, opa):  # noqa: F811
    # Another project, the same but for its name, read fine.
    other = json.loads(json.dumps(recorded(**CURRENT_ONLY)).replace(P, "shop-dev"))
    gcp.collect(store, gcp.dict_fetch(other), "shop-dev")
    refused = {f"cloudresourcemanager/v1/projects/{P}:getIamPolicy": REFUSED}
    got = leaver_results(store, opa, tmp_path, **refused)
    assert got[KEY] == "unknown"
    # Before, a refused policy left `on` unknown, and so every answer anywhere.
    assert got["gcp:project:shop-dev"] == "conforms"
