from __future__ import annotations

from nomos import reconcile, rules
from nomos.collect import gcp, recommender
from tests.test_gcp import NORMS, SA, P
from tests.test_gcp import recorded as project_recorded
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401
from tests.test_usage import ROLES

BASE = f"recommender/v1/projects/{P}/locations/global"
NORM = "nomos.norms.usage.unused_by_insight"
EDITOR_GRANT = f"gcp:grant:{P}:roles/editor:serviceAccount:{SA}"
GROUP_GRANT = f"gcp:grant:{P}:roles/editor:group:ops@example.org"
OWNER_GRANT = f"gcp:grant:{P}:roles/owner:user:Ana@Example.org"


def insight(n, role, member, exercised, inferred=()):
    return {
        "name": f"projects/123/locations/global/insightTypes/google.iam.policy.Insight/insights/{n}",
        "insightSubtype": "PERMISSIONS_USAGE",
        "description": "free text, not kept",
        "lastRefreshTime": "2026-11-30T03:00:00Z",
        "observationPeriod": "7776000s",
        "content": {
            "role": role,
            "member": member,
            "exercisedPermissions": [{"permission": p} for p in exercised],
            "inferredPermissions": [{"permission": p} for p in inferred],
            "currentTotalPermissionsCount": "3",
        },
        "etag": "x",
    }


def recorded(**over):
    """Google's account of the project's bindings: deploy, an editor, read
    buckets and nothing else; the ops group read objects too; ana, an
    owner, nothing. The Recommender would replace deploy's editor role with
    a smaller one."""
    out = {
        f"{BASE}/insightTypes/google.iam.policy.Insight/insights": {"insights": [
            insight("i1", "roles/editor", f"serviceAccount:{SA}", ["storage.buckets.get"]),
            insight("i2", "roles/editor", "group:ops@example.org",
                    ["storage.buckets.get", "storage.objects.get"]),
            insight("i3", "roles/owner", "user:ana@example.org", []),
            insight("i4", "roles/viewer", "domain:example.org", []),
        ]},
        f"{BASE}/recommenders/google.iam.policy.Recommender/recommendations": {"recommendations": [{
            "recommenderSubtype": "REPLACE_ROLE",
            "stateInfo": {"state": "ACTIVE"},
            "associatedInsights": [{"insight": insight("i1", "", "", [])["name"]}],
            "content": {"operationGroups": [{"operations": [
                {"action": "add", "path": "/iamPolicy/bindings/*/members/-",
                 "pathFilters": {"/iamPolicy/bindings/*/role": "roles/storage.legacyBucketReader"},
                 "value": f"serviceAccount:{SA}"},
                {"action": "remove", "path": "/iamPolicy/bindings/*/members/*",
                 "pathFilters": {"/iamPolicy/bindings/*/role": "roles/editor",
                                 "/iamPolicy/bindings/*/members/*": f"serviceAccount:{SA}"}},
            ]}]},
        }]},
    }  # fmt: skip
    out.update(over)
    return out


def test_googles_account_of_a_service_accounts_binding_is_kept_and_no_more():
    r = recommender.read(gcp.dict_fetch(recorded()), P)
    assert r.scope == f"usage:gcp:{P}/recommender"
    assert (r.bindings, r.people, r.people_read, r.others) == (1, 2, 0, 1)
    assert said(r, f"gcp:project:{P}") == {"project_id": [P]}
    assert said(r, f"{r.scope}:roles/editor:serviceAccount:{SA}") == {
        "on": [f"gcp:project:{P}"],
        "role": ["roles/editor"],
        "member": [f"serviceAccount:{SA}"],
        "conditional": [False],
        "reported": ["2026-11-30"],
        "observed_days": [90],
        "exercised": ["storage.buckets.get"],
        "recommended": ["REPLACE_ROLE"],
        "recommended_role": ["roles/storage.legacyBucketReader"],
    }


def test_a_persons_or_groups_binding_is_read_only_when_asked_and_is_theirs():
    r = recommender.read(gcp.dict_fetch(recorded()), P, people=True)
    assert (r.bindings, r.people, r.people_read) == (1, 0, 2)
    assert said(r, f"{r.scope}:roles/owner:user:ana@example.org")["personal"] == [True]
    assert said(r, f"{r.scope}:roles/editor:group:ops@example.org")["personal"] == [True]


def test_refused_the_summaries_are_unknown_not_empty():
    r = recommender.read(gcp.dict_fetch({}), P)
    assert "exercised" in r.uncovered and r.refused == [
        f"{BASE}/insightTypes/google.iam.policy.Insight/insights"
    ]
    only_insights = recorded()
    del only_insights[f"{BASE}/recommenders/google.iam.policy.Recommender/recommendations"]
    r = recommender.read(gcp.dict_fetch(only_insights), P)
    assert r.uncovered == {"recommended", "recommended_role"} and r.bindings == 1


def test_a_folders_or_organisations_bindings_are_asked_of_it():
    assert recommender.parent("folders/77") == "folders/77"
    assert recommender.parent(P) == f"projects/{P}"
    r = recommender.read(gcp.dict_fetch({}), "organizations/1")
    assert r.refused[0].startswith("recommender/v1/organizations/1/locations/global/")


def results(store, opa, people=False):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(project_recorded(**ROLES)), P)
    recommender.collect(store, gcp.dict_fetch(recorded()), P, people)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {k: (r, u) for n, k, r, u in rules.results(store) if n == NORM}


def test_what_a_binding_did_not_use_is_excess(store, opa):  # noqa: F811
    found = results(store, opa)
    assert found[EDITOR_GRANT] == ("deviates", [])
    assert found[GROUP_GRANT][0] == "unknown" and "only with their use" in found[GROUP_GRANT][1][0]
    ((deviations,),) = store.conn.execute(
        "SELECT deviations FROM finding WHERE norm = %s", (NORM,)
    ).fetchall()
    (d,) = deviations
    assert d["personal"] is False and d["unused"] == 2
    assert "from 2026-09-01 to 2026-11-30" in d["reason"]


def test_a_persons_and_a_groups_bindings_give_personal_findings(store, opa):  # noqa: F811
    found = results(store, opa, people=True)
    assert found[GROUP_GRANT] == ("deviates", []) and found[OWNER_GRANT] == ("deviates", [])
    rows = store.conn.execute("SELECT deviations FROM finding WHERE norm = %s", (NORM,)).fetchall()
    assert sorted(d["personal"] for (ds,) in rows for d in ds) == [False, True, True]


def test_the_recommenders_roles_are_proposed(store, opa, capsys, monkeypatch):  # noqa: F811
    from nomos import cli, narrow
    from tests.conftest import TEST_DSN

    results(store, opa)
    ((ident, deviations),) = store.conn.execute(
        "SELECT id, deviations FROM finding WHERE norm = %s", (NORM,)
    ).fetchall()
    (p,) = narrow.proposals(NORM, deviations, narrow.namer(store))
    assert p["change"] == "replace" and p["keep"] == ["storage.buckets.get"]
    assert p["write_with"] == "grant roles/storage.legacyBucketReader in its place"
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["narrower", str(ident)]) == 0
    out = capsys.readouterr().out
    assert "with roles/storage.legacyBucketReader, as the IAM Recommender recommends" in out


def test_without_a_recommendation_a_custom_role_is_proposed():
    from nomos import narrow

    n = {"grant": "roles/editor", "to": "serviceAccount:x", "on": "p", "keep": ["a.b.get"],
         "keep_unseen": ["a.b.list"], "drop": 1, "recommended": "", "recommended_roles": []}  # fmt: skip
    (p,) = narrow.proposals(NORM, [{"narrower": n}])
    assert p["write_with"] == "a custom role of the permissions kept"
    assert "1 used and 1 IAM infers are needed" in p["summary"]
    (p,) = narrow.proposals(NORM, [{"narrower": n | {"recommended": "REMOVE_ROLE"}}])
    assert p["change"] == "remove"


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    import json

    from nomos import cli
    from tests.conftest import TEST_DSN

    path = tmp_path / "recommender.json"
    path.write_text(json.dumps(recorded()))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "gcp-recommender", P, "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"usage:gcp:{P}/recommender: 1 service accounts' bindings" in out
    assert "2 people's or groups' bindings not read (DESIGN 6.8; --people)" in out
