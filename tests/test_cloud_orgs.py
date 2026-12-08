"""Reading every project under a GCP organisation or folder, and every
subscription under an Azure management group (STACK 98)."""

from __future__ import annotations

import pytest

from nomos.collect import azure, gcp
from tests import test_azure, test_gcp

ORG = "organizations/1"


def tree(**over) -> dict:
    """An organisation with a folder, a folder inside it, and projects in
    each; one project is being deleted, and one folder is being deleted."""
    out = {
        f"cloudresourcemanager/v3/projects?parent={ORG}": {"projects": [{"projectId": "top"}]},
        f"cloudresourcemanager/v3/folders?parent={ORG}": {
            "folders": [{"name": "folders/77"}, {"name": "folders/99", "state": "DELETE_REQUESTED"}]
        },
        "cloudresourcemanager/v3/projects?parent=folders/77": {
            "projects": [
                {"projectId": "shop-prod", "state": "ACTIVE"},
                {"projectId": "old", "state": "DELETE_REQUESTED"},
            ]
        },
        "cloudresourcemanager/v3/folders?parent=folders/77": {"folders": [{"name": "folders/78"}]},
        "cloudresourcemanager/v3/projects?parent=folders/78": {"projects": [{"projectId": "deep"}]},
        "cloudresourcemanager/v3/folders?parent=folders/78": {},
    }
    out.update(over)
    return out


def test_every_active_project_under_an_organisation_or_folder_is_found():
    fetch = gcp.dict_fetch(tree())
    assert gcp.projects_under(fetch, ORG) == ["deep", "shop-prod", "top"]
    assert gcp.projects_under(fetch, "folders/77") == ["deep", "shop-prod"]
    with pytest.raises(ValueError, match="organizations/ID"):
        gcp.projects_under(fetch, "shop-prod")
    # A listing refused is refused, not taken as empty.
    refused = tree(
        **{"cloudresourcemanager/v3/folders?parent=folders/77": {"error": {"code": 403}}}
    )
    with pytest.raises(gcp.Refused):
        gcp.projects_under(gcp.dict_fetch(refused), ORG)


def test_each_project_is_read_and_one_that_cannot_be_is_reported(store, monkeypatch):
    fetch = gcp.dict_fetch(test_gcp.recorded())
    real = gcp.collect

    def collect(store_, fetch_, project, *a):
        if project == "gone":
            raise gcp.Missing(f"cloudresourcemanager/v3/projects/{project}")
        return real(store_, fetch_, project, *a)

    monkeypatch.setattr(gcp, "collect", collect)
    runs = gcp.collect_projects(store, fetch, [test_gcp.P, "gone"])
    assert [r.project for r in runs] == [test_gcp.P, "gone"]
    assert runs[0].refused is None and any(
        reading.scope == test_gcp.KEY for _, reading in runs[0].results
    )
    assert runs[1].results == [] and "Missing" in runs[1].refused


def test_every_subscription_under_a_management_group_is_found():
    mg = "management/providers/Microsoft.Management/managementGroups/root/descendants"
    listed = {
        f"{mg}?api-version=2020-05-01": {
            "value": [
                {"name": "platform", "type": "Microsoft.Management/managementGroups"},
                {"name": "bbbb", "type": "Microsoft.Management/managementGroups/subscriptions"},
                {"name": "aaaa", "type": "/subscriptions"},
            ]
        }
    }
    assert azure.subscriptions_under(azure.dict_fetch(listed), "root") == ["aaaa", "bbbb"]
    with pytest.raises(azure.Refused):
        azure.subscriptions_under(azure.dict_fetch({}), "root")
    with pytest.raises(ValueError):
        azure.subscriptions_under(azure.dict_fetch(listed), "/providers/x")


def test_each_subscription_is_read_and_one_that_cannot_be_is_reported(store, monkeypatch):
    fetch = azure.dict_fetch(test_azure.recorded())
    real = azure.collect

    def collect(store_, fetch_, subscription, *a):
        if subscription == "gone":
            raise azure.Refused(f"management/subscriptions/{subscription}")
        return real(store_, fetch_, subscription, *a)

    monkeypatch.setattr(azure, "collect", collect)
    runs = azure.collect_subscriptions(store, fetch, [test_azure.S, "gone"])
    assert runs[0].refused is None and any(
        reading.scope == test_azure.KEY for _, reading in runs[0].results
    )
    assert runs[1].results == [] and "Refused" in runs[1].refused


def test_the_command_reads_under_a_root_and_fails_if_any_is_not_read(
    store, monkeypatch, tmp_path, capsys
):
    import json

    from nomos import cli

    path = tmp_path / "gcp.json"
    path.write_text(json.dumps(tree()))
    read: list[str] = []

    def collect_projects(store_, fetch, projects, *a):
        read.extend(projects)
        return [gcp.ProjectRun(p, refused="Refused: x" if p == "deep" else None) for p in projects]

    monkeypatch.setattr(gcp, "collect_projects", collect_projects)
    monkeypatch.setenv("NOMOS_DATABASE_URL", "postgresql://unused")
    monkeypatch.setattr(cli, "Store", lambda dsn: store)
    code = cli.main(["collect", "gcp", "--under", ORG, "--file", str(path)])
    assert read == ["deep", "shop-prod", "top"] and code == 1
    assert "1 project(s) not read: deep" in capsys.readouterr().err
    read.clear()
    cli.main(["collect", "gcp", "top", "nowhere", "--under", ORG, "--file", str(path)])
    assert read == ["top"]  # the targets filter what is found
