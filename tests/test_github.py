from __future__ import annotations

import base64
import json

from nomos.collect import github

WORKFLOW = """name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: "acme/build@8f4b7f84864484a7bf31766abe9204da3cbe65b3"  # v2
      - uses: ./.github/actions/local
"""


def api(**over):
    """A small repository as the REST API describes it. A path that is
    absent is a 404; one mapped to 403 is refused."""
    base = "repos/acme/shop"
    pages = {
        base: {
            "full_name": "acme/shop",
            "owner": {"login": "acme"},
            "visibility": "private",
            "archived": False,
            "fork": False,
            "default_branch": "main",
            "delete_branch_on_merge": True,
            "license": None,
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        },
        f"{base}/vulnerability-alerts": 204,
        f"{base}/rules/branches/main": [
            {"type": "non_fast_forward"},
            {"type": "pull_request", "parameters": {"required_approving_review_count": 2}},
        ],
        f"{base}/contents/.github/CODEOWNERS": {
            "content": base64.b64encode(
                b"# who\n* @old\n*.py @acme/py\n* @ana @acme/core\n"
            ).decode()
        },
        f"{base}/actions/permissions": {"enabled": True, "allowed_actions": "selected"},
        f"{base}/actions/permissions/workflow": {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        f"{base}/collaborators?per_page=100": [{"login": "ana", "role_name": "admin"}],
        f"{base}/actions/workflows?per_page=100": {
            "workflows": [
                {"name": "CI", "path": ".github/workflows/ci.yml", "state": "active"},
                {"name": "Graph", "path": "dynamic/dependabot/update-graph", "state": "active"},
            ]
        },
        f"{base}/contents/.github/workflows/ci.yml": {
            "content": base64.b64encode(WORKFLOW.encode()).decode()
        },
    } | {f"{base}/{k}" if k else base: v for k, v in over.items()}

    def fetch(path):
        page = pages.get(path, 404)
        return (page, None) if isinstance(page, int) else (200, page)

    return fetch


def said(reading, subject):
    out: dict[str, list] = {}
    for a in reading.assertions:
        if a.s_key == subject:
            out.setdefault(a.p, []).append(a.o if a.o_is_item else json.loads(a.o))
    return out


def test_a_repository_is_read_as_facts():
    reading = github.read_repository(api(), "acme", "shop")
    repo = said(reading, "github:repo:acme/shop")
    assert reading.uncovered == set()
    assert repo["visibility"] == ["private"]
    assert repo["part_of"] == ["github:account:acme"]
    assert repo["secret_scanning"] == [True]
    assert repo["secret_scanning_push_protection"] == [False]
    assert repo["dependabot_security_updates"] == [False]
    assert repo["dependabot_alerts"] == [True]
    assert repo["has_codeowners"] == [True]
    assert repo["owned_by"] == ["github:user:ana", "github:team:acme/core"]
    assert repo["default_branch.blocks_force_push"] == [True]
    assert repo["default_branch.blocks_deletion"] == [False]
    assert repo["default_branch.requires_pull_request"] == [True]
    assert repo["default_branch.required_approvals"] == [2]
    assert repo["actions.default_workflow_permissions"] == ["read"]


def test_older_branch_protection_counts_too():
    protection = {
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "required_status_checks": {"contexts": ["ci"]},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": True},
    }
    over = {"rules/branches/main": [], "branches/main/protection": protection}
    repo = said(github.read_repository(api(**over), "acme", "shop"), "github:repo:acme/shop")
    assert repo["default_branch.blocks_force_push"] == [True]
    assert repo["default_branch.blocks_deletion"] == [False]
    assert repo["default_branch.required_approvals"] == [1]
    assert repo["default_branch.requires_status_checks"] == [True]


def test_a_checks_rule_that_names_no_check_requires_none():
    rule = {"type": "required_status_checks", "parameters": {"required_status_checks": []}}
    repo = said(
        github.read_repository(api(**{"rules/branches/main": [rule]}), "acme", "shop"),
        "github:repo:acme/shop",
    )
    assert repo["default_branch.requires_status_checks"] == [False]
    empty = {"required_status_checks": {"contexts": [], "checks": []}}
    over = {"rules/branches/main": [], "branches/main/protection": empty}
    repo = said(github.read_repository(api(**over), "acme", "shop"), "github:repo:acme/shop")
    assert repo["default_branch.requires_status_checks"] == [False]


def test_a_personal_account_is_its_users_and_an_organisation_is_not_guessed():
    mine = github.account_reading({"owner": {"login": "ana", "type": "User"}})
    assert said(mine, "github:account:ana")["owned_by"] == ["github:user:ana"]
    assert not mine.uncovered
    theirs = github.account_reading({"owner": {"login": "acme", "type": "Organization"}})
    assert "owned_by" not in said(theirs, "github:account:acme")
    assert theirs.uncovered == {"owned_by"}


def test_workflows_and_grants_are_items_of_their_own():
    reading = github.read_repository(api(), "acme", "shop")
    flow = said(reading, "github:workflow:acme/shop:.github/workflows/ci.yml")
    assert flow["part_of"] == ["github:repo:acme/shop"]
    assert flow["uses"] == [
        "./.github/actions/local",
        "acme/build@8f4b7f84864484a7bf31766abe9204da3cbe65b3",
        "actions/checkout@v7",
    ]
    assert flow["declares_permissions"] == [False]
    grant = said(reading, "github:grant:acme/shop:ana")
    assert grant == {
        "role": ["admin"],
        "grants_to": ["github:user:ana"],
        "on": ["github:repo:acme/shop"],
    }
    # The workflow GitHub generates has no file, and is not an item.
    assert not any("dynamic/" in a.s_key for a in reading.assertions)


def test_what_is_refused_is_uncovered_and_not_guessed():
    over = {"actions/permissions/workflow": 403, "branches/main/protection": 403}
    reading = github.read_repository(api(**over), "acme", "shop")
    repo = said(reading, "github:repo:acme/shop")
    assert "actions.default_workflow_permissions" in reading.uncovered
    assert "actions.default_workflow_permissions" not in repo
    # One of the two sources for the branch was refused: say nothing of it.
    assert "default_branch.blocks_force_push" in reading.uncovered
    assert "default_branch.blocks_force_push" not in repo
    assert repo["actions.enabled"] == [True]


def test_every_page_of_a_list_is_read():
    people = [{"login": f"u{i}", "role_name": "write"} for i in range(230)]
    flows = [{"name": f"w{i}", "path": f"gen/{i}", "state": "active"} for i in range(150)]
    paged = {"collaborators?per_page=100": people[:100],
             "collaborators?per_page=100&page=2": people[100:200],
             "collaborators?per_page=100&page=3": people[200:],
             "actions/workflows?per_page=100": {"total_count": 150, "workflows": flows[:100]},
             "actions/workflows?per_page=100&page=2": {"workflows": flows[100:]}}  # fmt: skip
    reading = github.read_repository(api(**paged), "acme", "shop")
    grants = {a.s_key for a in reading.assertions if a.s_key.startswith("github:grant:")}
    assert len(grants) == 230 and "github:grant:acme/shop:u229" in grants
    assert not reading.uncovered and not reading.refused


def test_a_page_not_read_leaves_the_whole_list_unknown():
    people = [{"login": f"u{i}", "role_name": "write"} for i in range(100)]
    reading = github.read_repository(
        api(**{"collaborators?per_page=100": people, "collaborators?per_page=100&page=2": 403}),
        "acme", "shop",
    )  # fmt: skip
    assert "^on" in reading.uncovered
    assert reading.refused == ["repos/acme/shop/collaborators?per_page=100&page=2"]


def test_refused_collaborators_leave_this_repository_unknown_and_no_other():
    reading = github.read_repository(api(**{"collaborators?per_page=100": 403}), "acme", "shop")
    assert {"grants_to", "^on"} <= reading.uncovered and "on" not in reading.uncovered


def test_a_refusal_leaves_what_was_known_before_in_place(store):
    github.collect(store, api(), "acme", "shop")
    item = store.item_id(github.GRAPH, "github:repo:acme/shop")
    before = {f.predicate for f in store.facts(item)}
    stats, _ = github.collect(store, api(**{"actions/permissions": 403}), "acme", "shop")
    assert stats.closed == 0
    assert {f.predicate for f in store.facts(item)} == before
    # Read again and allowed, a changed value replaces the old one.
    over = {"actions/permissions": {"enabled": False, "allowed_actions": "selected"}}
    stats, _ = github.collect(store, api(**over), "acme", "shop")
    assert (stats.opened, stats.closed) == (1, 1)
