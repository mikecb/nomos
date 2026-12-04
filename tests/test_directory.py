from __future__ import annotations

import json

import pytest

from nomos import answers, auth, decide, reconcile, route
from nomos.collect import directory, github
from nomos.store import Assertion
from tests.test_auth import AUD, issuer  # noqa: F401
from tests.test_github import said

ENT = directory.ENTERPRISE
CORP = "observed/directory/corp"


def user(id_, email, active=True, manager=None, login=None, **more):
    u = {
        "id": id_,
        "userName": email,
        "name": {"givenName": id_.title(), "familyName": "Example"},
        "emails": [{"value": email.upper(), "type": "work", "primary": True}],
        "active": active,
        ENT: {"department": "Platform"},
    } | more
    if manager:
        u[ENT]["manager"] = {"value": manager}
    if login:
        u["urn:example:custom"] = {"githubLogin": login}
    return u


def export(tmp_path, users, groups=()):
    path = tmp_path / "corp.json"
    path.write_text(json.dumps({"Users": users, "Groups": list(groups)}))
    return directory.file_fetch(str(path))


def test_people_and_groups_are_read(tmp_path):
    fetch = export(
        tmp_path,
        [
            user("ana", "ana@corp.example", manager="boss", login="Ana-GH", title="Engineer"),
            user("boss", "boss@corp.example"),
            {
                "id": "old",
                "userName": "old",
                "emails": [{"value": "o@corp.example"}],
                "active": False,
            },
        ],
        [
            {
                "id": "plat",
                "displayName": "Platform",
                "members": [{"value": "ana"}, {"value": "x"}],
            },
            {
                "id": "eng",
                "displayName": "Engineering",
                "members": [{"value": "plat", "type": "Group"}],
            },
        ],
    )
    r = directory.read(fetch, "corp", github_attribute="githubLogin")
    ana = said(r, "directory:corp:user:ana")
    assert ana["verified_email"] == ["ana@corp.example"] and ana["name"] == ["Ana Example"]
    assert ana["reports_to"] == ["directory:corp:user:boss"]
    assert ana["github_login"] == ["ana-gh"] and ana["department"] == ["Platform"]
    assert ana["member_of"] == ["directory:corp:group:plat"]
    # An email not marked primary or work is not taken as the person's own.
    assert "verified_email" not in said(r, "directory:corp:user:old")
    assert said(r, "directory:corp:user:old")["active"] == [False]
    # A member the directory does not list as a user is left out; a group in a group is part of it.
    plat = said(r, "directory:corp:group:plat")
    assert plat["part_of"] == plat["member_of"] == ["directory:corp:group:eng"]
    assert (r.people, r.groups) == (3, 2)


def test_every_page_is_read(tmp_path):
    fetch = export(tmp_path, [user(f"u{i}", f"u{i}@corp.example") for i in range(250)])
    assert directory.read(fetch, "corp").people == 250


def test_what_is_refused_is_uncovered(tmp_path):
    def refuse_all(path):
        return 403, None

    r = directory.read(refuse_all, "corp")
    assert not r.assertions and "verified_email" in r.uncovered and r.refused

    fetch = export(tmp_path, [user("ana", "ana@corp.example")])

    def no_groups(path):
        return (403, None) if path.startswith("Groups") else fetch(path)

    r = directory.read(no_groups, "corp")
    assert r.uncovered == {"member_of"} and said(r, "directory:corp:user:ana")


def test_someone_who_leaves_the_directory_is_closed(store, tmp_path):
    directory.collect(
        store,
        export(tmp_path, [user("ana", "a@corp.example"), user("bo", "b@corp.example")]),
        "corp",
    )
    stats, _ = directory.collect(store, export(tmp_path, [user("ana", "a@corp.example")]), "corp")
    assert stats.closed > 0
    bo = store.item_id(CORP, "directory:corp:user:bo")
    assert store.attributes([bo], ["verified_email"]) == {}


def shop(store, tmp_path, ana_active=True):
    """GitHub knows ana's repository and account; the directory knows ana,
    her GitHub login, her email and her manager."""

    def gh(path):
        return {"users/ana": (200, {"login": "ana"})}.get(path, (404, None))

    for reading in (
        github.account_reading({"owner": {"login": "ana", "type": "User"}}),
        github.person_reading(gh, "ana"),
    ):
        store.collect(
            github.GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
    repo = "github:repo:ana/shop"
    store.collect(
        github.GRAPH,
        [repo],
        [
            Assertion(
                "+",
                repo,
                "Repository",
                "github_repository",
                repo,
                "part_of",
                True,
                "github:account:ana",
            )
        ],
    )
    fetch = export(
        tmp_path,
        [
            user("ana", "ana@corp.example", active=ana_active, manager="boss", login="ana"),
            user("boss", "boss@corp.example"),
        ],
    )
    directory.collect(store, fetch, "corp", github_attribute="githubLogin")
    reconcile.reconcile(store)
    return reconcile.view_item(store, github.GRAPH, repo)


def test_a_directory_person_is_the_github_user_and_signs_in_as_the_owner(store, tmp_path, issuer):  # noqa: F811
    repo = shop(store, tmp_path)
    gh_person = reconcile.view_item(store, github.GRAPH, "github:user:ana")
    assert gh_person == reconcile.view_item(store, CORP, "directory:corp:user:ana")

    # Her sign-in, by the directory's email, is the person who owns the repository.
    p = auth.authenticate(
        store, issuer.verifier(AUD), f"Bearer {issuer.token(AUD, email='ana@corp.example')}"
    )
    assert p.person == gh_person
    assert route.recipients(store, [repo])[repo].item == gh_person

    # So she can run Nomos and confirm her own system.
    decide.bootstrap(store, store.item_id(CORP, "directory:corp:user:ana"), by="operator")
    id_ = decide.propose_system(
        store,
        p,
        "shop",
        {"under": {"graph": github.GRAPH, "key": "github:repo:ana/shop"}},
        owner=store.item_id(github.GRAPH, "github:account:ana"),
    )
    assert decide.confirm_system(store, p, id_).startswith("sys_")


def test_an_owner_who_has_left_is_stood_in_for_by_their_manager(store, tmp_path):
    repo = shop(store, tmp_path, ana_active=False)
    boss = reconcile.view_item(store, CORP, "directory:corp:user:boss")
    to = route.recipients(store, [repo])[repo]
    assert to.item == boss and to.email == "boss@corp.example"
    assert to.via[-1] == "github:user:ana"


def test_two_directories_with_one_email_are_one_person(store, tmp_path):
    directory.collect(store, export(tmp_path, [user("ana", "ana@corp.example")]), "corp")
    other = tmp_path / "hr"
    other.mkdir()
    directory.collect(store, export(other, [user("E123", "Ana@Corp.Example")]), "hr")
    reconcile.reconcile(store)
    assert reconcile.view_item(store, CORP, "directory:corp:user:ana") == reconcile.view_item(
        store, "observed/directory/hr", "directory:hr:user:E123"
    )
    assert answers.person_of(store, store.item_id(CORP, "directory:corp:user:ana"))


@pytest.mark.parametrize("bad", [None, "", "  "])
def test_a_blank_login_links_nobody(tmp_path, bad):
    fetch = export(tmp_path, [user("ana", "a@corp.example", login=bad)])
    assert "github_login" not in said(
        directory.read(fetch, "corp", "githubLogin"), "directory:corp:user:ana"
    )
