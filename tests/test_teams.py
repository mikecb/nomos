from __future__ import annotations

import pytest

from nomos import auth, decide, reconcile, route, rules, teams
from nomos.collect import directory
from nomos.store import Assertion
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_directory import CORP, export, user
from tests.test_rules import NORMS, opa  # noqa: F401

ANSWERED = "nomos.norms.inventory.answered"


def rec(store, key):
    return store.item_id(CORP, f"directory:corp:{key}")


def view(store, key):
    return reconcile.view_item(store, CORP, f"directory:corp:{key}")


@pytest.fixture
def corp(store, tmp_path, issuer, opa):  # noqa: F811
    """The directory knows ana, who reports to boss, cy and dee, and the
    Platform group. The Platform group owns the shop repository. dee runs
    Nomos."""

    def read(ana_active=True):
        directory.collect(
            store,
            export(
                tmp_path,
                [
                    user("ana", "ana@corp.example", active=ana_active, manager="boss"),
                    user("boss", "boss@corp.example"),
                    user("cy", "cy@corp.example"),
                    user("dee", "dee@corp.example"),
                ],
                [{"id": "plat", "displayName": "Platform", "members": [{"value": "ana"}]}],
            ),
            "corp",
        )
        store.collect(
            CORP,
            ["repos"],
            [
                Assertion(
                    "+",
                    "repo:shop",
                    "Repository",
                    "t",
                    "repos",
                    "owned_by",
                    True,
                    "directory:corp:group:plat",
                )
            ],
        )
        reconcile.reconcile(store)

    read()
    rules.adopt(
        store, [n for n in rules.load_norms(NORMS / "inventory", opa) if n.name == ANSWERED], "t"
    )
    decide.bootstrap(store, rec(store, "user:dee"), by="operator")

    def p(name, **kw):
        return principal(store, issuer, email=f"{name}@corp.example", **kw)

    return p, read


def repo(store):
    return reconcile.view_item(store, CORP, "repo:shop")


def result(store):
    (row,) = [r for r in rules.results(store) if r[0] == ANSWERED]
    return row[2]


def reasons(store):
    return [
        d["reason"] for f in rules.findings(store) if f["norm"] == ANSWERED for d in f["deviations"]
    ]


def test_a_team_with_no_lead_reaches_nobody_and_is_a_finding(store, corp, opa):  # noqa: F811
    shop = repo(store)
    # Routing stops at the team, which has nobody to read it.
    to = route.recipients(store, [shop])[shop]
    assert (to.class_, to.email, to.login) == ("Team", None, None)
    assert teams.unled(store) == [view(store, "group:plat")]
    rules.evaluate(store, opa)
    assert result(store) == "deviates"
    assert reasons(store) == ["owned by directory:corp:group:plat, which no person answers for"]


def test_a_lead_named_by_a_nomos_owner_answers_for_the_team(store, corp, opa):  # noqa: F811
    p, _ = corp
    rules.evaluate(store, opa)
    with pytest.raises(auth.Forbidden, match="team's lead, or a Nomos owner"):
        decide.set_team_lead(store, p("cy"), rec(store, "group:plat"), rec(store, "user:cy"))
    with pytest.raises(auth.Forbidden, match="not an agent"):
        decide.set_team_lead(
            store, p("dee", actor="agent:x"), rec(store, "group:plat"), rec(store, "user:ana")
        )
    decide.set_team_lead(store, p("dee"), rec(store, "group:plat"), rec(store, "user:ana"))

    shop = repo(store)
    to = route.recipients(store, [shop])[shop]
    assert to.item == view(store, "user:ana") and to.email == "ana@corp.example"
    assert teams.unled(store) == []
    assert rules.evaluate(store, opa)["resolved"] == 1
    assert result(store) == "conforms"
    (last,) = decide.ledger(store, 1)
    assert (last["action"], last["subject"]) == (
        "set_team_lead",
        decide._key(store, view(store, "group:plat")),
    )
    assert last["detail"]["lead"] == decide._key(store, view(store, "user:ana"))


def test_the_lead_hands_on_and_nobody_else_can(store, corp):
    p, _ = corp
    plat = rec(store, "group:plat")
    decide.set_team_lead(store, p("dee"), plat, rec(store, "user:ana"))
    decide.set_team_lead(store, p("ana"), plat, rec(store, "user:cy"))
    assert teams.lead(store, view(store, "group:plat")) == view(store, "user:cy")
    with pytest.raises(auth.Forbidden):
        decide.set_team_lead(store, p("ana"), plat, rec(store, "user:ana"))
    assert [t["lead"] for t in teams.leads(store)] == ["directory:corp:user:cy"]


def test_a_lead_who_leaves_is_stood_in_for_and_is_a_finding(store, corp, opa):  # noqa: F811
    p, read = corp
    decide.set_team_lead(store, p("dee"), rec(store, "group:plat"), rec(store, "user:ana"))
    read(ana_active=False)
    shop = repo(store)
    # The finding goes to her manager, who may name the next lead.
    assert route.recipients(store, [shop])[shop].item == view(store, "user:boss")
    rules.evaluate(store, opa)
    assert reasons(store) == ["owned by directory:corp:user:ana, who has left"]
    decide.set_team_lead(store, p("boss"), rec(store, "group:plat"), rec(store, "user:cy"))
    assert rules.evaluate(store, opa)["resolved"] == 1


def test_whether_someone_is_current_is_unknown_without_a_directory(store, opa):  # noqa: F811
    g = "observed/test"
    store.collect(
        g,
        ["s1"],
        [
            Assertion("+", "ana", "Person", "t", "s1", "login", False, '"ana"'),
            Assertion("+", "db", "Datastore", "t", "s1", "owned_by", True, "ana"),
        ],
    )
    rules.adopt(
        store, [n for n in rules.load_norms(NORMS / "inventory", opa) if n.name == ANSWERED], "t"
    )
    rules.evaluate(store, opa)
    assert result(store) == "unknown"


def test_only_a_team_has_a_lead_and_only_a_person_leads(store, corp):
    p, _ = corp
    with pytest.raises(ValueError, match="not a team"):
        decide.set_team_lead(store, p("dee"), rec(store, "user:cy"), rec(store, "user:ana"))
    with pytest.raises(ValueError, match="is a person"):
        decide.set_team_lead(store, p("dee"), rec(store, "group:plat"), rec(store, "group:plat"))
