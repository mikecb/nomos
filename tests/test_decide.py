from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import auth, decide, rules, systems
from tests.test_answers import G, rec, w2, who  # noqa: F401
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_rules import norm, opa  # noqa: F401
from tests.test_systems import REPO

OTHER = {"under": {"graph": G, "key": "other"}}


@pytest.fixture
def people(store, w2, issuer):  # noqa: F811
    """dee runs Nomos; bob and cy do not. Each signs in fresh."""
    decide.bootstrap(store, rec(store, "dee"), by="operator")

    def p(name, **kw):
        return principal(store, issuer, email=f"{name}@example.org", **kw)

    return p


def test_the_first_owner_is_named_once_and_must_be_a_person(store, w2):  # noqa: F811
    with pytest.raises(ValueError, match="a person"):
        decide.bootstrap(store, rec(store, "repo"), by="operator")
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    assert decide.holders(store) == [who(store, "dee")]
    with pytest.raises(auth.Forbidden, match="already has an owner"):
        decide.bootstrap(store, rec(store, "bob"), by="operator")
    (first,) = decide.ledger(store)
    assert first["action"] == "bootstrap" and first["via"] == {"kind": "operator", "by": "operator"}


def test_norms_are_adopted_by_a_nomos_owner_signed_in_themselves(
    store,
    people,
    opa,  # noqa: F811
    tmp_path,
):
    new = norm(tmp_path, opa)
    with pytest.raises(auth.Forbidden, match="only a Nomos owner"):
        decide.adopt_norms(store, people("bob"), new)
    with pytest.raises(auth.Forbidden, match="not an agent"):
        decide.adopt_norms(store, people("dee", actor="agent:drafter"), new)
    with pytest.raises(auth.Forbidden, match="sign in again"):
        decide.adopt_norms(store, people("dee", signed_in_ago=timedelta(hours=1)), new)
    assert decide.adopt_norms(store, people("dee"), new)["adopted"] == [
        "nomos.norms.test.encrypted"
    ]
    (last,) = decide.ledger(store, 1)
    assert last["action"] == "adopt_norm" and last["subject"] == "nomos.norms.test.encrypted"
    assert last["by"] == decide._key(store, who(store, "dee")) and last["via"]["kind"] == "person"
    # Adopting the same again changes nothing, and records nothing.
    assert decide.adopt_norms(store, people("dee"), new)["unchanged"] == [
        "nomos.norms.test.encrypted"
    ]
    assert decide.ledger(store, 1)[0]["seq"] == last["seq"]

    with pytest.raises(auth.Forbidden):
        decide.retire_norm(store, people("bob"), "nomos.norms.test.encrypted")
    assert decide.retire_norm(store, people("dee"), "nomos.norms.test.encrypted")
    with pytest.raises(auth.Forbidden):
        decide.set_norm_owner(
            store, people("bob"), "nomos.norms.inventory.placed", rec(store, "bob")
        )
    decide.set_norm_owner(store, people("dee"), "nomos.norms.inventory.placed", rec(store, "cy"))
    assert decide.ledger(store, 1)[0]["detail"]["owner"] == decide._key(store, who(store, "cy"))


def test_roles_are_granted_by_an_owner_and_the_last_cannot_go(store, people):
    with pytest.raises(auth.Forbidden):
        decide.grant(store, people("bob"), rec(store, "bob"))
    decide.grant(store, people("dee"), rec(store, "cy"))
    decide.revoke(store, people("cy"), rec(store, "dee"))
    assert decide.holders(store) == [who(store, "cy")]
    with pytest.raises(auth.Forbidden, match="last Nomos owner"):
        decide.revoke(store, people("cy"), rec(store, "cy"))
    actions = [d["action"] for d in reversed(decide.ledger(store))]
    assert actions == ["bootstrap", "grant_role", "revoke_role"]


def test_a_system_is_proposed_by_anyone_and_confirmed_by_its_owner(store, people):
    # An agent may propose. It records the agent, and places nothing.
    id_ = decide.propose_system(
        store, people("bob", actor="agent:discovery"), "shop", REPO, owner=rec(store, "acct")
    )
    assert systems.listing(store)[-1]["proposed_by"] == "agent:discovery"
    with pytest.raises(auth.Forbidden, match="not an agent"):
        decide.confirm_system(store, people("bob", actor="agent:discovery"), id_)
    # The proposed owner is bob, through his account: cy cannot confirm it for him.
    with pytest.raises(auth.Forbidden, match="who will own it"):
        decide.confirm_system(store, people("cy"), id_)
    # Nor may a Nomos owner confirm on bob's behalf.
    with pytest.raises(auth.Forbidden, match="who will own it"):
        decide.confirm_system(store, people("dee"), id_)
    # An owner need not have signed in just now to confirm their own system.
    key = decide.confirm_system(store, people("bob", signed_in_ago=timedelta(days=1)), id_)
    assert key.startswith("sys_")

    # Someone else can take a candidate on by naming themselves its owner.
    other = decide.propose_system(store, people("bob"), "other", OTHER, owner=rec(store, "acct"))
    decide.confirm_system(store, people("cy"), other, owner=rec(store, "cy"))

    with pytest.raises(auth.Forbidden, match="system's owner, or a Nomos owner"):
        decide.amend_system(store, people("cy"), id_, name="shop2")
    decide.amend_system(store, people("dee"), id_, name="shop2")
    decide.retire_system(store, people("bob"), id_)
    actions = [d["action"] for d in reversed(decide.ledger(store))][1:]
    assert actions == [
        "propose_system",
        "confirm_system",
        "propose_system",
        "confirm_system",
        "amend_system",
        "retire_system",
    ]
    assert decide.ledger(store)[1]["detail"]["changed"] == ["name"]


def test_the_ledger_cannot_be_changed(store, people):
    for sql in ("UPDATE decision SET action = 'x'", "DELETE FROM decision"):
        with pytest.raises(Exception, match="append"), store.conn.transaction():
            store.conn.execute(sql)
    assert rules.adopted(store)
