"""Who holds access: through groups, and as the IAM role an Identity Center
assignment makes (STACK 94)."""

from __future__ import annotations

from nomos import access, authority, graph, reconcile, systems, tools
from nomos.collect import lit
from nomos.store import Assertion

G = "observed/test"


def typed(key, class_, type_, **facts):
    out = [Assertion("+", key, class_, type_, "s1", "name", False, lit(facts.pop("name", key)))]
    for pred, value in facts.items():
        for v in value if isinstance(value, tuple) else [value]:
            is_item = isinstance(value, tuple)
            out.append(Assertion("+", key, class_, type_, "s1", pred, is_item, v if is_item
                                 else lit(v)))  # fmt: skip
    return out


def estate():
    return (
        typed("acct", "Account", "aws_account")
        + typed("ana", "Person", "person", member_of=("admins",))
        + typed("dana", "Person", "person", member_of=("ops",))
        + typed("cy", "Person", "person")
        + typed("ops", "Team", "group", member_of=("admins",))
        + typed("admins", "Team", "group")
        + typed(
            "sso-admin",
            "Entitlement",
            "aws_sso_assignment",
            role="Admin",
            grants_to=("admins",),
            on=("acct",),
        )  # fmt: skip
        + typed(
            "sso-cy",
            "Entitlement",
            "aws_sso_assignment",
            role="ReadOnly",
            grants_to=("cy",),
            on=("acct",),
        )  # fmt: skip
        + typed(
            "role-admin",
            "Account",
            "aws_iam_role",
            name="AWSReservedSSO_Admin_0123456789abcdef",
            part_of=("acct",),
        )  # fmt: skip
        + typed(
            "role-ro",
            "Account",
            "aws_iam_role",
            name="AWSReservedSSO_ReadOnly_fedcba9876543210",
            part_of=("acct",),
        )  # fmt: skip
        + typed("role-app", "Account", "aws_iam_role", name="app", part_of=("acct",))
        + typed("pol", "Entitlement", "aws_role_policy", grants_to=("role-admin",), on=("acct",))
    )


def v(store, key):
    return reconcile.view_item(store, G, key)


def test_a_group_s_grant_is_held_by_everyone_in_it_and_the_groups_within(store):
    store.collect(G, ["s1"], estate())
    reconcile.reconcile(store)
    got = access.holders(store, [v(store, "sso-admin"), v(store, "pol")])
    admin = got[v(store, "sso-admin")]
    assert sorted(admin.people) == sorted([v(store, "ana"), v(store, "dana")])
    assert admin.groups[v(store, "dana")] == [v(store, "admins"), v(store, "ops")]
    assert admin.known
    # A policy on a role is held by the role, not a person.
    pol = got[v(store, "pol")]
    assert pol.people == [] and pol.others == [v(store, "role-admin")]


def test_members_nobody_read_leave_who_holds_it_unknown(store):
    store.collect(G, ["s1"], estate(), uncovered_items={"ops": ["^member_of"]})
    reconcile.reconcile(store)
    (h,) = access.holders(store, [v(store, "sso-admin")]).values()
    assert not h.known and v(store, "ana") in h.people


def test_groups_in_each_other_end_where_they_started(store):
    looped = estate() + typed("admins", "Team", "group", member_of=("ops",))[1:]
    store.collect(G, ["s1"], looped)
    reconcile.reconcile(store)
    (h,) = access.holders(store, [v(store, "sso-admin")]).values()
    assert sorted(h.people) == sorted([v(store, "ana"), v(store, "dana")]) and h.known


def test_an_assignment_is_the_role_aws_makes_for_it(store):
    store.collect(G, ["s1"], estate())
    systems.place(store)
    assert access.sso_roles(store) == {
        (v(store, "sso-admin"), v(store, "role-admin")),
        (v(store, "sso-cy"), v(store, "role-ro")),
    }
    # Said in the view, so a walk or a norm can follow it.
    edges = graph.edges(store, [v(store, "sso-admin")], [access.AS_ROLE], "out")
    assert edges == {v(store, "sso-admin"): [v(store, "role-admin")]}
    # Gone with the assignment.
    store.collect(G, ["s1"], [a for a in estate() if a.s_key != "sso-cy"])
    systems.place(store)
    assert graph.edges(store, [v(store, "sso-cy")], [access.AS_ROLE], "out") == {}


def test_an_item_says_who_holds_it_and_who_signs_in_as_a_role(store):
    store.collect(G, ["s1"], estate())
    systems.place(store)
    everyone = authority.Scope(person=None, everything=True)
    held = tools._held(store, everyone, [v(store, "sso-admin")])
    assert sorted(p["observed"]["untrusted_label"] for p in held["people"]) == ["ana", "dana"]
    assert held["known"] == "current" and held["not_visible"] == 0
    (dana,) = [p["id"] for p in held["people"] if p["observed"]["untrusted_label"] == "dana"]
    assert len(held["through_groups"][dana]) == 2
    nobody = authority.Scope(person=None)
    assert tools._held(store, nobody, [v(store, "sso-admin")])["not_visible"] == 2
    role = tools._held(store, everyone, [v(store, "sso-cy")])
    assert [p["observed"]["untrusted_label"] for p in role["people"]] == ["cy"]
