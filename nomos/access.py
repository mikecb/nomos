"""Who holds access (DESIGN 6.8; STACK 94).

A grant of access (an Entitlement) `grants_to` a person, a group, or a role.
Who holds it is worked out from that, the way the platforms that granted
it work it out:

    a person          holds it
    a group (a Team)  each person in it holds it, and each person in the
                      groups within it, as `member_of` says
    an Identity       the people it is assigned to hold the IAM role AWS
      Center            makes for it in the account, `AWSReservedSSO_<the
      assignment        permission set's name>_<suffix>`, and so whatever
                      the role's own policies grant: the assignment is
                      `as_role` that role, which Nomos derives here

What is not read leaves the answer unknown, never short: a group whose
members nobody read, a holder Nomos has no record of.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from nomos import graph, reconcile
from nomos.store import Store

AS_ROLE = "as_role"
ORIGIN = "access:sso"
GROUP_DEPTH = 6  # groups within groups
_SSO_ROLE = re.compile(r"^AWSReservedSSO_(.+)_[0-9a-f]{16}$")


@dataclass
class Holders:
    people: list[int] = field(default_factory=list)
    groups: dict[int, list[int]] = field(default_factory=dict)  # person: groups it came through
    others: list[int] = field(default_factory=list)  # a role, an account: not a person
    known: bool = True


def holders(store: Store, grants: list[int]) -> dict[int, Holders]:
    """Who holds each grant: people directly or through groups, nested."""
    sight = graph.Sight(store, store.clock())
    direct = graph.follow(store, sight, grants, ["grants_to"], "out", 1)
    reached = {t for ts, _ in direct.values() for t in ts}
    who = graph.describe(store, reached)
    teams = [t for t in reached if who[t]["class"] == "Team"]
    inside = _members(store, sight, teams)
    out = {}
    for g in grants:
        ts, known = direct[g]
        h = Holders(known=known)
        for t in ts:
            cls = who[t]["class"]
            if cls == "Person":
                h.people.append(t)
            elif cls == "Team":
                members, k = inside[t]
                h.known = h.known and k
                for person, path in members.items():
                    if person not in h.people:
                        h.people.append(person)
                    h.groups.setdefault(person, path)
            elif cls == "Lead":
                h.known = False  # named and never described
            else:
                h.others.append(t)
        out[g] = h
    return out


def _members(store: Store, sight, teams: list[int]) -> dict[int, tuple[dict, bool]]:
    """{team: ({person: [groups passed, outermost first]}, known)}."""
    out = {}
    for team in teams:
        people: dict[int, list[int]] = {}
        known, seen, frontier = True, {team}, [(team, [team])]
        for _ in range(GROUP_DEPTH):
            if not frontier:
                break
            step = graph.follow(store, sight, [t for t, _ in frontier], ["member_of"], "in", 1)
            nxt = []
            inner = {m for ms, _ in step.values() for m in ms}
            who = graph.describe(store, inner)
            for t, path in frontier:
                ms, k = step[t]
                known = known and k
                for m in ms:
                    if m in seen:
                        continue
                    seen.add(m)
                    if who[m]["class"] == "Person":
                        people.setdefault(m, path)
                    elif who[m]["class"] == "Team":
                        nxt.append((m, [*path, m]))
                    else:
                        known = known and who[m]["class"] != "Lead"
            frontier = nxt
        if frontier:
            known = False  # deeper than Nomos looks
        out[team] = (people, known)
    return out


def sso_roles(store: Store) -> set[tuple[int, int]]:
    """(Identity Center assignment, the IAM role made for it): the role in the
    assignment's account whose name is AWSReservedSSO_<permission set>_..."""
    grants = [i[0] for i in store.select_items(reconcile.VIEW, "Entitlement",
                                               "aws_sso_assignment")]  # fmt: skip
    roles = [i[0] for i in store.select_items(reconcile.VIEW, "Account", "aws_iam_role")]
    if not grants or not roles:
        return set()
    names = store.attributes(roles, ["name"])
    in_account = graph.edges(store, roles, [graph.UP_OUT], "out")
    by = {}
    for r in roles:
        for value, *_ in names.get(r, {}).get("name", []):
            m = _SSO_ROLE.match(_text(value))
            if m:
                for account in in_account.get(r, []):
                    by.setdefault((account, m.group(1)), []).append(r)
    sets = store.attributes(grants, ["role"])
    on = graph.edges(store, grants, ["on"], "out")
    out = set()
    for g in grants:
        for value, *_ in sets.get(g, {}).get("role", []):
            for account in on.get(g, []):
                for r in by.get((account, _text(value)), []):
                    out.add((g, r))
    return out


def _text(value) -> str:
    import json

    try:
        got = json.loads(value)
    except (TypeError, ValueError):
        return str(value)
    return got if isinstance(got, str) else str(got)
