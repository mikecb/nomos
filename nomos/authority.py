"""What a principal may see (DESIGN 12.4, STACK 10, TOOLS 1).

Reading is bounded like everything else, because a complete map of the
estate is what an attacker wants first. A person sees:

    what they own                 items owned by them, or by an account or
                                  team they stand behind, and everything
                                  part of those, however deep
    what they answer for          the same for anyone they stand in for
                                  (a report who has left)
    who can reach it              every grant of access on what they own,
                                  which they answer for too, and the people
                                  those grants are held by, as context: an
                                  owner is accountable for who has access
    what that is part of          the systems, accounts and organisations
                                  above what they own, as context
    what it depends on            one step along `depends_on`, as context
    their norms' findings         every finding under a norm they own, and
                                  its item

A Nomos owner sees everything, but a person's use (DESIGN 6.8). An agent
acting for a person sees what that person sees, never more. A service sees
nothing here: services read feeds.

A person's use, and a finding that rests on it (`personal`), is read only
by the owner of what the grant is on, the person, and an auditor: not by
a norm's owner, and not by a Nomos owner as such. A usage profile is held
against the grant, and only those three see it either.

Findings are listed only for what a person owns, or under their norms; the
context above is shown, not answered for. Whatever is outside is reported
as not found, never as forbidden, so a question does not reveal what
exists elsewhere.

The sets are worked out per request from the view. That is quick at the
size of a team and has not been measured at the size of a company.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from nomos import answers, auth, decide, graph, reconcile
from nomos.store import Store

_DEPTH = 12  # how far down or up `part of` is followed
_OWN_HOPS = 4  # account owned by a person, repository owned by the account...
DEPENDS = "depends_on"
GRANT_ON, GRANTS_TO = "on", "grants_to"  # a grant of access, and who holds it


class NotFound(Exception):
    """Nothing the caller may see has this name."""


@dataclass
class Scope:
    person: int | None
    everything: bool = False
    mine: set[int] = field(default_factory=set)  # what they own or answer for
    context: set[int] = field(default_factory=set)  # shown, not answered for
    norms: set[str] = field(default_factory=set)  # norms they own
    norm_items: set[int] = field(default_factory=set)
    auditor: bool = False
    held: set[int] = field(default_factory=set)  # grants to them or their accounts
    my_usage: set[int] = field(default_factory=set)  # usage profiles of them
    personal_items: set[int] = field(default_factory=set)  # a person's use
    job_items: set[int] = field(default_factory=set)  # items of a job's findings

    def sees(self, item: int) -> bool:
        if item in self.personal_items:
            return self.auditor or item in self.mine or item in self.my_usage
        return self.everything or item == self.person or item in self.visible

    @property
    def visible(self) -> set[int]:
        return self.mine | self.context | self.norm_items

    def answers_for(self, item: int) -> bool:
        return self.everything or item in self.mine

    def sees_finding(self, item: int, norm: str, personal: bool = False) -> bool:
        if personal:
            return self.auditor or item in self.mine or item in self.held
        return self.everything or item in self.mine or norm in self.norms or item in self.job_items


def personal(deviations) -> bool:
    """Whether a finding rests on a person's use."""
    return any(d.get("personal") for d in deviations or [])


def _stood_in_for(store: Store, person: int) -> set[int]:
    """The person, and anyone who has left whose findings come to them."""
    out, frontier = {person}, [person]
    for _ in range(5):
        below = graph.edges(store, frontier, ["reports_to"], "in")
        gone = [x for xs in below.values() for x in xs if x not in out]
        if not gone:
            break
        facts = store.attributes(gone, ["active"])
        frontier = [
            x for x in gone if [v for v, *_ in facts.get(x, {}).get("active", [])] == ["false"]
        ]
        out.update(frontier)
    return out


def _owned_by(store: Store, owners: set[int]) -> set[int]:
    """Everything owned by these, or by what they own, a few steps on."""
    found, frontier = set(), list(owners)
    for _ in range(_OWN_HOPS):
        step = graph.edges(store, frontier, [graph.OWN_OUT], "in")
        for node, owned in graph.edges(store, frontier, [graph.OWN_IN], "out").items():
            step.setdefault(node, []).extend(owned)
        frontier = list({x for xs in step.values() for x in xs} - found - owners)
        if not frontier:
            break
        found.update(frontier)
    return found


def _walk(store: Store, start: set[int], down: bool) -> set[int]:
    """Everything part of these (down), or everything they are part of (up)."""
    found, frontier = set(start), list(start)
    out_dir, in_dir = ("in", "out") if down else ("out", "in")
    for _ in range(_DEPTH):
        step = graph.edges(store, frontier, [graph.UP_OUT], out_dir)
        for node, xs in graph.edges(store, frontier, [graph.UP_IN], in_dir).items():
            step.setdefault(node, []).extend(xs)
        frontier = list({x for xs in step.values() for x in xs} - found)
        if not frontier:
            break
        found.update(frontier)
    return found - start


def scope(store: Store, p: auth.Principal) -> Scope:
    """What this principal may see, worked out now."""
    if p.job is not None:
        return job_scope(store, p.job)
    if p.kind == "service":
        raise auth.Forbidden("a service reads feeds, not the inventory")
    me = p.person
    if me is None:
        raise auth.Forbidden("signed in, but not as anyone Nomos knows")
    people = _stood_in_for(store, me)
    owned = _owned_by(store, people)
    mine = owned | _walk(store, owned, down=True)
    # An owner is accountable for who has access to what they own.
    grants = {g for gs in graph.edges(store, mine, [GRANT_ON], "in").values() for g in gs}
    mine |= grants
    holders = {h for hs in graph.edges(store, grants, [GRANTS_TO], "out").values() for h in hs}
    context = _walk(store, mine, down=False) | (holders - mine)
    for xs in graph.edges(store, mine, [DEPENDS], "out").values():
        context.update(xs)
    norms = {
        name
        for (name,) in store.conn.execute("SELECT name FROM norm_owner").fetchall()
        if answers.norm_owner(store, name) == me
    }
    norm_items = {
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT item FROM finding WHERE norm = ANY(%s)", (list(norms),)
        )
    }
    theirs = people | owned
    held = {g for gs in graph.edges(store, theirs, [GRANTS_TO], "in").values() for g in gs}
    my_usage = {u for us in graph.edges(store, theirs, ["of"], "in").values() for u in us}
    personal_items = {
        r[0]
        for r in store.conn.execute(
            "SELECT f.s FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
            "JOIN dict_value dv ON dv.id = f.o AND NOT f.o_is_item "
            "WHERE dp.name = 'personal' AND dv.v = 'true' AND f.g = %s",
            (store.graph(reconcile.VIEW),),
        )
    }
    return Scope(
        me,
        everything=decide.holds(store, me),
        mine=mine,
        context=context - mine,
        norms=norms,
        norm_items=norm_items,
        auditor=decide.holds(store, me, "auditor"),
        held=held,
        my_usage=my_usage,
        personal_items=personal_items,
    )


def job_scope(store: Store, job: int) -> Scope:
    """What a platform agent may read for one job: the job's findings, their
    items, what those are part of and what they depend on, and for the
    remediation role what a change to them could affect, and for the
    interpretation and norm roles the people it may propose as owners, for the
    norm role the items a disputed norm selects and those of a class an
    expectation is relevant to, and for the
    discovery and coverage roles what named each lead and what that is part
    of. Nothing else, and
    never a person's use. It answers for nothing."""
    rows = store.conn.execute(
        "SELECT f.item, f.deviations FROM agent_job_finding j JOIN finding f ON f.id = j.finding "
        "WHERE j.job = %s",
        (job,),
    ).fetchall()
    items = {item for item, deviations in rows if not personal(deviations)}
    items |= {
        r[0] for r in store.conn.execute("SELECT item FROM agent_job_item WHERE job = %s", (job,))
    }
    context = items | _walk(store, items, down=False)
    for xs in graph.edges(store, items, [DEPENDS], "out").values():
        context.update(xs)
    (role,) = store.conn.execute("SELECT role FROM agent_job WHERE id = %s", (job,)).fetchone()
    if role in ("interpretation", "norm"):
        # To propose an owner, of an item or a new norm, it must be able to
        # name one: the people Nomos knows, as anyone signed in can find them.
        context.update(
            r[0]
            for r in store.conn.execute(
                "SELECT id FROM item WHERE g = %s AND class = 'Person'",
                (store.graph(reconcile.VIEW),),
            )
        )
    if role == "norm":
        # Whether a norm misfires, or what a binding would cover, is seen
        # across the items it is about: those a disputed norm selects, and
        # those of a class an expectation is relevant to.
        norms = [
            r[0]
            for r in store.conn.execute(
                "SELECT DISTINCT f.norm FROM agent_job_finding j JOIN finding f "
                "ON f.id = j.finding WHERE j.job = %s",
                (job,),
            )
        ]
        context.update(
            r[0]
            for r in store.conn.execute(
                "SELECT item FROM evaluation WHERE norm = ANY(%s)", (norms,)
            )
        )
        classes = [
            r[0]
            for r in store.conn.execute(
                "SELECT DISTINCT dv.v FROM agent_job_item ji JOIN item v ON v.id = ji.item "
                "JOIN fact_current f ON f.s = v.id AND f.g = v.g AND NOT f.o_is_item "
                "JOIN dict_predicate dp ON dp.id = f.p AND dp.name = 'relevant_to' "
                "JOIN dict_value dv ON dv.id = f.o "
                "WHERE ji.job = %s AND v.class = 'ExpectedControl'",
                (job,),
            )
        ]
        context.update(
            r[0]
            for r in store.conn.execute(
                "SELECT id FROM item WHERE g = %s AND class = ANY(%s)",
                (store.graph(reconcile.VIEW), [json.loads(c) for c in classes]),
            )
        )
    if role in ("discovery", "coverage"):
        # A lead is known by what named it, and by the account, project or
        # organisation that is part of: where the reference comes from.
        namers = {
            r[0]
            for r in store.conn.execute(
                "SELECT DISTINCT f.s FROM fact_current f WHERE f.o = ANY(%s) AND f.o_is_item "
                "AND f.g = %s",
                (list(items), store.graph(reconcile.VIEW)),
            )
        }
        context |= namers | _walk(store, namers, down=False)
    if role == "remediation":
        # Whoever asks for a change must see what it could break: everything
        # the change's blast radius names (actuate.blast).
        from nomos import actuate

        for i in items:
            context.update(
                r[0]
                for r in store.conn.execute(
                    "SELECT id FROM item WHERE key = ANY(%s)",
                    ([b["item"] for b in actuate.blast(store, i)],),
                )
            )
    return Scope(None, context=context, job_items=items)


def item(store: Store, s: Scope, ident: str) -> int:
    """A view item by its identifier, if the caller may see it."""
    row = store.conn.execute(
        "SELECT id FROM item WHERE key = %s AND g = %s",
        (ident, store.graph(reconcile.VIEW)),
    ).fetchone()
    if not row or not s.sees(row[0]):
        raise NotFound(f"no item {ident}")
    return row[0]


def finding(store: Store, s: Scope, ident: str) -> int:
    """A finding by its number or `fnd_` identifier, if the caller may see it."""
    try:
        f = answers.finding_id(store, ident)
    except ValueError as e:
        raise NotFound(f"no finding {ident}") from e
    row = store.conn.execute(
        "SELECT item, norm, deviations FROM finding WHERE id = %s", (f,)
    ).fetchone()
    if not row or not s.sees_finding(row[0], row[1], personal(row[2])):
        raise NotFound(f"no finding {ident}")
    return f
