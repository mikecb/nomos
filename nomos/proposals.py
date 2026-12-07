"""Proposals about what Nomos believes (DESIGN 10.3, STACK 80).

An agent may say that two records are one thing, that a fact follows from
others, or that someone owns something. None of that is a collector seeing
it, so it is kept apart and ranked below what collectors saw:

- An identity link an agent proposes rests on judgement, so it is always a
  proposal, to Nomos's owners, shown with what it would open or close.
- An inferred fact that would open, close or change no finding is applied
  at once, in its own source (`inferred/agents`), ranked below every
  collected one, and only where no collected source states that predicate
  of the item. One that would change a finding is a proposal to the item's
  owner (DESIGN 10.3: an agent cannot make a finding go away by adjusting
  what Nomos believes).
- An owner for an item that has none is a proposal to the person proposed,
  who accepts or declines it. Accepted, it is an assertion (`asserted/
  ownership`), which outranks every collected source.

Every proposal records the job and the identity that made it, its evidence
and rationale (an agent's words, shown as untrusted), and who decided it.
"""

from __future__ import annotations

import json

from psycopg.types.json import Jsonb

from nomos import answers, decide, graph, reconcile
from nomos.auth import Forbidden, Principal
from nomos.collect import lit
from nomos.feeds import b32, unb32
from nomos.store import Assertion, Store

INFERRED = "inferred/agents"
ASSERTED = "asserted/ownership"
INFERRED_RANK = 2_000_000_000  # below every collected source
ASSERTED_RANK = 0  # above every collected source
KINDS = ("identity_link", "inferred_fact", "owner", "source_scope")


class ProposalError(ValueError):
    """The proposal cannot be made, or cannot be decided, as asked."""


def ident(p: int) -> str:
    return f"prp_{b32(p)}"


def number(text: str) -> int:
    if not text.startswith("prp_"):
        raise ProposalError(f"no proposal {text}")
    try:
        return unb32(text.removeprefix("prp_"))
    except ValueError as e:
        raise ProposalError(f"no proposal {text}") from e


def _by(p: Principal) -> str:
    return p.actor or p.subject


def _anchor(store: Store, view: int) -> int:
    row = store.conn.execute("SELECT anchor FROM view_anchor WHERE view = %s", (view,)).fetchone()
    if not row:
        raise ProposalError("no such item")
    return row[0]


def _key(store: Store, view: int) -> str:
    return store.conn.execute("SELECT key FROM item WHERE id = %s", (view,)).fetchone()[0]


def effect(store: Store, changes: list[dict]) -> dict:
    """What the change would open, close or change, from what_if."""
    from nomos import whatif

    out = whatif.run(store, changes)
    return {
        "opens": len(out["opened"]),
        "closes": len(out["closed"]),
        "changes": len(out["changed"]),
    }


def _moves(e: dict) -> bool:
    return any(e.get(k) for k in ("opens", "closes", "changes"))


def _create(
    store: Store,
    kind: str,
    p: Principal,
    to: int | None,
    subject: list[int],
    payload: dict,
    evidence: str,
    rationale: str | None,
    effect_: dict | None,
    state: str = "open",
) -> int:
    (pid,) = store.conn.execute(
        "INSERT INTO proposal (kind, job, proposed_by, via, to_person, subject, payload, "
        "evidence, rationale, effect, state, at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (kind, p.job, _by(p), Jsonb(p.record()), to, subject, Jsonb(payload), evidence,
         rationale, Jsonb(effect_) if effect_ is not None else None, state, store.clock()),
    ).fetchone()  # fmt: skip
    return pid


# -- making them --------------------------------------------------------------------------


def identity_link(
    store: Store,
    p: Principal,
    a: int,
    b: int,
    same: bool,
    evidence: str,
    rationale: str | None = None,
) -> int:
    """That two view items are, or are not, one thing. Always a proposal to
    Nomos's owners: a rule that would make it has made it already."""
    if a == b:
        raise ProposalError("an item is already itself")
    if not evidence:
        raise ProposalError("an identity link says what shows it")
    ra, rb = sorted((_anchor(store, a), _anchor(store, b)))
    if store.conn.execute(
        "SELECT 1 FROM identity_link WHERE a = %s AND b = %s AND withdrawn_at IS NULL",
        (ra, rb),
    ).fetchone():
        raise ProposalError("these two already have a standing link")
    if store.conn.execute(
        "SELECT 1 FROM proposal WHERE kind = 'identity_link' AND state = 'open' "
        "AND subject @> %s::bigint[] AND subject <@ %s::bigint[]",
        ([a, b], [a, b]),
    ).fetchone():
        raise ProposalError("a link between these two is already proposed")
    change = "add_identity_link" if same else "remove_identity_link"
    e = effect(store, [{"type": change, "a": _key(store, a), "b": _key(store, b)}])
    return _create(store, "identity_link", p, None, sorted([a, b]), {"same": same},
                   evidence, rationale, e)  # fmt: skip


def _collected(store: Store, view: int, predicate: str) -> bool:
    """Whether a collected source states the predicate of the item."""
    return bool(
        store.conn.execute(
            "SELECT 1 FROM view_of v JOIN fact_current f ON f.s = v.source "
            "JOIN dict_predicate dp ON dp.id = f.p JOIN dict_graph g ON g.id = f.g "
            "LEFT JOIN source s ON s.g = f.g "
            "WHERE v.view = %s AND dp.name = %s AND NOT coalesce(s.inferred, false) "
            "AND g.name NOT IN (%s, %s)",
            (view, predicate, INFERRED, ASSERTED),
        ).fetchone()
    )


def inferred_fact(
    store: Store,
    p: Principal,
    view: int,
    predicate: str,
    value,
    evidence: str,
    rationale: str | None = None,
) -> tuple[int, str]:
    """A fact concluded from others. Returns the proposal and whether it was
    applied at once or waits for the item's owner."""
    if not predicate or not evidence:
        raise ProposalError("an inferred fact names its predicate and its evidence")
    if predicate in ("owned_by", "part_of", "depends_on") or predicate.startswith("_"):
        raise ProposalError(f"{predicate} is not inferred; propose an owner or a link instead")
    if _collected(store, view, predicate):
        raise ProposalError(
            f"a collector already states {predicate} of this item; inference ranks below it"
        )
    e = effect(
        store, [{"type": "change_fact", "item": _key(store, view), "predicate": predicate,
                 "value": value}]
    )  # fmt: skip
    payload = {"predicate": predicate, "value": value}
    if _moves(e):
        to = _owner(store, view)
        pid = _create(store, "inferred_fact", p, to, [view], payload, evidence, rationale, e)
        return pid, "proposed"
    with store.conn.transaction():
        pid = _create(store, "inferred_fact", p, None, [view], payload, evidence, rationale, e,
                      state="applied")  # fmt: skip
        _write_fact(store, pid, view, predicate, value)
    reconcile.reconcile(store)
    return pid, "applied"


def _owner(store: Store, view: int) -> int | None:
    sight = graph.Sight(store, store.clock())
    owner, _, _ = graph.owners(store, sight, [view])[view]
    if owner is None:
        return None
    return graph.person_behind(store, sight, owner)[0]


def owner(
    store: Store,
    p: Principal,
    view: int,
    person: int,
    evidence: str,
    rationale: str | None = None,
) -> int:
    """That a person owns an item no one owns. A proposal to them."""
    if not evidence:
        raise ProposalError("a proposed owner says what shows it")
    (cls,) = store.conn.execute("SELECT class FROM item WHERE id = %s", (person,)).fetchone()
    if cls != "Person":
        raise ProposalError("an owner proposed is a person")
    if _owner(store, view) is not None:
        raise ProposalError("the item has an owner; a change of owner is not proposed here")
    if store.conn.execute(
        "SELECT 1 FROM proposal WHERE kind = 'owner' AND state = 'open' AND subject = %s::bigint[]",
        ([view],),
    ).fetchone():
        raise ProposalError("an owner for this item is already proposed")
    return _create(store, "owner", p, person, [view], {"person": person}, evidence, rationale,
                   None)  # fmt: skip


def _narrow(pattern: str) -> bool:
    """One scope, or one scope and its sub-scopes: a single `*`, at the end,
    after a complete name."""
    head, star, tail = pattern.partition("*")
    if not head or tail or "?" in pattern or "[" in pattern:
        return False
    return not star or head[-1].isalnum() or head.endswith("/")


def source_scope(
    store: Store,
    p: Principal,
    source: str,
    pattern: str,
    evidence: str,
    rationale: str | None = None,
) -> int:
    """That a source should look at a scope it is not approved for. A
    proposal to Nomos's owners, who approve where a source looks."""
    from nomos import sources

    if not evidence:
        raise ProposalError("a source change says what shows it is needed")
    if not _narrow(pattern):
        raise ProposalError(
            "name one scope, or one scope and what is under it (`aws:account:123456789012*`); "
            "a pattern over many scopes is Nomos's owners' to write"
        )
    sources.require_source(store, p, source)
    if sources.approved(store, source, pattern):
        raise ProposalError(f"{source} is approved to read {pattern} already; ask for a run")
    if store.conn.execute(
        "SELECT 1 FROM proposal WHERE kind = 'source_scope' AND state = 'open' "
        "AND payload->>'source' = %s AND payload->>'pattern' = %s",
        (source, pattern),
    ).fetchone():
        raise ProposalError("this source change is already proposed")
    return _create(store, "source_scope", p, None, [], {"source": source, "pattern": pattern},
                   evidence, rationale, None)  # fmt: skip


# -- applying them ------------------------------------------------------------------------


def _write(store: Store, graph_name: str, rank: int, inferred: bool, scope: str,
           assertions: list[Assertion], links: list[tuple[str, int]]) -> None:  # fmt: skip
    store.collect(graph_name, [scope], assertions, complete=False)
    reconcile.rank_source(store, graph_name, rank, inferred=inferred)
    for key, anchor in links:
        record = store.item_id(graph_name, key)
        reconcile.link(store, anchor, record, "proposal")


def _write_fact(store: Store, pid: int, view: int, predicate: str, value) -> None:
    anchor = _anchor(store, view)
    cls, typ = store.conn.execute(
        "SELECT class, type FROM item WHERE id = %s", (anchor,)
    ).fetchone()
    key = ident(pid)
    _write(store, INFERRED, INFERRED_RANK, True, key,
           [Assertion("+", key, cls, typ, key, predicate, False, lit(value))],
           [(key, anchor)])  # fmt: skip


def _write_owner(store: Store, pid: int, view: int, person: int, by: str) -> None:
    anchor, who = _anchor(store, view), _anchor(store, person)
    cls, typ = store.conn.execute(
        "SELECT class, type FROM item WHERE id = %s", (anchor,)
    ).fetchone()
    item_key, person_key = f"{ident(pid)}:item", f"{ident(pid)}:person"
    scope = ident(pid)
    _write(store, ASSERTED, ASSERTED_RANK, False, scope,
           [Assertion("+", item_key, cls, typ, scope, "owned_by", True, person_key),
            Assertion("+", person_key, "Person", "person", scope, "accepted_ownership", False,
                      lit(by))],
           [(item_key, anchor), (person_key, who)])  # fmt: skip


# -- deciding them ------------------------------------------------------------------------


def get(store: Store, pid: int) -> dict:
    row = store.conn.execute(
        "SELECT id, kind, job, proposed_by, to_person, subject, payload, evidence, rationale, "
        "effect, state, at, decided_at, decided_by, note FROM proposal WHERE id = %s",
        (pid,),
    ).fetchone()
    if not row:
        raise ProposalError(f"no proposal {ident(pid)}")
    keys = ("id kind job proposed_by to_person subject payload evidence rationale effect state "
            "at decided_at decided_by note").split()  # fmt: skip
    return dict(zip(keys, row, strict=True))


def decider(store: Store, prop: dict) -> str:
    """Who decides: the person it is to, or Nomos's owners."""
    return "the person it is to" if prop["to_person"] else "Nomos's owners"


def may_decide(store: Store, person: int | None, prop: dict) -> bool:
    if person is None:
        return False
    if prop["to_person"] is not None:
        return person == prop["to_person"]
    return decide.holds(store, person)


def decide_on(store: Store, p: Principal, pid: int, accept: bool, note: str | None = None) -> str:
    """Accept or decline. Accepted, it is applied: a link made, a fact
    written, an owner asserted. Owners are accepted with accept_ownership."""
    from nomos import auth

    me = auth.require_person(p, "decide_proposal")
    prop = get(store, pid)
    if prop["state"] != "open":
        raise ProposalError(f"{ident(pid)} is {prop['state']}")
    if not may_decide(store, me, prop):
        raise Forbidden(f"{ident(pid)} is decided by {decider(store, prop)}")
    state = "accepted" if accept else "declined"
    by = _key(store, me)
    with store.conn.transaction():
        if accept:
            if prop["kind"] == "identity_link":
                a, b = (_anchor(store, v) for v in prop["subject"])
                evidence = {"proposal": ident(pid), "evidence": prop["evidence"]}
                if prop["payload"]["same"]:
                    reconcile.link(store, a, b, by, evidence)
                else:
                    reconcile.separate(store, a, b, by, evidence)
            elif prop["kind"] == "inferred_fact":
                (view,) = prop["subject"]
                _write_fact(store, pid, view, prop["payload"]["predicate"],
                            prop["payload"]["value"])  # fmt: skip
            elif prop["kind"] == "source_scope":
                from nomos import sources

                sources.approve(store, p, prop["payload"]["source"], prop["payload"]["pattern"],
                                via=ident(pid))  # fmt: skip
            elif prop["kind"] == "owner":
                (view,) = prop["subject"]
                if _owner(store, view) is not None:
                    raise ProposalError("the item has an owner now")
                _write_owner(store, pid, view, prop["payload"]["person"], by)
        store.conn.execute(
            "UPDATE proposal SET state = %s, decided_at = %s, decided_by = %s, note = %s "
            "WHERE id = %s",
            (state, store.clock(), me, note, pid),
        )
        decide._record(store, f"proposal_{state}", ident(pid), me, p.record(), kind=prop["kind"])
    if accept:
        reconcile.reconcile(store)
    return state


def waiting_for(store: Store, person: int | None) -> list[dict]:
    """Open proposals this person may decide."""
    rows = [
        get(store, pid)
        for (pid,) in store.conn.execute(
            "SELECT id FROM proposal WHERE state = 'open' ORDER BY id"
        ).fetchall()
    ]
    return [r for r in rows if may_decide(store, person, r)]


def of_job(store: Store, job: int) -> list[dict]:
    return [
        get(store, pid)
        for (pid,) in store.conn.execute(
            "SELECT id FROM proposal WHERE job = %s ORDER BY id", (job,)
        ).fetchall()
    ]


def value(text: str):
    """A value an agent gives as text: JSON where it parses, else the text."""
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return text


def owner_of_record(store: Store, record: int) -> int:
    return answers.person_of(store, record)
