"""Drafts of human-only actions (DESIGN 13.4).

An agent, or a person, prepares a human-only action as a draft: what it
would do, why, and what it would change, worked out when it is prepared.
A person with the authority commits or declines it in the web view. The
draft keeps the state it was prepared against; once that state has moved
on, it cannot be committed, only declined, and another prepared.

Committing runs the same function the command line does, as the person,
so the authority and the fresh sign-in are checked exactly as there, and
the decision is in the same ledger.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from psycopg.types.json import Jsonb

from nomos import (
    actuate,
    answers,
    auth,
    decide,
    reconcile,
    rules,
    severity,
    sources,
    systems,
    teams,
    whatif,
)
from nomos.auth import Forbidden, Principal
from nomos.feeds import b32
from nomos.store import Store

LIFETIME = timedelta(days=14)


class Stale(ValueError):
    """What the draft was prepared against has changed since."""


class Gone(ValueError):
    """The draft is committed, declined or expired."""


def ident(n: int) -> str:
    return f"drf_{b32(n)}"


def number(text: str) -> int:
    from nomos.feeds import unb32

    if not text.startswith("drf_"):
        raise ValueError(f"no draft {text}")
    return unb32(text[4:])


# -- naming things by their identifiers --------------------------------------------------


def _view(store: Store, key: str, cls: str | None = None, field_: str = "item") -> int:
    row = store.conn.execute(
        "SELECT id, class FROM item WHERE key = %s AND g = %s",
        (key, store.graph(reconcile.VIEW)),
    ).fetchone()
    if not row or (cls and row[1] != cls):
        raise ValueError(f"{field_}: no {cls or 'item'} {key}")
    return row[0]


def _record(store: Store, view: int) -> int:
    """A source record behind a view item, for the functions that take one."""
    return store.conn.execute(
        "SELECT source FROM view_of WHERE view = %s ORDER BY source LIMIT 1", (view,)
    ).fetchone()[0]


def _key(store: Store, item: int | None) -> str | None:
    return decide._key(store, item) if item else None


def _norm_version(store: Store, name: str) -> str | None:
    row = store.conn.execute(
        "SELECT version FROM norm WHERE name = %s AND retired_at IS NULL "
        "ORDER BY adopted_at DESC LIMIT 1",
        (name,),
    ).fetchone()
    return str(row[0]) if row else None


def _owners(store: Store) -> set[int]:
    return set(decide.holders(store))


# -- the kinds of draft ------------------------------------------------------------------


@dataclass(frozen=True)
class Kind:
    """One human-only action: how its arguments are checked, the state it is
    prepared against, what it says it does, who may commit it, and how."""

    name: str  # the action in auth.HUMAN_ONLY
    check: Callable[[Store, dict], dict]
    basis: Callable[[Store, dict], object]
    says: Callable[[Store, dict], str]
    commit: Callable[[Store, Principal, dict], None]
    may: Callable[[Store, dict], set[int]] = lambda store, args: _owners(store)
    what_if: Callable[[Store, dict], list[dict] | None] = lambda store, args: None


def _need(args: dict, *names: str) -> None:
    for n in names:
        if args.get(n) in (None, ""):
            raise ValueError(f"{n}: required")


def _check_adopt(store: Store, args: dict) -> dict:
    _need(args, "rego")
    modules = args["rego"]
    if not isinstance(modules, list) or not all(isinstance(m, str) and m for m in modules):
        raise ValueError("rego: a list of modules")
    opa = rules.find_opa()
    for m in modules:
        try:
            whatif._norm(m, opa)
        except (subprocess.CalledProcessError, ValueError) as e:
            why = getattr(e, "stderr", None) or str(e)
            raise ValueError(f"rego: not a norm Nomos can read: {why.strip()[:300]}") from e
    out = {"rego": modules}
    owners = args.get("owners") or {}
    if owners:
        # Who owns each new norm once adopted: {norm: per_ identifier}.
        names = set(_adopt_names(out))
        if not isinstance(owners, dict) or not set(owners) <= names:
            raise ValueError("owners: {norm: person} for norms in rego")
        for person in owners.values():
            _view(store, person, field_="owners")
        out["owners"] = owners
    return out


def _adopt_names(args: dict) -> list[str]:
    return [whatif.norm_name(m) for m in args["rego"]]


def _adopt(store: Store, p: Principal, args: dict) -> None:
    opa = rules.find_opa()
    decide.adopt_norms(store, p, [whatif._norm(m, opa) for m in args["rego"]])
    for name, person in (args.get("owners") or {}).items():
        decide.set_norm_owner(store, p, name, _record(store, _view(store, person)))


def _check_norm(store: Store, args: dict) -> dict:
    _need(args, "norm")
    if _norm_version(store, args["norm"]) is None:
        raise ValueError(f"norm: no adopted norm {args['norm']}")
    return {"norm": args["norm"]}


def _check_norm_owner(store: Store, args: dict) -> dict:
    out = _check_norm(store, args)
    _need(args, "owner")
    _view(store, args["owner"], "Person", "owner")
    return out | {"owner": args["owner"]}


def _check_team_lead(store: Store, args: dict) -> dict:
    _need(args, "team")
    _view(store, args["team"], "Team", "team")
    if args.get("lead"):
        _view(store, args["lead"], "Person", "lead")
    return {"team": args["team"], "lead": args.get("lead") or None}


def _team_lead(store: Store, args: dict) -> int | None:
    return teams.lead(store, _view(store, args["team"]))


def _may_lead(store: Store, args: dict) -> set[int]:
    current = _team_lead(store, args)
    return _owners(store) | ({current} if current else set())


def _check_severity(store: Store, args: dict) -> dict:
    _need(args, "reason")
    if args["reason"] not in severity.REASONS:
        raise ValueError(f"reason: one of {', '.join(severity.REASONS)}")
    steps = args.get("steps")
    if not isinstance(steps, int) or isinstance(steps, bool) or not 0 <= steps <= 3:
        raise ValueError("steps: 0 to 3")
    return {"reason": args["reason"], "steps": steps}


def _check_action(store: Store, args: dict) -> dict:
    _need(args, "action")
    try:
        actuate.action(args["action"])
    except KeyError as e:
        raise ValueError(f"action: {e.args[0]}") from e
    on = args.get("on", True)
    if not isinstance(on, bool):
        raise ValueError("on: true or false")
    return {"action": args["action"], "on": on}


def _stop(store: Store, sid: int) -> tuple | None:
    return store.conn.execute(
        "SELECT scope, person, item, why FROM action_stop WHERE id = %s AND lifted_at IS NULL",
        (sid,),
    ).fetchone()


def _check_stop(store: Store, args: dict) -> dict:
    sid = args.get("stop")
    if not isinstance(sid, int) or isinstance(sid, bool) or _stop(store, sid) is None:
        raise ValueError("stop: no stop in force by that number")
    return {"stop": sid}


def _may_lift(store: Store, args: dict) -> set[int]:
    row = _stop(store, args["stop"])
    if row is None:
        return _owners(store)
    scope, person, item, _why = row
    mine = {person} if scope == "owner" and person else set()
    if scope == "item" and item:
        owner = actuate._owner_of_item(store, item)
        mine |= {owner} if owner else set()
    return _owners(store) | mine


def _check_person(store: Store, args: dict) -> dict:
    _need(args, "person")
    _view(store, args["person"], "Person", "person")
    return {"person": args["person"]}


def _person(store: Store, args: dict) -> int:
    return answers.person_of(store, _record(store, _view(store, args["person"])))


def _person_of(store: Store, key: str) -> int:
    return answers.person_of(store, _record(store, _view(store, key)))


def _check_source_scope(store: Store, args: dict) -> dict:
    _need(args, "source", "pattern")
    try:
        sources._g(store, args["source"])
    except sources.UnknownSource as e:
        raise ValueError(f"source: {e}") from e
    pattern = args["pattern"]
    if not isinstance(pattern, str) or pattern.strip("*?") == "":
        raise ValueError("pattern: a pattern that matches everything approves nothing")
    return {"source": args["source"], "pattern": pattern}


def _check_source_owner(store: Store, args: dict) -> dict:
    _need(args, "source", "owner")
    try:
        sources._g(store, args["source"])
    except sources.UnknownSource as e:
        raise ValueError(f"source: {e}") from e
    _view(store, args["owner"], "Person", "owner")
    return {"source": args["source"], "owner": args["owner"]}


def _check_add_source(store: Store, args: dict) -> dict:
    _need(args, "name", "spec")
    return {"name": args["name"], "spec": sources.check_definition(args["name"], args["spec"])}


def _check_retire_source(store: Store, args: dict) -> dict:
    _need(args, "name")
    if args["name"] not in sources.definitions(store):
        raise ValueError(f"name: no source {args['name']} kept in Nomos")
    return {"name": args["name"]}


def _system(store: Store, key: str) -> tuple[int, str, dict, int | None]:
    """A confirmed system by its sys_ identifier: its number, name, rule and owner."""
    for r in systems.listing(store):
        if r["identifier"] == key and r["state"] == "confirmed":
            owner = store.conn.execute(
                "SELECT owner FROM system WHERE id = %s", (r["id"],)
            ).fetchone()[0]
            return r["id"], r["name"], r["rule"], owner
    raise ValueError(f"system: no confirmed system {key}")


def _check_amend_system(store: Store, args: dict) -> dict:
    """A new name, a new membership rule, or both, for a confirmed system.
    The rule is in Nomos's own form: {under: {graph, key}}, {class, type?,
    where?} or {any: [rules]}."""
    _need(args, "system")
    id_, _name, _rule, _owner = _system(store, args["system"])
    name, rule = args.get("name"), args.get("rule")
    if name is None and rule is None:
        raise ValueError("args: a new name, a new rule, or both")
    out: dict = {"system": args["system"]}
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name: a name, not empty")
        out["name"] = name.strip()
    if rule is not None:
        if not isinstance(rule, dict):
            raise ValueError("rule: {under: {graph, key}}, {class, type?, where?} or {any: [...]}")
        try:
            systems._check(rule)
        except ValueError as e:
            raise ValueError(f"rule: {e}") from e
        same = store.conn.execute(
            "SELECT id FROM system WHERE state <> 'retired' AND rule = %s AND id <> %s LIMIT 1",
            (Jsonb(rule), id_),
        ).fetchone()
        if same:
            raise ValueError(f"rule: already the rule of system {same[0]}")
        if not systems._members(store, rule):
            raise ValueError("rule: holds nothing Nomos has")
        out["rule"] = rule
    return out


def _amend_says(store: Store, a: dict) -> str:
    id_, name, _rule, _owner = _system(store, a["system"])
    said = []
    if "name" in a and a["name"] != name:
        said.append(f"Rename {a['system']} from {name!r} to {a['name']!r}")
    if "rule" in a:
        now = {
            r[0]
            for r in store.conn.execute("SELECT view FROM system_member WHERE system = %s", (id_,))
        }
        item = reconcile.view_item(store, systems.GRAPH, f"system:{id_}")
        then = systems._assets(store, systems._members(store, a["rule"])) - {item}
        said.append(
            f"Change {a['system']}'s membership rule to {_canon(a['rule'])}: it would hold "
            f"{len(then)} items, {len(now - then)} of those it holds now leaving it and "
            f"{len(then - now)} joining"
        )
    return "; ".join(said) or f"Leave {a['system']} as it is"


def _may_amend(store: Store, args: dict) -> set[int]:
    _id, _name, _rule, owner = _system(store, args["system"])
    mine = {answers.person_of(store, owner)} if owner else set()
    return (mine - {None}) | _owners(store)


def _amend(store: Store, p: Principal, a: dict) -> None:
    id_, *_ = _system(store, a["system"])
    decide.amend_system(store, p, id_, name=a.get("name"), rule=a.get("rule"))


def _spec_words(spec: dict) -> str:
    out = f"every {spec['every']}, `nomos {' '.join(spec['run'])}`"
    if spec.get("on_request"):
        out += f"; for a run asked of {spec['graph']}, `nomos {' '.join(spec['on_request'])}`"
    return out


KINDS: dict[str, Kind] = {
    k.name: k
    for k in (
        Kind(
            "adopt_norms",
            _check_adopt,
            basis=lambda s, a: {n: _norm_version(s, n) for n in _adopt_names(a)},
            says=lambda s, a: (
                "Adopt "
                + ", ".join(
                    f"{n} ({'a new version' if _norm_version(s, n) else 'new'})"
                    for n in _adopt_names(a)
                )
                + "".join(
                    f"; {person} owns {n}" for n, person in sorted((a.get("owners") or {}).items())
                )
            ),
            commit=_adopt,
            what_if=lambda s, a: [
                {"type": "change_norm" if _norm_version(s, n) else "add_norm", "rego": m}
                for n, m in zip(_adopt_names(a), a["rego"], strict=True)
            ],
        ),
        Kind(
            "retire_norm",
            _check_norm,
            basis=lambda s, a: _norm_version(s, a["norm"]),
            says=lambda s, a: f"Retire the norm {a['norm']}; its open findings close",
            commit=lambda s, p, a: decide.retire_norm(s, p, a["norm"]) and None,
            what_if=lambda s, a: [{"type": "retire_norm", "norm": a["norm"]}],
        ),
        Kind(
            "set_norm_owner",
            _check_norm_owner,
            basis=lambda s, a: _key(s, answers.norm_owner(s, a["norm"])),
            says=lambda s, a: f"Make {a['owner']} the owner of the norm {a['norm']}",
            commit=lambda s, p, a: decide.set_norm_owner(
                s, p, a["norm"], _record(s, _view(s, a["owner"]))
            ),
        ),
        Kind(
            "set_team_lead",
            _check_team_lead,
            basis=lambda s, a: _key(s, _team_lead(s, a)),
            says=lambda s, a: (
                f"Make {a['lead']} the lead of the team {a['team']}"
                if a["lead"]
                else f"Leave the team {a['team']} with no lead"
            ),
            commit=lambda s, p, a: decide.set_team_lead(
                s,
                p,
                _record(s, _view(s, a["team"])),
                _record(s, _view(s, a["lead"])) if a["lead"] else None,
            ),
            may=_may_lead,
        ),
        Kind(
            "set_severity_rule",
            _check_severity,
            basis=lambda s, a: severity.rule(s)[a["reason"]],
            says=lambda s, a: (
                f"Raise a finding's severity by {a['steps']} step(s) for {a['reason']}"
            ),
            commit=lambda s, p, a: decide.set_severity_rule(s, p, a["reason"], a["steps"]),
        ),
        Kind(
            "enable_action",
            _check_action,
            basis=lambda s, a: a["action"] in actuate.enabled(s),
            says=lambda s, a: (
                f"Enable the action {a['action']} for the whole estate: "
                + actuate.action(a["action"]).change
                if a["on"]
                else f"Withdraw the action {a['action']}"
            ),
            commit=lambda s, p, a: actuate.enable(s, p, a["action"], a["on"]),
        ),
        Kind(
            "lift_stop",
            _check_stop,
            basis=lambda s, a: _stop(s, a["stop"]) is not None,
            says=lambda s, a: f"Lift stop {a['stop']}, so actions may run again where it held",
            commit=lambda s, p, a: actuate.lift(s, p, a["stop"]),
            may=_may_lift,
        ),
        Kind(
            "grant_role",
            _check_person,
            basis=lambda s, a: decide.holds(s, _person(s, a)),
            says=lambda s, a: f"Make {a['person']} a Nomos owner",
            commit=lambda s, p, a: decide.grant(s, p, _record(s, _view(s, a["person"]))),
        ),
        Kind(
            "approve_source_scope",
            _check_source_scope,
            basis=lambda s, a: a["pattern"] in sources.patterns(s, a["source"]),
            says=lambda s, a: (
                f"Approve {a['source']} to look at {a['pattern']}, so runs of it may be asked for there"
            ),
            commit=lambda s, p, a: sources.approve(s, p, a["source"], a["pattern"]),
        ),
        Kind(
            "set_source_owner",
            _check_source_owner,
            basis=lambda s, a: _key(s, sources.owner(s, a["source"])),
            says=lambda s, a: f"Make {a['owner']} the owner of the source {a['source']}",
            commit=lambda s, p, a: sources.set_owner(s, p, a["source"], _person_of(s, a["owner"])),
        ),
        Kind(
            "add_source",
            _check_add_source,
            basis=lambda s, a: sources.definitions(s).get(a["name"]),
            says=lambda s, a: (
                ("Change" if a["name"] in sources.definitions(s) else "Add")
                + f" the source {a['name']}, read by the scheduler {_spec_words(a['spec'])}. "
                "Its credential is placed in the scheduler's environment by a person"
            ),
            commit=lambda s, p, a: sources.define(s, p, a["name"], a["spec"]),
        ),
        Kind(
            "retire_source",
            _check_retire_source,
            basis=lambda s, a: sources.definitions(s).get(a["name"]),
            says=lambda s, a: f"Stop reading the source {a['name']}; what it read stays",
            commit=lambda s, p, a: sources.retire_definition(s, p, a["name"]),
        ),
        Kind(
            "amend_system",
            _check_amend_system,
            basis=lambda s, a: dict(
                zip(("name", "rule"), _system(s, a["system"])[1:3], strict=True)
            ),
            says=_amend_says,
            commit=_amend,
            may=_may_amend,
        ),
        Kind(
            "revoke_role",
            _check_person,
            basis=lambda s, a: decide.holds(s, _person(s, a)),
            says=lambda s, a: f"Revoke {a['person']}'s role as a Nomos owner",
            commit=lambda s, p, a: decide.revoke(s, p, _record(s, _view(s, a["person"]))),
        ),
    )
}


# -- preparing, reading, committing ------------------------------------------------------


def _canon(v) -> str:
    return json.dumps(v, sort_keys=True, default=str)


def prepare(store: Store, p: Principal, kind: str, args: dict, rationale: str) -> int:
    """Prepare a draft. Anyone a person stands behind may; nothing changes."""
    auth.require_person(p, "draft")
    if kind not in KINDS:
        raise ValueError(f"kind: one of {', '.join(sorted(KINDS))}")
    if not rationale:
        raise ValueError("rationale: required")
    k = KINDS[kind]
    args = k.check(store, dict(args or {}))
    changes = k.what_if(store, args)
    try:
        effect = whatif.run(store, changes) if changes else None
    except whatif.Unsupported as e:
        raise ValueError(f"rego: {e}") from e
    now = store.clock()
    (n,) = store.conn.execute(
        "INSERT INTO draft (kind, args, rationale, says, what_if, basis, prepared_by, "
        "prepared_via, prepared_at, expires_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (
            kind,
            Jsonb(args),
            rationale,
            k.says(store, args),
            Jsonb(effect) if effect else None,
            Jsonb(k.basis(store, args)),
            p.person,
            Jsonb(p.record()),
            now,
            now + LIFETIME,
        ),
    ).fetchone()
    return n


_COLS = (
    "id kind args rationale says what_if basis prepared_by prepared_via prepared_at "
    "expires_at state decided_by decided_at decided_why"
).split()


def get(store: Store, n: int) -> dict:
    row = store.conn.execute(f"SELECT {', '.join(_COLS)} FROM draft WHERE id = %s", (n,)).fetchone()
    if not row:
        raise LookupError(f"no draft {ident(n)}")
    d = dict(zip(_COLS, row, strict=True))
    k = KINDS[d["kind"]]
    if d["state"] == "waiting" and store.clock() > d["expires_at"]:
        d["state"] = "expired"
    d["may"] = k.may(store, d["args"])
    d["stale"] = d["state"] == "waiting" and _canon(k.basis(store, d["args"])) != _canon(d["basis"])
    return d


def waiting_for(store: Store, person: int) -> list[dict]:
    """Drafts this person may commit, still waiting, newest first."""
    rows = store.conn.execute(
        "SELECT id FROM draft WHERE state = 'waiting' AND expires_at >= %s ORDER BY id DESC",
        (store.clock(),),
    ).fetchall()
    return [d for d in (get(store, r[0]) for r in rows) if person in d["may"]]


def visible(store: Store, d: dict, person: int | None) -> bool:
    """The person who prepared a draft sees it, and so does whoever may commit it."""
    return person is not None and (person == d["prepared_by"] or person in d["may"])


def commit(store: Store, p: Principal, n: int) -> dict:
    d = get(store, n)
    if d["state"] != "waiting":
        raise Gone(f"{ident(n)} is {d['state']}")
    k = KINDS[d["kind"]]
    me = auth.require_person(p, k.name)
    if me not in d["may"]:
        raise Forbidden("this draft is not yours to commit")
    if d["stale"]:
        raise Stale(
            f"{ident(n)} was prepared against a state that has changed since; "
            "decline it, and prepare it again"
        )
    with store.conn.transaction():
        k.commit(store, p, d["args"])
        _decide(store, n, "committed", me, None)
        decide._record(store, "commit_draft", ident(n), me, p.record(), kind=d["kind"])
    return get(store, n)


def decline(store: Store, p: Principal, n: int, why: str) -> dict:
    """Whoever may commit a draft may decline it, and its preparer may
    withdraw it. A decline needs no fresh sign-in: it changes nothing."""
    d = get(store, n)
    if d["state"] != "waiting":
        raise Gone(f"{ident(n)} is {d['state']}")
    me = auth.require_person(p, "decline_draft")
    if me not in d["may"] and me != d["prepared_by"]:
        raise Forbidden("this draft is not yours to decline")
    if not why:
        raise ValueError("why: required")
    with store.conn.transaction():
        _decide(store, n, "declined", me, why)
        decide._record(store, "decline_draft", ident(n), me, p.record(), kind=d["kind"], why=why)
    return get(store, n)


def _decide(store: Store, n: int, state: str, by: int, why: str | None) -> None:
    store.conn.execute(
        "UPDATE draft SET state = %s, decided_by = %s, decided_at = %s, decided_why = %s "
        "WHERE id = %s AND state = 'waiting'",
        (state, by, store.clock(), why, n),
    )
