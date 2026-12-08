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
- A new norm, a change to one, or a baseline (a norm drawn from what is
  usual) is a proposal to the norm's owner, or for a new norm to the owner
  proposed for it, shown with its checks and its what-if. Adopting a norm
  is Nomos's owners' act (DESIGN 13.4), so accepting one prepares the draft
  that adopts it, for them to commit.

Every proposal records the job and the identity that made it, its evidence
and rationale (an agent's words, shown as untrusted), and who decided it.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path

from psycopg.types.json import Jsonb

from nomos import answers, decide, evalbar, graph, reconcile
from nomos.auth import Forbidden, Principal
from nomos.collect import lit
from nomos.feeds import b32, unb32
from nomos.store import Assertion, Store

INFERRED = "inferred/agents"
ASSERTED = "asserted/ownership"
INFERRED_RANK = 2_000_000_000  # below every collected source
ASSERTED_RANK = 0  # above every collected source
KINDS = ("identity_link", "inferred_fact", "owner", "source_scope", "norm", "baseline",
         "retirement", "mapping")  # fmt: skip
NORM_KINDS = ("norm", "baseline", "retirement")
NORM_PACKAGE = "nomos.norms."
SEVERITIES = ("critical", "high", "medium", "low")
# A baseline is what most items of a kind already do: at least this many
# items state the setting, and at least this share of them agree.
BASELINE_MIN = 5
BASELINE_SHARE = 0.8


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
    if (
        same
        and store.conn.execute(
            # A person has said some record of one is not some record of the
            # other (assert_not_same): nothing proposed joins them over that.
            "SELECT 1 FROM identity_link l JOIN view_of va ON va.source IN (l.a, l.b) "
            "JOIN view_of vb ON vb.source IN (l.a, l.b) AND vb.source <> va.source "
            "WHERE NOT l.same AND l.withdrawn_at IS NULL AND va.view = %s AND vb.view = %s",
            (a, b),
        ).fetchone()
    ):
        raise ProposalError("a person has stated that these are different things")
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
    ok, why = evalbar.earned(store, p, "inferred_fact")
    if not ok:
        e = e | {"held": why}
    if _moves(e) or not ok:
        to = _owner(store, view)
        pid = _create(store, "inferred_fact", p, to, [view], payload, evidence, rationale, e)
        return pid, "proposed"
    with store.conn.transaction():
        pid = _create(store, "inferred_fact", p, None, [view], payload, evidence, rationale, e,
                      state="applied")  # fmt: skip
        _write_fact(store, pid, view, predicate, value)
    reconcile.reconcile(store)
    return pid, "applied"


def mapping(
    store: Store, p: Principal, of: str, name: str, to: str, evidence: str,
    rationale: str | None = None,
) -> tuple[int, str, str | None]:  # fmt: skip
    """A type mapped onto a class, or a source's relationship onto a general
    verb (mappings.py). Made at once if it moves no finding; otherwise it
    waits on Nomos's owners, whose schema it is. Returns the proposal,
    whether it was applied, and what it replaces."""
    from nomos import mappings

    if not evidence:
        raise ProposalError("a mapping gives its evidence")
    try:
        replaces = mappings.check(store, of, name, to)
    except mappings.MappingError as e:
        raise ProposalError(str(e)) from e
    e = effect(store, [{"type": "add_mapping", "of": of, "name": name, "to": to}])
    payload = {"of": of, "name": name, "to": to, "replaces": replaces}
    ok, why = evalbar.earned(store, p, "mapping")
    if not ok:
        e = e | {"held": why}
    if _moves(e) or replaces or not ok:
        pid = _create(store, "mapping", p, None, [], payload, evidence, rationale, e)
        return pid, "proposed", replaces
    with store.conn.transaction():
        pid = _create(store, "mapping", p, None, [], payload, evidence, rationale, e,
                      state="applied")  # fmt: skip
        mappings.apply(store, of, name, to, _by(p), pid)
    reconcile.reconcile(store)
    return pid, "applied", replaces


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


def _opa_test(rego: str, tests: str, opa: str) -> dict:
    """Run a norm's tests with it, contained as the norm is."""
    from nomos import rules

    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "norm.rego").write_text(rego)
        (Path(d) / "norm_test.rego").write_text(tests)
        try:
            rules.check_contained(d, opa)
        except ValueError as e:
            raise ProposalError(f"tests: not Rego Nomos will run: {e}") from e
        p = subprocess.run([opa, "test", "--format", "json", d], capture_output=True, text=True)
    try:
        results = json.loads(p.stdout or "null") or []
    except ValueError:
        results = None
    if not isinstance(results, list):
        raise ProposalError(f"tests: {(p.stderr or p.stdout).strip()[:400]}")
    failed = [r["name"] for r in results if r.get("fail") or r.get("error")]
    if not results:
        raise ProposalError("tests: there are none; a norm comes with tests of what deviates "
                            "and what does not")  # fmt: skip
    return {"passed": len(results) - len(failed), "failed": len(failed), "failing": failed}


def _term(t: dict):
    """A literal Rego term as JSON; anything that is not a literal raises."""
    kind, v = t["type"], t.get("value")
    if kind in ("null", "boolean", "number", "string"):
        return v
    if kind in ("array", "set"):
        return [_term(x) for x in v or []]
    if kind == "object":
        return {_term(k): _term(x) for k, x in v or []}
    raise ValueError(kind)


def _inputs(tests: str, opa: str) -> list[dict]:
    """Every literal `with input as {...}` in a test module."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "norm_test.rego"
        path.write_text(tests)
        p = subprocess.run([opa, "parse", "--format", "json", str(path)], capture_output=True,
                           text=True)  # fmt: skip
    if p.returncode:
        return []
    out: list[dict] = []

    def walk(node):
        if isinstance(node, dict):
            for w in node.get("with") or []:
                target = w.get("target", {}).get("value") or []
                if [x.get("value") for x in target] == ["input"]:
                    try:
                        value = _term(w["value"])
                    except (KeyError, ValueError):
                        continue
                    if isinstance(value, dict):
                        out.append(value)
            for x in node.values():
                walk(x)
        elif isinstance(node, list):
            for x in node:
                walk(x)

    walk(json.loads(p.stdout))
    return out


def cases(n, tests: str, opa: str) -> dict:
    """Which kinds of case a norm's tests show, judged as Nomos would judge
    each test's input (DESIGN 7.4): it deviates; it conforms, every fact the
    norm reads present; or it is unknown, a fact it reads missing and the
    rule not deviating. An input the norm's `select ... where` would not
    select is not counted."""
    from nomos import rules

    where = (n.meta.get("select") or {}).get("where") or {}
    selected = []
    for i in _inputs(tests, opa):
        attrs = ((i.get("item") or {}).get("attrs")) or {}
        if isinstance(attrs, dict) and all(
            k not in attrs or attrs[k] == v for k, v in where.items()
        ):
            selected.append(i)
    answers = rules._ask_opa(opa, n, selected) if selected else []
    kinds = {"deviating": 0, "conforming": 0, "unknown": 0}
    for i, (devs, undecided) in zip(selected, answers, strict=True):
        attrs = ((i.get("item") or {}).get("attrs")) or {}
        missing = [r for r in n.meta.get("reads", {}) if r not in attrs]
        if devs:
            kinds["deviating"] += 1
        elif missing or undecided:
            kinds["unknown"] += 1
        else:
            kinds["conforming"] += 1
    return {f"has_{k}": bool(v) for k, v in kinds.items()} | {"cases": kinds}


def _check_action(store: Store, n) -> str | None:
    """A norm may name the action that remedies it: one Nomos has, for the
    type of item the norm selects."""
    from nomos import actuate

    name = n.meta.get("action")
    if name is None:
        return None
    if name not in actuate.ACTIONS:
        raise ProposalError(f"rego: no action {name}; one of {', '.join(sorted(actuate.ACTIONS))}")
    types = (n.meta.get("select") or {}).get("type")
    types = types if isinstance(types, list) else [types]
    if actuate.ACTIONS[name].item_type not in types:
        raise ProposalError(
            f"rego: {name} changes {actuate.ACTIONS[name].item_type} items; the norm must "
            "select that type and no other"
        )
    if len(types) != 1:
        raise ProposalError(f"rego: {name} changes one type of item; the norm selects {types}")
    return name


def _person_item(store: Store, view: int | None) -> int | None:
    if view is None:
        return None
    (cls,) = store.conn.execute("SELECT class FROM item WHERE id = %s", (view,)).fetchone()
    if cls not in ("Person", "Team"):
        raise ProposalError("a norm's owner is a person or a team")
    return view


def norm(
    store: Store,
    p: Principal,
    rego: str,
    tests: str,
    owner: int | None,
    rationale: str,
    evidence: str | None = None,
    kind: str = "norm",
    extra: dict | None = None,
    subject: list[int] | None = None,
) -> int:
    """A new norm or a new version of one, with its tests. A proposal to the
    norm's owner (a new norm's: the owner proposed, else Nomos's owners)."""
    from nomos import rules, whatif

    if not rationale:
        raise ProposalError("a norm says why it is right")
    opa = rules.find_opa()
    try:
        n = whatif._norm(rego, opa)
    except (subprocess.CalledProcessError, ValueError) as e:
        why = getattr(e, "stderr", None) or str(e)
        raise ProposalError(f"rego: not a norm Nomos can read: {why.strip()[:400]}") from e
    if not n.name.startswith(NORM_PACKAGE):
        raise ProposalError(f"rego: a norm's package is under {NORM_PACKAGE}")
    if n.severity not in SEVERITIES:
        raise ProposalError(f"rego: severity is one of {', '.join(SEVERITIES)}")
    action = _check_action(store, n)
    checks = {"parses": True, "declarations_valid": True, "tests": _opa_test(rego, tests, opa)}
    if checks["tests"]["failed"]:
        raise ProposalError(f"tests: {', '.join(checks['tests']['failing'])} fail")
    checks["tests"] |= cases(n, tests, opa)
    lacking = [k.removeprefix("has_") for k in ("has_deviating", "has_conforming", "has_unknown")
               if not checks["tests"][k]]  # fmt: skip
    if lacking:
        raise ProposalError(
            f"tests: none shows a case that is {', '.join(lacking)}. Give a literal input that "
            "deviates, one with every fact the norm reads that conforms, and one missing a fact "
            "it reads, on which it does not deviate"
        )
    current = store.conn.execute(
        "SELECT version FROM norm WHERE name = %s AND retired_at IS NULL", (n.name,)
    ).fetchone()
    if current and current[0] == n.version:
        raise ProposalError(f"{n.name} is adopted as written already")
    if store.conn.execute(
        "SELECT 1 FROM proposal WHERE kind IN ('norm', 'baseline', 'retirement') "
        "AND state = 'open' "
        "AND payload->>'norm' = %s",
        (n.name,),
    ).fetchone():
        raise ProposalError(f"a version of {n.name} is already proposed")
    if current:
        to = answers.norm_owner(store, n.name)  # a change goes to whoever owns it now
    else:
        to = _person_item(store, owner)
    change = {"type": "change_norm" if current else "add_norm", "rego": rego}
    e = effect(store, [change])
    payload = {
        "norm": n.name,
        "version": n.version,
        "title": n.title,
        "severity": n.severity,
        "origin": n.meta.get("origin") or ("baseline" if kind == "baseline" else "nomos"),
        "change": change["type"],
        "rego": rego,
        "tests": tests,
        "checks": checks,
        "owner": to if not current else None,
        "action": action,
    } | (extra or {})
    return _create(store, kind, p, to, subject or [], payload, evidence or rationale, rationale,
                   e)  # fmt: skip


def retirement(store: Store, p: Principal, name: str, evidence: str, rationale: str) -> int:
    """That an adopted norm be retired: a proposal to its owner, shown with
    the findings it would close. Retiring is Nomos's owners' act, as adopting
    is, so accepting prepares their draft."""
    if not evidence or not rationale:
        raise ProposalError("a retirement says what shows the norm is no longer needed, and why")
    row = store.conn.execute(
        "SELECT version FROM norm WHERE name = %s AND retired_at IS NULL", (name,)
    ).fetchone()
    if not row:
        raise ProposalError(f"no adopted norm {name}")
    if store.conn.execute(
        "SELECT 1 FROM proposal WHERE kind IN ('norm', 'baseline', 'retirement') "
        "AND state = 'open' AND payload->>'norm' = %s",
        (name,),
    ).fetchone():
        raise ProposalError(f"a change to {name} is already proposed")
    e = effect(store, [{"type": "retire_norm", "norm": name}])
    return _create(store, "retirement", p, answers.norm_owner(store, name), [],
                   {"norm": name, "version": row[0]}, evidence, rationale, e)  # fmt: skip


_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def _norms_reading(store: Store, cls: str, typ: str | None, predicate: str) -> list[str]:
    from nomos import rules

    out = []
    for n in rules.adopted(store):
        sel = n.meta.get("select") or {}
        classes = sel.get("class") if isinstance(sel.get("class"), list) else [sel.get("class")]
        types = sel.get("type") if isinstance(sel.get("type"), list) else [sel.get("type")]
        if cls in classes and (types == [None] or typ in types) and predicate in n.meta["reads"]:
            out.append(n.name)
    return out


def observed_share(store: Store, cls: str, typ: str | None, predicate: str, want) -> dict:
    """How many items of a kind state a predicate, and which disagree with `want`."""
    rows = store.conn.execute(
        "SELECT v.id, dv.v FROM item v LEFT JOIN fact_current f ON f.s = v.id AND f.g = v.g "
        "AND NOT f.o_is_item AND f.p = (SELECT id FROM dict_predicate WHERE name = %s) "
        "LEFT JOIN dict_value dv ON dv.id = f.o "
        "WHERE v.g = %s AND v.class = %s AND (%s::text IS NULL OR v.type = %s)",
        (predicate, store.graph(reconcile.VIEW), cls, typ, typ),
    ).fetchall()
    stated = {v: json.loads(val) for v, val in rows if val is not None}
    agree = [v for v, val in stated.items() if val == want]
    return {
        "items": len({v for v, _ in rows}),
        "stated": len(stated),
        "conform": len(agree),
        "exceptions": sorted(v for v in stated if v not in set(agree)),
        "unknown": sorted({v for v, _ in rows} - set(stated)),
    }


def _baseline_rego(name: str, cls: str, typ: str | None, predicate: str, want, severity: str,
                   share: dict) -> tuple[str, str]:  # fmt: skip
    kind = typ or cls
    select = f"{{class: {cls}" + (f", type: {typ}" if typ else "") + "}"
    lit_ = json.dumps(want)
    if isinstance(want, bool):
        other = json.dumps(not want)
    elif isinstance(want, str):
        other = json.dumps(want + " (other)")
    else:
        other = json.dumps(want + 1)
    rego = f"""# METADATA
# title: {kind} items have {predicate} {lit_}
# description: >-
#   A baseline: {share["conform"]} of the {share["stated"]} {kind} items that
#   state {predicate} had it {lit_} when it was proposed.
# custom:
#   nomos:
#     select: {select}
#     reads:
#       {predicate}: one
#     severity: {severity}
#     origin: baseline
package {name}

deviation contains d if {{
	input.item.attrs.{predicate} != {lit_}
	d := {{"reason": "{predicate} is not {lit_.replace('"', "'")}, as it is on most {kind} items", "cites": ["{predicate}"]}}
}}
"""
    tests = f"""package {name}_test

import data.{name}

test_usual if {{
	count({name.rsplit(".", 1)[-1]}.deviation) == 0 with input as {{"item": {{"attrs": {{"{predicate}": {lit_}}}}}}}
}}

test_exception if {{
	count({name.rsplit(".", 1)[-1]}.deviation) == 1 with input as {{"item": {{"attrs": {{"{predicate}": {other}}}}}}}
}}

test_not_known if {{
	count({name.rsplit(".", 1)[-1]}.deviation) == 0 with input as {{"item": {{"attrs": {{}}}}}}
}}
"""
    return rego, tests


def baseline(
    store: Store,
    p: Principal,
    cls: str,
    typ: str | None,
    predicate: str,
    want,
    severity: str,
    owner: int | None,
    rationale: str,
) -> int:
    """A norm drawn from what is usual: Nomos writes it, counts the share
    that already conforms and lists the exceptions. A proposal like any norm."""
    if not _NAME.match(predicate) or (typ and not _NAME.match(typ)):
        raise ProposalError("a predicate and a type are named as Nomos names them")
    if not isinstance(want, (bool, int, float, str)):
        raise ProposalError("a baseline is one value: true, a number or a string")
    if severity not in SEVERITIES:
        raise ProposalError(f"severity is one of {', '.join(SEVERITIES)}")
    already = _norms_reading(store, cls, typ, predicate)
    if already:
        raise ProposalError(f"{', '.join(already)} already reads {predicate} of these; "
                            "propose a change to it instead")  # fmt: skip
    share = observed_share(store, cls, typ, predicate, want)
    if share["stated"] < BASELINE_MIN:
        raise ProposalError(f"{share['stated']} items state {predicate}; a baseline needs "
                            f"{BASELINE_MIN} or more")  # fmt: skip
    ratio = share["conform"] / share["stated"]
    if ratio < BASELINE_SHARE:
        raise ProposalError(
            f"{share['conform']} of {share['stated']} have {predicate} {json.dumps(want)}; "
            f"a baseline is what at least {BASELINE_SHARE:.0%} already do"
        )
    name = f"{NORM_PACKAGE}baseline.{(typ or cls).lower()}_{predicate}"
    rego, tests = _baseline_rego(name, cls, typ, predicate, want, severity, share)
    extra = {
        "class": cls, "type": typ, "predicate": predicate, "value": want,
        "share": round(ratio, 3), "conform": share["conform"], "stated": share["stated"],
        "unknown": len(share["unknown"]),
    }  # fmt: skip
    return norm(store, p, rego, tests, owner, rationale, kind="baseline", extra=extra,
                subject=share["exceptions"])  # fmt: skip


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
            elif prop["kind"] in ("norm", "baseline"):
                _adopt_draft(store, p, pid, prop)
            elif prop["kind"] == "retirement":
                _retire_draft(store, p, pid, prop)
            elif prop["kind"] == "mapping":
                from nomos import mappings

                pl = prop["payload"]
                try:
                    mappings.check(store, pl["of"], pl["name"], pl["to"])
                except mappings.MappingError as e:
                    raise ProposalError(str(e)) from e
                mappings.apply(store, pl["of"], pl["name"], pl["to"], by, pid)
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


def _adopt_draft(store: Store, p: Principal, pid: int, prop: dict) -> None:
    """The draft that adopts an accepted norm, for Nomos's owners to commit,
    as the person who accepted it."""
    from nomos import drafts

    pl = prop["payload"]
    args = {"rego": [pl["rego"]]}
    if pl.get("owner"):
        args["owners"] = {pl["norm"]: _key(store, pl["owner"])}
    why = f"{prop['kind']} {ident(pid)}, accepted by its owner: {prop['rationale']}"
    try:
        n = drafts.prepare(store, p, "adopt_norms", args, why[:2000])
    except ValueError as e:
        raise ProposalError(f"the norm cannot be drafted for adoption now: {e}") from e
    store.conn.execute(
        "UPDATE proposal SET payload = payload || %s WHERE id = %s",
        (Jsonb({"draft": drafts.ident(n)}), pid),
    )


def _retire_draft(store: Store, p: Principal, pid: int, prop: dict) -> None:
    from nomos import drafts

    why = f"retirement {ident(pid)}, accepted by the norm's owner: {prop['rationale']}"
    try:
        n = drafts.prepare(store, p, "retire_norm", {"norm": prop["payload"]["norm"]}, why[:2000])
    except ValueError as e:
        raise ProposalError(f"the retirement cannot be drafted now: {e}") from e
    store.conn.execute(
        "UPDATE proposal SET payload = payload || %s WHERE id = %s",
        (Jsonb({"draft": drafts.ident(n)}), pid),
    )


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
