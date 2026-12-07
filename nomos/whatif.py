"""What would happen if: a norm adopted, changed or retired, a fact
different, two records said to be one thing or not (DESIGN 7.4, TOOLS 3.2).

The hypothetical runs through the same evaluator against the same facts,
inside one database transaction that is always rolled back. Nothing it does
is kept: no finding, result, feed entry, ledger entry or identity link. The
evaluator runs twice in it, once as things are and once with the changes,
so that what is reported is the effect of the changes alone, not of
whatever has changed in the estate since the last evaluation.

A changed fact is said by a source of its own, `what-if`, ranked above
every other for that predicate and linked to the item's first record, so
the reconciler takes its value as it would any source's. Only values can be
changed, not relationships. A mapping (mappings.py) is made as it would be,
and the items it touches rewritten.

What is returned is limited to what the caller may see (authority.py): a
finding they could not see is counted, not shown.
"""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from pathlib import Path

from nomos import reconcile, rules
from nomos.collect import lit
from nomos.store import Assertion, Store

GRAPH = "what-if"
CHANGES = ("add_norm", "change_norm", "retire_norm", "change_fact", "add_identity_link",
           "remove_identity_link", "add_mapping")  # fmt: skip
NOT_YET = ("add_binding", "apply_action")


class Unsupported(ValueError):
    pass


class _Done(Exception):
    """Carries the answer out of the transaction it rolls back."""

    def __init__(self, answer):
        self.answer = answer


def _norm(rego: str, opa: str) -> rules.Norm:
    """A norm from a module supplied here, not from the repository: checked
    first for builtins a norm may not call (rules.UNCONTAINED)."""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "norm.rego").write_text(rego)
        try:
            rules.check_contained(d, opa)
        except ValueError as e:
            raise Unsupported(f"not a norm Nomos will run: {e}") from e
        found = rules.load_norms(d, opa)
    if len(found) != 1:
        raise Unsupported("a norm is one Rego module with a nomos declaration")
    return found[0]


def norm_name(rego: str) -> str | None:
    """The package a module declares, as a norm is named."""
    for line in rego.splitlines():
        if line.startswith("package "):
            return line.removeprefix("package ").strip()
    return None


def _record(store: Store, key: str) -> int:
    """A source record named `<graph> <key>`, or a view item by its
    identifier, as its first record."""
    graph, _, k = key.partition(" ")
    if k:
        row = store.conn.execute(
            "SELECT i.id FROM item i JOIN dict_graph g ON g.id = i.g "
            "WHERE g.name = %s AND i.key = %s",
            (graph, k),
        ).fetchone()
    else:
        row = store.conn.execute(
            "SELECT a.anchor FROM view_anchor a JOIN item v ON v.id = a.view WHERE v.key = %s",
            (key,),
        ).fetchone()
    if not row:
        raise Unsupported(f"no such item: {key}")
    return row[0]


def _apply(store: Store, change: dict, opa: str, n: int) -> str:
    kind = change.get("type")
    if kind in NOT_YET:
        raise Unsupported(f"{kind} is not supported by what_if yet")
    if kind in ("add_norm", "change_norm"):
        norm = _norm(change.get("rego") or "", opa)
        held = {x.name for x in rules.adopted(store)}
        if kind == "add_norm" and norm.name in held:
            raise Unsupported(f"{norm.name} is adopted already: change_norm")
        if kind == "change_norm" and norm.name not in held:
            raise Unsupported(f"{norm.name} is not adopted: add_norm")
        rules.adopt(store, [norm], "what-if")
        return norm.name
    if kind == "retire_norm":
        name = change.get("norm") or ""
        if not rules.retire(store, name):
            raise Unsupported(f"{name} is not adopted")
        return name
    if kind == "change_fact":
        anchor = _record(store, change.get("item") or "")
        pred = change.get("predicate") or ""
        if not pred or "value" not in change:
            raise Unsupported("change_fact needs an item, a predicate and a value")
        cls, typ = store.conn.execute(
            "SELECT class, type FROM item WHERE id = %s", (anchor,)
        ).fetchone()
        key = f"what-if:{n}"
        store.collect(
            GRAPH,
            [GRAPH],
            [Assertion("+", key, cls, typ, GRAPH, pred, False, lit(change["value"]))],
            complete=False,
        )
        reconcile.rank_source(store, GRAPH, -1)
        row = store.conn.execute(
            "SELECT graphs FROM precedence WHERE class = %s AND predicate = %s", (cls, pred)
        ).fetchone()
        if row:
            reconcile.prefer(store, cls, pred, [GRAPH, *row[0]])
        (record,) = store.conn.execute(
            "SELECT i.id FROM item i JOIN dict_graph g ON g.id = i.g "
            "WHERE g.name = %s AND i.key = %s",
            (GRAPH, key),
        ).fetchone()
        reconcile.link(store, anchor, record, "what-if")
        return pred
    if kind in ("add_identity_link", "remove_identity_link"):
        a, b = _record(store, change.get("a") or ""), _record(store, change.get("b") or "")
        if kind == "add_identity_link":
            reconcile.link(store, a, b, "what-if")
        else:
            reconcile.separate(store, a, b, "what-if")
        return kind
    if kind == "add_mapping":
        from nomos import mappings

        of, name, to = (change.get(k) or "" for k in ("of", "name", "to"))
        try:
            mappings.check(store, of, name, to)
        except mappings.MappingError as e:
            raise Unsupported(str(e)) from e
        mappings.apply(store, of, name, to, "what-if")
        return f"{name} -> {to}"
    raise Unsupported(f"no such change: {kind}; one of {', '.join(CHANGES)}")


def _open(store: Store) -> dict[tuple[str, int], dict]:
    rows = store.conn.execute(
        "SELECT f.norm, f.item, f.severity, f.deviations, v.key, n.title FROM finding f "
        "JOIN item v ON v.id = f.item JOIN norm n ON n.name = f.norm AND n.version = f.norm_version "
        "WHERE f.state = 'open'"
    ).fetchall()
    return {
        (norm, item): {
            "norm": norm,
            "title": title,
            "item": item,
            "item_key": key,
            "severity": sev,
            "deviations": devs or [],
        }  # fmt: skip
        for norm, item, sev, devs, key, title in rows
    }


def _state(store: Store) -> dict:
    from nomos import controls

    return {
        "findings": _open(store),
        "results": Counter(r for (r,) in store.conn.execute("SELECT result FROM evaluation")),
        "controls": {k: v.get("result") for k, v in controls.results(store).items()},
    }


def run(store: Store, changes: list[dict], opa: str | None = None) -> dict:
    """The findings and control results the changes would open, close or
    change. Every finding is returned with its item's id; the caller limits
    them to what may be seen."""
    if not changes:
        raise Unsupported("no changes")
    opa = opa or rules.find_opa()
    try:
        with store.conn.transaction():
            rules.evaluate(store, opa)
            before = _state(store)
            touched = [_apply(store, c, opa, n) for n, c in enumerate(changes)]
            rules.evaluate(store, opa)
            after = _state(store)
            raise _Done((before, after, touched))
    except _Done as done:
        before, after, touched = done.answer
    b, a = before["findings"], after["findings"]
    opened = [a[k] for k in sorted(a.keys() - b.keys())]
    closed = [b[k] for k in sorted(b.keys() - a.keys())]
    changed = [
        a[k] | {"before": b[k]["deviations"]}
        for k in sorted(a.keys() & b.keys())
        if json.dumps(a[k]["deviations"], sort_keys=True)
        != json.dumps(b[k]["deviations"], sort_keys=True)
    ]
    controls = [
        {"system": s, "sub_control": c, "before": before["controls"].get((s, c)), "after": r}
        for (s, c), r in sorted(after["controls"].items())
        if before["controls"].get((s, c)) != r
    ]
    return {
        "hypothetical": True,
        "changes": touched,
        "opened": opened,
        "closed": closed,
        "changed": changed,
        "control_results": controls,
        "evaluated": dict(after["results"]),
    }
