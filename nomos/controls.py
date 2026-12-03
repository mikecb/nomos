"""Expected controls, bindings, and control results (DESIGN 11.2, FEEDS 4).

Pallas says which sub-controls it expects of which systems (read by
`nomos.collect.pallas`). A **binding** says which of Nomos's norms check a
sub-control on one class of item: "CC-ENC-01.2 on a Datastore is checked by
`github.secret_scanning`". From the two, Nomos works out a result for every
system and sub-control Pallas expects, published as `control-results`.

For one system and sub-control, the bindings that apply are those for the
classes the system contains. Each binding's result comes from its norms'
results on the system's members of that class: deviates if any deviates,
else unknown if any is unknown or nothing was evaluated, else conforms.
Then, in this order:

    deviates   a binding deviates, whatever else is missing
    unknown    a binding is unknown
    partial    every binding conforms, and the system contains a class the
               sub-control names as relevant that has no binding
    conforms   every binding conforms
    unbound    no binding applies to anything in the system

A binding whose norms evaluated nothing in the system is unknown, not
conforms: Nomos has not checked, which is not the same as passing.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from nomos import auth, graph, reconcile, rules, systems
from nomos.collect import pallas
from nomos.store import Store


def _when(text: str, end: bool = False) -> datetime:
    """A date or timestamp from Pallas. Pallas gives dates (its FEEDS 1.7): a
    date starts at midnight UTC, and as an end (an exception's `until`) it
    holds through that day."""
    if len(text) == 10:
        day = datetime.fromisoformat(text).replace(tzinfo=UTC)
        return day + timedelta(days=1) if end else day
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


# How a reader that combines results ranks them, worst first (FEEDS 4).
ORDER = ("deviates", "unbound", "unknown", "partial", "conforms")


def bnd(id_: int) -> str:
    from nomos.feeds import b32

    return f"bnd_{b32(id_)}"


def binding_id(text: str) -> int:
    from nomos.feeds import unb32

    try:
        return unb32(text.removeprefix("bnd_")) if text.startswith("bnd_") else int(text)
    except ValueError as e:
        raise ValueError(f"no binding {text}") from e


# -- what Pallas expects -------------------------------------------------------------------


def expected(store: Store) -> list[dict]:
    """Every expectation Pallas's feed holds now, as read."""
    items = store.select_items(pallas.GRAPH, pallas.CLASS)
    preds = [
        "system", "sub_control", "statement", "control_type", "common_control",
        "common_control_name", "relevant_to", "basis", "effective_from", "exception",
        "exception_until", "owner_email", "provisional",
    ]  # fmt: skip
    facts = store.attributes([i[0] for i in items], preds)
    out = []
    for id_, *_ in items:
        f = facts.get(id_, {})
        rec = {}
        for p in preds:
            vals = [json.loads(v) for v, *_ in f.get(p, [])]
            rec[p] = sorted(vals) if p == "relevant_to" else (vals[0] if vals else None)
        if rec["system"] and rec["sub_control"]:
            out.append(rec)
    return sorted(out, key=lambda r: (r["system"], r["sub_control"]))


def sub_control_owners(store: Store, sub_control: str) -> set[int]:
    """The people Pallas names as owning a sub-control, matched by email."""
    out: set[int] = set()
    for e in expected(store):
        if e["sub_control"] == sub_control and e["owner_email"]:
            out.update(auth.people_by_email(store, e["owner_email"]))
    return out


# -- bindings ------------------------------------------------------------------------------


def propose(
    store: Store, sub_control: str, class_: str, norms: list[str], rationale: str, by: str
) -> tuple[int, int]:
    """Propose a binding, or a new version of one. Returns (binding, version)."""
    if not norms:
        raise ValueError("a binding names at least one norm")
    if not rationale:
        raise ValueError("a binding says why these norms check this sub-control")
    adopted = {n.name: n for n in rules.adopted(store)}
    for name in norms:
        if name not in adopted:
            raise ValueError(f"no adopted norm {name}")
        classes = adopted[name].select.get("class")
        classes = classes if isinstance(classes, list) else [classes]
        if class_ not in classes:
            raise ValueError(f"{name} does not look at a {class_}")
    store.conn.execute(
        "INSERT INTO binding (sub_control, class) VALUES (%s, %s) ON CONFLICT DO NOTHING",
        (sub_control, class_),
    )
    b = store.conn.execute(
        "SELECT id FROM binding WHERE sub_control = %s AND class = %s", (sub_control, class_)
    ).fetchone()[0]
    if store.conn.execute(
        "SELECT 1 FROM binding_version WHERE binding = %s AND state = 'proposed'", (b,)
    ).fetchone():
        raise ValueError(f"{bnd(b)} already has a proposal waiting")
    v = store.conn.execute(
        "SELECT coalesce(max(version), 0) + 1 FROM binding_version WHERE binding = %s", (b,)
    ).fetchone()[0]
    store.conn.execute(
        "INSERT INTO binding_version (binding, version, norms, state, rationale, proposed_by, "
        "proposed_at) VALUES (%s, %s, %s, 'proposed', %s, %s, %s)",
        (b, v, sorted(set(norms)), rationale, by, store.clock()),
    )
    return b, v


def binding(store: Store, b: int) -> dict:
    row = store.conn.execute(
        "SELECT sub_control, class FROM binding WHERE id = %s", (b,)
    ).fetchone()
    if not row:
        raise ValueError(f"no binding {bnd(b)}")
    versions = store.conn.execute(
        "SELECT version, norms, state, rationale, proposed_by, proposed_at, decided_by, "
        "decided_at FROM binding_version WHERE binding = %s ORDER BY version",
        (b,),
    ).fetchall()
    cols = "version norms state rationale proposed_by proposed_at decided_by decided_at".split()
    return {
        "id": bnd(b),
        "sub_control": row[0],
        "class": row[1],
        "versions": [dict(zip(cols, v, strict=True)) for v in versions],
    }


def decide(store: Store, b: int, approve: bool, by: int) -> int:
    """Approve or refuse the version waiting. Returns its number."""
    row = store.conn.execute(
        "UPDATE binding_version SET state = %s, decided_by = %s, decided_at = %s "
        "WHERE binding = %s AND state = 'proposed' RETURNING version",
        ("approved" if approve else "refused", by, store.clock(), b),
    ).fetchone()
    if not row:
        raise ValueError(f"{bnd(b)} has no proposal waiting")
    if approve:
        # The new version is the one in force; earlier ones are history.
        store.conn.execute(
            "UPDATE binding_version SET state = 'retired' "
            "WHERE binding = %s AND state = 'approved' AND version < %s",
            (b, row[0]),
        )
    return row[0]


def retire(store: Store, b: int, by: int) -> int:
    row = store.conn.execute(
        "UPDATE binding_version SET state = 'retired', decided_by = %s, decided_at = %s "
        "WHERE binding = %s AND state = 'approved' RETURNING version",
        (by, store.clock(), b),
    ).fetchone()
    if not row:
        raise ValueError(f"{bnd(b)} is not in force")
    return row[0]


def in_force(store: Store) -> dict[str, dict[str, dict]]:
    """{sub_control: {class: {id, version, norms}}} for every approved binding."""
    out: dict[str, dict[str, dict]] = {}
    for b, sub, class_, version, norms in store.conn.execute(
        "SELECT b.id, b.sub_control, b.class, v.version, v.norms FROM binding b "
        "JOIN binding_version v ON v.binding = b.id AND v.state = 'approved' ORDER BY b.id"
    ):
        out.setdefault(sub, {})[class_] = {"id": b, "version": version, "norms": norms}
    return out


def listing(store: Store) -> list[dict]:
    return [binding(store, r[0]) for r in store.conn.execute("SELECT id FROM binding ORDER BY id")]


def mark_unbindable(store: Store, sub_control: str, reason: str | None, by: int) -> None:
    """Say why a sub-control stays unbound, or clear it with None."""
    store.conn.execute("DELETE FROM unbindable WHERE sub_control = %s", (sub_control,))
    if reason is not None:
        if reason not in ("too_vague", "no_source"):
            raise ValueError("the reason is too_vague or no_source")
        store.conn.execute(
            "INSERT INTO unbindable (sub_control, reason, said_by, said_at) "
            "VALUES (%s, %s, %s, %s)",
            (sub_control, reason, by, store.clock()),
        )


# -- results -------------------------------------------------------------------------------


def _system_members(store: Store) -> dict[str, list[int]]:
    """{sys_ identifier: member view items} for confirmed systems."""
    out: dict[str, list[int]] = {}
    for (id_,) in store.conn.execute("SELECT id FROM system WHERE state = 'confirmed'"):
        ident = systems.identifier(store, id_)
        if ident:
            out[ident] = [
                r[0]
                for r in store.conn.execute(
                    "SELECT view FROM system_member WHERE system = %s", (id_,)
                )
            ]
    return out


def _norm_ids(store: Store) -> dict[str, tuple[str, int]]:
    from nomos.feeds import b32

    out = {}
    for name, first, count in store.conn.execute(
        "SELECT name, min(id), count(*) FROM norm GROUP BY name"
    ):
        out[name] = (f"nrm_{b32(first)}", count)
    return out


def results(store: Store, now: datetime | None = None) -> dict[tuple[str, str], dict]:
    """{(system, sub_control): record} for every expectation in effect now,
    on a confirmed system. The record is as FEEDS 4 publishes it, without
    `since` and `evaluated_at`, which publishing adds."""
    now = now or store.clock()
    members_of = _system_members(store)
    bound = in_force(store)
    adopted = {n.name for n in rules.adopted(store)}
    norm_ids = _norm_ids(store)
    notes = dict(store.conn.execute("SELECT sub_control, reason FROM unbindable").fetchall())
    out: dict[tuple[str, str], dict] = {}
    for e in expected(store):
        system, sub = e["system"], e["sub_control"]
        if system not in members_of:
            continue  # not a confirmed system Nomos knows: nothing to say of it
        if e["effective_from"] and _when(e["effective_from"]) > now:
            continue
        members = members_of[system]
        who = graph.describe(store, members)
        by_class: dict[str, list[int]] = {}
        for m in members:
            by_class.setdefault(who[m]["class"], []).append(m)
        applying = {c: b for c, b in bound.get(sub, {}).items() if c in by_class}
        relevant = [c for c in e["relevant_to"] if c in by_class]
        unbound_classes = sorted(c for c in relevant if c not in applying)

        bindings, evidence = [], []
        counted: dict[int, str] = {}  # member -> worst result over every norm
        for class_, b in sorted(applying.items()):
            items = by_class[class_]
            rows = store.conn.execute(
                "SELECT norm, item, result FROM evaluation WHERE norm = ANY(%s) AND item = ANY(%s)",
                (b["norms"], items),
            ).fetchall()
            results_ = [r[2] for r in rows if r[0] in adopted]
            if "deviates" in results_:
                result = "deviates"
            elif "unknown" in results_ or not results_ or any(n not in adopted for n in b["norms"]):
                result = "unknown"
            else:
                result = "conforms"
            bindings.append(
                {"binding": bnd(b["id"]), "version": b["version"], "class": class_,
                 "result": result}
            )  # fmt: skip
            for norm, item, r in rows:
                if norm in adopted:
                    counted[item] = _worse(counted.get(item), r)
            for i in items:
                counted.setdefault(i, "unknown")
            for norm in b["norms"]:
                evidence.append(_evidence(store, norm, items, norm_ids))

        results_ = {b["result"] for b in bindings}
        if not bindings:
            result = "unbound"
        elif "deviates" in results_:
            result = "deviates"
        elif "unknown" in results_:
            result = "unknown"
        elif unbound_classes:
            result = "partial"
        else:
            result = "conforms"
        exc = e["exception"]
        if exc and e["exception_until"]:
            exc = exc if _when(e["exception_until"], end=True) > now else None
        out[(system, sub)] = {
            "result": result,
            "exception": exc,
            "bindings": bindings,
            "coverage": {
                "in_scope": len(counted),
                "evaluated": sum(1 for r in counted.values() if r != "unknown"),
                "deviating": sum(1 for r in counted.values() if r == "deviates"),
                "unknown": sum(1 for r in counted.values() if r == "unknown"),
            },
            "evidence": sorted(evidence, key=lambda x: x["norm"]),
            "unbound_reason": (notes.get(sub) or "no_binding")
            if result in ("unbound", "partial")
            else None,
            "unbound_classes": unbound_classes if result != "unbound" else relevant,
        }
    return out


def _worse(a: str | None, b: str) -> str:
    rank = {"deviates": 0, "unknown": 1, "conforms": 2}
    return b if a is None or rank[b] < rank[a] else a


def _evidence(store: Store, norm: str, items: list[int], norm_ids: dict) -> dict:
    from nomos.feeds import b32

    nid, version = norm_ids.get(norm, (None, None))
    behind = reconcile.records(store, items)
    coverage = store.coverage()
    sources, seen = set(), []
    for recs in behind.values():
        for _rid, gname, _key, scope, g in recs:
            if gname.startswith("observed/"):
                sources.add(gname.removeprefix("observed/").split("/")[0])
                at = coverage.get((g, scope))
                if at:
                    seen.append(at[0])
    findings = [
        f"fnd_{b32(r[0])}"
        for r in store.conn.execute(
            "SELECT id FROM finding WHERE norm = %s AND item = ANY(%s) AND state = 'open' "
            "ORDER BY id",
            (norm, items),
        )
    ]
    return {
        "norm": nid,
        "norm_version": version,
        "sources": sorted(sources),
        "observed_at": max(seen).strftime("%Y-%m-%dT%H:%M:%SZ") if seen else None,
        "findings": findings,
    }


def sub_controls_of(store: Store) -> dict[tuple[str, str, str], list[str]]:
    """{(system, class, norm): sub-controls} for the findings feed: which
    expected sub-controls a finding on such an item, under such a norm, bears on."""
    bound = in_force(store)
    out: dict[tuple[str, str, str], list[str]] = {}
    for e in expected(store):
        for class_, b in bound.get(e["sub_control"], {}).items():
            for norm in b["norms"]:
                out.setdefault((e["system"], class_, norm), []).append(e["sub_control"])
    return {k: sorted(set(v)) for k, v in out.items()}
