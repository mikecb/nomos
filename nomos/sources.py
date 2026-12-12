"""Sources, what they cover, and the leads they leave (DESIGN 6.2, 14; STACK 82).

A source is a graph a collector writes (`observed/aws`). Nomos's owners
name who answers for each one and where it is approved to look. A scope a
source has read already is approved; a pattern (`account:*`) approves the
scopes it matches.

Agents do not collect. They ask for a run with `request_run`, which is
recorded if the scope is approved for that source and refused as
`outside_scope` if not. Whatever runs the collectors reads the open
requests (`nomos sources requests`). A request is done once a complete full
run has covered its scope since it was made, so nothing has to mark it.

A lead is a reference to something no source describes: a reconciled item
of class `Lead`. It is resolved when a source describes what it names, and
until then it is reported, with what named it, and with the systems those
belong to and the suppliers Pallas's register records for each. A lead
outside the company is a connection to a third party: no run resolves it,
and where the register records no supplier for it, it is unknown and is
reported so that it is recorded (DESIGN 6.2).
"""

from __future__ import annotations

import json
from datetime import timedelta
from fnmatch import fnmatchcase

from nomos import decide, graph, reconcile, systems
from nomos.auth import Forbidden, Principal
from nomos.collect import pallas
from nomos.feeds import b32, unb32
from nomos.store import Store

ROLES = ("discovery", "coverage")  # the platform roles that may ask for runs


class OutsideScope(ValueError):
    """The scope is not one the source is approved to look at."""


class UnknownSource(ValueError):
    """No source by that name."""


def run_ident(n: int) -> str:
    return f"run_{b32(n)}"


def req_ident(n: int) -> str:
    return f"req_{b32(n)}"


def run_number(text: str) -> int:
    if not text.startswith("run_"):
        raise ValueError(f"no run {text}")
    return unb32(text.removeprefix("run_"))


def names(store: Store) -> list[str]:
    """Every graph a collector has written, by name."""
    return [
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT g.name FROM run r JOIN dict_graph g ON g.id = r.g "
            "WHERE g.name <> %s AND g.name NOT LIKE 'what-if%%' AND g.name NOT LIKE 'inferred/%%' "
            "AND g.name NOT LIKE 'asserted/%%' ORDER BY 1",
            (reconcile.VIEW,),
        )
    ]


def _g(store: Store, source: str) -> int:
    row = store.conn.execute(
        "SELECT g.id FROM dict_graph g WHERE g.name = %s AND EXISTS "
        "(SELECT 1 FROM run r WHERE r.g = g.id)",
        (source,),
    ).fetchone()
    if not row:
        raise UnknownSource(f"no source {source}")
    return row[0]


def owner(store: Store, source: str) -> int | None:
    row = store.conn.execute(
        "SELECT person FROM source_owner WHERE g = %s", (_g(store, source),)
    ).fetchone()
    return row[0] if row else None


def owned_by(store: Store, person: int | None) -> set[str]:
    if person is None:
        return set()
    return {
        r[0]
        for r in store.conn.execute(
            "SELECT g.name FROM source_owner o JOIN dict_graph g ON g.id = o.g WHERE o.person = %s",
            (person,),
        )
    }


def may_see(store: Store, p: Principal, source: str) -> bool:
    """Nomos's owners and auditors see every source, its owner their own, and
    a discovery or coverage job every source."""
    if p.job is not None:
        return p.role in ROLES
    return (
        decide.holds(store, p.person)
        or decide.holds(store, p.person, "auditor")
        or source in owned_by(store, p.person)
    )


def patterns(store: Store, source: str) -> list[str]:
    return [
        r[0]
        for r in store.conn.execute(
            "SELECT pattern FROM source_scope WHERE g = %s ORDER BY pattern", (_g(store, source),)
        )
    ]


def seen(store: Store, source: str) -> dict[str, dict]:
    """Each scope the source has covered in a complete full run."""
    return {
        scope: {"last_seen": at, "uncovered": list(unc)}
        for scope, at, unc in store.conn.execute(
            "SELECT scope, last_seen, uncovered FROM scope_seen WHERE g = %s ORDER BY scope",
            (_g(store, source),),
        )
    }


def approved(store: Store, source: str, scope: str) -> bool:
    return scope in seen(store, source) or any(
        fnmatchcase(scope, pat) for pat in patterns(store, source)
    )


def describe(store: Store, source: str) -> dict:
    """What it covers, its last complete run, its lag, its owner."""
    g = _g(store, source)
    now = store.clock()
    scopes = seen(store, source)
    for v in scopes.values():
        v["stale"] = not source.startswith("declared/") and now - v["last_seen"] > graph.STALE_AFTER
    last = store.conn.execute(
        "SELECT id, finished_at FROM run WHERE g = %s AND complete AND kind = 'full' "
        "ORDER BY finished_at DESC LIMIT 1",
        (g,),
    ).fetchone()
    oldest = min((v["last_seen"] for v in scopes.values()), default=None)
    rank = store.conn.execute("SELECT rank FROM source WHERE g = %s", (g,)).fetchone()
    return {
        "source": source,
        "owner": owner(store, source),
        "rank": rank[0] if rank else None,
        "approved": patterns(store, source),
        "scopes": scopes,
        "last_complete_run": (run_ident(last[0]), last[1]) if last else None,
        "lag": (now - oldest) if oldest else None,
        "requests": [r for r in requests(store) if r["source"] == source],
    }


# -- asking for runs ----------------------------------------------------------------------


def _by(store: Store, p: Principal) -> str:
    if p.actor:
        return p.actor
    row = store.conn.execute("SELECT key FROM item WHERE id = %s", (p.person,)).fetchone()
    return row[0] if row else p.subject


def request_run(store: Store, p: Principal, source: str, scope: str, why: str | None) -> dict:
    """Ask for a run of a source over a scope it is approved for. An open
    request for the same scope is returned, not repeated."""
    if p.kind == "service":
        raise Forbidden("a service does not ask for runs")
    if p.job is None and not (decide.holds(store, p.person) or source in owned_by(store, p.person)):
        raise Forbidden("a run is asked for by the source's owner or Nomos's owners")
    g = _g(store, source)
    if not scope:
        raise OutsideScope("name the scope to read")
    if not approved(store, source, scope):
        raise OutsideScope(
            f"{source} is not approved to read {scope}; approved: "
            + ", ".join(patterns(store, source) + sorted(seen(store, source)))
        )
    for r in requests(store, open_only=True):
        if r["source"] == source and r["scope"] == scope:
            return r | {"already": True}
    from psycopg.types.json import Jsonb

    (n,) = store.conn.execute(
        "INSERT INTO run_request (g, scope, requested_by, via, job, why, at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (g, scope, _by(store, p), Jsonb(p.record()), p.job, why, store.clock()),
    ).fetchone()
    return next(r for r in requests(store) if r["id"] == req_ident(n))


def requests(store: Store, open_only: bool = False, job: int | None = None) -> list[dict]:
    rows = store.conn.execute(
        "SELECT r.id, g.name, r.scope, r.requested_by, r.job, r.why, r.at, r.withdrawn_at, "
        "  (SELECT ss.last_seen FROM scope_seen ss WHERE ss.g = r.g AND ss.scope = r.scope) "
        "FROM run_request r JOIN dict_graph g ON g.id = r.g "
        "WHERE (%s::bigint IS NULL OR r.job = %s) ORDER BY r.id",
        (job, job),
    ).fetchall()
    out = []
    for n, src, scope, by, j, why, at, withdrawn, last_seen in rows:
        state = (
            "withdrawn" if withdrawn else "done" if last_seen and last_seen >= at else "requested"
        )
        if open_only and state != "requested":
            continue
        out.append(
            {"id": req_ident(n), "source": src, "scope": scope, "requested_by": by, "job": j,
             "why": why, "at": at, "state": state}
        )  # fmt: skip
    return out


# -- what Nomos's owners decide -----------------------------------------------------------


def set_owner(store: Store, p: Principal, source: str, person: int) -> None:
    me = decide._nomos_owner(store, p, "set_source_owner")
    g = _g(store, source)
    by = store.conn.execute("SELECT key FROM item WHERE id = %s", (me,)).fetchone()[0]
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO source_owner (g, person, set_by, at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (g) DO UPDATE SET person = EXCLUDED.person, set_by = EXCLUDED.set_by, "
            "at = EXCLUDED.at",
            (g, person, by, store.clock()),
        )
        decide._record(store, "set_source_owner", source, me, p.record(), person=person)


def approve(store: Store, p: Principal, source: str, pattern: str, via: str | None = None):
    """Approve a source to look at a scope, or the scopes a pattern matches."""
    me = decide._nomos_owner(store, p, "approve_source_scope")
    if not pattern or pattern.strip("*?") == "":
        raise ValueError("a pattern that matches everything approves nothing in particular")
    g = _g(store, source)
    by = store.conn.execute("SELECT key FROM item WHERE id = %s", (me,)).fetchone()[0]
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO source_scope (g, pattern, approved_by, at, via) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (g, pattern, by, store.clock(), via),
        )
        decide._record(store, "approve_source_scope", source, me, p.record(), pattern=pattern)


# -- sources the scheduler reads, kept in the database (STACK 101) -----------------------

# What a source kept here may run: a collector, and nothing else. The
# schedule file, written by whoever runs Nomos, may run any command; a
# source set from the web view only reads.
SOURCE_COMMANDS = ("collect",)


def check_definition(name: str, spec: dict) -> dict:
    """A source as the schedule file would hold it, checked as the file is,
    and only running a collector."""
    from nomos import schedule

    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise ValueError("name: a short name for the source")
    if not isinstance(spec, dict):
        raise ValueError("spec: every, run, and maybe graph, on_request, timeout")
    if "name" in spec:
        raise ValueError("spec: the name is given apart")
    try:
        schedule.parse({"source": [{"name": name, **spec}]})
    except schedule.ScheduleError as e:
        raise ValueError(f"spec: {e}") from e
    for key in ("run", "on_request"):
        if key in spec and spec[key][0] not in SOURCE_COMMANDS:
            raise ValueError(f"spec: {key} runs a collector, `collect ...`")
    return {k: spec[k] for k in ("every", "run", "graph", "on_request", "timeout") if k in spec}


def definitions(store: Store) -> dict[str, dict]:
    """The sources kept here, by name."""
    return {
        name: spec
        for name, spec in store.conn.execute("SELECT name, spec FROM source_def ORDER BY name")
    }


def define(store: Store, p: Principal, name: str, spec: dict) -> None:
    """Add a source for the scheduler to read, or change one. In person."""
    me = decide._nomos_owner(store, p, "add_source")
    spec = check_definition(name, spec)
    from psycopg.types.json import Jsonb

    by = store.conn.execute("SELECT key FROM item WHERE id = %s", (me,)).fetchone()[0]
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO source_def (name, spec, set_by, at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (name) DO UPDATE SET spec = EXCLUDED.spec, set_by = EXCLUDED.set_by, "
            "at = EXCLUDED.at",
            (name, Jsonb(spec), by, store.clock()),
        )
        decide._record(store, "add_source", name, me, p.record(), spec=spec)


def retire_definition(store: Store, p: Principal, name: str) -> None:
    """Stop the scheduler reading a source kept here. What it read stays."""
    me = decide._nomos_owner(store, p, "retire_source")
    with store.conn.transaction():
        if not store.conn.execute("DELETE FROM source_def WHERE name = %s", (name,)).rowcount:
            raise UnknownSource(f"no source {name} kept in Nomos")
        decide._record(store, "retire_source", name, me, p.record())


# -- leads --------------------------------------------------------------------------------


def leads(store: Store, only: set[int] | None = None) -> list[dict]:
    """Open leads: what named each one, and since when."""
    view = store.graph(reconcile.VIEW)
    rows = store.conn.execute(
        "SELECT l.id, r.key, l.first_seen, f.s, dp.name FROM item l "
        "JOIN view_anchor a ON a.view = l.id JOIN item r ON r.id = a.anchor "
        "LEFT JOIN fact_current f ON f.o = l.id AND f.o_is_item AND f.g = %s "
        "LEFT JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE l.g = %s AND l.class = 'Lead' AND (%s::bigint[] IS NULL OR l.id = ANY(%s)) "
        "ORDER BY l.id",
        (view, view, list(only) if only is not None else None,
         list(only) if only is not None else None),
    ).fetchall()  # fmt: skip
    out: dict[int, dict] = {}
    for lead, key, since, by, pred in rows:
        e = out.setdefault(lead, {"item": lead, "ref": key, "since": since, "named_by": []})
        if by is not None:
            e["named_by"].append({"item": by, "as": pred})
    return list(out.values())


def register_read(store: Store) -> bool:
    """Whether Pallas's register of third parties has been read at all."""
    return (
        store.conn.execute(
            "SELECT 1 FROM scope_seen WHERE g = %s AND scope = %s",
            (store.graph(pallas.GRAPH), pallas.SCOPES["third-parties"]),
        ).fetchone()
        is not None
    )


def systems_of(store: Store, views: set[int]) -> dict[int, list[dict]]:
    """The confirmed systems each view is a member of, and the suppliers
    Pallas's register records for each: {view: [{system, name, suppliers}]}.
    `suppliers` is None where the register has not been read, and empty
    where it records none, which is unknown, never "no suppliers"."""
    out: dict[int, list[dict]] = {v: [] for v in views}
    if not views:
        return out
    rows = store.conn.execute(
        "SELECT m.view, s.id, s.name FROM system_member m JOIN system s "
        "ON s.id = m.system AND s.state = 'confirmed' WHERE m.view = ANY(%s) ORDER BY 2",
        (list(views),),
    ).fetchall()
    idents = {sid: systems.identifier(store, sid) for sid in {r[1] for r in rows}}
    recorded = suppliers(store) if register_read(store) else None
    for view, sid, name in rows:
        ident = idents[sid]
        out[view].append(
            {
                "system": ident,
                "name": name,
                "suppliers": None if recorded is None else recorded.get(ident, []),
            }
        )
    return out


def suppliers(store: Store) -> dict[str, list[dict]]:
    """The suppliers Pallas's register records, by Nomos system identifier:
    each third party's id, name, what it provides the system, and whether
    the relationship has ended."""

    def one(facts: dict, pred: str):
        v = facts.get(pred)
        return json.loads(v[0][0]) if v and not v[0][1] else (v[0][0] if v else None)

    parties = store.select_items(pallas.GRAPH, pallas.PARTY)
    named = store.attributes([p[0] for p in parties], ["third_party", "name"])
    by_key = {p[1]: named.get(p[0], {}) for p in parties}
    links = store.select_items(pallas.GRAPH, pallas.LINK)
    out: dict[str, list[dict]] = {}
    for facts in store.attributes(
        [x[0] for x in links], ["system", "supplier", "service", "ended"]
    ).values():
        party = by_key.get(one(facts, "supplier"), {})
        out.setdefault(one(facts, "system"), []).append(
            {
                "third_party": one(party, "third_party"),
                "name": one(party, "name"),
                "service": one(facts, "service"),
                "ended": bool(one(facts, "ended")),
            }
        )
    for v in out.values():
        v.sort(key=lambda x: (x["third_party"] or "", x["service"] or ""))
    return out


def coverage_of(store: Store, view: int) -> dict:
    """Which sources describe an item, how freshly, what they could not read
    of it, and what its norms could not tell."""
    now = store.clock()
    out = []
    for g_name, key, scope, last_seen, unc, unc_items in store.conn.execute(
        "SELECT g.name, i.key, i.scope, ss.last_seen, ss.uncovered, "
        "  (SELECT r.uncovered_items FROM run r WHERE r.id = ss.run) "
        "FROM view_of v JOIN item i ON i.id = v.source JOIN dict_graph g ON g.id = i.g "
        "LEFT JOIN scope_seen ss ON ss.g = i.g AND ss.scope = i.scope "
        "WHERE v.view = %s ORDER BY g.name",
        (view,),
    ):
        if g_name.startswith(("what-if", "inferred/", "asserted/")):
            continue
        out.append(
            {
                "source": g_name,
                "scope": scope,
                "last_seen": last_seen,
                "stale": last_seen is None
                or (not g_name.startswith("declared/") and now - last_seen > graph.STALE_AFTER),
                "could_not_read": sorted(set(unc or []) | set((unc_items or {}).get(key, []))),
            }
        )
    unknown = [
        {"norm": norm, "not_known": list(what), "since": since}
        for norm, what, since in store.conn.execute(
            "SELECT norm, unknown, since FROM evaluation WHERE item = %s AND result = 'unknown' "
            "ORDER BY norm",
            (view,),
        )
    ]
    return {"sources": out, "unknown": unknown}


LEAD_PATIENCE = timedelta(days=1)  # after discovery was given it, a lead is coverage's
UNKNOWN_PATIENCE = graph.STALE_AFTER  # an unknown this old is persistent


def require_source(store: Store, p: Principal, source: str) -> str:
    """The source, if the caller may see it; otherwise, as for anything
    outside what they see, there is no such source."""
    _g(store, source)
    if not may_see(store, p, source):
        raise UnknownSource(f"no source {source}")
    return source


def run(store: Store, n: int) -> dict:
    row = store.conn.execute(
        "SELECT g.name, r.kind, r.scopes, r.observed_at, r.started_at, r.finished_at, r.complete, "
        "r.uncovered, r.uncovered_items FROM run r JOIN dict_graph g ON g.id = r.g WHERE r.id = %s",
        (n,),
    ).fetchone()
    if not row:
        raise UnknownSource(f"no run {run_ident(n)}")
    keys = "source kind scopes observed_at started_at finished_at complete uncovered".split()
    out = dict(zip(keys, row[:8], strict=True))
    return out | {"id": run_ident(n), "uncovered_items": len(row[8] or {})}
