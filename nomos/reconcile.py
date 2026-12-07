"""The reconciler: from source records to one view of each thing (DESIGN 6.3, 6.4).

Every source record keeps its own identifier and its own facts. This module
decides which records are the same thing, and derives for each thing a
reconciled item in the graph `view`:

- **Identity.** Rules link records of a class that share an identifying key.
  People link and separate records by hand, and a person's not-same stops any
  rule. Links are withdrawn, never deleted, and nothing is merged in place.
- **The view item** belongs to its oldest source record for ever, so its
  identifier is the same before a link is made and after it is undone.
- **Values** come from the source that ranks first for that predicate.
  Relationships are the union of what every source says, with each object
  replaced by its own view item.

A pass is incremental. Ingest queues every record a run changes; the pass
takes the queue, widens it to the records whose identity or relationships
those could affect, and rewrites only their view. `full=True` takes every
record instead, and must change nothing: that is the test of the rest.
"""

from __future__ import annotations

from psycopg.types.json import Jsonb

from nomos.store import Store

VIEW = "view"
_SEP = "\x1f"
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_PREFIX = {"Person": "per", "System": "sys"}
_COUNTS = (
    "records links_made links_withdrawn links_blocked doubts views_created "
    "views_changed facts_written facts_closed conflicts"
)


def _identifier(class_: str, n: int) -> str:
    """Nomos's own name for a thing: opaque, and never reused."""
    digits = ""
    while n:
        n, r = divmod(n, 32)
        digits = _ALPHABET[r] + digits
    return f"{_PREFIX.get(class_, 'itm')}_{digits.rjust(4, '0')}"


# -- what people say -----------------------------------------------------------


def _judge(store: Store, a: int, b: int, same: bool, by: str, evidence: dict | None) -> int:
    if a == b:
        raise ValueError("a record cannot be linked to itself")
    a, b = sorted((a, b))
    with store.conn.transaction():
        row = store.conn.execute(
            "INSERT INTO identity_link (a, b, same, made_by, evidence, made_at) "
            "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
            (a, b, same, by, Jsonb(evidence or {}), store.clock()),
        ).fetchone()
        _queue(store, [a, b])
    return row[0]


def link(store: Store, a: int, b: int, by: str, evidence: dict | None = None) -> int:
    """Record that two source records are the same thing."""
    return _judge(store, a, b, True, by, evidence)


def separate(store: Store, a: int, b: int, by: str, evidence: dict | None = None) -> int:
    """Record that two source records are not the same thing. No rule and no
    later link overrides it while it stands."""
    return _judge(store, a, b, False, by, evidence)


def withdraw(store: Store, link_id: int, by: str) -> None:
    with store.conn.transaction():
        row = store.conn.execute(
            "UPDATE identity_link SET withdrawn_at = %s, withdrawn_by = %s "
            "WHERE id = %s AND withdrawn_at IS NULL RETURNING a, b",
            (store.clock(), by, link_id),
        ).fetchone()
        if not row:
            raise ValueError(f"no standing link {link_id}")
        _queue(store, row)


def rank_source(store: Store, graph: str, rank: int, inferred: bool = False) -> None:
    """Give a source its standing. Everything it describes is re-derived."""
    g = store.graph(graph)
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO source (g, rank, inferred) VALUES (%s, %s, %s) "
            "ON CONFLICT (g) DO UPDATE SET rank = EXCLUDED.rank, inferred = EXCLUDED.inferred",
            (g, rank, inferred),
        )
        store.conn.execute(
            "INSERT INTO dirty_item SELECT id FROM item WHERE g = %s ON CONFLICT DO NOTHING", (g,)
        )


def prefer(store: Store, class_: str, predicate: str, graphs: list[str]) -> None:
    """For one predicate of one class, these graphs win in this order."""
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO precedence (class, predicate, graphs) VALUES (%s, %s, %s) "
            "ON CONFLICT (class, predicate) DO UPDATE SET graphs = EXCLUDED.graphs",
            (class_, predicate, graphs),
        )
        store.conn.execute(
            "INSERT INTO dirty_item SELECT id FROM item WHERE class = %s AND g <> %s "
            "ON CONFLICT DO NOTHING",
            (class_, store.graph(VIEW)),
        )


def queue_views(store: Store, views) -> None:
    """Have the next pass rewrite these reconciled items."""
    store.conn.execute(
        "INSERT INTO dirty_item SELECT anchor FROM view_anchor WHERE view = ANY(%s) "
        "ON CONFLICT DO NOTHING",
        (list(views),),
    )


def _queue(store: Store, items) -> None:
    store.conn.execute(
        "INSERT INTO dirty_item SELECT unnest(%s::bigint[]) ON CONFLICT DO NOTHING",
        (list(items),),
    )


# -- the pass ------------------------------------------------------------------


def reconcile(store: Store, full: bool = False) -> dict[str, int]:
    counts = dict.fromkeys(_COUNTS.split(), 0)
    now = store.clock()
    view = store.graph(VIEW)
    store._ensure_history_partition(now)
    conn = store.conn
    with conn.transaction():
        for setting in (
            "enable_seqscan = off",
            "enable_hashjoin = off",
            "enable_mergejoin = off",
            "jit = off",
        ):
            conn.execute(f"SET LOCAL {setting}")
        # One pass at a time: two would each see the other's half-made view.
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('nomos.reconcile'))")
        conn.execute("DROP TABLE IF EXISTS dirty, av, mf, want")
        if full:
            conn.execute("DELETE FROM dirty_item")
            conn.execute(
                "CREATE TEMP TABLE dirty ON COMMIT DROP AS SELECT id FROM item WHERE g <> %s",
                (view,),
            )
        else:
            conn.execute(
                "CREATE TEMP TABLE dirty ON COMMIT DROP AS "
                "WITH taken AS (DELETE FROM dirty_item RETURNING item) "
                "SELECT t.item AS id FROM taken t JOIN item i ON i.id = t.item WHERE i.g <> %s",
                (view,),
            )
        conn.execute("CREATE UNIQUE INDEX ON dirty (id)")
        conn.execute("ANALYZE dirty")
        seeds = {r[0] for r in conn.execute("SELECT id FROM dirty")}
        counts["records"] = len(seeds)
        if not seeds:
            return counts

        seeds |= _apply_rules(store, now, counts)
        changed, affected = _components(store, seeds, view, now, counts)
        _rewrite(store, affected, changed, view, now, counts)
    return counts


def _apply_rules(store: Store, now, counts) -> set[int]:
    """Bring rule-made links into line with the keys records hold now.
    Returns the records whose links changed."""
    conn = store.conn
    touched: set[int] = set()
    before = conn.execute(
        "SELECT k.rule, k.value FROM identity_key k JOIN dirty d ON d.id = k.item"
    ).fetchall()
    conn.execute("DELETE FROM identity_key k USING dirty d WHERE k.item = d.id")
    rules = conn.execute("SELECT id, class, keys FROM identity_rule ORDER BY rank, id").fetchall()
    for rule, class_, keys in rules:
        # A record satisfies a rule when it holds exactly one real value
        # under every key. Case does not distinguish identifiers.
        conn.execute(
            "INSERT INTO identity_key (item, rule, value, g) "
            "SELECT i.id, %(rule)s, string_agg(x.v, %(sep)s ORDER BY x.ord), i.g "
            "FROM dirty d JOIN item i ON i.id = d.id AND i.class = %(class)s "
            "JOIN LATERAL ("
            "  SELECT k.ord, min(lower(dv.v)) AS v, count(*) AS n "
            "  FROM unnest(%(keys)s::text[]) WITH ORDINALITY AS k(name, ord) "
            "  JOIN dict_predicate dp ON dp.name = k.name "
            "  JOIN fact_current f ON f.s = i.id AND f.p = dp.id AND NOT f.o_is_item "
            "  JOIN dict_value dv ON dv.id = f.o AND dv.v <> ALL(%(empty)s) "
            "  GROUP BY k.ord) x ON true "
            "GROUP BY i.id, i.g HAVING count(*) = %(n)s AND max(x.n) = 1",
            {
                "rule": rule,
                "class": class_,
                "keys": keys,
                "n": len(keys),
                "sep": _SEP,
                "empty": ["null", '""', ""],
            },
        )

    # A rule's link stands only while both ends still hold the same key.
    gone = conn.execute(
        "UPDATE identity_link l SET withdrawn_at = %s, withdrawn_by = 'rule' "
        "WHERE l.rule IS NOT NULL AND l.withdrawn_at IS NULL "
        "AND (l.a IN (SELECT id FROM dirty) OR l.b IN (SELECT id FROM dirty)) "
        "AND NOT EXISTS (SELECT 1 FROM identity_key ka JOIN identity_key kb "
        "  ON kb.rule = ka.rule AND kb.value = ka.value "
        "  WHERE ka.item = l.a AND kb.item = l.b AND ka.rule = l.rule) RETURNING a, b",
        (now,),
    ).fetchall()

    after = conn.execute(
        "SELECT k.rule, k.value FROM identity_key k JOIN dirty d ON d.id = k.item"
    ).fetchall()
    groups = conn.execute(
        "SELECT k.rule, k.value, array_agg(k.item ORDER BY k.item), "
        "  count(*) > count(DISTINCT (k.g, i.scope)) "
        "FROM unnest(%s::int[], %s::text[]) AS t(rule, value) "
        "JOIN identity_key k ON k.rule = t.rule AND k.value = t.value "
        "JOIN item i ON i.id = k.item GROUP BY 1, 2",
        ([r for r, _ in set(before + after)], [v for _, v in set(before + after)]),
    ).fetchall()
    for rule, value, items, doubtful in groups:
        if doubtful:
            # One source holds this key twice in one scope. Whichever is
            # wrong, linking on it would hide a record, so nothing is linked
            # on it. The same key in two scopes of a source (an owner tag in
            # one account, a sign-in in another) is the source naming one
            # thing in two places, and links.
            conn.execute(
                "INSERT INTO identity_doubt (rule, value, items, since) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (rule, value) DO UPDATE SET items = EXCLUDED.items",
                (rule, value, items, now),
            )
            gone += conn.execute(
                "UPDATE identity_link SET withdrawn_at = %s, withdrawn_by = 'rule' "
                "WHERE rule = %s AND withdrawn_at IS NULL AND a = ANY(%s) AND b = ANY(%s) "
                "RETURNING a, b",
                (now, rule, items, items),
            ).fetchall()
            continue
        conn.execute("DELETE FROM identity_doubt WHERE rule = %s AND value = %s", (rule, value))
        for a, b in zip(items, items[1:], strict=False):
            made = conn.execute(
                "INSERT INTO identity_link (a, b, same, rule, made_by, evidence, made_at) "
                "SELECT %(a)s, %(b)s, true, r.id, 'rule:' || r.name, %(ev)s, %(now)s "
                "FROM identity_rule r WHERE r.id = %(rule)s AND NOT EXISTS ("
                "  SELECT 1 FROM identity_link l WHERE l.a = %(a)s AND l.b = %(b)s "
                "  AND l.rule = r.id AND l.withdrawn_at IS NULL)",
                {"a": a, "b": b, "rule": rule, "now": now, "ev": Jsonb({"value": value})},
            ).rowcount
            if made:
                counts["links_made"] += 1
                touched.update((a, b))
    # Keys that no longer name anything twice are no longer in doubt.
    conn.execute(
        "DELETE FROM identity_doubt d WHERE (SELECT count(*) FROM identity_key k "
        "  WHERE k.rule = d.rule AND k.value = d.value) < 2"
    )
    counts["links_withdrawn"] += len(gone)
    counts["doubts"] = conn.execute("SELECT count(*) FROM identity_doubt").fetchone()[0]
    for a, b in gone:
        touched.update((a, b))
    return touched


def _components(store: Store, seeds: set[int], view: int, now, counts):
    """Work out which records are one thing, and give each thing its item.
    Returns the records whose view item changed, and the view items to rewrite."""
    conn = store.conn
    # What a seed's facts point at needs a view item too, if it has none.
    seeds |= {
        r[0]
        for r in conn.execute(
            # OFFSET 0 keeps each probe on the subject's own index entries; left
            # to itself the planner walks the whole index of relationships.
            "SELECT DISTINCT f.o FROM dirty d CROSS JOIN LATERAL ("
            "  SELECT o FROM fact_current WHERE s = d.id AND o_is_item OFFSET 0) f "
            "WHERE NOT EXISTS (SELECT 1 FROM view_of v WHERE v.source = f.o)"
        )
    }
    # Widen to everything joined to a seed by a standing link, or by the
    # view item it is in now: a link undone must be able to split it.
    closure, frontier, links = set(seeds), list(seeds), {}
    while frontier:
        found = conn.execute(
            "SELECT id, a, b, same, rule IS NULL FROM identity_link "
            "WHERE withdrawn_at IS NULL AND (a = ANY(%(f)s) OR b = ANY(%(f)s))",
            {"f": frontier},
        ).fetchall()
        mates = conn.execute(
            "SELECT m.source FROM view_of v JOIN view_of m ON m.view = v.view "
            "WHERE v.source = ANY(%s)",
            (frontier,),
        ).fetchall()
        frontier = []
        for id_, a, b, same, by_hand in found:
            links[id_] = (a, b, same, by_hand)
            frontier += [x for x in (a, b) if same and x not in closure]
        frontier += [m[0] for m in mates if m[0] not in closure]
        frontier = list(set(frontier))
        closure.update(frontier)

    # Union the records, a person's links before any rule's, and never
    # across a standing not-same.
    parent = {x: x for x in closure}
    apart: dict[int, set[int]] = {x: set() for x in closure}
    members: dict[int, set[int]] = {x: {x} for x in closure}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b, same, _ in links.values():
        if not same and a in closure and b in closure:
            apart[a].add(b)
            apart[b].add(a)
    blocked = []
    order = sorted(links.items(), key=lambda kv: (not kv[1][3], kv[0]))
    for id_, (a, b, same, _) in order:
        if not same:
            continue
        ra, rb = find(a), find(b)
        if ra == rb:
            continue
        if apart[ra] & members[rb] or apart[rb] & members[ra]:
            blocked.append(id_)
            continue
        parent[rb] = ra
        members[ra] |= members.pop(rb)
        apart[ra] |= apart.pop(rb)
    conn.execute(
        "UPDATE identity_link SET blocked = (id = ANY(%s)) WHERE id = ANY(%s) "
        "AND blocked <> (id = ANY(%s))",
        (blocked, list(links), blocked),
    )
    counts["links_blocked"] = len(blocked)

    before = dict(
        conn.execute("SELECT source, view FROM view_of WHERE source = ANY(%s)", (list(closure),))
    )
    described = {
        r[0]: r[1:]
        for r in conn.execute(
            # A type given without a class takes the class it is mapped to
            # (mappings.py); unmapped, it gives way to a record with a class.
            "SELECT i.id, CASE WHEN i.class = 'Unmapped' THEN coalesce(tm.class, i.class) "
            "  ELSE i.class END, i.type, i.first_seen, (i.class = 'Lead'), "
            "  (i.class = 'Unmapped' AND tm.class IS NULL), coalesce(s.rank, 1000000) "
            "FROM item i LEFT JOIN source s ON s.g = i.g "
            "LEFT JOIN type_mapping tm ON tm.type = i.type WHERE i.id = ANY(%s)",
            (list(closure),),
        )
    }
    anchors = dict(
        conn.execute(
            "SELECT anchor, view FROM view_anchor WHERE anchor = ANY(%s)", (list(closure),)
        )
    )
    affected, changed = set(before.values()), set()
    groups = [members[root] for root in {find(x) for x in closure}]
    fresh = [g for g in groups if min(g) not in anchors]
    ids = [
        r[0]
        for r in conn.execute(
            "SELECT nextval('item_id_seq') FROM generate_series(1, %s)", (len(fresh),)
        )
    ]
    anchors |= {min(g): id_ for g, id_ in zip(fresh, ids, strict=True)}
    made = set(ids)
    rows, moves = [], []
    for group in groups:
        # Described as its best source describes it; a lead only if all are.
        best = min(group, key=lambda x: (*described[x][3:6], x))
        class_, type_, first_seen = described[best][:3]
        item = anchors[min(group)]
        rows.append((item, min(group), class_, type_, first_seen, _identifier(class_, item)))
        affected.add(item)
        for record in group:
            if before.get(record) != item:
                changed.add(record)
                moves.append((record, item))
    cols = [list(c) for c in zip(*rows, strict=True)] if rows else [[]] * 6
    is_new = [r[0] in made for r in rows]
    conn.execute(
        "INSERT INTO item (id, g, key, class, type, scope, first_seen) "
        "SELECT t.id, %s, t.key, t.class, t.type, '', t.first_seen FROM unnest("
        "  %s::bigint[], %s::text[], %s::text[], %s::timestamptz[], %s::text[], %s::boolean[]) "
        "  AS t(id, class, type, first_seen, key, is_new) WHERE t.is_new",
        (view, cols[0], cols[2], cols[3], cols[4], cols[5], is_new),
    )
    conn.execute(
        "INSERT INTO view_anchor (anchor, view) SELECT * FROM unnest("
        "  %s::bigint[], %s::bigint[], %s::boolean[]) AS t(anchor, view, is_new) "
        "WHERE t.is_new".replace("SELECT *", "SELECT t.anchor, t.view"),
        (cols[1], cols[0], is_new),
    )
    # An existing item is described afresh, and a lead takes its proper name
    # when something describes it.
    conn.execute(
        "UPDATE item i SET class = t.class, type = t.type, "
        "  key = CASE WHEN i.class IN ('Lead', 'Unmapped') THEN t.key ELSE i.key END "
        "FROM unnest(%s::bigint[], %s::text[], %s::text[], %s::text[]) "
        "  AS t(id, class, type, key) "
        "WHERE i.id = t.id AND (i.class, i.type) IS DISTINCT FROM (t.class, t.type)",
        (cols[0], cols[2], cols[3], cols[5]),
    )
    conn.execute(
        "INSERT INTO view_of (source, view) SELECT * FROM unnest(%s::bigint[], %s::bigint[]) "
        "ON CONFLICT (source) DO UPDATE SET view = EXCLUDED.view",
        ([m[0] for m in moves], [m[1] for m in moves]),
    )
    counts["views_created"] = len(fresh)
    return changed, affected


def _rewrite(store: Store, affected: set[int], changed: set[int], view: int, now, counts) -> None:
    """Rewrite the view's facts for the affected items, and nothing else."""
    conn = store.conn
    # Whatever points at a record that moved must point at its new item.
    affected |= {
        r[0]
        for r in conn.execute(
            "SELECT DISTINCT v.view FROM fact_current f JOIN view_of v ON v.source = f.s "
            "WHERE f.o_is_item AND f.o = ANY(%s) AND f.g <> %s",
            (list(changed), view),
        )
    }
    conn.execute(
        "CREATE TEMP TABLE av ON COMMIT DROP AS SELECT unnest(%s::bigint[]) AS view",
        (list(affected),),
    )
    conn.execute("CREATE UNIQUE INDEX ON av (view)")
    conn.execute("ANALYZE av")
    # Every fact of every member, with how its source ranks for its predicate.
    conn.execute(
        "CREATE TEMP TABLE mf ON COMMIT DROP AS "
        "SELECT v.view, f.p, f.o_is_item, f.o, f.valid_from, f.run, dg.name AS graph, "
        "  coalesce(array_position(pr.graphs, dg.name), 1000 + coalesce(s.rank, 1000000)) "
        "    AS rank "
        "FROM av JOIN view_of v ON v.view = av.view "
        "JOIN fact_current f ON f.s = v.source "
        "JOIN item vi ON vi.id = v.view "
        "JOIN dict_graph dg ON dg.id = f.g "
        "JOIN dict_predicate dp ON dp.id = f.p "
        "LEFT JOIN source s ON s.g = f.g "
        "LEFT JOIN precedence pr ON pr.class = vi.class AND pr.predicate = dp.name"
    )
    conn.execute("ANALYZE mf")
    # A value is taken from the best-ranking source that gives one; a
    # relationship from every source, pointing at the object's own view item.
    conn.execute(
        "CREATE TEMP TABLE want ON COMMIT DROP AS "
        "SELECT view AS s, p, false AS o_is_item, o, min(valid_from) AS valid_from, "
        "  max(run) AS run "
        "FROM (SELECT *, min(rank) OVER (PARTITION BY view, p) AS best FROM mf "
        "  WHERE NOT o_is_item) v WHERE rank = best GROUP BY 1, 2, 4 "
        "UNION ALL "
        "SELECT mf.view, mf.p, true, ov.view, min(mf.valid_from), max(mf.run) "
        "FROM mf JOIN view_of ov ON ov.source = mf.o WHERE mf.o_is_item GROUP BY 1, 2, 4"
    )
    # A source's own relationship mapped onto a general verb is said under
    # the verb too (mappings.py), unless a source says that already.
    conn.execute(
        "INSERT INTO want SELECT w.s, gv.id, true, w.o, min(w.valid_from), max(w.run) "
        "FROM want w JOIN dict_predicate dp ON dp.id = w.p "
        "JOIN verb_mapping vm ON vm.predicate = dp.name "
        "JOIN dict_predicate gv ON gv.name = vm.verb "
        "WHERE w.o_is_item AND NOT EXISTS (SELECT 1 FROM want x WHERE x.s = w.s "
        "  AND x.p = gv.id AND x.o_is_item AND x.o = w.o) GROUP BY 1, 2, 4"
    )
    # And what Nomos derives itself, where no source already says it.
    conn.execute(
        "INSERT INTO want SELECT e.s, e.p, true, e.o, e.since, e.run FROM av "
        "JOIN view_edge e ON e.s = av.view WHERE NOT EXISTS (SELECT 1 FROM want w "
        "  WHERE w.s = e.s AND w.p = e.p AND w.o_is_item AND w.o = e.o)"
    )
    conn.execute("CREATE INDEX ON want (s, p, o_is_item, o)")
    conn.execute("ANALYZE want")

    run = conn.execute(
        "INSERT INTO run (g, kind, scopes, observed_at, started_at, finished_at, complete) "
        "VALUES (%s, 'diff', '{}', %s, %s, %s, true) RETURNING id",
        (view, now, now, now),
    ).fetchone()[0]
    counts["facts_closed"] = conn.execute(
        "WITH gone AS ("
        "  DELETE FROM fact_current f USING av WHERE f.g = %(view)s AND f.s = av.view "
        "  AND NOT EXISTS (SELECT 1 FROM want w WHERE w.s = f.s AND w.p = f.p "
        "    AND w.o_is_item = f.o_is_item AND w.o = f.o) RETURNING f.*) "
        "INSERT INTO fact_history SELECT s, p, g, o_is_item, o, valid_from, "
        "  greatest(valid_from, %(now)s), greatest(valid_from, %(now)s), recorded_at, %(now)s, "
        "  run, %(run)s FROM gone",
        {"view": view, "now": now, "run": run},
    ).rowcount
    # `run` on a view fact is the source run it came from: who won.
    counts["facts_written"] = conn.execute(
        "INSERT INTO fact_current (s, p, g, o_is_item, o, valid_from, recorded_at, run) "
        "SELECT s, p, %s, o_is_item, o, valid_from, %s, run FROM want "
        "ON CONFLICT (s, p, g, o_is_item, o) DO UPDATE SET run = EXCLUDED.run "
        "WHERE fact_current.run <> EXCLUDED.run",
        (view, now),
    ).rowcount
    if not counts["facts_closed"] and not counts["facts_written"]:
        conn.execute("DELETE FROM run WHERE id = %s", (run,))
    counts["views_changed"] = len(affected)

    # Sources that give different values disagree. Where the winner was
    # decided by rank that is only worth knowing; where the best sources are
    # of equal standing the view holds every value they gave, and a rule
    # that expects one value is unknown.
    conn.execute("DELETE FROM view_conflict c USING av WHERE c.view = av.view")
    conn.execute(
        "INSERT INTO view_conflict (view, p, detail, tied, since) "
        "SELECT view, p, jsonb_object_agg(graph, vals), "
        "  count(DISTINCT vals) FILTER (WHERE rank = best) > 1, %s FROM ("
        "  SELECT mf.view, mf.p, mf.graph, mf.rank, jsonb_agg(dv.v ORDER BY dv.v) AS vals, "
        "    min(mf.rank) OVER (PARTITION BY mf.view, mf.p) AS best FROM mf "
        "  JOIN dict_value dv ON dv.id = mf.o WHERE NOT mf.o_is_item GROUP BY 1, 2, 3, 4) x "
        "GROUP BY view, p HAVING count(DISTINCT vals) > 1",
        (now,),
    )
    counts["conflicts"] = conn.execute("SELECT count(*) FROM view_conflict").fetchone()[0]


# -- reading the result --------------------------------------------------------


def view_item(store: Store, graph: str, key: str) -> int | None:
    """The reconciled item a source record is part of."""
    row = store.conn.execute(
        "SELECT v.view FROM item i JOIN view_of v ON v.source = i.id WHERE i.g = %s AND i.key = %s",
        (store.graph(graph), key),
    ).fetchone()
    return row[0] if row else None


def view_of_record(store: Store, record: int) -> int | None:
    """The reconciled item a source record is part of now."""
    row = store.conn.execute("SELECT view FROM view_of WHERE source = %s", (record,)).fetchone()
    return row[0] if row else None


def records(store: Store, views: list[int]) -> dict[int, list[tuple]]:
    """The source records behind each view item: (id, graph, key, scope, graph id)."""
    out: dict[int, list[tuple]] = {}
    for view, *rest in store.conn.execute(
        "SELECT v.view, i.id, dg.name, i.key, i.scope, i.g FROM view_of v "
        "JOIN item i ON i.id = v.source JOIN dict_graph dg ON dg.id = i.g "
        "WHERE v.view = ANY(%s) ORDER BY i.id",
        (views,),
    ):
        out.setdefault(view, []).append(tuple(rest))
    return out


def conflicts(store: Store) -> list[tuple]:
    """(view item key, predicate, {graph: [values]}, tied, since). Tied means
    the best sources are of equal standing, so the view could not choose."""
    return store.conn.execute(
        "SELECT i.key, dp.name, c.detail, c.tied, c.since FROM view_conflict c "
        "JOIN item i ON i.id = c.view JOIN dict_predicate dp ON dp.id = c.p ORDER BY 1, 2"
    ).fetchall()


def doubts(store: Store) -> list[tuple]:
    """(rule, value, [source record keys], since)."""
    return store.conn.execute(
        "SELECT r.name, d.value, (SELECT array_agg(i.key ORDER BY i.key) FROM item i "
        "  WHERE i.id = ANY(d.items)), d.since "
        "FROM identity_doubt d JOIN identity_rule r ON r.id = d.rule ORDER BY 1, 2"
    ).fetchall()


def owner(store: Store, item: int, depth: int = 6) -> tuple[int, list[int]] | None:
    """Who owns a view item: its own owner, or failing that the owner of what
    it is part of or is contained by, nearest first (DESIGN 6.5). Returns
    the owner and the path of items walked to reach them."""
    view = store.graph(VIEW)
    conn = store.conn
    preds = dict(
        conn.execute(
            "SELECT name, id FROM dict_predicate WHERE name IN ('owns', 'part_of', 'contains')"
        )
    )
    if "owns" not in preds:
        return None
    seen, level = {item}, [(item, [item])]
    for _ in range(depth + 1):
        nxt = []
        for node, path in level:
            row = conn.execute(
                "SELECT s FROM fact_current WHERE o = %s AND p = %s AND o_is_item AND g = %s "
                "ORDER BY s LIMIT 1",
                (node, preds["owns"], view),
            ).fetchone()
            if row:
                return row[0], path
            up = []
            if "part_of" in preds:
                up += conn.execute(
                    "SELECT o FROM fact_current WHERE s = %s AND p = %s AND o_is_item AND g = %s",
                    (node, preds["part_of"], view),
                ).fetchall()
            if "contains" in preds:
                up += conn.execute(
                    "SELECT s FROM fact_current WHERE o = %s AND p = %s AND o_is_item AND g = %s",
                    (node, preds["contains"], view),
                ).fetchall()
            for (parent,) in sorted(up):
                if parent not in seen:
                    seen.add(parent)
                    nxt.append((parent, [*path, parent]))
        level = nxt
    return None
