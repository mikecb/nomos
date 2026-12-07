"""The instance log (DESIGN 6.6, STACK 87): short-lived instances of an
immutable template, kept as a log against the template instead of as items.

A collector that reads a scope whole gives every instance it saw running,
each with its template's key in the collector's graph, where it ran, from
which version and when it started. An instance seen again is the same row;
one seen with another version is a new row, the old one stopped. A running
instance the read did not see is stopped as of the read: it stopped between
when it was last seen and then. Only a complete read stops anything.
"""

from __future__ import annotations

from datetime import datetime

from nomos.store import Store


def _when(text) -> datetime | None:
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def log(store: Store, graph: str, scope: str, seen: list[dict]) -> dict[str, int]:
    """Bring the log into line with one complete read of a scope. Each of
    `seen` is {template, instance, place, version, started}; an instance of
    a template the store does not hold in that graph is left out."""
    now = store.clock()
    g = store.graph(graph)
    templates = dict(
        store.conn.execute(
            "SELECT key, id FROM item WHERE g = %s AND key = ANY(%s)",
            (g, sorted({x["template"] for x in seen})),
        ).fetchall()
    )
    counts = {"started": 0, "seen": 0, "stopped": 0}
    keep: list[tuple[int, str]] = []
    with store.conn.transaction():
        for x in seen:
            t = templates.get(x["template"])
            if t is None:
                continue
            row = store.conn.execute(
                "SELECT first_seen, version FROM instance_log "
                "WHERE template = %s AND instance = %s AND stopped IS NULL",
                (t, x["instance"]),
            ).fetchone()
            if row and row[1] == x.get("version"):
                store.conn.execute(
                    "UPDATE instance_log SET last_seen = %s, place = %s "
                    "WHERE template = %s AND instance = %s AND first_seen = %s",
                    (now, x.get("place"), t, x["instance"], row[0]),
                )
                counts["seen"] += 1
            else:
                if row:  # the same name from another version: a new instance
                    store.conn.execute(
                        "UPDATE instance_log SET stopped = %s WHERE template = %s "
                        "AND instance = %s AND first_seen = %s",
                        (now, t, x["instance"], row[0]),
                    )
                    counts["stopped"] += 1
                store.conn.execute(
                    "INSERT INTO instance_log (template, instance, place, version, started, "
                    "first_seen, last_seen) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (t, x["instance"], x.get("place"), x.get("version"),
                     _when(x.get("started")) or now, now, now),
                )  # fmt: skip
                counts["started"] += 1
            keep.append((t, x["instance"]))
        counts["stopped"] += store.conn.execute(
            "UPDATE instance_log l SET stopped = %s FROM item i "
            "WHERE i.id = l.template AND i.g = %s AND i.scope = %s AND l.stopped IS NULL "
            "AND (l.template, l.instance) NOT IN (SELECT * FROM unnest(%s::bigint[], %s::text[]))",
            (now, g, scope, [k[0] for k in keep], [k[1] for k in keep]),
        ).rowcount
    return counts


def of(
    store: Store,
    view: int,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 200,
) -> tuple[list[dict], int]:
    """The instances of a view item's templates, newest first, that ran at
    any time between `since` and `until`: (the rows, how many in all)."""
    q = (
        "FROM instance_log l JOIN view_of v ON v.source = l.template "
        "JOIN item t ON t.id = l.template JOIN dict_graph dg ON dg.id = t.g "
        "WHERE v.view = %(v)s "
        "AND (%(since)s::timestamptz IS NULL OR coalesce(l.stopped, 'infinity') >= %(since)s) "
        "AND (%(until)s::timestamptz IS NULL OR l.started <= %(until)s)"
    )
    args = {"v": view, "since": since, "until": until, "n": limit}
    (total,) = store.conn.execute("SELECT count(*) " + q, args).fetchone()
    rows = store.conn.execute(
        "SELECT l.instance, l.place, l.version, l.started, l.first_seen, l.last_seen, "
        "l.stopped, dg.name " + q + " ORDER BY l.started DESC, l.instance LIMIT %(n)s",
        args,
    ).fetchall()
    cols = "instance place version started first_seen last_seen stopped source".split()
    return [dict(zip(cols, r, strict=True)) for r in rows], total
