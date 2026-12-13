"""How fresh what Nomos reads from its siblings' feeds is (STACK 109).

Every complete read of a feed is a full run of its collector, which notes the
time in `scope_seen` whether or not it brought anything new: Pallas's feeds
each in a scope of `observed/pallas`, each Horae instance's anomalies in
a scope of `observed/horae`, and Aletheia's risk feed in `observed/aletheia`. A feed not read for longer than
`NOMOS_FEED_STALE_HOURS` (26 by default, to cover a daily read) is stale: the
publisher down, the grant removed, or the identity provider not reached. A
Pallas feed never read, once any has been, is stale too.

Nothing is changed by staleness. What came from a stale feed is shown beside
it, so that nobody rests a judgement on it unawares. Facts from a scope not
read for two days are already unknown to the norms (`graph.STALE_AFTER`);
this is the earlier, feed-level warning.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta

from nomos.collect import aletheia, horae, pallas
from nomos.store import Store

STALE_AFTER = timedelta(hours=26)
GRAPHS = (pallas.GRAPH, horae.GRAPH, aletheia.GRAPH)


def stale_after() -> timedelta:
    hours = os.environ.get("NOMOS_FEED_STALE_HOURS", "").strip()
    try:
        return timedelta(hours=float(hours)) if hours else STALE_AFTER
    except ValueError:
        return STALE_AFTER


def _health(read_at: datetime | None, now: datetime) -> dict:
    return {"read_at": read_at, "stale": read_at is None or now - read_at > stale_after()}


def _reads(store: Store) -> dict[tuple[str, str], datetime]:
    return {
        (g, scope): at
        for g, scope, at in store.conn.execute(
            "SELECT g.name, ss.scope, ss.last_seen FROM scope_seen ss "
            "JOIN dict_graph g ON g.id = ss.g WHERE g.name = ANY(%s)",
            (list(GRAPHS),),
        )
    }


def feeds(store: Store) -> list[dict]:
    """Each sibling feed Nomos reads: who publishes it, which feed, the
    source and scope it is read into, when it was last read, and whether
    that is stale."""
    now, reads = store.clock(), _reads(store)
    out = []
    pallas_read = any(g == pallas.GRAPH for g, _ in reads)
    for feed in pallas.FEEDS if pallas_read else ():
        scope = pallas.SCOPES[feed]
        out.append(
            {"publisher": "pallas", "feed": feed, "source": pallas.GRAPH, "scope": scope}
            | _health(reads.get((pallas.GRAPH, scope)), now)
        )
    for (g, scope), at in sorted(reads.items()):
        if g == horae.GRAPH:
            out.append(
                {"publisher": f"horae:{scope.removeprefix('horae:')}", "feed": horae.FEED,
                 "source": g, "scope": scope}
                | _health(at, now)
            )  # fmt: skip
        if g == aletheia.GRAPH:
            out.append(
                {"publisher": "aletheia", "feed": aletheia.FEED, "source": g, "scope": scope}
                | _health(at, now)
            )
    return out


def of(store: Store, graph: str, scope: str) -> dict:
    """The health of one feed, by the source and scope it is read into."""
    row = store.conn.execute(
        "SELECT ss.last_seen FROM scope_seen ss JOIN dict_graph g ON g.id = ss.g "
        "WHERE g.name = %s AND ss.scope = %s",
        (graph, scope),
    ).fetchone()
    return _health(row[0] if row else None, store.clock())


def expectations(store: Store) -> dict:
    """The health of Pallas's expected-controls feed, which every control
    result rests on."""
    return of(store, pallas.GRAPH, pallas.SCOPES["expected-controls"])
