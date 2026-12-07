"""Documents (DESIGN 5.3, STACK 87): large or unstructured configuration, a
policy or a manifest, kept whole and by its hash. The item that has it
carries the hash as a fact, so a change is one comparison and the text is
there for the agents and people who need to read it.

A document is never changed or removed: the same hash is the same text.
Postgres holds the body for now; STACK 4.3 puts bodies in an object store,
keyed the same way, once they are large or many.
"""

from __future__ import annotations

import hashlib
import json

from nomos.store import Store

PREFIX = "sha256:"


def canonical(doc) -> str:
    """JSON written one way, so the same policy has the same hash however a
    source happened to order or space it."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(body: str) -> str:
    return PREFIX + hashlib.sha256(body.encode()).hexdigest()


def put(store: Store, body: str, media_type: str = "application/json") -> str:
    """Keep a document, if it is not kept already. Returns its hash."""
    h = digest(body)
    store.conn.execute(
        "INSERT INTO document (hash, media_type, size, body, first_seen) "
        "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (hash) DO NOTHING",
        (h, media_type, len(body.encode()), body, store.clock()),
    )
    return h


def get(store: Store, h: str) -> dict | None:
    row = store.conn.execute(
        "SELECT hash, media_type, size, body, first_seen FROM document WHERE hash = %s", (h,)
    ).fetchone()
    cols = "hash media_type size body first_seen".split()
    return dict(zip(cols, row, strict=True)) if row else None


def holders(store: Store, h: str, view_graph: int) -> list[tuple[int, str]]:
    """The view items that carry the hash as a fact now: (item, predicate)."""
    from nomos.collect import lit

    return store.conn.execute(
        "SELECT f.s, dp.name FROM dict_value dv JOIN fact_current f ON f.o = dv.id "
        "AND NOT f.o_is_item AND f.g = %s JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE dv.v = %s ORDER BY 1, 2",
        (view_graph, lit(h)),
    ).fetchall()
