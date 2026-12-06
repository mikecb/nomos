"""Collectors: deterministic readers of one source each (DESIGN 6.1)."""

from __future__ import annotations

import json


class NotSignedIn(RuntimeError):
    """The source did not accept the credentials at all (HTTP 401): expired,
    revoked or wrong. Not a refusal of one call, which leaves only what
    that call shows uncovered: nothing this run read could be believed to be
    all there is, so the run stops and says so."""

    def __init__(self, source: str, path: str):
        super().__init__(
            f"{source} did not accept the credentials (HTTP 401) for {path}: "
            "they have expired or are wrong. Nothing was read."
        )


def lit(value) -> str:
    """How a collector writes a value: as a JSON scalar, so that `true`, `2`
    and `"2"` stay distinct all the way to a rule."""
    return json.dumps(value, sort_keys=True)


def close_gone(store, graph: str, prefix: str, read: list[str]) -> list[str]:
    """The scopes under `prefix` that this source has read before and did
    not list now (an application deleted, an account no longer assigned
    to), each read as empty, so that what was said of them closes instead
    of going stale. Call it only when the list was read whole."""
    seen = store.conn.execute(
        "SELECT ss.scope FROM scope_seen ss JOIN dict_graph dg ON dg.id = ss.g "
        "WHERE dg.name = %s AND left(ss.scope, length(%s)) = %s",
        (graph, prefix, prefix),
    ).fetchall()
    gone = sorted(s for (s,) in seen if s not in set(read))
    for scope in gone:
        store.collect(graph, [scope], [])
    return gone
