"""The graph projection: current relationships as arrays (STACK 6).

Built from fact_current and thrown away at will. It answers reach and path
questions over the current view; it is not the record.

    reach(start, along, direction)    every node reachable from the start
    paths(start, steps, goals)        the shortest path to each goal reached,
                                      each step a verb and the direction it
                                      is walked in

Not yet built: the delta overlay that keeps a projection current between
rebuilds, and kind masks beyond an arbitrary allowed-node mask.
"""

from __future__ import annotations

from collections.abc import Iterable

import numpy as np
import psycopg

# COPY BINARY row for (bigint, bigint, int): field count, then length+value each.
_ROW = np.dtype(
    [
        ("n", ">i2"),
        ("l1", ">i4"),
        ("s", ">i8"),
        ("l2", ">i4"),
        ("o", ">i8"),
        ("l3", ">i4"),
        ("p", ">i4"),
    ]
)
_HEADER = 19
_TRAILER = 2


class Projection:
    """Edges in compressed sparse rows, forward and reverse, labelled by verb."""

    def __init__(self, s: np.ndarray, o: np.ndarray, p: np.ndarray, verbs: dict[str, int]):
        self.verbs = verbs
        self.n = int(max(s.max(initial=0), o.max(initial=0))) + 1 if len(s) else 1
        self.edges = len(s)
        self._fwd = self._csr(s, o, p)
        self._rev = self._csr(o, s, p)
        self._max_label = int(p.max(initial=0)) + 1

    def _csr(self, src, dst, lab):
        order = np.argsort(src, kind="stable")
        counts = np.bincount(src, minlength=self.n)
        indptr = np.zeros(self.n + 1, dtype=np.int64)
        np.cumsum(counts, out=indptr[1:])
        return indptr, dst[order].astype(np.int64), lab[order].astype(np.int32)

    @classmethod
    def from_edges(cls, edges: Iterable[tuple[int, str, int]]) -> Projection:
        edges = list(edges)
        verbs: dict[str, int] = {}
        for _, v, _ in edges:
            verbs.setdefault(v, len(verbs))
        s = np.array([e[0] for e in edges], dtype=np.int64)
        o = np.array([e[2] for e in edges], dtype=np.int64)
        p = np.array([verbs[e[1]] for e in edges], dtype=np.int32)
        return cls(s, o, p, verbs)

    @classmethod
    def build(cls, conn: psycopg.Connection, graph: int | None = None) -> Projection:
        """Scan every current relationship out of the store, or out of one
        graph (the view, for the rules)."""
        verbs = {name: pid for pid, name in conn.execute("SELECT id, name FROM dict_predicate")}
        where = "o_is_item" if graph is None else f"o_is_item AND g = {int(graph)}"
        buf = bytearray()
        with conn.cursor() as cur:
            with cur.copy(
                f"COPY (SELECT s, o, p FROM fact_current WHERE {where}) TO STDOUT (FORMAT binary)"
            ) as copy:
                for chunk in copy:
                    buf += chunk
        body = memoryview(buf)[_HEADER : len(buf) - _TRAILER]
        rows = np.frombuffer(body, dtype=_ROW)
        return cls(
            rows["s"].astype(np.int64),
            rows["o"].astype(np.int64),
            rows["p"].astype(np.int32),
            verbs,
        )

    def _verb_mask(self, along: Iterable[str] | None) -> np.ndarray | None:
        if along is None:
            return None
        mask = np.zeros(self._max_label, dtype=bool)
        for v in along:
            if v in self.verbs and self.verbs[v] < self._max_label:
                mask[self.verbs[v]] = True
        return mask

    def reach(
        self,
        start: Iterable[int],
        along: Iterable[str] | None = None,
        direction: str = "out",
        avoiding: np.ndarray | None = None,
        max_depth: int | None = None,
    ) -> np.ndarray:
        """Every node reachable from `start`, excluding the start nodes.

        `direction` is 'out' (what start can reach) or 'in' (what can reach
        start). `avoiding` is a boolean mask of nodes a path may not pass
        through or end at.
        """
        indptr, indices, labels = self._fwd if direction == "out" else self._rev
        verb_ok = self._verb_mask(along)
        visited = np.zeros(self.n, dtype=bool)
        frontier = np.unique(np.asarray([i for i in start if 0 <= i < self.n], dtype=np.int64))
        visited[frontier] = True
        found = []
        depth = 0
        while len(frontier) and (max_depth is None or depth < max_depth):
            starts = indptr[frontier]
            counts = indptr[frontier + 1] - starts
            total = int(counts.sum())
            if total == 0:
                break
            offsets = np.repeat(starts - (np.cumsum(counts) - counts), counts)
            idx = np.arange(total, dtype=np.int64) + offsets
            nb = indices[idx]
            if verb_ok is not None:
                nb = nb[verb_ok[labels[idx]]]
            nb = nb[~visited[nb]]
            if avoiding is not None:
                nb = nb[~avoiding[nb]]
            frontier = np.unique(nb)
            visited[frontier] = True
            found.append(frontier)
            depth += 1
        return np.concatenate(found) if found else np.empty(0, dtype=np.int64)

    def paths(
        self,
        start: int,
        steps: Iterable[tuple[str, str]],
        goals: Iterable[int] | None,
        avoiding: np.ndarray | None = None,
        max_depth: int | None = None,
        stop: np.ndarray | None = None,
    ) -> tuple[dict[int, list[int]], np.ndarray, bool]:
        """A shortest path from `start` to each of `goals` it reaches, or to
        every node it reaches if `goals` is None.

        `steps` are (verb, direction) pairs: 'out' walks an edge the way it
        was stated, 'in' walks it backwards. A path may use them in any
        order. `avoiding` is a boolean mask of nodes a path may not pass
        through or end at. `stop` is another such mask, for nodes the
        search may not enter for a reason of its own (what a caller may
        not see); the third value returned says whether the search met one.
        Also returns every node the search visited, the start included,
        which is what a caller needs to say whether "no path" can be believed.
        """
        if not 0 <= start < self.n:
            return {}, np.asarray([start], dtype=np.int64), False
        steps = list(steps)
        sides = []
        for side, direction in ((self._fwd, "out"), (self._rev, "in")):
            verbs = [v for v, d in steps if d == direction]
            if verbs:
                sides.append((side, self._verb_mask(verbs)))
        visited = np.zeros(self.n, dtype=bool)
        visited[start] = True
        parent: dict[int, int] = {}
        frontier = np.asarray([start], dtype=np.int64)
        depth, stopped = 0, False
        while len(frontier) and (max_depth is None or depth < max_depth):
            nbs, pars = [], []
            for (indptr, indices, labels), ok in sides:
                starts = indptr[frontier]
                counts = indptr[frontier + 1] - starts
                total = int(counts.sum())
                if total == 0:
                    continue
                offsets = np.repeat(starts - (np.cumsum(counts) - counts), counts)
                idx = np.arange(total, dtype=np.int64) + offsets
                keep = ok[labels[idx]]
                nbs.append(indices[idx][keep])
                pars.append(np.repeat(frontier, counts)[keep])
            if not nbs:
                break
            nb, par = np.concatenate(nbs), np.concatenate(pars)
            keep = ~visited[nb]
            if avoiding is not None:
                keep &= ~avoiding[nb]
            if stop is not None:
                stopped = stopped or bool((keep & stop[nb]).any())
                keep &= ~stop[nb]
            nb, first = np.unique(nb[keep], return_index=True)
            par = par[keep][first]
            visited[nb] = True
            parent.update(zip(nb.tolist(), par.tolist(), strict=True))
            frontier = nb
            depth += 1
        out = {}
        for g in np.flatnonzero(visited).tolist() if goals is None else goals:
            if g == start or not 0 <= g < self.n or not visited[g]:
                continue
            path = [g]
            while path[-1] != start:
                path.append(parent[path[-1]])
            out[g] = path[::-1]
        return out, np.flatnonzero(visited), stopped
