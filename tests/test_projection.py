from __future__ import annotations

import numpy as np
from hypothesis import given, settings
from hypothesis import strategies as st

from nomos.projection import Projection
from nomos.store import Assertion

VERBS = ["connects_to", "can_access", "runs_on"]
EDGES = st.lists(
    st.tuples(st.integers(0, 12), st.sampled_from(VERBS), st.integers(0, 12)), max_size=40
)


def naive_reach(edges, start, along, direction, avoid, max_depth):
    adj = {}
    for s, v, o in edges:
        if v in along:
            a, b = (s, o) if direction == "out" else (o, s)
            adj.setdefault(a, set()).add(b)
    seen, frontier, depth = {start}, {start}, 0
    while frontier and (max_depth is None or depth < max_depth):
        nxt = {b for a in frontier for b in adj.get(a, ()) if b not in seen and b not in avoid}
        seen |= nxt
        frontier = nxt
        depth += 1
    return seen - {start}


@settings(max_examples=200, deadline=None)
@given(
    EDGES,
    st.integers(0, 12),
    st.sets(st.sampled_from(VERBS), min_size=1),
    st.sampled_from(["out", "in"]),
    st.sets(st.integers(0, 12), max_size=3),
    st.one_of(st.none(), st.integers(1, 4)),
)
def test_reach_matches_a_plain_search(edges, start, along, direction, avoid, max_depth):
    proj = Projection.from_edges(edges)
    mask = np.zeros(proj.n, dtype=bool)
    for a in avoid:
        if a < proj.n and a != start:
            mask[a] = True
    got = set(
        proj.reach(
            [start], along=along, direction=direction, avoiding=mask, max_depth=max_depth
        ).tolist()
    )
    want = naive_reach(edges, start, along, direction, avoid - {start}, max_depth)
    assert got == {n for n in want if n < proj.n}


def test_built_from_the_store(store):
    g = "observed/test"

    def rel(s, p, o):
        return Assertion("+", s, "Workload", "vm", "s1", p, True, o)

    store.collect(
        g,
        ["s1"],
        [
            rel("a", "connects_to", "b"),
            rel("b", "connects_to", "c"),
            rel("c", "can_access", "db"),
            rel("x", "runs_on", "a"),
        ],
    )
    proj = Projection.build(store.conn)
    ids = {k: store.item_id(g, k) for k in ["a", "b", "c", "db", "x"]}
    out = set(proj.reach([ids["a"]], along=["connects_to", "can_access"]).tolist())
    assert out == {ids["b"], ids["c"], ids["db"]}
    back = set(
        proj.reach([ids["db"]], along=["connects_to", "can_access"], direction="in").tolist()
    )
    assert back == {ids["a"], ids["b"], ids["c"]}

    # A rebuild after a change equals the new state: the edge b -> c is gone.
    store.collect(
        g,
        ["s1"],
        [rel("a", "connects_to", "b"), rel("c", "can_access", "db"), rel("x", "runs_on", "a")],
    )
    proj = Projection.build(store.conn)
    assert set(proj.reach([ids["a"]], along=["connects_to", "can_access"]).tolist()) == {ids["b"]}
