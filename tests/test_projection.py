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


def naive_distances(edges, start, steps, avoid, max_depth):
    adj = {}
    for s, v, o in edges:
        if (v, "out") in steps:
            adj.setdefault(s, set()).add(o)
        if (v, "in") in steps:
            adj.setdefault(o, set()).add(s)
    dist, frontier, depth = {start: 0}, {start}, 0
    while frontier and (max_depth is None or depth < max_depth):
        depth += 1
        frontier = {b for a in frontier for b in adj.get(a, ()) if b not in dist and b not in avoid}
        dist.update(dict.fromkeys(frontier, depth))
    return dist


@settings(max_examples=200, deadline=None)
@given(
    EDGES,
    st.integers(0, 12),
    st.sets(st.tuples(st.sampled_from(VERBS), st.sampled_from(["out", "in"])), min_size=1),
    st.sets(st.integers(0, 12)),
    st.sets(st.integers(0, 12), max_size=3),
    st.one_of(st.none(), st.integers(1, 4)),
)
def test_paths_are_shortest_and_walk_only_what_is_allowed(
    edges, start, steps, goals, avoid, max_depth
):
    proj = Projection.from_edges(edges)
    mask = np.zeros(proj.n, dtype=bool)
    for a in avoid - {start}:
        if a < proj.n:
            mask[a] = True
    got, visited, _ = proj.paths(start, steps, goals, avoiding=mask, max_depth=max_depth)
    dist = naive_distances(edges, start, steps, avoid - {start}, max_depth)
    reached = {g for g in goals if g in dist and g != start and g < proj.n}
    assert set(got) == reached
    allowed = {(s, o) for s, v, o in edges if (v, "out") in steps}
    allowed |= {(o, s) for s, v, o in edges if (v, "in") in steps}
    for g, path in got.items():
        assert path[0] == start and path[-1] == g and len(path) - 1 == dist[g]
        assert all(pair in allowed for pair in zip(path, path[1:], strict=False))
        assert not set(path[1:]) & avoid
    if start < proj.n:
        assert set(visited.tolist()) == {n for n in dist if n < proj.n}


def test_paths_over_one_graph(store):
    def rel(s, p, o):
        return Assertion("+", s, "Workload", "vm", "s1", p, True, o)

    store.collect("observed/a", ["s1"], [rel("a", "connects_to", "b")])
    store.collect("observed/b", ["s1"], [rel("b", "connects_to", "c")])
    a, b = (store.item_id("observed/a", k) for k in "ab")
    only_a = Projection.build(store.conn, store.graph("observed/a"))
    assert only_a.paths(a, [("connects_to", "out")], [b])[0] == {b: [a, b]}
    assert only_a.edges == 1


@settings(max_examples=200, deadline=None)
@given(
    EDGES,
    st.integers(0, 12),
    st.sets(st.tuples(st.sampled_from(VERBS), st.sampled_from(["out", "in"])), min_size=1),
    st.sets(st.integers(0, 12), max_size=3),
    st.sets(st.integers(0, 12), max_size=3),
    st.one_of(st.none(), st.integers(1, 4)),
)
def test_a_stop_is_not_entered_and_is_reported(edges, start, steps, avoid, stop, max_depth):
    proj = Projection.from_edges(edges)

    def mask(nodes):
        m = np.zeros(proj.n, dtype=bool)
        for a in nodes - {start}:
            if a < proj.n:
                m[a] = True
        return m

    got, visited, stopped = proj.paths(
        start, steps, None, avoiding=mask(avoid), max_depth=max_depth, stop=mask(stop)
    )
    blocked = (avoid | stop) - {start}
    dist = naive_distances(edges, start, steps, blocked, max_depth)
    if start >= proj.n:
        assert (got, stopped) == ({}, False)
        return
    # With no goals named, every node reached is one.
    assert set(got) == {n for n in dist if n != start}
    adj = {}
    for s, v, o in edges:
        if (v, "out") in steps:
            adj.setdefault(s, set()).add(o)
        if (v, "in") in steps:
            adj.setdefault(o, set()).add(s)
    met = any(
        b in stop - avoid - {start}
        for n, d in dist.items()
        if max_depth is None or d < max_depth
        for b in adj.get(n, ())
    )
    assert stopped == met
