"""Walking the view: neighbours, owners, and whether an absence is known.

Every answer here comes with whether it can be believed. A walk that finds
nothing is only known to have found nothing if every item it passed through
was read, recently, by a source that could have shown the way on.
"""

from __future__ import annotations

from datetime import timedelta

from nomos import reconcile
from nomos.store import Store

STALE_AFTER = timedelta(days=2)
OWN_OUT, OWN_IN = "owned_by", "owns"
UP_OUT, UP_IN = "part_of", "contains"


class Sight:
    """What is known of each reconciled item's predicates."""

    def __init__(self, store: Store, now):
        self.store, self.now = store, now
        self.coverage = store.coverage()
        self._blind: dict[int, list[set[str]]] = {}
        self._graphs: dict[int, list[int]] = {}  # the graph of each set in _blind
        self._inbound: dict[str, bool] = {}
        self._stating: dict[str, set[int]] = {}

    def load(self, items) -> None:
        missing = [i for i in items if i not in self._blind]
        if not missing:
            return
        behind = reconcile.records(self.store, missing)
        # What the last read could not see of a record alone (one bucket of
        # an account) is unseen of that record, beside what it could not
        # see of the whole scope.
        alone = self.store.item_coverage(r[0] for recs in behind.values() for r in recs)
        for item in missing:
            sighted, graphs = [], []
            for rid, graph, _key, scope, g in behind.get(item, []):
                seen = self.coverage.get((g, scope))
                if seen is None:
                    continue
                # What is declared to Nomos does not go stale by not being re-read.
                if graph.startswith("declared/") or self.now - seen[0] <= STALE_AFTER:
                    sighted.append(set(seen[1]) | alone.get(rid, set()))
                    graphs.append(g)
            self._blind[item], self._graphs[item] = sighted, graphs

    def knows(self, item: int, predicate: str) -> bool:
        """Some source record behind the item was read recently by a run
        that could see this predicate."""
        self.load([item])
        return any(predicate not in blind for blind in self._blind[item])

    def cannot_see_inbound(self, item: int, predicate: str) -> bool:
        """A source behind the item says it cannot see what points at it
        along this predicate (`^predicate` uncovered), and either it is a
        source that states that predicate, so what it would have said is
        missing whatever others say (an AWS account whose assignments were
        refused), or every source behind the item says the same (a group
        whose members nobody read; one that only names the group cannot
        see into it, but a directory that reads it can)."""
        self.load([item])
        blind = [g for g, b in zip(self._graphs[item], self._blind[item], strict=True)
                 if f"^{predicate}" in b]  # fmt: skip
        if not blind:
            return False
        return len(blind) == len(self._blind[item]) or bool(set(blind) & self.stating(predicate))

    def stating(self, predicate: str) -> set[int]:
        """The graphs that have ever stated this predicate."""
        if predicate not in self._stating:
            rows = self.store.conn.execute(
                "SELECT ps.g FROM predicate_source ps JOIN dict_predicate dp ON dp.id = ps.p "
                "WHERE dp.name = %s",
                (predicate,),
            ).fetchall()
            self._stating[predicate] = {g for (g,) in rows}
        return self._stating[predicate]

    def knows_inbound(self, predicate: str) -> bool:
        """Every source that has ever stated this predicate has been read
        recently and could see it. Only then is "nothing points here" known."""
        if predicate not in self._inbound:
            rows = self.store.conn.execute(
                "SELECT ps.g, dg.name FROM predicate_source ps "
                "JOIN dict_predicate dp ON dp.id = ps.p JOIN dict_graph dg ON dg.id = ps.g "
                "WHERE dp.name = %s",
                (predicate,),
            ).fetchall()
            # A predicate no source has ever stated has nothing unread behind it.
            ok = True
            for g, name in rows:
                for (cg, _scope), (seen, blind) in self.coverage.items():
                    if cg != g:
                        continue
                    fresh = name.startswith("declared/") or self.now - seen <= STALE_AFTER
                    ok = ok and fresh and predicate not in blind
            # Nor if some item one of them stated it of could not be read for it.
            if ok and rows:
                ok = not self.store.conn.execute(
                    "SELECT 1 FROM item_unseen WHERE g = ANY(%s) AND %s = ANY(uncovered) LIMIT 1",
                    ([g for g, _ in rows], predicate),
                ).fetchone()
            self._inbound[predicate] = ok
        return self._inbound[predicate]


def edges(store: Store, items, predicates, direction: str) -> dict[int, list[int]]:
    """For each item, the view items one step away along the predicates."""
    out: dict[int, list[int]] = {}
    items = list(items)
    if not items or not predicates:
        return out
    view = store.graph(reconcile.VIEW)
    near, far = ("s", "o") if direction == "out" else ("o", "s")
    # OFFSET 0 keeps each probe on its own index entries (STACK 5).
    rows = store.conn.execute(
        f"SELECT i.id, f.{far} FROM unnest(%s::bigint[]) AS i(id) CROSS JOIN LATERAL ("
        f"  SELECT {far} FROM fact_current WHERE {near} = i.id AND o_is_item AND g = %s "
        "  AND p IN (SELECT id FROM dict_predicate WHERE name = ANY(%s)) OFFSET 0) f "
        "ORDER BY 1, 2",
        (items, view, list(predicates)),
    )
    for a, b in rows:
        out.setdefault(a, []).append(b)
    return out


def owners(store: Store, sight: Sight, items, depth: int = 6) -> dict[int, tuple]:
    """Who owns each item: its own owner, or failing that the owner of what
    it is part of or contained by, nearest first (DESIGN 6.5).

    Returns {item: (owner or None, path walked, known)}. An owner found is
    known. None is known only if nothing on the way up was out of sight.
    """
    out: dict[int, tuple] = {}
    walks = {i: [(i, [i])] for i in items}  # start -> frontier of (node, path)
    seen = {i: {i} for i in items}
    known = dict.fromkeys(items, True)
    inbound = sight.knows_inbound(OWN_IN) and sight.knows_inbound(UP_IN)
    for _ in range(depth + 1):
        nodes = {n for frontier in walks.values() for n, _ in frontier}
        if not nodes:
            break
        sight.load(nodes)
        own = edges(store, nodes, [OWN_OUT], "out")
        for node, froms in edges(store, nodes, [OWN_IN], "in").items():
            own.setdefault(node, []).extend(froms)
        up = edges(store, nodes, [UP_OUT], "out")
        for node, froms in edges(store, nodes, [UP_IN], "in").items():
            up.setdefault(node, []).extend(froms)
        for start in list(walks):
            found = sorted((min(own[node]), path) for node, path in walks[start] if own.get(node))
            if found:
                out[start] = (found[0][0], found[0][1], True)
                del walks[start]
                continue
            nxt = []
            for node, path in walks[start]:
                if not (sight.knows(node, OWN_OUT) and sight.knows(node, UP_OUT)):
                    known[start] = False
                for parent in sorted(set(up.get(node, []))):
                    if parent not in seen[start]:
                        seen[start].add(parent)
                        nxt.append((parent, [*path, parent]))
            walks[start] = nxt
    for start in walks:
        # The owner may also be stated from the other end, by a source that
        # was not read.
        out[start] = (None, [start], known[start] and inbound)
    return out


def follow(
    store: Store, sight: Sight, items, predicates, direction: str = "out", depth: int = 1
) -> dict[int, tuple[list[int], bool]]:
    """Everything within `depth` steps of each item along the predicates:
    {item: (items reached, known)}. Known means the list is complete."""
    reached: dict[int, list[int]] = {i: [] for i in items}
    seen = {i: {i} for i in items}
    frontier = {i: [i] for i in items}
    known = dict.fromkeys(items, True)
    inbound_ok = direction == "out" or all(sight.knows_inbound(p) for p in predicates)
    for _ in range(depth):
        nodes = {n for f in frontier.values() for n in f}
        if not nodes:
            break
        sight.load(nodes)
        step = edges(store, nodes, predicates, direction)
        for start, f in frontier.items():
            nxt = []
            for node in f:
                if direction == "out" and not all(sight.knows(node, p) for p in predicates):
                    known[start] = False
                # A source that says it cannot see what points at this node
                # (a group whose members nobody read) leaves the list short.
                if direction == "in" and any(sight.cannot_see_inbound(node, p) for p in predicates):
                    known[start] = False
                for other in step.get(node, []):
                    if other not in seen[start]:
                        seen[start].add(other)
                        reached[start].append(other)
                        nxt.append(other)
            frontier[start] = nxt
    return {i: (reached[i], known[i] and inbound_ok) for i in items}


def person_behind(store: Store, sight: Sight, owner: int, climb: int = 3) -> tuple[int, list[int]]:
    """An owner that is not a person (an account, a team) followed by its own
    owners to the person behind it, where one is known. Returns where the
    climb stopped, which may not be a person, and the owners passed on the way."""
    passed: list[int] = []
    for _ in range(climb):
        if describe(store, [owner])[owner]["class"] == "Person":
            break
        nxt, _, _ = owners(store, sight, [owner], depth=0)[owner]
        if nxt is None or nxt == owner or nxt in passed:
            break
        passed.append(owner)
        owner = nxt
    return owner, passed


def stand_in(store: Store, person: int, climb: int = 5) -> tuple[int, list[int]]:
    """Who answers for a person: themselves while active, else the manager
    they report to, and so on up. A directory marks people who have left as
    inactive; their findings go to whoever they reported to. Returns where
    the climb stopped and the people passed on the way."""
    passed: list[int] = []
    for _ in range(climb):
        facts = store.attributes([person], ["active"]).get(person, {})
        if [v for v, *_ in facts.get("active", [])] != ["false"]:
            break
        up = edges(store, [person], ["reports_to"], "out").get(person, [])
        if not up or up[0] in passed or up[0] == person:
            break
        passed.append(person)
        person = up[0]
    return person, passed


def owner_chain(store: Store, sight: Sight, item: int, depth: int = 6) -> list[int]:
    """Every owner above an item, nearest first: the owners of the item, then
    of what it is part of, and so on up, each followed to the person behind
    it. The way a finding is reported upward when nobody answers it."""
    out: list[int] = []
    level, seen = [item], {item}
    for _ in range(depth + 1):
        if not level:
            break
        own = edges(store, level, [OWN_OUT], "out")
        for node, froms in edges(store, level, [OWN_IN], "in").items():
            own.setdefault(node, []).extend(froms)
        for node in sorted(level):
            for o in sorted(set(own.get(node, []))):
                person, _ = person_behind(store, sight, o)
                person, _ = stand_in(store, person)
                if person not in out:
                    out.append(person)
        up = edges(store, level, [UP_OUT], "out")
        for node, froms in edges(store, level, [UP_IN], "in").items():
            up.setdefault(node, []).extend(froms)
        level = sorted({p for n in level for p in up.get(n, [])} - seen)
        seen.update(level)
    return out


def describe(store: Store, items) -> dict[int, dict]:
    """{item: {key, class, type, label}}; the label is the key of the oldest
    source record, which is what a person recognises."""
    rows = store.conn.execute(
        "SELECT i.id, i.key, i.class, i.type, coalesce((SELECT r.key FROM view_anchor a "
        "  JOIN item r ON r.id = a.anchor WHERE a.view = i.id), i.key) "
        "FROM item i WHERE i.id = ANY(%s)",
        (list(items),),
    )
    return {
        r[0]: {"id": r[0], "key": r[1], "class": r[2], "type": r[3], "label": r[4]} for r in rows
    }
