"""Norms, their evaluation, and the findings that follow (DESIGN 7 and 8).

A norm is a Rego module that declares, in its metadata, which items it
applies to and which of their facts it reads (STACK 7.2). Nomos assembles
that much and no more for each item, asks OPA what deviates, and decides the
third value itself: a deviation resting on known facts stands, and otherwise
anything the rule was shown but Nomos did not know makes the result unknown.

A rule may also be shown what lies around the item (`needs`): its owner,
the systems it is in, or what is along named relationships. And it may ask
path questions (`paths`): from which items of a kind the item can be reached,
or which it can reach, along named relationships and avoiding others,
answered from the graph projection. Each comes with whether it is known.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from psycopg.types.json import Jsonb

from nomos import graph, reconcile
from nomos.projection import Projection
from nomos.store import Store

BATCH = 1000
STALE_AFTER = graph.STALE_AFTER
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


# The OPA release Nomos is tested with (CI); older ones may not say where
# each module is, which adoption needs.
OPA_VERSION = "1.23.0"


def find_opa() -> str:
    for candidate in (os.environ.get("NOMOS_OPA"), shutil.which("opa"), ".nomos/bin/opa"):
        if candidate and Path(candidate).exists():
            return candidate
    raise RuntimeError("no opa binary: set NOMOS_OPA or put opa on the PATH")


def _interval(text: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([smhd])", str(text))
    if not m:
        raise ValueError(f"not a duration: {text!r}")
    return timedelta(**{_UNITS[m.group(2)]: int(m.group(1))})


@dataclass(frozen=True)
class Norm:
    name: str  # the Rego package, without the leading `data.`
    version: str
    title: str
    severity: str
    persist: timedelta
    meta: dict
    module: str

    @property
    def select(self) -> dict:
        return self.meta["select"]

    @property
    def reads(self) -> dict[str, str]:
        """Every predicate the rule is shown, and whether it is one value or
        many. What `select.where` tests is shown too."""
        reads = dict(self.meta.get("reads", {}))
        for pred in self.select.get("where", {}):
            reads.setdefault(pred, "one")
        return reads

    @property
    def needs(self) -> dict[str, dict]:
        """What the rule is shown beside the item: its owner, the systems it
        is in, or what lies along named relationships."""
        return self.meta.get("needs", {})

    @property
    def paths(self) -> dict[str, dict]:
        """Path questions: which items of a kind reach the item, or which
        it reaches, along named relationships."""
        return self.meta.get("paths", {})


def _check_path(name: str, question: str, spec: dict) -> None:
    ends = [spec.get("from"), spec.get("to")]
    if ends.count("item") != 1 or not all(isinstance(e, dict) or e == "item" for e in ends):
        raise ValueError(f"{name}: path `{question}` runs from the item or to it, not both")
    other = next(e for e in ends if e != "item")
    if not other.get("class"):
        raise ValueError(f"{name}: path `{question}` names the class at its other end")
    along = spec.get("along")
    if not along or not all(isinstance(v, str) and v.lstrip("^") for v in along):
        raise ValueError(f"{name}: path `{question}` goes along named relationships")
    if set(spec.get("avoiding", {})) - {"class", "system"}:
        raise ValueError(f"{name}: path `{question}` avoids by class or system only")


# Builtins a module written outside the repository may not call: whatever
# reaches the network, the host or the clock, or makes the answer vary. A
# norm is a function of the facts it is shown (7.4), and a module an agent or
# a person supplies (whatif, drafts, proposals) is checked for these before
# OPA runs it.
UNCONTAINED = frozenset({
    "http.send", "net.lookup_ip_addr", "opa.runtime", "rand.intn", "uuid.rfc4122",
    "time.now_ns", "io.jwt.decode_verify", "trace", "print", "internal.print",
})  # fmt: skip


@functools.cache
def _contained_capabilities(opa: str) -> str:
    p = subprocess.run([opa, "capabilities", "--current"], capture_output=True, text=True,
                       check=True)  # fmt: skip
    caps = json.loads(p.stdout)
    caps["builtins"] = [b for b in caps["builtins"] if b["name"] not in UNCONTAINED]
    return json.dumps(caps)


def check_contained(directory: str | Path, opa: str | None = None) -> None:
    """Refuse modules that call a builtin outside what a norm may use, or
    do not compile. Raises ValueError with OPA's reasons."""
    opa = opa or find_opa()
    with tempfile.TemporaryDirectory() as d:
        caps = Path(d) / "capabilities.json"
        caps.write_text(_contained_capabilities(opa))
        p = subprocess.run(
            [opa, "check", "--capabilities", str(caps), str(directory)],
            capture_output=True,
            text=True,
        )
    if p.returncode:
        raise ValueError((p.stderr or p.stdout).strip().replace(str(directory) + "/", "")[:600])


def load_norms(directory: str | Path, opa: str | None = None) -> list[Norm]:
    """Read every module under a directory that carries a nomos declaration."""
    opa = opa or find_opa()
    p = subprocess.run(
        [opa, "inspect", "-a", "-f", "json", str(directory)],
        capture_output=True,
        text=True,
        check=True,
    )
    norms = []
    for entry in json.loads(p.stdout).get("annotations", []):
        ann = entry["annotations"]
        decl = (ann.get("custom") or {}).get("nomos")
        if ann.get("scope") != "package" or not decl:
            continue
        name = ".".join(part["value"] for part in entry["path"][1:])
        if "location" not in entry:
            raise RuntimeError(
                f"{opa} does not say where each module is; Nomos is tested with OPA {OPA_VERSION}"
            )
        module = Path(entry["location"]["file"]).read_text()
        decl.setdefault("reads", {})
        for required in ("select", "severity"):
            if required not in decl:
                raise ValueError(f"{name}: the declaration has no `{required}`")
        for need, spec in decl.get("needs", {}).items():
            if not ({"owner", "systems", "follow", "steps"} & set(spec)):
                raise ValueError(f"{name}: need `{need}` asks for nothing Nomos can show")
            for step in spec.get("steps", []):
                if not step.get("follow"):
                    raise ValueError(f"{name}: each step of `{need}` follows something")
                t = step.get("through")
                if t is not None and not (isinstance(t, dict) and t.get("class")
                                          and t.get("follow")):  # fmt: skip
                    raise ValueError(f"{name}: `through` in `{need}` names a class and a follow")
        for question, spec in decl.get("paths", {}).items():
            _check_path(name, question, spec)
        if decl.get("today") not in (None, True):
            raise ValueError(f"{name}: `today` is either declared true or left out")
        for pred, mode in decl["reads"].items():
            if mode not in ("one", "many"):
                raise ValueError(f"{name}: {pred} must be read as `one` or `many`")
        norms.append(
            Norm(
                name=name,
                version=hashlib.sha256(module.encode()).hexdigest()[:16],
                title=ann.get("title", name),
                severity=decl["severity"],
                persist=_interval(decl.get("persist", "0s")),
                meta=decl | {"description": ann.get("description", "")},
                module=module,
            )
        )
    return sorted(norms, key=lambda n: n.name)


def adopt(store: Store, norms: list[Norm], by: str) -> dict[str, list[str]]:
    """Adopt norms as a person's act. A changed module retires its old
    version; an unchanged one is left alone. Nothing is retired for being
    absent from `norms`: retiring is said outright."""
    out: dict[str, list[str]] = {"adopted": [], "changed": [], "unchanged": []}
    now = store.clock()
    with store.conn.transaction():
        for n in norms:
            row = store.conn.execute(
                "SELECT version FROM norm WHERE name = %s AND retired_at IS NULL", (n.name,)
            ).fetchone()
            if row and row[0] == n.version:
                out["unchanged"].append(n.name)
                continue
            if row:
                store.conn.execute(
                    "UPDATE norm SET retired_at = %s WHERE name = %s AND retired_at IS NULL",
                    (now, n.name),
                )
            store.conn.execute(
                "INSERT INTO norm (name, version, title, severity, persist, meta, module, "
                "adopted_by, adopted_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (name, version) DO UPDATE SET retired_at = NULL, "
                "adopted_by = EXCLUDED.adopted_by, adopted_at = EXCLUDED.adopted_at",
                (
                    n.name,
                    n.version,
                    n.title,
                    n.severity,
                    n.persist,
                    Jsonb(n.meta),
                    n.module,
                    by,
                    now,
                ),
            )
            out["changed" if row else "adopted"].append(n.name)
    return out


def retire(store: Store, name: str) -> bool:
    """Retire a norm. Its open findings close at the next evaluation."""
    cur = store.conn.execute(
        "UPDATE norm SET retired_at = %s WHERE name = %s AND retired_at IS NULL",
        (store.clock(), name),
    )
    return cur.rowcount == 1


def adopted(store: Store) -> list[Norm]:
    rows = store.conn.execute(
        "SELECT name, version, title, severity, persist, meta, module FROM norm "
        "WHERE retired_at IS NULL ORDER BY name"
    )
    return [Norm(*r) for r in rows]


def _decode(value: str, is_item: bool):
    if is_item:
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value  # written before collectors encoded their values


def _ask_opa(opa: str, norm: Norm, inputs: list[dict]) -> list[tuple[list[dict], list[dict]]]:
    """(the deviations, what the rule could not decide) for each input, in
    order. One process per batch. A rule says what it cannot decide in a
    set `undecided`, as it says what deviates in `deviation`: for what turns
    on more than whether a fact is known, such as an absence that a log only
    partly records. A rule that has no such set decides everything."""
    out: list[tuple[list[dict], list[dict]]] = []
    rules = f"data.{norm.name}"
    undecided = f"{rules}.undecided" if re.search(r"^undecided\b", norm.module, re.M) else "[]"
    query = (
        f"[[ds, us] | some it in input.items; ds := {rules}.deviation with input as it; "
        f"us := {undecided} with input as it]"
    )
    with tempfile.TemporaryDirectory() as tmp:
        module = Path(tmp) / "norm.rego"
        module.write_text(norm.module)
        for i in range(0, len(inputs), BATCH):
            p = subprocess.run(
                [opa, "eval", "-f", "json", "-I", "-d", str(module), query],
                input=json.dumps({"items": inputs[i : i + BATCH]}),
                capture_output=True,
                text=True,
            )
            if p.returncode:
                raise RuntimeError(f"{norm.name}: opa failed: {p.stderr.strip() or p.stdout}")
            out += [
                (ds, us) for ds, us in json.loads(p.stdout)["result"][0]["expressions"][0]["value"]
            ]
    return out


def _neighbourhoods(store: Store, sight, norm: Norm, ids: list[int]) -> dict[str, dict]:
    """For each need the norm declares: {item: (what the rule is shown, known)}."""
    out: dict[str, dict] = {}
    for name, spec in norm.needs.items():
        if spec.get("owner"):
            found = graph.owners(store, sight, ids)
            who = graph.describe(
                store, {x for o, path, _ in found.values() for x in [*path, *([o] if o else [])]}
            )
            out[name] = {
                i: (
                    {"item": who[o], "through": [who[x]["label"] for x in path]} if o else None,
                    known,
                )
                for i, (o, path, known) in found.items()
            }
            if spec.get("person"):
                _person_behind(store, sight, out[name])
        elif spec.get("systems"):
            rows = store.conn.execute(
                "SELECT m.view, s.id, s.name FROM system_member m JOIN system s "
                "ON s.id = m.system AND s.state = 'confirmed' WHERE m.view = ANY(%s) ORDER BY 2",
                (ids,),
            ).fetchall()
            placed: dict[int, list] = {i: [] for i in ids}
            for view, sid, sname in rows:
                placed[view].append({"id": sid, "name": sname})
            # Membership is Nomos's own working-out, so it is always known.
            out[name] = {i: (placed[i], True) for i in ids}
        else:
            if spec.get("steps"):
                found = _walk(store, sight, ids, spec["steps"])
            else:
                found = graph.follow(
                    store,
                    sight,
                    ids,
                    spec["follow"],
                    spec.get("direction", "out"),
                    int(spec.get("depth", 1)),
                )
            reached = {x for targets, _ in found.values() for x in targets}
            who = graph.describe(store, reached)
            reads = spec.get("reads", {})
            attrs = store.attributes(list(reached), list(reads))
            sight.load(reached)
            shown = {}
            for i, (targets, known) in found.items():
                listed = []
                for t in targets:
                    if who[t]["class"] == "Lead":
                        # Named and never described: it may be of the kind
                        # the rule asks about, and nothing is known of it.
                        known = False
                        continue
                    if spec.get("class") and who[t]["class"] != spec["class"]:
                        continue
                    vals = {}
                    for pred, mode in reads.items():
                        v = [
                            _decode(x, is_item)
                            for x, is_item, _, _ in attrs.get(t, {}).get(pred, [])
                        ]
                        vals[pred] = v if mode == "many" else (v[0] if len(v) == 1 else None)
                        if not sight.knows(t, pred) or (mode == "one" and len(v) > 1):
                            known = False
                    listed.append(who[t] | {"attrs": vals})
                shown[i] = (listed, known)
            out[name] = shown
    return out


def _walk(store: Store, sight, ids: list[int], steps: list[dict]) -> dict[int, tuple]:
    """A need of several steps, each a `follow` with its own predicates,
    direction, depth and class: {item: (items reached at the end, known)}.

    A step may name `joins_on`: predicates every item it reaches must have,
    known, for the walk past it to be known. They are what the next step
    joins on (a person's email, by which another source names them), so an
    item without them leaves the walk unknown, not empty: Nomos cannot say
    nothing lies beyond it.

    A step may name `through`: a kind of item that is not an end but stands
    for others, walked on from (a group, to its members, and theirs). A
    grant held by a group is held by each person in it (STACK 94). The
    group's own members unread leave the walk unknown."""
    current = {i: ([i], True) for i in ids}
    for step in steps:
        starts = list({x for xs, _ in current.values() for x in xs})
        found = graph.follow(
            store,
            sight,
            starts,
            step["follow"],
            step.get("direction", "out"),
            int(step.get("depth", 1)),
        )
        if step.get("through"):
            found = _through(store, sight, found, step["through"])
        reached = {t for ts, _ in found.values() for t in ts}
        who = graph.describe(store, reached)
        joins = step.get("joins_on", [])
        sight.load(reached)
        attrs = store.attributes(list(reached), joins) if joins else {}
        joined = {
            t: all(sight.knows(t, p) and attrs.get(t, {}).get(p) for p in joins) for t in reached
        }
        nxt = {}
        for i, (xs, known) in current.items():
            targets: list[int] = []
            for x in xs:
                ts, k = found[x]
                known = known and k
                for t in ts:
                    if who[t]["class"] == "Lead":
                        known = False  # named and never described
                        continue
                    if step.get("class") and who[t]["class"] != step["class"]:
                        continue
                    known = known and joined[t]
                    if t not in targets:
                        targets.append(t)
            nxt[i] = (targets, known)
        current = nxt
    return current


def _through(store: Store, sight, found: dict, through: dict) -> dict:
    """Items of `through`'s class reached by a step replaced by what lies
    behind them along its own follow (nested, to its depth), keeping the
    others: {start: (items, known)}."""
    stand_ins = {t for ts, _ in found.values() for t in ts}
    who = graph.describe(store, stand_ins)
    groups = [t for t in stand_ins if who[t]["class"] == through["class"]]
    behind = graph.follow(store, sight, groups, through["follow"],
                          through.get("direction", "in"), int(through.get("depth", 6)))  # fmt: skip
    inner = {t for ts, _ in behind.values() for t in ts}
    who |= graph.describe(store, inner)
    out = {}
    for start, (ts, known) in found.items():
        ends: list[int] = []
        for t in ts:
            if who[t]["class"] != through["class"]:
                ends.append(t)
                continue
            members, k = behind[t]
            known = known and k
            ends += [m for m in members if who[m]["class"] != through["class"]]
        out[start] = (list(dict.fromkeys(ends)), known)
    return out


def _person_behind(store: Store, sight, shown: dict) -> None:
    """Add to each owner shown the person who answers for it: the owner
    itself if a person, else the person who owns it (a team's lead, an
    account's holder), and whether that person is active.

    Whether someone is active is known only where a directory says so. A
    person no directory has read is not known to be current, however
    recently their code host was read, because a code host does not say.
    No person behind the owner is known only if the climb was."""
    behind: dict[int, tuple] = {}  # owners are few beside what they own
    for i, (owner, known) in list(shown.items()):
        if owner is None:
            continue
        o = owner["item"]["id"]
        if o not in behind:
            behind[o] = _behind(store, sight, o)
        person, through, sure = behind[o]
        shown[i] = (owner | {"person": person, "through_owners": through}, known and sure)


def _behind(store: Store, sight, o: int) -> tuple:
    """(the person behind an owner or None, the owners passed, known)."""
    stop, passed = graph.person_behind(store, sight, o)
    through = [graph.describe(store, [x])[x]["label"] for x in passed]
    if graph.describe(store, [stop])[stop]["class"] != "Person":
        return None, through, graph.owners(store, sight, [stop], depth=0)[stop][2]
    said = [
        _decode(v, False)
        for v, *_ in store.attributes([stop], ["active"]).get(stop, {}).get("active", [])
    ]
    active = said[0] if len(said) == 1 else None
    return graph.describe(store, [stop])[stop] | {"active": active}, through, active is not None


def _listed(value) -> list:
    return value if isinstance(value, list) else [value]


def path_steps(along: list[str], backwards: bool) -> list[tuple[str, str]]:
    """Named relationships as (verb, direction) for a search from the item:
    `^verb` walks one backwards, and a search towards the item walks each
    the other way."""
    steps = []
    for v in along:
        verb, direction = (v[1:], "in") if v.startswith("^") else (v, "out")
        if backwards:
            direction = "in" if direction == "out" else "out"
        steps.append((verb, direction))
    return steps


def far_end(store: Store, sight, spec: dict) -> tuple[set[int], set[int]]:
    """The items a path may end at: those of the class whose `where` is
    known to hold, and those of the class for which it is not known."""
    where = spec.get("where", {})
    cands = [
        i[0]
        for c in _listed(spec["class"])
        for i in store.select_items(reconcile.VIEW, c, spec.get("type"))
    ]
    attrs = store.attributes(cands, list(where))
    sight.load(cands)
    goals, unsure = set(), set()
    for c in cands:
        vals = {p: [_decode(v, x) for v, x, _, _ in attrs.get(c, {}).get(p, [])] for p in where}
        if not all(sight.knows(c, p) and len(vals[p]) <= 1 for p in where):
            unsure.add(c)
        elif all(vals[p] == [want] for p, want in where.items()):
            goals.add(c)
    return goals, unsure


def avoided(store: Store, proj, classes: list[str], systems: list[int]):
    """A mask of the items in these classes or confirmed systems, or None."""
    if not classes and not systems:
        return None
    mask = np.zeros(proj.n, dtype=bool)
    ids = [i[0] for c in classes for i in store.select_items(reconcile.VIEW, c)]
    if systems:
        ids += [
            r[0]
            for r in store.conn.execute(
                "SELECT m.view FROM system_member m JOIN system s ON s.id = m.system "
                "AND s.state = 'confirmed' WHERE s.id = ANY(%s)",
                (systems,),
            )
        ]
    mask[np.asarray([i for i in ids if i < proj.n], dtype=np.int64)] = True
    return mask


def path_gaps(store: Store, sight, steps, visited, unsure: set[int]) -> list[dict]:
    """What a search could not see past, which is why finding nothing would
    not be known (STACK 31): a relationship walked backwards that some
    source stating it has not read recently; one walked forwards that was
    not read recently on an item passed; one walked backwards into an item
    whose every source says it cannot see that (`^verb` uncovered, as for a
    group whose members nobody read); a lead passed, of no known class;
    an item passed of the far end's class with its `where` unknown."""
    gaps: list[dict] = []
    for v, d in steps:
        if d == "in" and not sight.knows_inbound(v):
            gaps.append({"reason": "not_read_by_every_source", "verb": v})
    visited = list(visited)
    who = graph.describe(store, visited)
    sight.load(visited)
    for n in visited:
        for v, d in steps:
            if d == "out" and not sight.knows(n, v):
                gaps.append({"reason": "not_read", "verb": v, "item": who[n]["key"]})
            elif d == "in" and sight.cannot_see_inbound(n, v):
                gaps.append({"reason": "not_read", "verb": f"^{v}", "item": who[n]["key"]})
        if who.get(n, {}).get("class") == "Lead":
            gaps.append({"reason": "lead", "item": who[n]["key"]})
        if n in unsure:
            gaps.append({"reason": "far_end_unknown", "item": who[n]["key"]})
    return gaps


def _system_ids_named(store: Store, names: list[str]) -> list[int]:
    return [
        r[0]
        for r in store.conn.execute(
            "SELECT id FROM system WHERE state = 'confirmed' AND name = ANY(%s)", (names,)
        )
    ]


def _paths(store: Store, sight, norm: Norm, ids: list[int], proj) -> dict[str, dict]:
    """For each path question the norm asks: {item: (paths, known)}.

    Each path runs from its `from` end to its `to` end, one of which is the
    item, and is shown as the item at the far end and the labels of every
    item along it. One shortest path is shown for each far item reached.
    A path found is known: it is there. That none is found is known only if
    the search has no gaps (`path_gaps`).
    """
    out: dict[str, dict] = {}
    for question, spec in norm.paths.items():
        backwards = spec.get("to") == "item"
        steps = path_steps(spec["along"], backwards)
        goals, unsure = far_end(store, sight, spec["from"] if backwards else spec["to"])
        avoid = spec.get("avoiding", {})
        mask = avoided(
            store,
            proj,
            _listed(avoid.get("class", [])),
            _system_ids_named(store, _listed(avoid.get("system", []))),
        )
        depth = int(spec.get("depth", 8))
        found = {}
        for i in ids:
            if mask is not None and i < proj.n:
                was, mask[i] = mask[i], False  # the item itself is never avoided
            got, visited, _ = proj.paths(i, steps, goals, mask, depth)
            if mask is not None and i < proj.n:
                mask[i] = was
            found[i] = (got, visited.tolist())

        reached = {n for got, _ in found.values() for path in got.values() for n in path}
        who = graph.describe(store, reached)
        answers = {}
        for i, (got, visited) in found.items():
            shown = []
            for g, path in sorted(got.items(), key=lambda x: (len(x[1]), who[x[0]]["label"])):
                path = path[::-1] if backwards else path
                shown.append({"far": who[g], "items": [who[n]["label"] for n in path]})
            known = bool(shown) or not path_gaps(store, sight, steps, visited, unsure)
            answers[i] = (shown, known)
        out[question] = answers
    return out


def _input(norm: Norm, item: tuple, facts: dict, knows, around: dict, asked: dict, now):
    """What the rule is shown of one item, and what of it is not known; None
    if the item is known not to be in the norm's scope. `facts` is
    {predicate: [(value, is_item, ...)]}; `knows(item, predicate)` says
    whether the predicate was seen."""
    id_, key, class_, type_ = item
    reads, sel = norm.reads, norm.select
    shown, unknown = {}, []
    for pred, mode in reads.items():
        values = [_decode(v, is_item) for v, is_item, *_ in facts.get(pred, [])]
        if mode == "many":
            shown[pred] = values
        else:
            shown[pred] = values[0] if len(values) == 1 else None
        # Not known: never read, read too long ago, refused, or more than
        # one value where the rule expects one.
        if not knows(id_, pred) or (mode == "one" and len(values) > 1):
            unknown.append(pred)
    where = sel.get("where", {})
    # A list in `where` is any of its values.
    if any(
        p not in unknown and shown[p] not in (v if isinstance(v, list) else [v])
        for p, v in where.items()
    ):
        return None
    needs = {}
    for name, shown_for in around.items():
        needs[name], known = shown_for[id_]
        if not known:
            unknown.append(f"needs.{name}")
    paths = {}
    for name, shown_for in asked.items():
        paths[name], known = shown_for[id_]
        if not known:
            unknown.append(f"paths.{name}")
    doc = {
        "item": {"key": key, "class": class_, "type": type_, "attrs": shown},
        "needs": needs,
        "known": {
            "attrs": {p: p not in unknown for p in reads},
            "needs": {n: f"needs.{n}" not in unknown for n in around},
        },
    }
    if asked:
        doc["paths"] = paths
        doc["known"]["paths"] = {n: f"paths.{n}" not in unknown for n in asked}
    if norm.meta.get("today"):
        # Only a norm that declares it is shown the date, and only it is
        # evaluated afresh each day.
        doc["today"] = now.date().isoformat()
    return doc, unknown


def _outcome(norm: Norm, deviations: list, undecided: list, unknown: list):
    """(result, the deviations that stand, what was not known)."""
    # What the rule could not decide is unknown, as an unknown fact is.
    unknown = unknown + [f"undecided: {u.get('reason', u)}" for u in undecided]
    # A deviation rests on what it cites, or failing that on everything
    # the rule was shown.
    everything = [*norm.reads, *(f"needs.{n}" for n in norm.needs)]
    everything += [f"paths.{n}" for n in norm.paths]
    standing = [
        d for d in deviations if not set(d.get("cites") or everything).intersection(unknown)
    ]
    if standing:
        return "deviates", standing, unknown
    return ("unknown" if unknown else "conforms"), standing, unknown


def trial(
    store: Store, opa: str, norm: Norm, ids: list[int], at: datetime | None = None
) -> list[dict]:
    """Evaluate a norm against these view items, now or as the view held
    them at `at`, and record nothing. Items the norm does not select are
    left out. As of a past instant a fact is known if it was held then; a
    norm shown more than the item's own facts is evaluated only now."""
    now = store.clock()
    if at is not None and (norm.needs or norm.paths):
        raise ValueError("a norm shown more than the item's own facts is evaluated only now")
    classes, types = norm.select.get("class"), norm.select.get("type")
    classes = set(classes if isinstance(classes, list) else [classes])
    types = types if isinstance(types, list) else [types]
    rows = store.conn.execute(
        "SELECT id, key, class, type FROM item WHERE id = ANY(%s) ORDER BY id", (list(ids),)
    ).fetchall()
    rows = [r for r in rows if r[2] in classes and (types == [None] or r[3] in types)]
    picked = [r[0] for r in rows]
    if at is None:
        sight = graph.Sight(store, now)
        sight.load(picked)
        attrs = store.attributes(picked, list(norm.reads))
        knows = sight.knows
        around = _neighbourhoods(store, sight, norm, picked)
        asked = {}
        if norm.paths:
            proj = Projection.build(store.conn, store.graph(reconcile.VIEW))
            asked = _paths(store, sight, norm, picked, proj)
    else:
        attrs = {}
        for id_ in picked:
            for f in store.facts(id_, valid_at=at):
                if f.predicate in norm.reads:
                    attrs.setdefault(id_, {}).setdefault(f.predicate, []).append(
                        (f.o, f.o_is_item, None, f.valid_from)
                    )

        def knows(item, predicate):
            return predicate in attrs.get(item, {})

        around, asked = {}, {}
    made = []
    for row in rows:
        got = _input(norm, row, attrs.get(row[0], {}), knows, around, asked, at or now)
        if got is not None:
            made.append((row, got))
    answers = _ask_opa(opa, norm, [doc for _, (doc, _u) in made]) if made else []
    out = []
    for (row, (doc, unknown)), (deviations, undecided) in zip(made, answers, strict=True):
        result, standing, unknown = _outcome(norm, deviations, undecided, unknown)
        out.append(
            {"item": row[0], "result": result, "deviations": standing,
             "unknown": sorted(unknown), "input": doc}
        )  # fmt: skip
    return out


def _evaluate_norm(
    store: Store, opa: str, norm: Norm, sight, now, counts, proj: Projection | None = None
) -> None:
    reads = norm.reads
    sel = norm.select
    classes = sel.get("class")
    classes = classes if isinstance(classes, list) else [classes]
    # A type, like a class, may be one or a list of several.
    types = sel.get("type")
    types = types if isinstance(types, list) else [types]
    items = [i for c in classes for t in types for i in store.select_items(reconcile.VIEW, c, t)]
    ids = [i[0] for i in items]
    attrs = store.attributes(ids, list(reads))
    sight.load(ids)
    around = _neighbourhoods(store, sight, norm, ids)
    asked = _paths(store, sight, norm, ids, proj) if norm.paths else {}
    old = {
        r[0]: r[1:]
        for r in store.conn.execute(
            "SELECT item, version, result, input_hash, since FROM evaluation WHERE norm = %s",
            (norm.name,),
        )
    }

    pending = []  # (item id, input, hash, unknown predicates, facts by predicate)
    selected = set()
    for id_, key, class_, type_, _scope, _g in items:
        facts = attrs.get(id_, {})
        made = _input(norm, (id_, key, class_, type_), facts, sight.knows, around, asked, now)
        if made is None:
            continue  # known not to be in the norm's scope
        selected.add(id_)
        doc, unknown = made
        digest = hashlib.sha256(
            (norm.version + json.dumps(doc, sort_keys=True)).encode()
        ).hexdigest()
        if id_ in old and old[id_][2] == digest:
            counts["unchanged"] += 1
            continue
        pending.append((id_, doc, digest, unknown, facts))

    answers = _ask_opa(opa, norm, [p[1] for p in pending]) if pending else []
    with store.conn.transaction():
        for (id_, _doc, digest, unknown, facts), (deviations, undecided) in zip(
            pending, answers, strict=True
        ):
            result, standing, unknown = _outcome(norm, deviations, undecided, unknown)
            counts[result] += 1
            before = old.get(id_)
            if before is None:
                cause = "first evaluated"
            elif before[0] != norm.version:
                cause = "the norm changed"
            elif before[1] == "unknown":
                cause = "coverage arrived"
            else:
                cause = "a fact changed"
            kept = before is not None and before[1] == result
            store.conn.execute(
                "INSERT INTO evaluation (norm, item, version, result, deviations, unknown, cause, "
                "input_hash, since, evaluated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (norm, item) DO UPDATE SET version = EXCLUDED.version, "
                "result = EXCLUDED.result, deviations = EXCLUDED.deviations, "
                "unknown = EXCLUDED.unknown, input_hash = EXCLUDED.input_hash, "
                "evaluated_at = EXCLUDED.evaluated_at, "
                "since = CASE WHEN %s THEN evaluation.since ELSE EXCLUDED.since END, "
                "cause = CASE WHEN %s THEN evaluation.cause ELSE EXCLUDED.cause END",
                (
                    norm.name,
                    id_,
                    norm.version,
                    result,
                    Jsonb(standing),
                    sorted(unknown),
                    cause,
                    digest,
                    now,
                    now,
                    kept,
                    kept,
                ),
            )
            _settle(store, norm, id_, result, standing, facts, cause, now, counts)
        # Items the norm no longer selects: gone, or moved out of its scope.
        for id_ in set(old) - selected:
            store.conn.execute(
                "DELETE FROM evaluation WHERE norm = %s AND item = %s", (norm.name, id_)
            )
            _resolve(store, norm.name, id_, "the item left the norm's scope", now, counts)
        # Results that did not change may still have outlasted `persist`.
        if norm.persist:
            waiting = store.conn.execute(
                "SELECT e.item, e.result, e.deviations, e.cause FROM evaluation e "
                "WHERE e.norm = %s AND e.result <> 'unknown' AND e.since <= %s "
                "AND (e.result = 'deviates') <> EXISTS (SELECT 1 FROM finding f "
                "  WHERE f.norm = e.norm AND f.item = e.item AND f.state = 'open')",
                (norm.name, now - norm.persist),
            ).fetchall()
            for id_, result, standing, cause in waiting:
                facts = store.attributes([id_], list(reads)).get(id_, {})
                _settle(store, norm, id_, result, standing, facts, cause, now, counts, True)


def _settle(store, norm, item, result, standing, facts, cause, now, counts, waited=False) -> None:
    """Open, update or resolve the finding for one norm and item."""
    row = store.conn.execute(
        "SELECT id, norm_version, deviations FROM finding "
        "WHERE norm = %s AND item = %s AND state = 'open'",
        (norm.name, item),
    ).fetchone()
    if row and row[1] != norm.version:
        _resolve(store, norm.name, item, "the norm changed", now, counts)
        row = None
    if result == "unknown":
        return  # an open finding stays open: nothing has shown it fixed
    if norm.persist and not waited:
        return  # the result must first last as long as the norm asks
    if result == "conforms":
        if row:
            _resolve(store, norm.name, item, "conforms", now, counts)
        return
    if row:
        if row[2] != standing:
            store.conn.execute(
                "UPDATE finding SET deviations = %s WHERE id = %s", (Jsonb(standing), row[0])
            )
            _cite(store, row[0], item, standing, facts, norm)
            _event(store, row[0], now, "changed", {"deviations": standing})
        return
    fid = store.conn.execute(
        "INSERT INTO finding (norm, norm_version, item, kind, severity, state, opened_at, "
        "why_opened, deviations) VALUES (%s, %s, %s, %s, %s, 'open', %s, %s, %s) RETURNING id",
        (
            norm.name,
            norm.version,
            item,
            norm.meta.get("kind", "deviating"),
            norm.severity,
            now,
            cause,
            Jsonb(standing),
        ),
    ).fetchone()[0]
    _cite(store, fid, item, standing, facts, norm)
    _event(store, fid, now, "opened", {"why": cause, "deviations": standing})
    counts["opened"] += 1


def _cite(store, finding, item, standing, facts, norm) -> None:
    """Record the facts the standing deviations rest on: the view's, and the
    source facts behind them."""
    store.conn.execute("DELETE FROM finding_cite WHERE finding = %s", (finding,))
    cited = {p for d in standing for p in (d.get("cites") or norm.reads)}
    for pred in sorted(cited):
        for _value, is_item, o, valid_from in facts.get(pred, []):
            store.conn.execute(
                "INSERT INTO finding_cite (finding, s, p, o_is_item, o, valid_from) "
                "SELECT %s, %s, id, %s, %s, %s FROM dict_predicate WHERE name = %s",
                (finding, item, is_item, o, valid_from, pred),
            )
            # And the source facts the view took it from.
            store.conn.execute(
                "INSERT INTO finding_cite (finding, s, p, o_is_item, o, valid_from) "
                "SELECT %(finding)s, f.s, f.p, f.o_is_item, f.o, f.valid_from "
                "FROM view_of v JOIN fact_current f ON f.s = v.source "
                "JOIN dict_predicate dp ON dp.id = f.p AND dp.name = %(pred)s "
                "WHERE v.view = %(item)s AND f.o_is_item = %(is_item)s AND %(o)s = CASE "
                "  WHEN f.o_is_item THEN (SELECT view FROM view_of WHERE source = f.o) "
                "  ELSE f.o END",
                {"finding": finding, "item": item, "pred": pred, "is_item": is_item, "o": o},
            )


def _resolve(store, norm_name, item, why, now, counts) -> None:
    row = store.conn.execute(
        "UPDATE finding SET state = 'resolved', resolved_at = %s, why_resolved = %s "
        "WHERE norm = %s AND item = %s AND state = 'open' RETURNING id",
        (now, why, norm_name, item),
    ).fetchone()
    if row:
        _event(store, row[0], now, "resolved", {"why": why})
        counts["resolved"] += 1


def _event(store, finding, at, event, detail) -> None:
    store.conn.execute(
        "INSERT INTO finding_event (finding, at, event, detail) VALUES (%s, %s, %s, %s)",
        (finding, at, event, Jsonb(detail)),
    )


def evaluate(store: Store, opa: str | None = None) -> dict[str, int]:
    """Reconcile what has changed, evaluate every adopted norm against the
    view, and settle findings."""
    from nomos import systems

    opa = opa or find_opa()
    systems.place(store)  # reconciles first, and again if membership moved
    now = store.clock()
    sight = graph.Sight(store, now)
    counts = dict.fromkeys(
        ("conforms", "deviates", "unknown", "unchanged", "opened", "resolved"), 0
    )
    norms = adopted(store)
    # Path questions are answered from a projection of the view, built once.
    proj = (
        Projection.build(store.conn, store.graph(reconcile.VIEW))
        if any(n.paths for n in norms)
        else None
    )
    for norm in norms:
        _evaluate_norm(store, opa, norm, sight, now, counts, proj)
    # Norms no longer adopted take their results and open findings with them.
    names = [n.name for n in norms]
    with store.conn.transaction():
        for name, item in store.conn.execute(
            "SELECT norm, item FROM finding WHERE state = 'open' AND norm <> ALL(%s)", (names,)
        ).fetchall():
            _resolve(store, name, item, "the norm was retired", now, counts)
        store.conn.execute("DELETE FROM evaluation WHERE norm <> ALL(%s)", (names,))
    from nomos import answers, feeds

    counts["lapsed"] = answers.lapse(store)
    counts["published"] = sum(feeds.publish(store).values())
    return counts


# A view item is shown by the key of its oldest source record, which is what
# a person recognises; its own identifier is in `item.key`.
_LABEL = (
    "coalesce((SELECT r.key FROM view_anchor a JOIN item r ON r.id = a.anchor "
    "WHERE a.view = i.id), i.key)"
)


def findings(store: Store, state: str | None = "open") -> list[dict]:
    q = (
        "SELECT f.id, f.norm, n.title, "
        + _LABEL
        + ", f.severity, f.state, f.opened_at, f.why_opened, "
        "f.deviations, f.resolved_at, f.why_resolved FROM finding f JOIN item i ON i.id = f.item "
        "JOIN norm n ON n.name = f.norm AND n.version = f.norm_version"
    )
    q += " WHERE f.state = %s" if state else " WHERE %s::text IS NULL"
    q += (
        " ORDER BY array_position(ARRAY['critical','high','medium','low'], f.severity), "
        "f.norm, i.key"
    )
    cols = (
        "id norm title item severity state opened_at why_opened deviations resolved_at why_resolved"
    ).split()
    from nomos import answers

    out = [dict(zip(cols, r, strict=True)) for r in store.conn.execute(q, (state,))]
    standing = answers.standing(store, [f["id"] for f in out])
    for f in out:
        f["answered"] = standing[f["id"]]
    return out


def results(store: Store) -> list[tuple]:
    """Every current result: (norm, item, result, unknown predicates)."""
    return store.conn.execute(
        "SELECT e.norm, " + _LABEL + ", e.result, e.unknown FROM evaluation e "
        "JOIN item i ON i.id = e.item ORDER BY 1, 2"
    ).fetchall()
