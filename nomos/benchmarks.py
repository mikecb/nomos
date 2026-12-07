"""Benchmark releases, as a source of norm jobs (DESIGN 10.1, STACK 84).

Norms adopted from a published benchmark name it in their references, by
benchmark, version and recommendation number, never by its text. When a
new version is published, Nomos's owners record it here with what changed
in its numbering: which recommendations moved to a new number, and which
were removed. Anything not listed keeps its number. That is all Nomos
knows of the release; the norm agent is given the adopted norms that cite
an earlier version, and proposes new versions of them, or their
retirement, to their owners.
"""

from __future__ import annotations

import re

from psycopg.types.json import Jsonb

from nomos import decide
from nomos.auth import Principal
from nomos.store import Store

_REC = re.compile(r"^[0-9]+(\.[0-9]+)*$")


def order(version: str) -> tuple[int, ...]:
    """A version as numbers, to tell which is later: 3.0.0 < 4.0.0 < 4.1."""
    return tuple(int(x) for x in re.findall(r"\d+", version))


def record(
    store: Store,
    p: Principal,
    benchmark: str,
    version: str,
    moved: dict[str, str] | None = None,
    removed: list[str] | None = None,
) -> int:
    """A release, recorded by Nomos's owners."""
    me = decide._nomos_owner(store, p, "record_benchmark_release")
    moved, removed = dict(moved or {}), sorted(set(removed or []))
    if not benchmark.strip() or not order(version):
        raise ValueError("a release names its benchmark and a numbered version")
    for rec in [*moved, *moved.values(), *removed]:
        if not _REC.match(rec):
            raise ValueError(f"{rec!r} is not a recommendation number")
    if set(moved) & set(removed):
        raise ValueError("a recommendation is moved or removed, not both")
    changes = {old: new for old, new in moved.items()} | {old: None for old in removed}
    with store.conn.transaction():
        (rid,) = store.conn.execute(
            "INSERT INTO benchmark_release (benchmark, version, changes, recorded_by, at) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (benchmark, version, Jsonb(changes), me, store.clock()),
        ).fetchone()
        decide._record(store, "record_benchmark_release", f"{benchmark} {version}", me,
                       p.record(), changes=changes)  # fmt: skip
    return rid


def releases(store: Store) -> list[dict]:
    cols = "id benchmark version changes at job".split()
    return [
        dict(zip(cols, r, strict=True))
        for r in store.conn.execute(
            f"SELECT {', '.join(cols)} FROM benchmark_release ORDER BY id"
        ).fetchall()
    ]


def citing(store: Store, release: dict) -> list[dict]:
    """Adopted norms that cite the benchmark at an earlier version, with
    what the release says of each recommendation they cite."""
    out = []
    for name, meta in store.conn.execute(
        "SELECT name, meta FROM norm WHERE retired_at IS NULL ORDER BY name"
    ):
        refs = [
            r for r in meta.get("references") or []
            if r.get("benchmark") == release["benchmark"]
            and order(str(r.get("version", ""))) < order(release["version"])
        ]  # fmt: skip
        if not refs:
            continue
        said = []
        for r in refs:
            rec = str(r.get("recommendation", ""))
            if rec in release["changes"]:
                new = release["changes"][rec]
                said.append(f"{rec} is now {new}" if new else f"{rec} is removed")
            else:
                said.append(f"{rec} keeps its number")
        out.append({"norm": name, "cites": refs, "release_says": said})
    return out


def describe(release: dict, norms: list[dict]) -> str:
    """The job's question: Nomos's own words, and its owners'."""
    lines = [
        f"{release['benchmark']} {release['version']} is published. Nomos's owners recorded "
        "what changed in its numbering; any recommendation not listed keeps its number.",
        "These adopted norms cite an earlier version:",
    ]
    for n in norms:
        lines.append(f"- {n['norm']}: {'; '.join(n['release_says'])}")
    lines.append(
        "For each, propose a new version citing the release (its version, and its new number "
        "where it moved), or its retirement where the recommendation was removed and the norm "
        "is not worth keeping as Nomos's own; then complete the job."
    )
    return "\n".join(lines)
