"""The history load test (STACK 13.5): a year of churn, then the past.

    python -m nomos.loadtest.history --scale 1.0

Loads the estate, then replays a simulated year of change as differential
runs, eight a day, under a simulated clock. Then it reads the past, checks
the reads against what it knows it wrote, and thins.

Churn is an assumption, stated here so it can be argued with. Each day:

- `ordinary` cloud resources (100,000 at full size, about 0.13% of all
  facts) have one attribute changed, once;
- a fixed `hot` set (5,000 at full size) has its high-churn attribute
  changed in every one of the day's eight runs.

Only attributes of cloud resources change. Relationships, hosts and people
do not, so history of edges is not exercised.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from nomos.loadtest.generate import CLOUD_KINDS, CLOUD_PER_ACCOUNT, Estate, _mix
from nomos.loadtest.run import load_chunks, log, ms, sizes
from nomos.store import Store

DSN = os.environ.get("NOMOS_LOAD_DATABASE_URL", "postgresql://nomos:nomos@localhost/nomos_load")
START = datetime(2026, 1, 1, tzinfo=UTC)
RUNS_PER_DAY = 8
G = "observed/cloud"


class SimClock:
    def __init__(self):
        self.t = START - timedelta(days=1)

    def __call__(self) -> datetime:
        return self.t


def original(i: int, pred: str) -> str:
    h = _mix(i, 1)
    if pred == "size":
        return str((h >> 8) % 100)
    if pred == "tag_team":
        return f"team-{(h >> 40) % 500}"
    return "true" if (h >> 28) % 10 else "false"  # encrypted


def value(i: int, pred: str, ver: int) -> str:
    if ver == 0:
        return original(i, pred)
    if pred == "encrypted":
        flipped = (original(i, pred) == "true") ^ (ver % 2 == 1)
        return "true" if flipped else "false"
    if pred == "size":
        return f"{_mix(i, 300 + ver) % 100}-v{ver}"
    return f"team-{_mix(i, 100 + ver) % 500}-v{ver}"


def head(i: int) -> str:
    cls, typ = CLOUD_KINDS[_mix(i, 1) % len(CLOUD_KINDS)]
    return f"res:{i}\t{cls}\t{typ}\tacct-{i // CLOUD_PER_ACCOUNT}\t"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scale", type=float, default=0.01)
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--out", default=".nomos/history.json")
    ap.add_argument(
        "--vacuum-days", type=int, default=0, help="VACUUM fact_current every N simulated days"
    )
    ap.add_argument(
        "--fillfactor", type=int, default=0, help="fillfactor for fact_current's primary key"
    )
    ap.add_argument("--churn-only", action="store_true", help="stop after the year of churn")
    args = ap.parse_args()

    estate = Estate(args.scale)
    n_cloud = estate.cloud
    ordinary = max(int(100_000 * args.scale), 10)
    hot_n = max(int(5_000 * args.scale), 5)
    rng = np.random.default_rng(11)
    pyrng = random.Random(11)

    clock = SimClock()
    store = Store(DSN, clock)
    store.drop_schema()
    store.init_schema()
    if args.fillfactor:
        for part in range(16):
            store.conn.execute(
                f"ALTER INDEX fact_current_{part}_pkey SET (fillfactor = {args.fillfactor})"
            )
    out: dict = {
        "vacuum_days": args.vacuum_days,
        "fillfactor": args.fillfactor,
        "scale": args.scale,
        "days": args.days,
        "runs_per_day": RUNS_PER_DAY,
        "ordinary_changes_per_day": ordinary,
        "hot_items": hot_n,
        "hot_changes_per_day": hot_n * RUNS_PER_DAY,
        "started": datetime.now(UTC).isoformat(),
    }

    log("base load")
    t = time.perf_counter()
    out["base_load"] = load_chunks(store, estate, estate.chunks())
    out["base_load"]["wall_s"] = round(time.perf_counter() - t, 1)
    store.mark_churn("size")
    store.conn.execute("VACUUM ANALYZE")
    out["counts_base"] = store.counts()
    out["sizes_base"] = sizes(store)
    log(json.dumps(out["counts_base"]))

    hot = rng.choice(n_cloud, size=hot_n, replace=False)
    ver = {p: np.zeros(n_cloud, dtype=np.int32) for p in ("size", "tag_team", "encrypted")}
    # Items whose every change is remembered, to check reads of the past.
    tracked = set(hot[:300].tolist()) | set(rng.choice(n_cloud, size=2000, replace=False).tolist())
    journal: dict[tuple[int, str], list[tuple[datetime, str]]] = {}

    def change(i: int, pred: str, lines: list[str], at: datetime):
        v = int(ver[pred][i])
        hd = head(i)
        new = value(i, pred, v + 1)
        lines.append(f"-\t{hd}{pred}\tf\t{value(i, pred, v)}")
        lines.append(f"+\t{hd}{pred}\tf\t{new}")
        ver[pred][i] = v + 1
        if i in tracked:
            journal.setdefault((i, pred), []).append((at, new))

    log(f"a year of churn: {args.days} days x {RUNS_PER_DAY} runs")
    months: dict[str, dict] = {}
    for day in range(args.days):
        for k in range(RUNS_PER_DAY):
            at = START + timedelta(days=day, hours=k * 24 // RUNS_PER_DAY)
            clock.t = at
            lines: list[str] = []
            for i in hot.tolist():
                change(i, "size", lines, at)
            if k == 0:
                picks = np.unique(rng.integers(0, n_cloud, size=ordinary))
                for i in picks.tolist():
                    change(i, "tag_team" if i % 2 else "encrypted", lines, at)
            t0 = time.perf_counter()
            run = store.begin_run(G, ["*"], kind="diff", observed_at=at)
            store.stage_text(run, "\n".join(lines))
            st = store.finish_run(run)
            dt = time.perf_counter() - t0
            m = months.setdefault(f"{at:%Y-%m}", {"assertions": 0, "closed": 0, "seconds": 0.0})
            m["assertions"] += st.staged
            m["closed"] += st.closed
            m["seconds"] += dt
        if args.vacuum_days and day % args.vacuum_days == args.vacuum_days - 1:
            store.conn.execute("VACUUM fact_current")
        if day % 30 == 29:
            mm = months[f"{at:%Y-%m}"]
            cur = sizes(store)["fact_current"]
            mm["fact_current_heap_bytes"] = cur["heap_bytes"]
            mm["fact_current_index_bytes"] = cur["total_bytes"] - cur["heap_bytes"]
            log(
                f"day {day + 1}: {mm['closed']} closed this month, "
                f"{round(mm['assertions'] / mm['seconds'])} assertions/s"
            )
    for m in months.values():
        m["assertions_per_s"] = round(m["assertions"] / m["seconds"])
        m["seconds"] = round(m["seconds"], 1)
    out["churn_by_month"] = months
    end = START + timedelta(days=args.days)
    clock.t = end

    store.conn.execute("ANALYZE")
    out["counts_after_year"] = store.counts()
    out["sizes_after_year"] = sizes(store)
    if args.churn_only:
        out["finished"] = datetime.now(UTC).isoformat()
        Path(args.out).write_text(json.dumps(out, indent=2, default=str))
        return
    hist = out["sizes_after_year"]["fact_history"]
    n_hist = out["counts_after_year"]["fact_history"]
    out["bytes_per_history_row"] = {
        "heap": round(hist["heap_bytes"] / n_hist, 1),
        "with_indexes": round(hist["total_bytes"] / n_hist, 1),
    }
    log(json.dumps(out["counts_after_year"]))

    # -- is the past read back as it was written? ---------------------------
    log("checking reads of the past against what was written")
    instants = [
        START + timedelta(days=d, hours=1, minutes=30)
        for d in (0, args.days // 12, args.days // 2, args.days - 2)
    ]
    checked = wrong = 0
    sample = pyrng.sample(sorted(journal), min(1500, len(journal)))
    ids = {i: store.item_id(G, f"res:{i}") for i in {i for i, _ in sample}}
    for i, pred in sample:
        for inst in instants:
            want = original(i, pred)
            for at, v in journal[(i, pred)]:
                if at <= inst:
                    want = v
            got = {f.o for f in store.facts(ids[i], known_at=inst) if f.predicate == pred}
            checked += 1
            wrong += got != {want}
    out["past_reads_checked"] = {"checked": checked, "wrong": wrong}
    assert wrong == 0, f"{wrong} of {checked} reads of the past were wrong"

    # -- how long do reads take? --------------------------------------------
    log("timing reads")
    hot_ids = [store.item_id(G, f"res:{i}") for i in hot[:300].tolist()]
    some = [store.item_id(G, f"res:{i}") for i in rng.integers(0, n_cloud, size=1500).tolist()]
    reads = {}

    def timed(ids_, **kw):
        ts = []
        for it in ids_:
            t = time.perf_counter()
            store.facts(it, **kw)
            ts.append(time.perf_counter() - t)
        return ms(ts)

    reads["now_any_item"] = timed(some)
    reads["now_hot_item"] = timed(hot_ids)
    for label, d in (
        ("a_day_ago", args.days - 1),
        ("a_month_ago", args.days - 30),
        ("six_months_ago", args.days // 2),
        ("eleven_months_ago", args.days // 12),
    ):
        inst = START + timedelta(days=max(d, 0), hours=1, minutes=30)
        reads[f"any_item_as_of_{label}"] = timed(some, known_at=inst)
        reads[f"hot_item_as_of_{label}"] = timed(hot_ids, known_at=inst)
    ts, lens = [], []
    for it in hot_ids[:100]:
        t = time.perf_counter()
        rows = store.history(it, "size")
        ts.append(time.perf_counter() - t)
        lens.append(len(rows))
    reads["timeline_of_a_hot_fact"] = ms(ts) | {"versions": int(np.median(lens))}
    # A whole scope as it stood six months ago: the audit read.
    inst = START + timedelta(days=args.days // 2, hours=1, minutes=30)
    scope_ids = [
        r[0]
        for r in store.conn.execute(
            "SELECT id FROM item WHERE scope = 'acct-0' AND g = %s", (store.graph(G),)
        )
    ]
    t = time.perf_counter()
    for it in scope_ids:
        store.facts(it, known_at=inst)
    one_by_one = time.perf_counter() - t
    t = time.perf_counter()
    whole = store.scope_facts(G, "acct-0", known_at=inst)
    reads["one_scope_as_of_six_months_ago"] = {
        "items": len(scope_ids),
        "facts": sum(len(f) for f in whole.values()),
        "seconds": round(time.perf_counter() - t, 3),
        "seconds_item_by_item": round(one_by_one, 2),
    }
    out["reads"] = reads

    # -- thinning ------------------------------------------------------------
    cutoff = START + timedelta(days=args.days // 2)
    cutoff = cutoff.replace(day=1, hour=0)
    log(f"thinning history before {cutoff:%Y-%m-%d}")
    midnights = [START + timedelta(days=d, minutes=1) for d in (3, args.days // 6, args.days // 3)]
    midnights = [m for m in midnights if m < cutoff]
    before = {(it, m): store.facts(it, known_at=m) for it in hot_ids[:100] for m in midnights}
    size_before = sizes(store)["fact_history"]["total_bytes"]
    t = time.perf_counter()
    res = store.thin(before=cutoff)
    out["thinning"] = res | {
        "cutoff": cutoff.isoformat(),
        "seconds": round(time.perf_counter() - t, 1),
        "history_bytes_before": size_before,
        "history_bytes_after": sizes(store)["fact_history"]["total_bytes"],
    }
    same = sum(store.facts(it, known_at=m) == v for (it, m), v in before.items())
    out["thinning"]["midnight_states_checked"] = len(before)
    out["thinning"]["midnight_states_unchanged"] = same
    assert same == len(before)
    store.conn.execute("ANALYZE")
    inst = START + timedelta(days=args.days // 12, hours=1, minutes=30)
    out["reads"]["hot_item_as_of_eleven_months_ago_after_thinning"] = timed(hot_ids, known_at=inst)

    out["finished"] = datetime.now(UTC).isoformat()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
