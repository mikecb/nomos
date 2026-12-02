"""Run the load test and print what it measured.

    python -m nomos.loadtest.run --scale 0.1 --variant alike

Measures what STACK 13 lists, except reconciler lag and finding latency,
which wait for the reconciler and the evaluator to exist.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import subprocess
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from nomos.loadtest.generate import Estate, profile_hash
from nomos.projection import Projection
from nomos.store import Assertion, Store

DSN = os.environ.get("NOMOS_LOAD_DATABASE_URL", "postgresql://nomos:nomos@localhost/nomos_load")


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def ms(xs):
    return {
        "p50_ms": round(pct(xs, 0.5) * 1000, 2),
        "p99_ms": round(pct(xs, 0.99) * 1000, 2),
        "max_ms": round(max(xs) * 1000, 2),
        "n": len(xs),
    }


def log(msg):
    print(f"[{datetime.now(UTC):%H:%M:%S}] {msg}", flush=True)


def load_chunks(store, estate, chunks, epoch=0):
    staged = opened = closed = 0
    gen = stage = apply = 0.0
    for c in chunks:
        t0 = time.perf_counter()
        text = estate.text(c, epoch)
        t1 = time.perf_counter()
        run = store.begin_run(c.graph, [c.scope])
        store.stage_text(run, text)
        t2 = time.perf_counter()
        st = store.finish_run(run)
        t3 = time.perf_counter()
        gen += t1 - t0
        stage += t2 - t1
        apply += t3 - t2
        staged += st.staged
        opened += st.opened
        closed += st.closed
    return {
        "runs": len(chunks),
        "staged": staged,
        "opened": opened,
        "closed": closed,
        "generate_s": round(gen, 1),
        "stage_s": round(stage, 1),
        "apply_s": round(apply, 1),
        "assertions_per_s": round(staged / (stage + apply)) if stage + apply else None,
    }


def sizes(store):
    rows = store.conn.execute(
        "SELECT c.relname, pg_total_relation_size(c.oid), pg_relation_size(c.oid) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind IN ('r') ORDER BY 1"
    ).fetchall()
    out: dict[str, dict[str, int]] = {}
    for name, total, heap in rows:
        base = (
            "fact_current"
            if name.startswith("fact_current_")
            else ("fact_history" if name.startswith("fact_history_") else name)
        )
        d = out.setdefault(base, {"total_bytes": 0, "heap_bytes": 0})
        d["total_bytes"] += total
        d["heap_bytes"] += heap
    return out


def bench_opa(opa: str, out: dict):
    work = Path(".nomos/opa")
    work.mkdir(parents=True, exist_ok=True)
    (work / "norm.rego").write_text(
        "package nomos.norms.demo\n\n"
        "deviation contains d if {\n"
        "\tsome item in input.items\n"
        '\titem.class == "Datastore"\n'
        '\titem.attrs.encrypted == "false"\n'
        '\td := {"item": item.id, "reason": "not encrypted"}\n'
        "}\n\n"
        "deviation contains d if {\n"
        "\tsome item in input.items\n"
        '\titem.attrs.public == "true"\n'
        '\titem.attrs.tag_env == "prod"\n'
        "\tcount(item.reached_from) > 0\n"
        '\td := {"item": item.id, "reason": "public and reachable"}\n'
        "}\n"
    )
    version = subprocess.run([opa, "version"], capture_output=True, text=True).stdout.split("\n")[0]
    proc = subprocess.Popen(
        [opa, "run", "--server", "--addr", "127.0.0.1:8189", "--log-level", "error", str(work)],
    )
    try:
        url = "http://127.0.0.1:8189/v1/data/nomos/norms/demo/deviation"
        for _ in range(50):
            try:
                urllib.request.urlopen("http://127.0.0.1:8189/health", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        rng = random.Random(7)

        def item(i):
            return {
                "id": f"itm_{i}",
                "class": rng.choice(["Datastore", "Workload", "Network"]),
                "attrs": {
                    "encrypted": rng.choice(["true"] * 9 + ["false"]),
                    "public": rng.choice(["false"] * 24 + ["true"]),
                    "tag_env": rng.choice(["prod", "stage", "dev"]),
                    "region": f"region-{rng.randrange(20)}",
                    "size": str(rng.randrange(100)),
                    "name": f"thing-{i}",
                },
                "reached_from": [f"itm_{rng.randrange(10**6)}" for _ in range(rng.randrange(3))],
            }

        res = {"opa": version}
        for batch in (100, 1000, 10000):
            body = json.dumps({"input": {"items": [item(i) for i in range(batch)]}}).encode()
            times = []
            for _ in range(max(3, 20000 // batch)):
                req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
                t = time.perf_counter()
                with urllib.request.urlopen(req) as r:
                    r.read()
                times.append(time.perf_counter() - t)
            best = statistics.median(times)
            res[f"batch_{batch}"] = {
                "median_ms": round(best * 1000, 1),
                "items_per_s": round(batch / best),
            }
        out["opa"] = res
    finally:
        proc.terminate()
        proc.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scale", type=float, default=0.01)
    ap.add_argument("--variant", choices=["alike", "different"], default="alike")
    ap.add_argument(
        "--churn-chunks",
        type=int,
        default=20,
        help="how many scopes to re-read after the bulk load",
    )
    ap.add_argument("--opa", help="path to an opa binary; omit to skip the rule benchmark")
    ap.add_argument("--out", default=".nomos/loadtest.json")
    args = ap.parse_args()

    rng = random.Random(1)
    estate = Estate(args.scale, alike=args.variant == "alike")
    chunks = estate.chunks()
    out: dict = {
        "scale": args.scale,
        "variant": args.variant,
        "started": datetime.now(UTC).isoformat(),
        "estate": {
            "servers": estate.servers,
            "endpoints": estate.endpoints,
            "people": estate.people,
            "cloud_resources": estate.cloud,
            "images": estate.images,
            "scopes": len(chunks),
        },
    }

    store = Store(DSN)
    store.drop_schema()
    store.init_schema()
    out["postgres"] = {
        k: store.conn.execute(f"SHOW {k}").fetchone()[0]
        for k in (
            "server_version",
            "shared_buffers",
            "work_mem",
            "max_wal_size",
            "synchronous_commit",
        )
    }

    log(f"bulk load: {len(chunks)} scopes")
    t = time.perf_counter()
    out["bulk_load"] = load_chunks(store, estate, chunks)
    out["bulk_load"]["wall_s"] = round(time.perf_counter() - t, 1)
    log(json.dumps(out["bulk_load"]))

    log(f"profiles: {estate.images} images x 3 kinds")
    t = time.perf_counter()
    for img in range(estate.images):
        for kind in ("software", "hardening", "services"):
            store.add_profile(profile_hash(kind, img), kind, estate.profile_members(kind, img))
    out["profiles"] = {"wall_s": round(time.perf_counter() - t, 1)}

    store.conn.execute("VACUUM ANALYZE")
    out["counts_after_load"] = store.counts()
    out["sizes_after_load"] = sizes(store)
    cur = out["sizes_after_load"]["fact_current"]
    n = out["counts_after_load"]["fact_current"]
    out["bytes_per_current_fact"] = {
        "heap": round(cur["heap_bytes"] / n, 1),
        "with_indexes": round(cur["total_bytes"] / n, 1),
    }
    log(json.dumps(out["counts_after_load"]))

    sample = rng.sample(chunks, min(args.churn_chunks, len(chunks)))
    before_churn = datetime.now(UTC)
    time.sleep(1)

    log("re-read, nothing changed")
    out["reread_unchanged"] = load_chunks(store, estate, sample)
    assert out["reread_unchanged"]["opened"] == 0 and out["reread_unchanged"]["closed"] == 0

    log("re-read, with churn")
    out["reread_churn"] = load_chunks(store, estate, sample, epoch=1)

    log("differential run")
    cloud = [c for c in sample if c.kind == "cloud"][:1] or [chunks[0]]
    c = cloud[0]
    lo = c.index * 5000
    ops = []
    for k in range(5000):
        key = f"res:{lo + k % min(5000, max(estate.cloud - lo, 1))}"
        ops.append(Assertion("+", key, "Workload", "vm", c.scope, "tag_owner", False, f"o-{k}"))
    t = time.perf_counter()
    st = store.collect(c.graph, [c.scope], ops, kind="diff")
    out["diff_run"] = {
        "assertions": len(ops),
        "opened": st.opened,
        "wall_s": round(time.perf_counter() - t, 2),
    }

    store.conn.execute("ANALYZE")
    out["counts_after_churn"] = store.counts()
    out["sizes_after_churn"] = sizes(store)

    log("reads")
    max_item = store.conn.execute("SELECT max(id) FROM item").fetchone()[0]
    ids = [rng.randrange(1, max_item + 1) for _ in range(2000)]
    now_t, asof_t = [], []
    for i in ids:
        t = time.perf_counter()
        store.facts(i)
        now_t.append(time.perf_counter() - t)
    churned = [r[0] for r in store.conn.execute("SELECT DISTINCT s FROM fact_history LIMIT 2000")]
    for i in churned or ids[:200]:
        t = time.perf_counter()
        store.facts(i, known_at=before_churn)
        asof_t.append(time.perf_counter() - t)
    out["read_item_now"] = ms(now_t)
    out["read_item_as_of"] = ms(asof_t)

    log("projection")
    t = time.perf_counter()
    proj = Projection.build(store.conn)
    out["projection"] = {
        "build_s": round(time.perf_counter() - t, 1),
        "edges": proj.edges,
        "nodes": proj.n,
        "bytes": sum(a.nbytes for part in (proj._fwd, proj._rev) for a in part),
    }
    along = ["connects_to", "can_access", "runs_on"]
    starts = [rng.randrange(1, proj.n) for _ in range(300)]
    for direction in ("out", "in"):
        ts, sizes_ = [], []
        for s in starts:
            t = time.perf_counter()
            r = proj.reach([s], along=along, direction=direction, max_depth=8)
            ts.append(time.perf_counter() - t)
            sizes_.append(len(r))
        out["projection"][f"reach_{direction}"] = ms(ts) | {
            "median_reached": int(statistics.median(sizes_)),
            "max_reached": max(sizes_),
        }

    if args.opa:
        log("opa")
        bench_opa(args.opa, out)

    out["finished"] = datetime.now(UTC).isoformat()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
