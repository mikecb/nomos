"""Platform agents' jobs (DESIGN 10.1 and 10.2, STACK 77).

A job is one assignment to an agent in a named role: a question in Nomos's
own words and a bounded context. The agent acts under an identity tied to the
job (`auth.job_principal`), which reads only that context, holds only its
role's tools, and lapses when the job ends or passes its deadline. Whatever
the agent does, it does through those tools, each call in the ledger under
the job.

The scheduler makes jobs; a runner (nomos.agents) hands each to a model.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from psycopg.types.json import Jsonb

from nomos import authority
from nomos.feeds import b32, unb32
from nomos.store import Store

TIMEOUT = timedelta(minutes=30)  # how long a job's identity lasts once started
BATCH = 25  # findings in one triage job


class JobError(ValueError):
    """The job is not in a state that allows this."""


def ident(job: int) -> str:
    return f"job_{b32(job)}"


def job_id(text: str | int) -> int:
    """A job named by its number or its `job_` identifier."""
    if isinstance(text, int):
        return text
    if text.startswith("job_"):
        return unb32(text.removeprefix("job_"))
    return int(text.lstrip("#"))


def queue(
    store: Store, role: str, question: str, findings: list[int], why: dict | None = None
) -> int:
    """A job for a role over findings, each with why it is there."""
    (job,) = store.conn.execute(
        "INSERT INTO agent_job (role, question, created_at) VALUES (%s, %s, %s) RETURNING id",
        (role, question, store.clock()),
    ).fetchone()
    with store.conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO agent_job_finding (job, finding, why) VALUES (%s, %s, %s)",
            [(job, f, (why or {}).get(f)) for f in findings],
        )
    return job


def _batches(store: Store, role: str, question, why: dict[int, str], batch: int) -> list[int]:
    fs = list(why)
    return [
        queue(store, role, question(len(fs[i : i + batch])), fs[i : i + batch], why)
        for i in range(0, len(fs), batch)
    ]


def _given(store: Store, role: str) -> set[tuple[int, str | None]]:
    """(finding, why) pairs a role has already been given."""
    return {
        (f, w)
        for f, w in store.conn.execute(
            "SELECT jf.finding, jf.why FROM agent_job_finding jf JOIN agent_job j ON j.id = jf.job "
            "WHERE j.role = %s",
            (role,),
        )
    }


def queue_triage(store: Store, batch: int = BATCH) -> list[int]:
    """A triage job for each batch of open findings no triage job has had.
    Findings about a person's use are left out: no agent reads those."""
    rows = store.conn.execute(
        "SELECT f.id, f.deviations FROM finding f WHERE f.state = 'open' AND NOT EXISTS ("
        "  SELECT 1 FROM agent_job_finding jf JOIN agent_job j ON j.id = jf.job "
        "  WHERE jf.finding = f.id AND j.role = 'triage') "
        "ORDER BY f.opened_at, f.id"
    ).fetchall()
    fresh = {f: "new" for f, deviations in rows if not authority.personal(deviations)}
    return _batches(
        store,
        "triage",
        lambda n: (
            f"{n} new findings. Group those that share a cause, name the cause, explain "
            "each group to the owner of what it is on, and complete the job."
        ),
        fresh,
        batch,
    )


def queue_remediation(store: Store, batch: int = BATCH) -> list[int]:
    """A remediation job for open findings that an enabled action remedies,
    where none has been asked for and no remediation job has had them."""
    from nomos import actuate, answers

    on = actuate.enabled(store)
    if not on:
        return []
    given = {f for f, _ in _given(store, "remediation")}
    rows = store.conn.execute(
        "SELECT f.id, f.deviations FROM finding f WHERE f.state = 'open' "
        "AND NOT EXISTS (SELECT 1 FROM remediation r WHERE r.finding = f.id) "
        "ORDER BY f.opened_at, f.id"
    ).fetchall()
    candidates = [f for f, d in rows if f not in given and not authority.personal(d)]
    standing = answers.standing(store, candidates)
    why = {}
    for f in candidates:
        if standing[f]["state"] == "waived":
            continue
        names = [a.name for a in actuate.applicable(store, f) if a.name in on]
        if names:
            why[f] = f"enabled action {', '.join(names)} remedies it; none asked for"
    return _batches(
        store,
        "remediation",
        lambda n: (
            f"{n} open findings that an enabled action remedies. For each, decide "
            "whether to ask for it, ask where it is safe, and complete the job."
        ),
        why,
        batch,
    )


WAIVER_NOTICE = timedelta(days=14)  # how soon before a waiver ends its owner is told


def briefing_reasons(store: Store) -> dict[int, str]:
    """Findings whose state has changed, or whose deadline is near, that the
    owner should hear about: resolved, a waiver ending or lapsed, a
    remediation waiting for their approval."""
    from nomos import answers

    now = store.clock()
    why: dict[int, str] = {}
    for f, at, deviations in store.conn.execute(
        "SELECT id, resolved_at, deviations FROM finding WHERE state = 'resolved' "
        "AND resolved_at IS NOT NULL ORDER BY resolved_at"
    ):
        if not authority.personal(deviations):
            why[f] = f"resolved {at:%Y-%m-%d}"
    for f, at in store.conn.execute(
        "SELECT finding, at FROM finding_answer WHERE kind = 'waiver_lapsed' ORDER BY seq"
    ):
        why.setdefault(f, f"its waiver lapsed {at:%Y-%m-%d}")
    waived = [
        f
        for (f,) in store.conn.execute(
            "SELECT DISTINCT finding FROM finding_answer WHERE kind = 'waiver_approved'"
        )
    ]
    for f, s in answers.standing(store, waived).items():
        if s["state"] == "waived":
            until = datetime.fromisoformat(s["waiver"]["until"])
            if until <= now + WAIVER_NOTICE:
                why.setdefault(f, f"its waiver ends {until:%Y-%m-%d}")
    for f, rid in store.conn.execute(
        "SELECT finding, id FROM remediation WHERE state = 'requested' ORDER BY id"
    ):
        why.setdefault(f, f"remediation {rid} waits for the owner's approval")
    personal = {
        f
        for f, d in store.conn.execute(
            "SELECT id, deviations FROM finding WHERE id = ANY(%s)", (list(why),)
        )
        if authority.personal(d)
    }
    return {f: w for f, w in why.items() if f not in personal}


def queue_briefing(store: Store, batch: int = BATCH) -> list[int]:
    """A briefing job for each batch of changes owners have not been told of."""
    given = _given(store, "briefing")
    why = {f: w for f, w in briefing_reasons(store).items() if (f, w) not in given}
    return _batches(
        store,
        "briefing",
        lambda n: (
            f"{n} findings whose state has changed or whose deadline is near. Tell "
            "each owner what changed, what it means for them and what, if anything, they "
            "must do and by when, and complete the job."
        ),
        why,
        batch,
    )


def queue_items(store: Store, role: str, question: str, why: dict[int, str]) -> int:
    """A job for a role over items, not findings, each with why it is there."""
    job = queue(store, role, question, [])
    with store.conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO agent_job_item (job, item, why) VALUES (%s, %s, %s)",
            [(job, i, w) for i, w in why.items()],
        )
    return job


def items(store: Store, job: int) -> dict[int, str | None]:
    return dict(
        store.conn.execute(
            "SELECT item, why FROM agent_job_item WHERE job = %s ORDER BY item", (job,)
        ).fetchall()
    )


def _given_items(store: Store, role: str) -> set[tuple[int, str | None]]:
    return {
        (i, w)
        for i, w in store.conn.execute(
            "SELECT ji.item, ji.why FROM agent_job_item ji JOIN agent_job j ON j.id = ji.job "
            "WHERE j.role = %s",
            (role,),
        )
    }


def _views(store: Store) -> dict[int, dict]:
    """Every reconciled item with the graphs its records come from, leaving
    out what Nomos itself wrote (proposals, what-ifs)."""
    from nomos import reconcile

    out: dict[int, dict] = {}
    for view, cls, label, g in store.conn.execute(
        "SELECT v.id, v.class, coalesce(r.key, v.key), dg.name FROM item v "
        "JOIN view_of o ON o.view = v.id JOIN item s ON s.id = o.source "
        "JOIN dict_graph dg ON dg.id = s.g "
        "LEFT JOIN view_anchor a ON a.view = v.id LEFT JOIN item r ON r.id = a.anchor "
        "WHERE v.g = %s",
        (store.graph(reconcile.VIEW),),
    ):
        if g.startswith(("inferred/", "asserted/", "what-if")):
            continue
        entry = out.setdefault(view, {"class": cls, "label": label, "graphs": set()})
        entry["graphs"].add(g)
    return out


def _alike(label: str) -> str:
    """A name as two sources might both write it: case, a domain suffix and
    punctuation set aside."""
    base = label.lower().split("/")[-1].split(".")[0]
    return "".join(ch for ch in base if ch.isalnum())


def identity_candidates(store: Store) -> list[tuple[int, int, str]]:
    """Pairs of items that may be one thing: named alike by different
    sources with no link between them, or held apart by a key that names
    several things."""
    views = _views(store)
    linked = {
        tuple(sorted(r))
        for r in store.conn.execute(
            "SELECT va.view, vb.view FROM identity_link l "
            "JOIN view_of va ON va.source = l.a JOIN view_of vb ON vb.source = l.b "
            "WHERE l.withdrawn_at IS NULL"
        )
    }
    by_name: dict[tuple[str, str], list[int]] = {}
    for v, e in views.items():
        if e["class"] != "Lead" and (name := _alike(e["label"])):
            by_name.setdefault((e["class"], name), []).append(v)
    out = []
    for vs in by_name.values():
        for i, a in enumerate(vs):
            for b in vs[i + 1 :]:
                if views[a]["graphs"] & views[b]["graphs"] or (min(a, b), max(a, b)) in linked:
                    continue
                out.append((min(a, b), max(a, b), "named alike by different sources"))
    for (items_,) in store.conn.execute("SELECT items FROM identity_doubt"):
        from nomos import reconcile

        vs = sorted({v for i in items_ if (v := reconcile.view_of_record(store, i))})
        for i, a in enumerate(vs):
            for b in vs[i + 1 :]:
                out.append((a, b, "a key that should name one thing names both"))
    return sorted(set(out))


def queue_identity(store: Store, batch: int = BATCH) -> list[int]:
    """A job for each batch of pairs that may be one thing, given once."""
    given = _given_items(store, "identity")
    jobs_, chunk = [], {}
    for a, b, why in identity_candidates(store):
        if (a, why) in given and (b, why) in given:
            continue
        chunk.setdefault(a, why)
        chunk.setdefault(b, why)
        if len(chunk) >= batch:
            jobs_.append(_identity_job(store, chunk))
            chunk = {}
    if chunk:
        jobs_.append(_identity_job(store, chunk))
    return jobs_


def _identity_job(store: Store, why: dict[int, str]) -> int:
    return queue_items(
        store,
        "identity",
        f"{len(why)} items that may be the same thing as another. For each pair, decide "
        "whether they are one thing, two, or unclear; propose a link only where the facts "
        "show it, and complete the job.",
        why,
    )


SYSTEM_HOLDS = 3  # an item holding this many things in no system may be one


def queue_interpretation(store: Store, batch: int = BATCH) -> list[int]:
    """A job for each batch of things to interpret, each given once for
    each reason: no one is known to own it, its source gave its type no
    class, or it holds several things that are in no system and may be one
    (STACK 91)."""
    from nomos import graph, mappings

    views = {v: e for v, e in _views(store).items() if e["class"] not in ("Person", "Team", "Lead")}
    sight = graph.Sight(store, store.clock())
    owners = graph.owners(store, sight, list(views))
    reasons: dict[int, list[str]] = {}
    for v in sorted(views):
        if owners[v][0] is None:
            reasons.setdefault(v, []).append("no owner known")
    unmapped = [v for v, e in views.items() if e["class"] == mappings.UNMAPPED]
    for v, t in store.conn.execute(
        "SELECT id, type FROM item WHERE id = ANY(%s) ORDER BY id", (unmapped,)
    ):
        reasons.setdefault(v, []).append(f"its source gives its type, {t}, no class")
    for v, n in _unsystematic(store, views):
        reasons.setdefault(v, []).append(f"holds {n} things in no system")
    given = _given_items(store, "interpretation")
    why = {v: "; ".join(rs) for v, rs in sorted(reasons.items())}
    why = {v: w for v, w in why.items() if (v, w) not in given}
    return _item_batches(
        store,
        "interpretation",
        lambda n: (
            f"{n} things to interpret. From their facts, propose an owner where the evidence "
            "names one, a class for a type a source gave none, and a system where things "
            "plainly belong together; record facts that follow from others, and complete the job."
        ),
        why,
        batch,
    )


def _item_batches(store: Store, role: str, question, why: dict[int, str], batch: int) -> list[int]:
    vs = list(why)
    return [
        queue_items(
            store, role, question(len(vs[i : i + batch])), {v: why[v] for v in vs[i : i + batch]}
        )
        for i in range(0, len(vs), batch)
    ]


def _named_by(lead: dict) -> str:
    n = len(lead["named_by"])
    return f"a lead, named by {n} item{'s' if n != 1 else ''}"


def _unsystematic(store: Store, views: dict[int, dict]) -> list[tuple[int, int]]:
    """Items that hold at least SYSTEM_HOLDS things, where neither they nor
    anything they hold is in a system, nor already the root of a candidate."""
    from nomos import graph, reconcile

    held = graph.edges(store, list(views), [graph.UP_OUT], "in")
    for parent, kids in graph.edges(store, list(views), [graph.UP_IN], "out").items():
        held.setdefault(parent, []).extend(kids)
    placed = {
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT view FROM system_member WHERE view = ANY(%s)", (list(views),)
        )
    }
    rooted = set()
    for (rule,) in store.conn.execute("SELECT rule FROM system WHERE state <> 'retired'"):
        for r in rule.get("any", [rule]):
            if "under" in r:
                rooted.add(reconcile.view_item(store, r["under"]["graph"], r["under"]["key"]))
    out = []
    for v, kids in sorted(held.items()):
        kids = set(kids) & set(views)
        if len(kids) >= SYSTEM_HOLDS and v not in rooted and not ({v} | kids) & placed:
            out.append((v, len(kids)))
    return out


def queue_discovery(store: Store, batch: int = BATCH) -> list[int]:
    """A job for each batch of open leads, each given once."""
    from nomos import sources

    given = {i for i, _ in _given_items(store, "discovery")}
    why = {
        lead["item"]: _named_by(lead) for lead in sources.leads(store) if lead["item"] not in given
    }
    return _item_batches(
        store,
        "discovery",
        lambda n: (
            f"{n} references to things no source describes. For each, find the source "
            "that would see it and ask for a run where that source is approved to look; say what "
            "you could not resolve, and complete the job."
        ),
        why,
        batch,
    )


def coverage_reasons(store: Store) -> dict[int, str]:
    """What Nomos cannot see, by item: leads that stayed open after discovery
    looked, and items a norm could not tell for some time."""
    from nomos import sources

    now = store.clock()
    looked = dict(
        store.conn.execute(
            "SELECT ji.item, max(j.finished_at) FROM agent_job_item ji "
            "JOIN agent_job j ON j.id = ji.job WHERE j.role = 'discovery' "
            "AND j.status = 'completed' GROUP BY ji.item"
        ).fetchall()
    )
    out: dict[int, str] = {}
    for lead in sources.leads(store):
        at = looked.get(lead["item"])
        if at and now - at >= sources.LEAD_PATIENCE:
            out[lead["item"]] = f"a lead still open after discovery looked on {at:%Y-%m-%d}"
    for item, norm, what, since in store.conn.execute(
        "SELECT item, norm, unknown, since FROM evaluation WHERE result = 'unknown' "
        "AND since <= %s ORDER BY item, norm",
        (now - sources.UNKNOWN_PATIENCE,),
    ):
        out.setdefault(
            item,
            f"{norm} cannot tell since {since:%Y-%m-%d}: {', '.join(what) or 'a fact'} not known",
        )
    return out


def queue_coverage(store: Store, batch: int = BATCH) -> list[int]:
    """A job for each batch of what Nomos cannot see, each given once per reason."""
    given = _given_items(store, "coverage")
    why = {i: w for i, w in coverage_reasons(store).items() if (i, w) not in given}
    return _item_batches(
        store,
        "coverage",
        lambda n: (
            f"{n} things Nomos cannot see well enough. For each, find why: a source that "
            "is stale, one that cannot read what a norm needs, or none that looks there. Ask for a "
            "run where a source is approved to look, propose a source change to Nomos's owners "
            "where none is, and complete the job."
        ),
        why,
        batch,
    )


def _usual(store: Store) -> list[dict]:
    """Settings most items of a kind share and some do not, that no norm
    reads: where a baseline may belong. Only true and false: a setting,
    not a name or a size."""
    from nomos import proposals, reconcile

    rows = store.conn.execute(
        "SELECT v.class, v.type, dp.name, dv.v, array_agg(v.id ORDER BY v.id) FROM item v "
        "JOIN fact_current f ON f.s = v.id AND f.g = v.g AND NOT f.o_is_item "
        "JOIN dict_predicate dp ON dp.id = f.p JOIN dict_value dv ON dv.id = f.o "
        "WHERE v.g = %s AND v.class NOT IN ('Person', 'Team', 'Lead', 'ExpectedControl', 'Exposure') "
        "AND dv.v IN ('true', 'false') GROUP BY 1, 2, 3, 4",
        (store.graph(reconcile.VIEW),),
    ).fetchall()
    by: dict[tuple, dict[bool, list[int]]] = {}
    for cls, typ, pred, val, ids in rows:
        by.setdefault((cls, typ, pred), {})[val == "true"] = ids
    out = []
    for (cls, typ, pred), vals in sorted(by.items()):
        stated = sum(len(v) for v in vals.values())
        usual, ids = max(vals.items(), key=lambda kv: len(kv[1]))
        if (stated < proposals.BASELINE_MIN or len(vals) < 2
                or len(ids) / stated < proposals.BASELINE_SHARE):  # fmt: skip
            continue
        if proposals._norms_reading(store, cls, typ, pred):
            continue
        out.append({"class": cls, "type": typ, "predicate": pred, "usual": usual,
                    "conform": len(ids), "stated": stated,
                    "items": sorted(i for v in vals.values() for i in v)})  # fmt: skip
    return out


def _unbound(store: Store) -> dict[int, str]:
    """Pallas's expectations, as items, of sub-controls with no binding in
    force for a class they are relevant to, and not said to be unbindable."""
    from nomos import controls, reconcile
    from nomos.collect import pallas

    bound = controls.in_force(store)
    unbindable = {r[0] for r in store.conn.execute("SELECT sub_control FROM unbindable")}
    out: dict[int, str] = {}
    for e in controls.expected(store):
        sub = e["sub_control"]
        missing = [c for c in e["relevant_to"] or [] if c not in bound.get(sub, {})]
        if sub in unbindable or not missing:
            continue
        view = reconcile.view_item(store, pallas.GRAPH, pallas.key_of(e["system"], sub))
        if view is not None:
            out[view] = f"{sub} has no binding for {', '.join(sorted(missing))}"
    return out


def norm_reasons(store: Store) -> tuple[dict[int, str], dict[int, str]]:
    """({finding: why}, {item: why}) for the norm role: findings whose owner
    disputes the norm, expectations with no binding, and usual settings."""
    from nomos import answers

    open_ = [r[0] for r in store.conn.execute("SELECT id FROM finding WHERE state = 'open'")]
    disputed = {
        f: "its owner disputes the norm"
        for f, st in answers.standing(store, open_).items()
        if st["dispute"]
    }
    items = _unbound(store)
    usual: dict[int, list[str]] = {}
    for u in _usual(store):
        kind = f"{u['class']}/{u['type']}"
        why = (f"usual: {u['predicate']} is {str(u['usual']).lower()} on {u['conform']} of "
               f"{u['stated']} {kind} items")  # fmt: skip
        for i in u["items"]:
            usual.setdefault(i, []).append(why)
    # An item may share more than one usual setting: each is said.
    for i, whys in usual.items():
        items.setdefault(i, "; ".join(whys))
    return disputed, items


def _queue_releases(store: Store) -> list[int]:
    """A norm job for each benchmark release not yet given, that adopted
    norms cite an earlier version of."""
    from nomos import benchmarks

    out = []
    for r in benchmarks.releases(store):
        if r["job"] is not None:
            continue
        norms = benchmarks.citing(store, r)
        if not norms:
            continue
        job = queue(store, "norm", benchmarks.describe(r, norms), [])
        store.conn.execute("UPDATE benchmark_release SET job = %s WHERE id = %s", (job, r["id"]))
        out.append(job)
    return out


def queue_norm(store: Store, batch: int = BATCH) -> list[int]:
    """A job for each benchmark release, and for each batch of disputes,
    unbound expectations and usual settings, each given once per reason."""
    out = _queue_releases(store)
    findings_why, items_why = norm_reasons(store)
    given_f, given_i = _given(store, "norm"), _given_items(store, "norm")
    work = [("f", f, w) for f, w in findings_why.items() if (f, w) not in given_f]
    work += [("i", i, w) for i, w in items_why.items() if (i, w) not in given_i]
    for n in range(0, len(work), batch):
        chunk = work[n : n + batch]
        fs = {x: w for k, x, w in chunk if k == "f"}
        job = queue(
            store,
            "norm",
            f"{len(chunk)} things that may need a norm or a binding: findings whose owner "
            "disputes the norm, expectations from Pallas with no binding, and settings most "
            "items of a kind share. For each, propose a binding where an adopted norm already "
            "checks it, a new or changed norm where none does and one should, a baseline where "
            "a usual setting ought to be kept, or nothing; then complete the job.",
            list(fs),
            fs,
        )
        with store.conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO agent_job_item (job, item, why) VALUES (%s, %s, %s)",
                [(job, x, w) for k, x, w in chunk if k == "i"],
            )
        out.append(job)
    return out


QUEUES = {
    "triage": queue_triage,
    "remediation": queue_remediation,
    "briefing": queue_briefing,
    "identity": queue_identity,
    "interpretation": queue_interpretation,
    "discovery": queue_discovery,
    "coverage": queue_coverage,
    "norm": queue_norm,
}


def queue_all(store: Store) -> dict[str, list[int]]:
    """Every role's new jobs."""
    return {role: q(store) for role, q in QUEUES.items()}


def get(store: Store, job: int) -> dict | None:
    row = store.conn.execute(
        "SELECT id, role, question, status, created_at, started_at, deadline, finished_at, "
        "backend, report, failure, run FROM agent_job WHERE id = %s",
        (job,),
    ).fetchone()
    if row is None:
        return None
    keys = (
        "id role question status created_at started_at deadline finished_at backend report "
        "failure run"
    ).split()
    return dict(zip(keys, row, strict=True))


def reasons(store: Store, job: int) -> dict[int, str | None]:
    return dict(
        store.conn.execute(
            "SELECT finding, why FROM agent_job_finding WHERE job = %s", (job,)
        ).fetchall()
    )


def findings(store: Store, job: int) -> list[int]:
    return [
        f
        for (f,) in store.conn.execute(
            "SELECT finding FROM agent_job_finding WHERE job = %s ORDER BY finding", (job,)
        ).fetchall()
    ]


def queued(store: Store, limit: int | None = None) -> list[int]:
    return [
        j
        for (j,) in store.conn.execute(
            "SELECT id FROM agent_job WHERE status = 'queued' ORDER BY id LIMIT %s", (limit,)
        ).fetchall()
    ]


def start(store: Store, job: int, backend: str, timeout: timedelta = TIMEOUT) -> dict:
    now = store.clock()
    row = store.conn.execute(
        "UPDATE agent_job SET status = 'running', started_at = %s, deadline = %s, backend = %s "
        "WHERE id = %s AND status = 'queued' RETURNING id",
        (now, now + timeout, backend, job),
    ).fetchone()
    if row is None:
        raise JobError(f"{ident(job)} is not queued")
    return get(store, job)


def running(store: Store, job: int) -> bool:
    """Whether the job's identity holds now: started, not ended, not past due."""
    row = store.conn.execute(
        "SELECT status, deadline FROM agent_job WHERE id = %s", (job,)
    ).fetchone()
    return bool(row and row[0] == "running" and store.clock() < row[1])


def complete(store: Store, job: int, report: dict) -> None:
    row = store.conn.execute(
        "UPDATE agent_job SET status = 'completed', finished_at = %s, report = %s "
        "WHERE id = %s AND status = 'running' RETURNING id",
        (store.clock(), Jsonb(report), job),
    ).fetchone()
    if row is None:
        raise JobError(f"{ident(job)} is not running")


def fail(store: Store, job: int, reason: str) -> None:
    """End a job that did not complete. Its identity lapses with it."""
    store.conn.execute(
        "UPDATE agent_job SET status = 'failed', finished_at = %s, failure = %s "
        "WHERE id = %s AND status IN ('queued', 'running')",
        (store.clock(), reason[:2000], job),
    )


def listing(store: Store, limit: int = 50) -> list[dict]:
    """The latest jobs, with what each left in the ledger."""
    rows = store.conn.execute(
        "SELECT j.id, j.role, j.status, j.created_at, j.finished_at, j.backend, j.report, "
        "j.failure, "
        "(SELECT count(*) FROM agent_job_finding WHERE job = j.id), "
        "(SELECT count(*) FROM tool_call WHERE subject = 'job:' || j.id), "
        "(SELECT count(*) FROM finding_group WHERE job = j.id), "
        "(SELECT count(*) FROM briefing WHERE job = j.id) "
        "FROM agent_job j ORDER BY j.id DESC LIMIT %s",
        (limit,),
    ).fetchall()
    keys = (
        "id role status created_at finished_at backend report failure findings calls groups "
        "briefings"
    ).split()
    return [dict(zip(keys, r, strict=True)) for r in rows]
