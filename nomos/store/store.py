"""The fact store: temporal quads in PostgreSQL.

Collectors hand over assertions under a run. A full run says "this is
everything I can see in these scopes": what it does not mention is closed.
A diff run says only what was added and removed. A run that does not
complete adds what it saw and closes nothing.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from typing import NamedTuple

import psycopg
from psycopg.types.json import Jsonb


class Assertion(NamedTuple):
    """One statement from a collector, in the source's own terms."""

    op: str  # '+' or '-'
    s_key: str
    s_class: str
    s_type: str
    s_scope: str
    p: str
    o_is_item: bool
    o: str


class Fact(NamedTuple):
    predicate: str
    o_is_item: bool
    o: str  # the value, or the object item's key
    valid_from: datetime


@dataclass
class RunStats:
    run: int
    complete: bool
    staged: int = 0
    opened: int = 0
    closed: int = 0
    new_items: int = 0
    timings: dict[str, float] = field(default_factory=dict)


class _Timed:
    """A cursor that records how long each statement took, by its first words."""

    def __init__(self, cur: psycopg.Cursor, into: dict[str, float]):
        self._cur = cur
        self._into = into

    def execute(self, query, params=None):
        t = time.perf_counter()
        try:
            return self._cur.execute(query, params)
        finally:
            key = " ".join(str(query).split()[:5])
            self._into[key] = self._into.get(key, 0.0) + time.perf_counter() - t

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount


def _now() -> datetime:
    return datetime.now(UTC)


class Store:
    def __init__(self, dsn: str, clock: Callable[[], datetime] = _now):
        self.dsn = dsn
        self.clock = clock
        self.conn = psycopg.connect(dsn, autocommit=True)
        self._graphs: dict[str, int] = {}

    def close(self) -> None:
        self.conn.close()

    # -- schema ------------------------------------------------------------

    def init_schema(self) -> None:
        sql = resources.files("nomos.store").joinpath("schema.sql").read_text()
        self.conn.execute(sql)

    def drop_schema(self) -> None:
        self.conn.execute(
            "DROP TABLE IF EXISTS structure_gone, external_connection, feed_grant, eval_result, source_def, channel_reply, schedule_run, digest, message, notify_pref, verb_mapping, type_mapping, instance_log, document, benchmark_release, run_request, source_scope, source_owner, proposal, agent_job_item, briefing, finding_group_member, finding_group, agent_job_finding, agent_job, draft, change_record, remediation_step, remediation, auto_exclusion, action_stop, action_automatic, action_enabled, severity_rule, unbindable, binding_version, binding, tool_call, team_lead, decision, role, finding_answer, norm_owner, route_log, feed_log, view_edge, system_member, system, predicate_source, "
            "view_conflict, view_of, view_anchor, identity_doubt, "
            "identity_link, identity_key, identity_rule, precedence, source, dirty_item, "
            "finding_event, finding_cite, finding, evaluation, norm, "
            "thinning_log, stage, profile_member, profile, fact_history, "
            "fact_current, item_unseen, scope_seen, run, item, dict_value, dict_predicate, "
            "dict_graph CASCADE"
        )
        self.conn.execute("DROP SEQUENCE IF EXISTS feed_event_seq")
        # Staging tables left behind by runs that never finished.
        left = self.conn.execute(
            "SELECT relname FROM pg_class WHERE relkind = 'r' AND relname ~ '^stage_[0-9]+$'"
        ).fetchall()
        for (name,) in left:
            self.conn.execute(f"DROP TABLE IF EXISTS {name}")
        self._graphs.clear()

    def _ensure_history_partition(self, at: datetime) -> None:
        first = at.astimezone(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        nxt = (
            first.replace(year=first.year + 1, month=1)
            if first.month == 12
            else first.replace(month=first.month + 1)
        )
        name = f"fact_history_{first:%Y_%m}"
        self.conn.execute(
            f"CREATE TABLE IF NOT EXISTS {name} PARTITION OF fact_history "
            f"FOR VALUES FROM ('{first.isoformat()}') TO ('{nxt.isoformat()}')"
        )

    def graph(self, name: str) -> int:
        if name not in self._graphs:
            row = self.conn.execute(
                "INSERT INTO dict_graph (name) VALUES (%s) "
                "ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
                (name,),
            ).fetchone()
            self._graphs[name] = row[0]
        return self._graphs[name]

    # -- runs --------------------------------------------------------------

    def begin_run(
        self,
        graph: str,
        scopes: list[str],
        kind: str = "full",
        observed_at: datetime | None = None,
        uncovered: Iterable[str] = (),
        uncovered_items: Mapping[str, Iterable[str]] | None = None,
    ) -> int:
        """Start a run. `uncovered` names predicates the source would not
        show this time: a full run leaves facts under them as they were.
        `uncovered_items` does the same for single items, by key: what the
        source could not read of that item alone."""
        now = self.clock()
        per_item = {k: sorted(set(v)) for k, v in (uncovered_items or {}).items() if v}
        row = self.conn.execute(
            "INSERT INTO run (g, kind, scopes, observed_at, started_at, uncovered, "
            "uncovered_items) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                self.graph(graph),
                kind,
                scopes,
                observed_at or now,
                now,
                sorted(set(uncovered)),
                Jsonb(per_item),
            ),
        ).fetchone()
        # Each run stages into a table of its own, dropped when it finishes:
        # staging never bloats, runs do not contend, and the planner sees the
        # run's own statistics.
        self.conn.execute(f"CREATE UNLOGGED TABLE stage_{row[0]} (LIKE stage INCLUDING DEFAULTS)")
        return row[0]

    def stage(self, run: int, assertions: Iterable[Assertion]) -> int:
        n = 0
        with self.conn.cursor() as cur:
            with cur.copy(
                f"COPY stage_{run} (run, op, s_key, s_class, s_type, s_scope, p, o_is_item, o) FROM STDIN"
            ) as copy:
                for a in assertions:
                    copy.write_row((run, *a))
                    n += 1
        return n

    def stage_text(self, run: int, block: str) -> None:
        """Stage pre-formatted COPY text (tab-separated, without the run
        column). For bulk loads where building rows one by one is the cost."""
        with self.conn.cursor() as cur:
            with cur.copy(
                f"COPY stage_{run} (run, op, s_key, s_class, s_type, s_scope, p, o_is_item, o) FROM STDIN"
            ) as copy:
                prefix = f"{run}\t"
                copy.write(prefix + block.replace("\n", "\n" + prefix))

    def finish_run(self, run: int, complete: bool = True) -> RunStats:
        """Apply what the run staged, in one transaction."""
        now = self.clock()
        self._ensure_history_partition(now)
        stats = RunStats(run=run, complete=complete)
        with self.conn.transaction():
            cur = _Timed(self.conn.cursor(), stats.timings)
            # A run is always small beside the store, and the store's planner
            # statistics lag behind a store that is being filled. So nothing
            # here is left to the planner's judgement of table sizes: ids are
            # resolved by scalar lookups on unique indexes, and the closing
            # deletes are forced onto index paths.
            cur.execute("SET LOCAL jit = off")
            g, kind, scopes, observed_at, uncovered, per_item = cur.execute(
                "SELECT g, kind, scopes, observed_at, uncovered, uncovered_items FROM run "
                "WHERE id = %s",
                (run,),
            ).fetchone()

            # The rest of this method reads the run's own staging table.
            cur.execute(f"ANALYZE stage_{run}")
            cur.execute(f"CREATE TEMP VIEW stage_now AS SELECT * FROM stage_{run}")
            stats.staged = cur.execute("SELECT count(*) FROM stage_now").fetchone()[0]

            # Dictionaries.
            cur.execute(
                "INSERT INTO dict_predicate (name) SELECT DISTINCT p FROM stage_now WHERE run = %s "
                "ON CONFLICT DO NOTHING",
                (run,),
            )
            cur.execute(
                "INSERT INTO dict_value (v) SELECT DISTINCT o FROM stage_now "
                "WHERE run = %s AND NOT o_is_item ON CONFLICT DO NOTHING",
                (run,),
            )
            # Subjects, as described by this source.
            cur.execute(
                "INSERT INTO item (g, key, class, type, scope, first_seen) "
                "SELECT DISTINCT ON (s_key) %s, s_key, s_class, s_type, s_scope, %s "
                "FROM stage_now WHERE run = %s "
                "ON CONFLICT (g, key) DO UPDATE SET class = EXCLUDED.class, "
                "type = EXCLUDED.type, scope = EXCLUDED.scope "
                "WHERE item.class = 'Lead'",
                (g, observed_at, run),
            )
            stats.new_items = cur.rowcount
            # Objects named but not described: leads.
            cur.execute(
                "INSERT INTO item (g, key, class, type, scope, first_seen) "
                "SELECT DISTINCT %s, o, 'Lead', 'lead', '', %s FROM stage_now "
                "WHERE run = %s AND o_is_item ON CONFLICT (g, key) DO NOTHING",
                (g, observed_at, run),
            )
            stats.new_items += cur.rowcount

            # Resolve to integers. Each id is a scalar lookup on a unique index.
            cur.execute("DROP TABLE IF EXISTS resolved")
            cur.execute(
                "CREATE TEMP TABLE resolved ON COMMIT DROP AS "
                "SELECT DISTINCT st.op, "
                "  (SELECT id FROM item WHERE g = %(g)s AND key = st.s_key) AS s, "
                "  (SELECT id FROM dict_predicate WHERE name = st.p) AS p, "
                "  st.o_is_item, "
                "  CASE WHEN st.o_is_item "
                "    THEN (SELECT id FROM item WHERE g = %(g)s AND key = st.o) "
                "    ELSE (SELECT id FROM dict_value WHERE v = st.o) END AS o "
                "FROM stage_now st",
                {"g": g},
            )
            cur.execute("CREATE INDEX ON resolved (s, p, o_is_item, o)")
            cur.execute("ANALYZE resolved")

            # Open what is new.
            cur.execute(
                "INSERT INTO predicate_source (g, p) SELECT DISTINCT %s::int, p FROM resolved "
                "WHERE op = '+' ON CONFLICT DO NOTHING",
                (g,),
            )
            # Every record a run changes is queued for the reconciler.
            stats.opened = cur.execute(
                "WITH opened AS ("
                "  INSERT INTO fact_current (s, p, g, o_is_item, o, valid_from, recorded_at, run) "
                "  SELECT r.s, r.p, %s, r.o_is_item, r.o, %s, %s, %s FROM resolved r "
                "  WHERE r.op = '+' ON CONFLICT DO NOTHING RETURNING s), "
                "queued AS (INSERT INTO dirty_item SELECT DISTINCT s FROM opened "
                "  ON CONFLICT DO NOTHING) "
                "SELECT count(*) FROM opened",
                (g, observed_at, now, run),
            ).fetchone()[0]

            # Close what is gone.
            cur.execute("SET LOCAL enable_seqscan = off")
            cur.execute("SET LOCAL enable_hashjoin = off")
            cur.execute("SET LOCAL enable_mergejoin = off")
            if kind == "diff":
                cur.execute(
                    "WITH gone AS ("
                    "  DELETE FROM fact_current f USING resolved r "
                    "  WHERE r.op = '-' AND f.g = %s AND f.s = r.s AND f.p = r.p "
                    "    AND f.o_is_item = r.o_is_item AND f.o = r.o RETURNING f.*), "
                    "queued AS (INSERT INTO dirty_item SELECT DISTINCT s FROM gone "
                    "  ON CONFLICT DO NOTHING) "
                    "INSERT INTO fact_history SELECT s, p, g, o_is_item, o, valid_from, "
                    "  %s, %s, recorded_at, %s, run, %s FROM gone",
                    (g, observed_at, observed_at, now, run),
                )
                stats.closed = cur.rowcount
            elif complete:
                # What the run could not read, it cannot say is gone.
                blind = [
                    r[0]
                    for r in cur.execute(
                        "SELECT id FROM dict_predicate WHERE name = ANY(%s)", (uncovered,)
                    )
                ]
                cur.execute("DROP TABLE IF EXISTS scope_items")
                cur.execute(
                    "CREATE TEMP TABLE scope_items ON COMMIT DROP AS "
                    "SELECT id, scope FROM item WHERE g = %s AND scope = ANY(%s)",
                    (g, scopes),
                )
                cur.execute("CREATE INDEX ON scope_items (id)")
                cur.execute("ANALYZE scope_items")
                # What it could not read of single items, it cannot say is
                # gone of those items either.
                cur.execute("DROP TABLE IF EXISTS item_blind")
                cur.execute(
                    "CREATE TEMP TABLE item_blind ON COMMIT DROP AS "
                    "SELECT i.id AS s, i.scope, dp.id AS p, e.p AS name "
                    "FROM jsonb_each(%s::jsonb) AS j(key, preds) "
                    "CROSS JOIN LATERAL jsonb_array_elements_text(j.preds) AS e(p) "
                    "JOIN item i ON i.g = %s AND i.key = j.key AND i.scope = ANY(%s) "
                    "LEFT JOIN dict_predicate dp ON dp.name = e.p",
                    (Jsonb(per_item), g, scopes),
                )
                cur.execute("CREATE INDEX ON item_blind (s, p)")
                cur.execute(
                    "WITH gone AS ("
                    "  DELETE FROM fact_current f USING scope_items i "
                    "  WHERE f.g = %(g)s AND f.s = i.id AND f.p <> ALL(%(blind)s) "
                    "    AND NOT EXISTS (SELECT 1 FROM item_blind b WHERE b.s = f.s AND b.p = f.p) "
                    "    AND NOT EXISTS (SELECT 1 FROM resolved r WHERE r.s = f.s AND r.p = f.p "
                    "                    AND r.o_is_item = f.o_is_item AND r.o = f.o) "
                    "  RETURNING f.*, i.scope), "
                    "queued AS (INSERT INTO dirty_item SELECT DISTINCT s FROM gone "
                    "  ON CONFLICT DO NOTHING) "
                    "INSERT INTO fact_history SELECT gone.s, gone.p, gone.g, gone.o_is_item, "
                    "  gone.o, gone.valid_from, "
                    "  greatest(gone.valid_from, coalesce(ss.last_seen, gone.valid_from)), "
                    "  %(observed)s, gone.recorded_at, %(now)s, gone.run, %(run)s "
                    "FROM gone LEFT JOIN scope_seen ss ON ss.g = gone.g AND ss.scope = gone.scope",
                    {
                        "g": g,
                        "observed": observed_at,
                        "now": now,
                        "run": run,
                        "blind": blind,
                    },
                )
                stats.closed = cur.rowcount
                cur.execute(
                    "INSERT INTO scope_seen (g, scope, last_seen, run, uncovered) "
                    "SELECT %s, unnest(%s::text[]), %s, %s, %s "
                    "ON CONFLICT (g, scope) DO UPDATE SET last_seen = EXCLUDED.last_seen, "
                    "run = EXCLUDED.run, uncovered = EXCLUDED.uncovered",
                    (g, scopes, observed_at, run, uncovered),
                )
                cur.execute("DELETE FROM item_unseen WHERE g = %s AND scope = ANY(%s)", (g, scopes))
                cur.execute(
                    "INSERT INTO item_unseen (item, g, scope, uncovered) "
                    "SELECT s, %s, min(scope), array_agg(DISTINCT name ORDER BY name) "
                    "FROM item_blind GROUP BY s",
                    (g,),
                )

            cur.execute("DROP VIEW stage_now")
            cur.execute(f"DROP TABLE stage_{run}")
            cur.execute(
                "UPDATE run SET finished_at = %s, complete = %s WHERE id = %s",
                (now, complete, run),
            )
        return stats

    def collect(
        self,
        graph: str,
        scopes: list[str],
        assertions: Iterable[Assertion],
        kind: str = "full",
        complete: bool = True,
        observed_at: datetime | None = None,
        uncovered: Iterable[str] = (),
        uncovered_items: Mapping[str, Iterable[str]] | None = None,
    ) -> RunStats:
        run = self.begin_run(graph, scopes, kind, observed_at, uncovered, uncovered_items)
        self.stage(run, assertions)
        return self.finish_run(run, complete)

    # -- profiles ----------------------------------------------------------

    def add_profile(self, hash_: str, kind: str, members: Iterable[tuple[str, str]]) -> bool:
        """Store a content-addressed set once. Returns False if already held."""
        members = list(members)
        with self.conn.transaction():
            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO profile (hash, kind, member_count, first_seen) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (hash_, kind, len(members), self.clock()),
            )
            if cur.rowcount == 0:
                return False
            preds = sorted({p for p, _ in members})
            vals = sorted({o for _, o in members})
            cur.execute(
                "INSERT INTO dict_predicate (name) SELECT unnest(%s::text[]) ON CONFLICT DO NOTHING",
                (preds,),
            )
            cur.execute(
                "INSERT INTO dict_value (v) SELECT unnest(%s::text[]) ON CONFLICT DO NOTHING",
                (vals,),
            )
            cur.execute(
                "INSERT INTO profile_member (hash, p, o) "
                "SELECT %s, dp.id, dv.id FROM unnest(%s::text[], %s::text[]) AS m(p, o) "
                "JOIN dict_predicate dp ON dp.name = m.p JOIN dict_value dv ON dv.v = m.o "
                "ON CONFLICT DO NOTHING",
                (hash_, [p for p, _ in members], [o for _, o in members]),
            )
        return True

    # -- reads -------------------------------------------------------------

    def item_id(self, graph: str, key: str) -> int | None:
        row = self.conn.execute(
            "SELECT id FROM item WHERE g = %s AND key = %s", (self.graph(graph), key)
        ).fetchone()
        return row[0] if row else None

    _SELECT = (
        "SELECT dp.name, f.o_is_item, coalesce(oi.key, dv.v), f.valid_from "
        "FROM {src} f JOIN dict_predicate dp ON dp.id = f.p "
        "LEFT JOIN item oi ON f.o_is_item AND oi.id = f.o "
        "LEFT JOIN dict_value dv ON NOT f.o_is_item AND dv.id = f.o "
        "WHERE f.s = %(s)s"
    )

    def facts(
        self,
        item: int,
        valid_at: datetime | None = None,
        known_at: datetime | None = None,
    ) -> list[Fact]:
        """The facts about an item.

        With no arguments: what is held now. `valid_at` asks what was true at
        that instant; `known_at` asks what Nomos held at that instant. Given
        both, it is what Nomos believed at `known_at` about `valid_at`.
        """
        if valid_at is None and known_at is None:
            rows = self.conn.execute(self._SELECT.format(src="fact_current"), {"s": item})
            return sorted(Fact(*r) for r in rows)
        known = known_at or self.clock()
        valid = valid_at or known
        args = {"s": item, "valid": valid, "known": known}
        current = (
            self._SELECT.format(src="fact_current")
            + " AND f.valid_from <= %(valid)s AND f.recorded_at <= %(known)s"
        )
        # A history row was believed open until it was superseded; after that
        # it is known to have ended somewhere up to valid_to_high.
        history = (
            self._SELECT.format(src="fact_history")
            + " AND f.valid_from <= %(valid)s AND f.recorded_at <= %(known)s"
            + " AND (%(known)s < f.superseded_at OR %(valid)s < f.valid_to_high)"
        )
        rows = self.conn.execute(f"{current} UNION ALL {history}", args)
        return sorted(Fact(*r) for r in rows)

    def scope_facts(
        self,
        graph: str,
        scope: str,
        valid_at: datetime | None = None,
        known_at: datetime | None = None,
    ) -> dict[str, list[Fact]]:
        """The facts about every item of a scope, by item key, in one query.

        The instants mean what they mean in `facts`. An item is taken to
        belong to the scope it is in now; items with no fact at the instant
        are left out.
        """
        g = self.graph(graph)
        items = dict(
            self.conn.execute(
                "SELECT id, key FROM item WHERE scope = %s AND g = %s", (scope, g)
            ).fetchall()
        )
        # The object is looked up in one table or the other, never both.
        select = (
            "SELECT f.s, dp.name, f.o_is_item, coalesce(oi.key, dv.v), f.valid_from "
            "FROM unnest(%(ids)s::bigint[]) AS i(id) JOIN {src} f ON f.s = i.id "
            "JOIN dict_predicate dp ON dp.id = f.p "
            "LEFT JOIN item oi ON oi.id = CASE WHEN f.o_is_item THEN f.o END "
            "LEFT JOIN dict_value dv ON dv.id = CASE WHEN NOT f.o_is_item THEN f.o END "
            "WHERE true"
        )
        args: dict = {"ids": list(items)}
        if valid_at is None and known_at is None:
            q = select.format(src="fact_current")
        else:
            known = known_at or self.clock()
            args |= {"valid": valid_at or known, "known": known}
            then = " AND f.valid_from <= %(valid)s AND f.recorded_at <= %(known)s"
            q = (
                select.format(src="fact_current")
                + then
                + " UNION ALL "
                + select.format(src="fact_history")
                + then
                + " AND (%(known)s < f.superseded_at OR %(valid)s < f.valid_to_high)"
            )
        out: dict[str, list[Fact]] = {}
        with self.conn.transaction():
            # One index probe per item, whatever the planner thinks of a
            # store that is being filled (STACK 5). Compiling the plan costs
            # more than running it.
            for setting in (
                "enable_seqscan = off",
                "enable_hashjoin = off",
                "enable_mergejoin = off",
                "max_parallel_workers_per_gather = 0",
                "jit = off",
            ):
                self.conn.execute(f"SET LOCAL {setting}")
            for s, *fact in self.conn.execute(q, args):
                out.setdefault(items[s], []).append(Fact(*fact))
        for facts in out.values():
            facts.sort()
        return out

    def select_items(
        self, graph: str, class_: str | None = None, type_: str | None = None
    ) -> list[tuple]:
        """Items of one graph, of a class or type, that have any fact now:
        (id, key, class, type, scope, graph id)."""
        q = (
            "SELECT i.id, i.key, i.class, i.type, i.scope, i.g FROM item i "
            "WHERE i.g = %s AND EXISTS (SELECT 1 FROM fact_current f WHERE f.s = i.id)"
        )
        args: list = [self.graph(graph)]
        if class_:
            q += " AND i.class = %s"
            args.append(class_)
        if type_:
            q += " AND i.type = %s"
            args.append(type_)
        return self.conn.execute(q + " ORDER BY i.id", args).fetchall()

    def attributes(self, items: list[int], predicates: list[str]) -> dict[int, dict[str, list]]:
        """The current facts of many items under the named predicates:
        {item: {predicate: [(value or key, o_is_item, value id, valid_from)]}}."""
        out: dict[int, dict[str, list]] = {}
        if not items or not predicates:
            return out
        with self.conn.transaction():
            for setting in ("enable_seqscan = off", "enable_hashjoin = off", "jit = off"):
                self.conn.execute(f"SET LOCAL {setting}")
            rows = self.conn.execute(
                "SELECT f.s, dp.name, coalesce(oi.key, dv.v), f.o_is_item, f.o, f.valid_from "
                "FROM unnest(%s::bigint[]) AS i(id) JOIN fact_current f ON f.s = i.id "
                "JOIN dict_predicate dp ON dp.id = f.p AND dp.name = ANY(%s) "
                "LEFT JOIN item oi ON oi.id = CASE WHEN f.o_is_item THEN f.o END "
                "LEFT JOIN dict_value dv ON dv.id = CASE WHEN NOT f.o_is_item THEN f.o END "
                "ORDER BY 1, 2, 3",
                (items, predicates),
            )
            for s, p, *rest in rows:
                out.setdefault(s, {}).setdefault(p, []).append(tuple(rest))
        return out

    def item_coverage(self, items: Iterable[int]) -> dict[int, set[str]]:
        """For each of these source records that the last read of its scope
        could read only in part: the predicates it could not read of it."""
        return {
            item: set(unc)
            for item, unc in self.conn.execute(
                "SELECT item, uncovered FROM item_unseen WHERE item = ANY(%s)", (list(items),)
            )
        }

    def coverage(self) -> dict[tuple[int, str], tuple[datetime, list[str]]]:
        """For each (graph id, scope) ever read whole: when it was last read
        and which predicates that read could not see."""
        return {
            (g, scope): (seen, unc)
            for g, scope, seen, unc in self.conn.execute(
                "SELECT g, scope, last_seen, uncovered FROM scope_seen"
            )
        }

    def history(self, item: int, predicate: str | None = None) -> list[tuple]:
        """Every version of an item's facts, oldest first:
        (predicate, value or key, valid_from, valid_to_low, valid_to_high,
        recorded_at, run, the run's graph, o_is_item). A version still
        current has no end. On a reconciled item the run is the source run
        the winning value came from."""
        cond = " AND dp.name = %(p)s" if predicate else ""
        q = (
            "SELECT dp.name, coalesce(oi.key, dv.v), f.valid_from, {low}, {high}, "
            "f.recorded_at, f.run, rg.name, f.o_is_item "
            "FROM {src} f JOIN dict_predicate dp ON dp.id = f.p "
            "LEFT JOIN item oi ON f.o_is_item AND oi.id = f.o "
            "LEFT JOIN dict_value dv ON NOT f.o_is_item AND dv.id = f.o "
            "LEFT JOIN run r ON r.id = f.run LEFT JOIN dict_graph rg ON rg.id = r.g "
            "WHERE f.s = %(s)s" + cond
        )
        rows = self.conn.execute(
            q.format(src="fact_history", low="f.valid_to_low", high="f.valid_to_high")
            + " UNION ALL "
            + q.format(src="fact_current", low="NULL::timestamptz", high="NULL::timestamptz")
            + " ORDER BY 3, 1",
            {"s": item, "p": predicate},
        )
        return rows.fetchall()

    # -- thinning ------------------------------------------------------------

    def thin(self, before: datetime) -> dict[str, int]:
        """Reduce high-churn predicates to their state once a day (DESIGN 5.6).

        Applies to whole monthly partitions of history that end at or before
        `before`. A version of a churn-marked predicate is dropped if it both
        began after a UTC midnight and ended before the next, so it was never
        the state at any midnight; everything else is kept. Each partition is rewritten and
        swapped, not deleted from, and what was done is recorded. A version
        that a finding cites is kept whatever its length.
        """
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS thinning_log (partition text, upto timestamptz, "
            "rows_before bigint, rows_after bigint, at timestamptz)"
        )
        parts = self.conn.execute(
            "SELECT c.relname, pg_get_expr(c.relpartbound, c.oid) FROM pg_inherits i "
            "JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent "
            "WHERE p.relname = 'fact_history' ORDER BY 1"
        ).fetchall()
        done = self.conn.execute("SELECT partition FROM thinning_log").fetchall()
        done = {d[0] for d in done}
        out = {"partitions": 0, "rows_before": 0, "rows_after": 0}
        for name, bound in parts:
            # bound reads: FOR VALUES FROM ('...') TO ('...')
            upper = datetime.fromisoformat(bound.split("TO ('")[1].split("')")[0].replace(" ", "T"))
            if upper > before or name in done:
                continue
            with self.conn.transaction():
                cur = self.conn.cursor()
                cur.execute(f"LOCK TABLE {name} IN ACCESS EXCLUSIVE MODE")
                n_before = cur.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                cur.execute(f"CREATE TABLE {name}_thin (LIKE {name} INCLUDING DEFAULTS)")
                cur.execute(
                    f"INSERT INTO {name}_thin SELECT h.* FROM {name} h "
                    "JOIN dict_predicate dp ON dp.id = h.p "
                    "WHERE EXISTS (SELECT 1 FROM finding_cite c WHERE c.s = h.s AND c.p = h.p "
                    "  AND c.valid_from = h.valid_from AND c.o = h.o AND c.o_is_item = h.o_is_item) "
                    "OR NOT (dp.churn AND "
                    "  (h.valid_from AT TIME ZONE 'UTC')::date = "
                    "  (h.valid_to_high AT TIME ZONE 'UTC')::date AND "
                    "  h.valid_from <> date_trunc('day', h.valid_from AT TIME ZONE 'UTC') "
                    "    AT TIME ZONE 'UTC')"
                )
                n_after = cur.rowcount
                cur.execute(f"ALTER TABLE fact_history DETACH PARTITION {name}")
                cur.execute(f"DROP TABLE {name}")
                cur.execute(f"ALTER TABLE {name}_thin RENAME TO {name}")
                cur.execute(f"ALTER TABLE fact_history ATTACH PARTITION {name} {bound}")
                cur.execute(
                    "INSERT INTO thinning_log VALUES (%s, %s, %s, %s, %s)",
                    (name, upper, n_before, n_after, self.clock()),
                )
            out["partitions"] += 1
            out["rows_before"] += n_before
            out["rows_after"] += n_after
        return out

    def mark_churn(self, predicate: str, churn: bool = True) -> None:
        self.conn.execute(
            "INSERT INTO dict_predicate (name, churn) VALUES (%s, %s) "
            "ON CONFLICT (name) DO UPDATE SET churn = EXCLUDED.churn",
            (predicate, churn),
        )

    def last_seen(self, item: int) -> datetime | None:
        """When the item's scope was last covered by a complete full run."""
        row = self.conn.execute(
            "SELECT ss.last_seen FROM item i JOIN scope_seen ss "
            "ON ss.g = i.g AND ss.scope = i.scope WHERE i.id = %s",
            (item,),
        ).fetchone()
        return row[0] if row else None

    def leads(self, graph: str) -> list[str]:
        rows = self.conn.execute(
            "SELECT key FROM item WHERE g = %s AND class = 'Lead' ORDER BY key",
            (self.graph(graph),),
        )
        return [r[0] for r in rows]

    def counts(self) -> dict[str, int]:
        out = {}
        for t in (
            "item",
            "fact_current",
            "fact_history",
            "dict_value",
            "profile",
            "profile_member",
        ):
            out[t] = self.conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
        return out
