"""Running Nomos on its own (STACK 92).

Everything Nomos does is a command: reading a source, reconciling,
evaluating, routing findings, telling people, queuing and running agents'
jobs, applying and verifying remediations. The scheduler runs them on a
timetable, from a file:

    [[source]]
    name = "github nomos"
    every = "6h"
    run = ["collect", "github", "acme/nomos"]

    [cycle]
    every = "15m"
    steps = [
      ["reconcile"],
      ["evaluate"],
      ["route", "--channel", "github-issues", "--repo", "acme/security"],
      ["notify"],
      ["agents", "queue"],
      ["actuate"],
    ]

A source is read when it is due; each has its own cadence, as each source
changes and costs differently. A source that names the graph it writes
(`graph = "observed/aws"`) is also read as soon as someone asks for a run
of it (`request_run`, sources.py), once for each request: with its
`on_request` command for each scope asked for, `{scope}` filled in, or
else with its `run`. Agents do not collect; this is how what they ask for
gets read without waiting for the cadence (STACK 95). Sources may also be
kept in the database, set by a Nomos owner in person (STACK 101); they are
read with the file's, and each may only run a collector. The cycle's steps run in order when it is
due, and also as soon as a source has been read since the cycle last ran,
so that what is read is judged and told without waiting.

Each task runs as its own process (`python -m nomos.cli <argv>`), with a
timeout, so one that hangs or fails stops nothing else: a failed step is
recorded and the cycle goes on. Every run is kept (`schedule_run`): when,
how it ended and the end of what it printed. One that fails `FAILING`
times in a row is a message to Nomos's owners (notify.py), since nothing
else would tell anyone that Nomos has stopped seeing or judging something.

One scheduler runs at a time: it holds a database lock while it runs.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta

from psycopg.types.json import Jsonb

from nomos.store import Store

CYCLE = "cycle"
DEFAULT_TIMEOUT = timedelta(hours=1)
FAILING = 3  # runs in a row that make a task failing, told to Nomos's owners
OUTPUT = 4000  # characters of a run's output kept, from its end
TICK = 30.0  # seconds between looks at what is due
LOCK = 0x6E6F6D6F73  # pg advisory lock: one scheduler at a time ("nomos")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


class ScheduleError(ValueError):
    pass


def duration(text: str) -> timedelta:
    """`90s`, `15m`, `6h`, `1d`, or several together: `1h30m`."""
    parts = re.findall(r"(\d+)\s*([smhd])", text.strip())
    if not parts or "".join(f"{n}{u}" for n, u in parts) != re.sub(r"\s", "", text):
        raise ScheduleError(f"{text!r}: a duration is like 90s, 15m, 6h or 1d")
    return sum((timedelta(**{_UNITS[u]: int(n)}) for n, u in parts), timedelta())


@dataclass
class Task:
    name: str
    every: timedelta
    steps: list[list[str]]
    timeout: timedelta = DEFAULT_TIMEOUT
    # The graph the source writes, whose run requests it answers.
    graph: str | None = None
    # The command for one requested scope, with `{scope}` in it.
    on_request: list[str] | None = None


REQUESTED = " requested"  # a source's runs for requests are kept under its name and this
SCOPE = "{scope}"


@dataclass
class Schedule:
    sources: list[Task] = field(default_factory=list)
    cycle: Task | None = None


def _argv(v, where: str) -> list[str]:
    if not (isinstance(v, list) and v and all(isinstance(a, str) for a in v)):
        raise ScheduleError(f"{where}: a command is a list of strings, as after `nomos`")
    if v[0] in ("schedule", "serve", "serve-feeds", "mcp-job"):
        raise ScheduleError(f"{where}: `nomos {v[0]}` is not a scheduled task")
    return list(v)


def parse(data: dict) -> Schedule:
    unknown = set(data) - {"source", CYCLE}
    if unknown:
        raise ScheduleError(f"unknown sections: {', '.join(sorted(unknown))}")
    out, names = Schedule(), set()
    for i, s in enumerate(data.get("source", [])):
        where = f"source {i + 1}"
        keys = {"name", "every", "run", "timeout", "graph", "on_request"}
        if set(s) - keys or not {"name", "every", "run"} <= set(s):
            raise ScheduleError(
                f"{where}: a source has name, every, run and maybe timeout, graph and on_request"
            )
        if s["name"] in names or s["name"] == CYCLE or s["name"].endswith(REQUESTED):
            raise ScheduleError(f"{where}: {s['name']!r} is named twice")
        names.add(s["name"])
        on_request = None
        if "on_request" in s:
            on_request = _argv(s["on_request"], f"{where} on_request")
            if "graph" not in s or not any(SCOPE in a for a in on_request):
                raise ScheduleError(f"{where}: on_request needs graph, and {SCOPE} in it")
        out.sources.append(Task(s["name"], duration(s["every"]), [_argv(s["run"], where)],
                                duration(s.get("timeout", "1h")), s.get("graph"),
                                on_request))  # fmt: skip
    if CYCLE in data:
        c = data[CYCLE]
        if set(c) - {"every", "steps", "timeout"} or not {"every", "steps"} <= set(c):
            raise ScheduleError("cycle: it has every, steps and maybe timeout (for each step)")
        steps = [_argv(s, f"cycle step {i + 1}") for i, s in enumerate(c["steps"])]
        if not steps:
            raise ScheduleError("cycle: no steps")
        out.cycle = Task(CYCLE, duration(c["every"]), steps, duration(c.get("timeout", "1h")))
    if not out.sources and out.cycle is None:
        raise ScheduleError("nothing to run: no source and no cycle")
    return out


def load(path: str) -> Schedule:
    with open(path, "rb") as f:
        return parse(tomllib.load(f))


# -- running -------------------------------------------------------------------------

Runner = Callable[[list[str], float], tuple[int | None, str]]


def subprocess_runner(argv: list[str], timeout: float) -> tuple[int | None, str]:
    """`nomos <argv>` as its own process. None for an exit code: timed out."""
    try:
        done = subprocess.run(
            [sys.executable, "-m", "nomos.cli", *argv], capture_output=True, text=True,
            timeout=timeout, env=os.environ.copy(), check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return None, out
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def _last(store: Store, task: str):
    return store.conn.execute(
        "SELECT started, outcome FROM schedule_run WHERE task = %s ORDER BY id DESC LIMIT 1",
        (task,),
    ).fetchone()


def due(store: Store, schedule: Schedule) -> list[Task]:
    """What is due now: each source whose cadence has passed since it last
    started, then the cycle if its cadence has passed or a source has
    finished since it last started."""
    now = store.clock()
    out = []
    for t in schedule.sources:
        last = _last(store, t.name)
        if last is None or now - last[0] >= t.every:
            out.append(t)
        elif t.graph and (asked := requested(store, t)):
            out.append(asked)
    c = schedule.cycle
    if c is not None:
        last = _last(store, CYCLE)
        read_since = (
            last is not None
            and store.conn.execute(
                "SELECT 1 FROM schedule_run WHERE task <> %s AND finished > %s LIMIT 1",
                (CYCLE, last[0]),
            ).fetchone()
        )
        if last is None or now - last[0] >= c.every or read_since or out:
            out.append(c)
    return out


def _safe_scope(scope: str) -> bool:
    """A scope put into a command as one argument: never one that could be
    read as an option, nor one with spaces or control characters in it."""
    return bool(scope) and not scope.startswith("-") and scope.isprintable() and " " not in scope


def requested(store: Store, t: Task) -> Task | None:
    """The run that answers the open requests for this source made since it
    last started, if there are any: one step for each scope asked for with
    `on_request`, or the source's own run once. Each request is answered
    once; one a run did not cover waits for the next cadence, or a new ask."""
    starts = [r[0] for r in (_last(store, t.name), _last(store, t.name + REQUESTED)) if r]
    since = max(starts) if starts else None
    scopes = [
        scope
        for (scope,) in store.conn.execute(
            "SELECT DISTINCT r.scope FROM run_request r JOIN dict_graph g ON g.id = r.g "
            "WHERE g.name = %s AND r.withdrawn_at IS NULL "
            "AND (%s::timestamptz IS NULL OR r.at > %s) "
            "AND NOT EXISTS (SELECT 1 FROM scope_seen ss WHERE ss.g = r.g AND ss.scope = r.scope "
            "  AND ss.last_seen >= r.at) ORDER BY r.scope",
            (t.graph, since, since),
        )
    ]
    if not scopes:
        return None
    if t.on_request is None:
        steps = t.steps
    else:
        steps = [[a.replace(SCOPE, s) for a in t.on_request] for s in scopes if _safe_scope(s)]
        if not steps:
            return None
    return Task(t.name + REQUESTED, t.every, steps, t.timeout, t.graph, t.on_request)


def run_task(store: Store, task: Task, runner: Runner) -> list[dict]:
    """Run a task's steps in order. A step that fails is recorded and the
    next runs: a step does not depend on the last having worked."""
    out = []
    for argv in task.steps:
        (rid,) = store.conn.execute(
            "INSERT INTO schedule_run (task, argv, started, outcome) "
            "VALUES (%s, %s, %s, 'running') RETURNING id",
            (task.name, Jsonb(argv), store.clock()),
        ).fetchone()
        try:
            code, text = runner(argv, task.timeout.total_seconds())
        except Exception as e:  # noqa: BLE001 - the runner itself failing is a failed step
            code, text = 1, f"could not run: {e}"
        outcome = "timed_out" if code is None else "ok" if code == 0 else "failed"
        store.conn.execute(
            "UPDATE schedule_run SET finished = %s, outcome = %s, exit_code = %s, output = %s "
            "WHERE id = %s",
            (store.clock(), outcome, code, text[-OUTPUT:], rid),
        )
        out.append({"task": task.name, "argv": argv, "outcome": outcome})
    return out


def with_kept(store: Store, schedule: Schedule) -> Schedule:
    """The file's schedule, and the sources kept in the database (STACK 101),
    read afresh each time. Where both name a source, the file's is run; one
    kept in the database that no longer parses is left out."""
    from nomos import sources

    names = {t.name for t in schedule.sources}
    kept = []
    for name, spec in sources.definitions(store).items():
        if name in names:
            continue
        try:
            kept += parse({"source": [{"name": name, **spec}]}).sources
        except (ScheduleError, TypeError, KeyError):
            continue
    return Schedule([*schedule.sources, *kept], schedule.cycle)


def once(store: Store, schedule: Schedule, runner: Runner = subprocess_runner) -> list[dict]:
    """Run whatever is due, sources first, then the cycle."""
    out = []
    for task in due(store, with_kept(store, schedule)):
        out += run_task(store, task, runner)
    return out


def abandon(store: Store) -> int:
    """Runs left `running` by a scheduler that stopped: they did not finish."""
    return store.conn.execute(
        "UPDATE schedule_run SET outcome = 'abandoned', finished = %s WHERE outcome = 'running'",
        (store.clock(),),
    ).rowcount


def lock(store: Store) -> bool:
    (got,) = store.conn.execute("SELECT pg_try_advisory_lock(%s)", (LOCK,)).fetchone()
    return bool(got)


def forever(store: Store, schedule: Schedule, runner: Runner = subprocess_runner,
            sleep: Callable[[float], None] | None = None, report=print) -> None:  # fmt: skip
    import time

    sleep = sleep or time.sleep
    if not lock(store):
        raise ScheduleError("another scheduler is running on this database")
    if n := abandon(store):
        report(f"{n} runs left running by a scheduler that stopped, marked abandoned")
    while True:
        for r in once(store, schedule, runner):
            report(f"{r['task']}: nomos {' '.join(r['argv'])}: {r['outcome']}")
        sleep(TICK)


# -- what has run --------------------------------------------------------------------


def status(store: Store, schedule: Schedule | None = None) -> list[dict]:
    """Each task's last run, how many of its latest runs in a row failed,
    and when it is next due."""
    names = [r[0] for r in store.conn.execute("SELECT DISTINCT task FROM schedule_run")]
    if schedule is not None:
        schedule = with_kept(store, schedule)
    tasks = {t.name: t for t in ([*schedule.sources, schedule.cycle] if schedule else []) if t}
    out = []
    for name in sorted(set(names) | set(tasks)):
        rows = store.conn.execute(
            "SELECT started, finished, outcome, argv, output FROM schedule_run WHERE task = %s "
            "ORDER BY id DESC LIMIT 50",
            (name,),
        ).fetchall()
        t = tasks.get(name)
        out.append({
            "task": name,
            "last": rows[0][0] if rows else None,
            "outcome": rows[0][2] if rows else None,
            "failing": failing_run(rows),
            "next": (rows[0][0] + t.every if rows else store.clock()) if t else None,
            "output": rows[0][4] if rows else None,
        })  # fmt: skip
    return out


def failing_run(rows) -> int:
    """How many of the latest runs (newest first), in a row, did not end ok."""
    n = 0
    for r in rows:
        if r[2] in ("ok", "running"):
            break
        n += 1
    return n


def failing(store: Store) -> list[dict]:
    """Tasks whose last FAILING runs of one command all failed: for Nomos's
    owners, once for each run of failures (the first run that makes it so)."""
    out = []
    for task, argv in store.conn.execute(
        "SELECT DISTINCT task, argv FROM schedule_run ORDER BY task"
    ).fetchall():
        rows = store.conn.execute(
            "SELECT id, finished, outcome, output FROM schedule_run WHERE task = %s "
            "AND argv = %s AND outcome <> 'running' ORDER BY id DESC LIMIT %s",
            (task, Jsonb(argv), FAILING),
        ).fetchall()
        if len(rows) == FAILING and all(r[2] != "ok" for r in rows):
            # Named by the first of the run of failures that reached FAILING:
            # the same failure is told once, a new one after a success again.
            first = store.conn.execute(
                "SELECT min(id) FROM schedule_run WHERE task = %s AND argv = %s AND id > "
                "coalesce((SELECT max(id) FROM schedule_run WHERE task = %s AND argv = %s "
                "AND outcome = 'ok'), 0)",
                (task, Jsonb(argv), task, Jsonb(argv)),
            ).fetchone()[0]
            out.append({"task": task, "argv": argv, "since": first, "at": rows[0][1],
                        "outcome": rows[0][2], "output": rows[0][3] or ""})  # fmt: skip
    return out
