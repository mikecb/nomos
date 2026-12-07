"""Running Nomos on its own (STACK 92): what is due, each step on its own,
every run kept, and a task that keeps failing told to Nomos's owners."""

from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import cli, decide, notify, schedule
from tests.test_answers import rec, w2  # noqa: F401
from tests.test_rules import opa  # noqa: F401

PLAN = """
[[source]]
name = "github"
every = "6h"
run = ["collect", "github", "acme/api"]

[[source]]
name = "aws"
every = "1d"
run = ["collect", "aws"]
timeout = "20m"

[cycle]
every = "1d"
steps = [["reconcile"], ["evaluate"], ["route"], ["notify"]]
"""


def plan(text=PLAN):
    import tomllib

    return schedule.parse(tomllib.loads(text))


class Runner:
    """Stands in for running `nomos ...`: what it was asked, and what to fail."""

    def __init__(self, fail=(), hang=(), crash=()):
        self.ran, self.fail, self.hang, self.crash = [], set(fail), set(hang), set(crash)

    def __call__(self, argv, timeout):
        self.ran.append((" ".join(argv), timeout))
        head = argv[0] if argv[0] != "collect" else f"collect {argv[1]}"
        if head in self.crash:
            raise OSError("no such file")
        if head in self.hang:
            return None, "partway"
        return (1, f"{head}: refused\n") if head in self.fail else (0, f"{head}: done\n")


def test_a_schedule_file_is_read_strictly():
    p = plan()
    assert [t.name for t in p.sources] == ["github", "aws"]
    assert p.sources[1].timeout == timedelta(minutes=20)
    assert p.cycle.every == timedelta(days=1) and len(p.cycle.steps) == 4
    assert schedule.duration("1h30m") == timedelta(minutes=90)
    for bad in ("", "6", "6x", "1h 30", "-1h"):
        with pytest.raises(schedule.ScheduleError):
            schedule.duration(bad)
    for text, says in [
        ("[cycle]\nevery='1h'\nsteps=[['serve']]", "not a scheduled task"),
        ("[cycle]\nevery='1h'\nsteps=[['schedule', 'run']]", "not a scheduled task"),
        ("[cycle]\nevery='1h'\nsteps=['evaluate']", "list of strings"),
        ("[cycle]\nevery='1h'\nsteps=[]", "no steps"),
        ("[[source]]\nname='a'\nevery='1h'\nrun=['collect']\n"
         "[[source]]\nname='a'\nevery='1h'\nrun=['collect']", "named twice"),
        ("[[source]]\nname='a'\nrun=['collect']", "a source has"),
        ("[timers]\nx=1", "unknown sections"),
        ("", "nothing to run"),
    ]:  # fmt: skip
        with pytest.raises(schedule.ScheduleError, match=says):
            plan(text)


def test_what_is_due_runs_sources_then_the_cycle(store):
    p, runner = plan(), Runner()
    first = schedule.once(store, p, runner)
    assert [r["argv"][0] for r in first] == ["collect", "collect", "reconcile", "evaluate",
                                             "route", "notify"]  # fmt: skip
    assert runner.ran[1] == ("collect aws", 1200.0)
    # Nothing is due a minute later.
    assert schedule.once(store, p, runner) == []
    # GitHub's cadence passes: it is read, and the cycle runs because it was.
    store.clock.now += timedelta(hours=6)
    again = schedule.once(store, p, runner)
    assert [" ".join(r["argv"]) for r in again][:2] == ["collect github acme/api", "reconcile"]
    assert "collect aws" not in [" ".join(r["argv"]) for r in again]
    # The cycle on its own cadence, with nothing read.
    store.clock.now += timedelta(hours=5)
    assert schedule.once(store, p, runner) == []
    store.clock.now += timedelta(days=1)
    assert len(schedule.once(store, p, runner)) == 2 + 4


def test_a_step_that_fails_stops_nothing_and_is_kept(store):
    runner = Runner(fail={"evaluate"}, hang={"collect github"}, crash={"route"})
    ran = schedule.once(store, plan(), runner)
    got = {" ".join(r["argv"]): r["outcome"] for r in ran}
    assert got == {
        "collect github acme/api": "timed_out",
        "collect aws": "ok",
        "reconcile": "ok",
        "evaluate": "failed",
        "route": "failed",
        "notify": "ok",
    }
    status = {s["task"]: s for s in schedule.status(store, plan())}
    assert status["github"]["outcome"] == "timed_out" and status["github"]["failing"] == 1
    assert status["github"]["output"] == "partway"
    assert status["cycle"]["outcome"] == "ok"  # its last step, notify
    (out,) = store.conn.execute(
        "SELECT output FROM schedule_run WHERE argv = '[\"route\"]'"
    ).fetchone()
    assert out == "could not run: no such file"


def test_a_task_failing_again_and_again_is_told_to_nomos_owners_once(store, w2):  # noqa: F811
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    (dee,) = decide.holders(store)
    p, failing = plan(), Runner(fail={"collect aws"})
    for _ in range(schedule.FAILING - 1):
        schedule.once(store, p, failing)
        store.clock.now += timedelta(days=1)
    assert notify.gather(store) == 0  # twice is not yet failing
    schedule.once(store, p, failing)
    assert notify.gather(store) == 1
    (m,) = [m for m in notify.sent_to(store, dee) if m["kind"] == "schedule_failing"]
    assert m["subject"] == "Nomos: aws is failing"
    assert "`nomos collect aws`" in m["body"] and "collect aws: refused" in m["body"]
    # Once for one run of failures, however long it goes on.
    store.clock.now += timedelta(days=1)
    schedule.once(store, p, failing)
    assert notify.gather(store) == 0
    # It works, then fails again as often: that is new.
    store.clock.now += timedelta(days=1)
    schedule.once(store, p, Runner())
    for _ in range(schedule.FAILING):
        store.clock.now += timedelta(days=1)
        schedule.once(store, p, failing)
    assert notify.gather(store) == 1


def test_one_scheduler_at_a_time_and_runs_it_left_behind(store):
    import psycopg

    assert schedule.lock(store)
    second = psycopg.connect(store.dsn, autocommit=True)
    try:
        (got,) = second.execute("SELECT pg_try_advisory_lock(%s)", (schedule.LOCK,)).fetchone()
        assert got is False
    finally:
        second.close()
    store.conn.execute(
        "INSERT INTO schedule_run (task, argv, started, outcome) VALUES ('aws', '[]', %s, "
        "'running')",
        (store.clock(),),
    )
    assert schedule.abandon(store) == 1
    assert schedule.status(store)[0]["outcome"] == "abandoned"


def test_forever_runs_what_is_due_each_tick(store):
    runner, said, ticks = Runner(), [], []

    def sleep(seconds):
        ticks.append(seconds)
        if len(ticks) == 2:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        schedule.forever(store, plan(), runner, sleep=sleep, report=said.append)
    assert ticks == [schedule.TICK, schedule.TICK]
    assert said[0] == "github: nomos collect github acme/api: ok" and len(said) == 6


def test_the_command_line_checks_runs_once_and_says_where_things_are(
    store, tmp_path, monkeypatch, capsys
):
    f = tmp_path / "schedule.toml"
    f.write_text(PLAN)
    monkeypatch.setenv("NOMOS_DATABASE_URL", store.dsn)
    assert cli.main(["schedule", "check", str(f)]) == 0
    out = capsys.readouterr().out
    assert "github               every 6:00:00  nomos collect github acme/api" in out
    assert cli.main(["schedule", "status"]) == 0
    assert capsys.readouterr().out == ""
    f.write_text("[cycle]\nevery='1h'\nsteps=[['serve']]")
    assert cli.main(["schedule", "check", str(f)]) == 1
    assert "not a scheduled task" in capsys.readouterr().err


def test_a_step_runs_as_its_own_process():
    code, out = schedule.subprocess_runner(["no-such-command"], 60)
    assert code == 2 and "invalid choice" in out


def test_the_example_schedule_reads_and_the_compose_scheduler_uses_it():
    from pathlib import Path

    root = Path(__file__).parent.parent
    p = schedule.load(str(root / "schedule.example.toml"))
    assert p.sources == [] and [s[0] for s in p.cycle.steps] == [
        "reconcile", "evaluate", "route", "notify"
    ]  # fmt: skip
    compose = (root / "compose.yaml").read_text()
    assert '["schedule", "run", "/etc/nomos/schedule.toml"]' in compose
