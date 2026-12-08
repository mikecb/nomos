"""What agents ask to be read is read without waiting for the cadence
(STACK 95): the scheduler answers open run requests."""

from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import schedule, sources
from tests.test_schedule import Runner, plan
from tests.test_sources import AWS, IAM, as_, build

PLAN = """
[[source]]
name = "aws"
every = "1d"
graph = "observed/aws"
run = ["collect", "aws", "--organization", "--role", "NomosReadOnly"]
on_request = ["collect", "aws", "--role", "NomosReadOnly", "--account", "{scope}"]

[[source]]
name = "github"
every = "1d"
run = ["collect", "github", "acme/api"]

[cycle]
every = "1d"
steps = [["reconcile"], ["evaluate"]]
"""


def ask(store, scope=IAM):
    return sources.request_run(store, as_(store, "ops"), AWS, scope, "look again")


def ran(results):
    return [" ".join(r["argv"]) for r in results]


def test_a_request_is_read_at_once_for_its_scope_then_not_again(store):
    build(store)
    p, runner = plan(PLAN), Runner()
    schedule.once(store, p, runner)  # the first reading of everything
    assert schedule.once(store, p, runner) == []
    store.clock.now += timedelta(minutes=5)
    ask(store)
    got = schedule.once(store, p, runner)
    assert ran(got) == [
        f"collect aws --role NomosReadOnly --account {IAM}",
        "reconcile",
        "evaluate",
    ]
    assert got[0]["task"] == "aws requested"
    # Answered once: the request is still open (the stand-in read nothing),
    # but nothing runs again until the cadence, or a new request.
    store.clock.now += timedelta(minutes=5)
    assert schedule.once(store, p, runner) == []
    # A requested run does not put off the source's own cadence.
    store.clock.now += timedelta(hours=23, minutes=51)
    assert "collect aws --organization --role NomosReadOnly" in ran(schedule.once(store, p, runner))


def test_a_request_already_covered_or_withdrawn_runs_nothing(store):
    build(store)
    p, runner = plan(PLAN), Runner()
    schedule.once(store, p, runner)
    store.clock.now += timedelta(minutes=5)
    ask(store)
    store.collect(AWS, [IAM], [])  # a complete run covered it since
    store.clock.now += timedelta(minutes=1)
    assert schedule.once(store, p, runner) == []


def test_without_on_request_the_sources_own_run_answers(store):
    build(store)
    text = PLAN.replace(
        'on_request = ["collect", "aws", "--role", "NomosReadOnly", "--account", "{scope}"]\n', ""
    )
    p, runner = plan(text), Runner()
    schedule.once(store, p, runner)
    store.clock.now += timedelta(minutes=5)
    ask(store)
    assert ran(schedule.once(store, p, runner))[0] == (
        "collect aws --organization --role NomosReadOnly"
    )


def test_a_scope_that_could_be_read_as_an_option_is_never_put_in_a_command(store):
    build(store)
    t = plan(PLAN).sources[0]
    assert not schedule._safe_scope("--profile=evil")
    assert not schedule._safe_scope("aws:account:1 --x")
    assert not schedule._safe_scope("aws:account:1\n")
    assert schedule._safe_scope(IAM)
    store.conn.execute(
        "INSERT INTO run_request (g, scope, requested_by, via, job, why, at) "
        "SELECT g.id, '--profile=evil', 'x', '{}', NULL, NULL, %s FROM dict_graph g "
        "WHERE g.name = %s",
        (store.clock(), AWS),
    )
    assert schedule.requested(store, t) is None


@pytest.mark.parametrize(
    "text, says",
    [
        ('[[source]]\nname="a"\nevery="1h"\nrun=["collect"]\non_request=["collect", "{scope}"]',
         "needs graph"),
        ('[[source]]\nname="a"\nevery="1h"\ngraph="observed/a"\nrun=["collect"]\n'
         'on_request=["collect"]', "needs graph"),
        ('[[source]]\nname="a requested"\nevery="1h"\nrun=["collect"]', "named twice"),
    ],
)  # fmt: skip
def test_on_request_is_read_strictly(text, says):
    with pytest.raises(schedule.ScheduleError, match=says):
        plan(text)
