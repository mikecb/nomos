"""Sources set from the web view (STACK 101): an agent drafts where a source
may look, who owns it, and a source for the scheduler to read; a Nomos owner
commits each in person, and the scheduler reads what is kept."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from nomos import drafts, evals, schedule, sources
from nomos.auth import Forbidden
from tests.test_schedule import Runner, plan
from tests.test_sources import AWS, as_, build

FILE = """
[cycle]
every = "1d"
steps = [["reconcile"]]
"""

SPEC = {"every": "6h", "run": ["collect", "github", "acme/api"]}


def agent_for(store, key):
    return replace(as_(store, key), kind="agent", actor="claude-laptop", auth_age=None)


def test_where_a_source_may_look_and_who_owns_it_are_drafted_and_committed_in_person(store):
    build(store)
    agent = agent_for(store, "ops")
    other = "aws:account:222222222222*"
    with pytest.raises(Forbidden):  # an agent cannot approve one itself
        sources.approve(store, agent, AWS, other)
    with pytest.raises(ValueError):
        drafts.prepare(store, agent, "approve_source_scope", {"source": AWS, "pattern": "*"}, "r")
    with pytest.raises(ValueError):
        drafts.prepare(
            store, agent, "approve_source_scope", {"source": "nowhere", "pattern": "a*"}, "r"
        )

    n = drafts.prepare(
        store, agent, "approve_source_scope", {"source": AWS, "pattern": other}, "a new account"
    )
    d = drafts.get(store, n)
    assert "Approve observed/aws to look at" in d["says"]
    assert not sources.approved(store, AWS, "aws:account:222222222222/iam")
    with pytest.raises(Forbidden):
        drafts.commit(store, agent, n)
    drafts.commit(store, as_(store, "ops"), n)
    assert sources.approved(store, AWS, "aws:account:222222222222/iam")

    bob = evals._person(store, "bob")
    key = store.conn.execute("SELECT key FROM item WHERE id = %s", (bob,)).fetchone()[0]
    n = drafts.prepare(store, agent, "set_source_owner", {"source": AWS, "owner": key}, "his")
    assert drafts.get(store, n)["says"] == f"Make {key} the owner of the source observed/aws"
    drafts.commit(store, as_(store, "ops"), n)
    assert sources.owner(store, AWS) == bob


def test_a_source_kept_in_nomos_is_read_by_the_scheduler(store):
    build(store)
    agent = agent_for(store, "ops")
    for bad in (
        {"every": "6h", "run": ["evaluate"]},  # only a collector
        {
            "every": "6h",
            "run": ["collect", "x"],
            "on_request": ["actuate", "{scope}"],
            "graph": "g",
        },
        {"every": "soon", "run": ["collect", "x"]},
        {"every": "6h", "run": ["collect", "x"], "shell": "yes"},
    ):
        with pytest.raises(ValueError):
            drafts.prepare(store, agent, "add_source", {"name": "gh", "spec": bad}, "r")
    with pytest.raises(Forbidden):
        sources.define(store, agent, "gh", SPEC)

    n = drafts.prepare(store, agent, "add_source", {"name": "gh", "spec": SPEC}, "the api repo")
    assert drafts.get(store, n)["says"].startswith("Add the source gh, read by the scheduler")
    p, runner = plan(FILE), Runner()
    assert [r["argv"] for r in schedule.once(store, p, runner)] == [["reconcile"]]
    drafts.commit(store, as_(store, "ops"), n)
    assert sources.definitions(store) == {"gh": SPEC}

    store.clock.now += timedelta(minutes=1)
    ran = [" ".join(r["argv"]) for r in schedule.once(store, p, runner)]
    assert ran == ["collect github acme/api", "reconcile"]
    assert [t["task"] for t in schedule.status(store, p)] == ["cycle", "gh"]

    # A source the file names is the file's.
    both = plan(
        FILE + '\n[[source]]\nname = "gh"\nevery = "1d"\nrun = ["collect", "github", "acme/web"]\n'
    )
    assert [t.steps for t in schedule.with_kept(store, both).sources] == [
        [["collect", "github", "acme/web"]]
    ]

    n = drafts.prepare(store, agent, "retire_source", {"name": "gh"}, "archived")
    drafts.commit(store, as_(store, "ops"), n)
    assert sources.definitions(store) == {}
    with pytest.raises(ValueError):
        drafts.prepare(store, agent, "retire_source", {"name": "gh"}, "again")
