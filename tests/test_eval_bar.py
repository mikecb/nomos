"""Auto-apply earned by evaluations (STACK 102): an agent applies at once only
while its role's evaluation, on the model the agents run, meets the bar."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from nomos import evalbar, evals, jobs, proposals, reconcile, tools
from nomos.auth import Forbidden
from nomos.evals import Scenario

MODEL = "claude-opus-5-5"


@pytest.fixture
def estate(store, monkeypatch):
    monkeypatch.setenv("NOMOS_EVAL_BAR", "0.8")
    monkeypatch.setenv("NOMOS_AGENT_MODEL", MODEL)
    monkeypatch.setattr(proposals, "effect", lambda store, changes: {"opens": 0})
    items = [{"key": "web", "class": "Datastore", "type": "aws_s3_bucket", "owned_by": ["bob"]}]
    scenario = Scenario(name="t", role="triage", about="", people=[{"key": "bob"}, {"key": "ops"}],
                        items=items, expect=[])  # fmt: skip
    for g, facts in evals.assertions(scenario).items():
        store.collect(g, [evals.SCOPE], facts)
    reconcile.reconcile(store)
    from nomos import decide

    decide.bootstrap(store, store.item_id(evals.GRAPH, "ops"), by="test")
    return reconcile.view_item(store, evals.GRAPH, "web")


def interpreter(store):
    return tools.auth.job_principal(jobs.queue(store, "interpretation", "q", []), "interpretation")


def record(store, passed, runs=5, model=MODEL):
    return evalbar.record(store, evals._as(store, "ops"), "interpretation", model, runs, passed,
                          {"04-a-type-without-a-class": f"{passed}/{runs}"})  # fmt: skip


def test_without_a_bar_an_agent_applies_as_before(store, estate, monkeypatch):
    monkeypatch.delenv("NOMOS_EVAL_BAR")
    _, outcome = proposals.inferred_fact(
        store, interpreter(store), estate, "environment", "dev", "x"
    )
    assert outcome == "applied"


def test_an_inferred_fact_is_proposed_until_the_role_meets_the_bar(store, estate, monkeypatch):
    pid, outcome = proposals.inferred_fact(
        store, interpreter(store), estate, "environment", "dev", "x"
    )
    assert outcome == "proposed"
    assert "Never evaluated" in proposals.get(store, pid)["effect"]["held"]
    # A person's own word is never held back.
    assert evalbar.earned(store, evals._as(store, "bob"), "inferred_fact")[0]

    record(store, passed=3)
    assert "below the bar" in evalbar.standing(store, "interpretation")["why"]
    record(store, passed=5)
    _, outcome = proposals.inferred_fact(store, interpreter(store), estate, "region", "x", "y")
    assert outcome == "applied"

    monkeypatch.setenv("NOMOS_AGENT_MODEL", "claude-sonnet-5-5")
    assert "now run claude-sonnet-5-5" in evalbar.standing(store, "interpretation")["why"]
    monkeypatch.setenv("NOMOS_AGENT_MODEL", MODEL)
    store.clock.now += timedelta(days=91)
    assert "days ago" in evalbar.standing(store, "interpretation")["why"]


def test_only_a_nomos_owner_records_a_result_and_the_tool_says_where_each_role_stands(
    store, estate
):
    with pytest.raises(Forbidden):
        evalbar.record(store, evals._as(store, "bob"), "interpretation", MODEL, 1, 1, {})
    record(store, passed=5)
    standing = tools.call(store, evals._as(store, "ops"), "list_eval_standing", {})
    roles = {r["role"]: r for r in standing["roles"]}
    assert roles["interpretation"]["earned"] and not roles["triage"]["earned"]
    assert standing["bar"] == 0.8 and standing["model"] == MODEL


def test_an_evaluation_is_summed_for_each_role():
    got = evalbar.by_role([
        {"role": "triage", "scenario": "a", "passed": True},
        {"role": "triage", "scenario": "a", "passed": False},
        {"role": "norm", "scenario": "b", "passed": True},
    ])  # fmt: skip
    assert got["triage"] == {"runs": 2, "passed": 1, "by_scenario": {"a": "1/2"}}
    assert got["norm"]["passed"] == 1


def saved(tmp_path, runs):
    path = tmp_path / "results.json"
    path.write_text(json.dumps(runs))
    return str(path)


def test_a_saved_run_is_recorded_from_its_runs(store, estate, monkeypatch, tmp_path):
    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    monkeypatch.setenv("NOMOS_EVAL_DATABASE_URL", "postgresql://elsewhere/nomos_eval")
    monkeypatch.setattr(cli, "signed_in", lambda s: evals._as(s, "ops"))
    runs = [
        {"role": "interpretation", "scenario": "01-an-owner-tag", "passed": True},
        {"role": "interpretation", "scenario": "02-code-owners", "passed": False},
    ]
    path = saved(tmp_path, runs)
    with pytest.raises(SystemExit, match="needs --model"):
        cli.main(["eval", "--record-from", path])
    assert cli.main(["eval", "--record-from", path, "--model", MODEL]) == 0
    latest = evalbar.standing(store, "interpretation")["latest"]
    assert (latest["runs"], latest["passed"], latest["model"]) == (2, 1, MODEL)

    stray = saved(
        tmp_path, runs + [{"role": "interpretation", "scenario": "99-made-up", "passed": True}]
    )
    with pytest.raises(SystemExit, match="interpretation/99-made-up"):
        cli.main(["eval", "--record-from", stray, "--model", MODEL])
