from __future__ import annotations

import pytest

from nomos import auth, decide, feeds, rules, severity, systems, tools
from nomos.feeds import b32
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_controls import FLAG_N, as_, bind, expectation, facts, read, shop  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_systems import G


@pytest.fixture
def failing(store, tmp_path, shop, issuer, opa):  # noqa: F811
    """job fails the flag norm (base high), which is bound to CC-1, an
    outside obligation Pallas expects of the shop."""
    read(store, tmp_path, expectation(shop, relevant=("Workload",), basis="obligation"))
    bind(store, issuer, "CC-1", "Workload", FLAG_N)
    store.collect(G, ["s1"], facts(job_ok=False))
    rules.evaluate(store, opa)
    (f,) = [f["id"] for f in rules.findings(store) if f["item"] == "job"]
    return f


def rated(store, f):
    return severity.of_findings(store, [f])[f]


def test_raising_steps_and_caps():
    steps = {"outside_obligation": 1, "tier_1_system": 2}
    assert severity.raise_("low", ["outside_obligation"], steps) == "medium"
    assert severity.raise_("medium", ["outside_obligation", "tier_1_system"], steps) == "critical"
    assert severity.raise_("high", ["tier_1_system"], steps) == "critical"


def test_an_outside_obligation_raises_a_finding(store, failing):
    assert rated(store, failing) == {
        "base": "high", "effective": "critical", "raised_for": ["outside_obligation"],
    }  # fmt: skip
    line = [x for x in feeds.changes(store, "findings") if x["key"]["finding"].endswith(
        b32(failing))][-1]  # fmt: skip
    assert line["record"]["severity"]["effective"] == "critical"


def test_company_policy_alone_does_not(store, tmp_path, failing):
    shop_ = systems.listing(store)[0]["identifier"]
    read(store, tmp_path, expectation(shop_, relevant=("Workload",), basis="policy"))
    assert rated(store, failing)["effective"] == "high"


def test_a_tier_1_system_raises_and_the_rule_is_a_decision(store, failing, issuer):  # noqa: F811
    id_ = systems.listing(store)[0]["id"]
    systems.amend(
        store, id_, "ana", attributes={"criticality": {"value": "tier_1", "basis": "asserted"}}
    )
    assert rated(store, failing)["raised_for"] == ["outside_obligation", "tier_1_system"]

    with pytest.raises(auth.Forbidden, match="only a Nomos owner"):
        decide.set_severity_rule(store, as_(store, issuer, "ana"), "outside_obligation", 0)
    decide.bootstrap(store, store.item_id(G, "ana"), by="operator")
    with pytest.raises(auth.Forbidden, match="not an agent"):
        decide.set_severity_rule(
            store, as_(store, issuer, "ana", actor="agent:x"), "outside_obligation", 0
        )
    with pytest.raises(ValueError, match="0 to 3"):
        decide.set_severity_rule(store, as_(store, issuer, "ana"), "outside_obligation", 9)
    decide.set_severity_rule(store, as_(store, issuer, "ana"), "outside_obligation", 0)
    assert rated(store, failing) == {
        "base": "high", "effective": "critical", "raised_for": ["tier_1_system"],
    }  # fmt: skip
    decide.set_severity_rule(store, as_(store, issuer, "ana"), "tier_1_system", 0)
    assert rated(store, failing)["effective"] == "high"
    assert decide.ledger(store, 1)[0]["action"] == "set_severity_rule"


def use(store, issuer, name, tool, **args):  # noqa: F811
    actor = args.pop("_actor", None)
    p = principal(store, issuer, email=f"{name}@example.org", actor=actor)
    try:
        return tools.call(store, p, tool, args)
    except tools.ToolError as e:
        return e.payload()


def test_effective_severity_sets_the_deadline(store, failing, issuer):  # noqa: F811
    (f,) = use(store, issuer, "ana", "list_my_actions")["findings_to_answer"]
    assert f["severity"]["effective"] == "critical"
    # Critical escalates after a day, not high's seven.
    from datetime import datetime

    due = datetime.fromisoformat(f["due"].replace("Z", "+00:00"))
    since = datetime.fromisoformat(f["since"].replace("Z", "+00:00"))
    assert (due - since).days == 1
    found = use(store, issuer, "ana", "list_findings", severity="critical")["findings"]
    assert [x["id"] for x in found] == [f["id"]]


def test_bindings_and_results_through_the_tools(store, tmp_path, shop, issuer, opa):  # noqa: F811
    read(store, tmp_path, expectation(shop, relevant=("Workload", "Repository")))
    listed = use(store, issuer, "bob", "list_bindings")
    assert listed.pop("expectations")["stale"] is False  # just read
    assert listed == {"bindings": [], "unbound": [{"sub_control": "CC-1", "reason": "no_binding"}]}

    got = use(
        store, issuer, "bob", "propose_binding", sub_control="CC-1", norms=[FLAG_N],
        idempotency_key="p", rationale="the flag shows it", _actor="agent:norms",
        **{"class": "Workload"},
    )  # fmt: skip
    assert got["outcome"] == "proposed"
    bad = use(
        store, issuer, "bob", "propose_binding", sub_control="CC-1", norms="flag",
        idempotency_key="q", rationale="r", **{"class": "Workload"},
    )  # fmt: skip
    assert (bad["error"], bad["field"]) == ("invalid_input", "norms")

    (waiting,) = use(store, issuer, "ana", "list_my_actions")["bindings_to_decide"]
    assert waiting["binding"] == got["binding"] and waiting["waiting"] == 1
    assert use(store, issuer, "bob", "list_my_actions")["bindings_to_decide"] == []
    no = use(
        store, issuer, "bob", "decide_proposal", proposal=got["binding"], approve=True,
        idempotency_key="d", rationale="r",
    )  # fmt: skip
    assert no["error"] == "not_permitted_for_tier"
    yes = use(
        store, issuer, "ana", "decide_proposal", proposal=got["binding"], approve=True,
        idempotency_key="d", rationale="it does",
    )  # fmt: skip
    assert yes["state"] == "approved"

    rules.evaluate(store, opa)  # publishes
    r = use(store, issuer, "ana", "get_control_result", system=shop, sub_control="CC-1")
    assert r["result"] == "partial" and r["unbound_classes"] == ["Repository"]
    assert [h["result"] for h in r["history"]] == ["partial"]
    hidden = use(store, issuer, "bob", "get_control_result", system=shop, sub_control="CC-1")
    assert hidden["error"] == "not_found"
