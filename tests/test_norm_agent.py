"""The norm role (STACK 83): norms, baselines and bindings an agent
proposes, who decides each, and the jobs that ask for them. Estates are
built as the evaluations build them; agents are scripted through Nomos's
own tools."""

from __future__ import annotations

import pytest

from nomos import auth, controls, decide, drafts, evals, jobs, proposals, rules, tools, whatif
from nomos.evals import Scenario
from tests.test_evals import Scripted, W
from tests.test_rules import opa  # noqa: F401

# An older console-MFA norm that looks at every IAM user, console or not.
MFA = """# METADATA
# title: IAM users have MFA
# custom:
#   nomos:
#     select: {class: Account, type: aws_iam_user}
#     reads:
#       mfa_devices: one
#     severity: high
package nomos.norms.local.user_mfa

deviation contains d if {
	input.item.attrs.mfa_devices == 0
	d := {"reason": "no MFA device", "cites": ["mfa_devices"]}
}
"""
NARROWER = MFA.replace(
    "select: {class: Account, type: aws_iam_user}",
    "select: {class: Account, type: aws_iam_user, where: {console_access: true}}",
)
TESTS = """package nomos.norms.local.user_mfa_test

import data.nomos.norms.local.user_mfa

test_none if {
	count(user_mfa.deviation) == 1 with input as {"item": {"attrs": {"mfa_devices": 0}}}
}

test_one if {
	count(user_mfa.deviation) == 0 with input as {"item": {"attrs": {"mfa_devices": 1}}}
}

test_not_known if {
	count(user_mfa.deviation) == 0 with input as {"item": {"attrs": {}}}
}
"""
USERS = [
    {"key": "deploy", "class": "Account", "type": "aws_iam_user", "owned_by": ["bob"],
     "attrs": {"mfa_devices": 0, "console_access": False}},
    {"key": "ana-console", "class": "Account", "type": "aws_iam_user", "owned_by": ["ana"],
     "attrs": {"mfa_devices": 0, "console_access": True}},
]  # fmt: skip
TABLES = [
    {"key": f"t{i}", "class": "Datastore", "type": "aws_dynamodb_table",
     "attrs": {"point_in_time_recovery": i != 5, "billing_on_demand": i != 4}}
    for i in range(6)
]  # fmt: skip


def run(store, opa, items, act, history=(), modules=(MFA,), people=("ana", "bob", "ops")):  # noqa: F811
    scenario = Scenario(
        name="t", role="norm", about="", people=[{"key": k} for k in people], items=items,
        norms=[], modules=list(modules), norm_owner="ana", history=list(history), expect=[],
    )  # fmt: skip
    world = evals.build(scenario, store, opa)
    from nomos.agents import run_job

    run_job(store, Scripted(store, act), world.job)
    return world


def as_(store, key):
    return evals._as(store, key)


def call(store, who, name, **args):
    return tools.call(store, as_(store, who), name, (W if tools.TOOLS[name].records else {}) | args)


def test_a_changed_norm_goes_to_its_owner_and_is_adopted_by_nomoss(store, opa):  # noqa: F811
    got = {}

    def act(call, fnd, per):
        got["bad"] = call("propose_norm", rego=NARROWER, tests=TESTS.replace("== 1", "== 2"), **W)
        got["r"] = call("propose_norm", rego=NARROWER, tests=TESTS, evidence="bob disputes",
                        **W | {"idempotency_key": "k2"})  # fmt: skip
        got["again"] = call("propose_norm", rego=NARROWER, tests=TESTS,
                            **W | {"idempotency_key": "k3"})  # fmt: skip

    history = [{"do": "dispute", "finding": "deploy", "why": "it has no console password"}]
    run(store, opa, USERS, act, history)
    assert got["bad"]["_failed"] and "test_none" in got["bad"]["message"]
    r = got["r"]
    assert r["outcome"] == "proposed" and r["kind"] == "norm" and r["change"] == "change_norm"
    assert r["sent_to"] == "the person it is to" and r["owner"] is None
    assert r["effect"] == {"opens": 0, "closes": 1, "changes": 0}
    assert r["checks"]["tests"] == {
        "passed": 3, "failed": 0, "failing": [], "has_deviating": True, "has_conforming": True,
        "has_unknown": True, "cases": {"deviating": 1, "conforming": 1, "unknown": 1},
    }  # fmt: skip
    assert r["observed"]["untrusted_rego"] == NARROWER
    assert got["again"]["_failed"]  # one open proposal per norm

    # Ana owns the norm, so it is hers to decide, and Bob's is not.
    with pytest.raises(tools.ToolError):
        call(store, "bob", "decide_proposal", proposal=r["proposal"], approve=True)
    assert [x["proposal"] for x in call(store, "ana", "list_my_actions")["proposals_to_decide"]] \
        == [r["proposal"]]  # fmt: skip
    out = call(store, "ana", "decide_proposal", proposal=r["proposal"], approve=True)
    assert out["state"] == "accepted"
    prop = proposals.get(store, proposals.number(r["proposal"]))
    draft = drafts.get(store, drafts.number(prop["payload"]["draft"]))
    assert draft["kind"] == "adopt_norms" and draft["state"] == "waiting"
    assert rules.adopted(store)[0].version != whatif._norm(NARROWER, opa).version

    # Adopting it is Nomos's owners'.
    decide.bootstrap(store, store.item_id(evals.GRAPH, "ops"), by="test")
    drafts.commit(store, as_(store, "ops"), draft["id"])
    (adopted,) = rules.adopted(store)
    assert adopted.meta["select"]["where"] == {"console_access": True}


def test_a_norm_is_refused_unless_it_is_one_nomos_will_run(store, opa):  # noqa: F811
    got = {}
    calls = MFA.replace("input.item.attrs.mfa_devices == 0",
                        'input.item.attrs.mfa_devices == 0\n\thttp.send({"method": "get", '
                        '"url": "https://example.org"})')  # fmt: skip
    outside = MFA.replace("package nomos.norms.local.user_mfa", "package evil.user_mfa")

    def act(call, fnd, per):
        for n, rego in enumerate([calls, outside, "package nomos.norms.x\n"]):
            got[n] = call("propose_norm", rego=rego, tests=TESTS,
                          **W | {"idempotency_key": f"k{n}"})  # fmt: skip
        got["untested"] = call("propose_norm", rego=NARROWER, tests="package t\n",
                               **W | {"idempotency_key": "k9"})  # fmt: skip

    run(store, opa, USERS, act, [{"do": "dispute", "finding": "deploy", "why": "x"}])
    assert "http.send" in got[0]["message"]
    assert "nomos.norms." in got[1]["message"]
    assert got[2]["_failed"] and got["untested"]["_failed"]
    assert "none" in got["untested"]["message"]
    # The same containment holds for what_if, which anyone may run.
    with pytest.raises(whatif.Unsupported, match="http.send"):
        whatif.run(store, [{"type": "change_norm", "rego": calls}], opa)


def test_a_baseline_counts_what_conforms_and_names_the_exceptions(store, opa):  # noqa: F811
    got = {}

    def act(call, fnd, per):
        assert {f"itm:t{i}" for i in range(6)} <= set(fnd)
        got["few"] = call("propose_baseline", **{"class": "Datastore"}, type="aws_dynamodb_table",
                          predicate="point_in_time_recovery", value="false", severity="medium",
                          **W)  # fmt: skip
        got["r"] = call("propose_baseline", **{"class": "Datastore"}, type="aws_dynamodb_table",
                        predicate="point_in_time_recovery", value="true", severity="medium",
                        owner=per["ana"], **W | {"idempotency_key": "k2"})  # fmt: skip

    world = run(store, opa, TABLES, act)
    assert got["few"]["_failed"] and "at least 80%" in got["few"]["message"]
    r = got["r"]
    assert r["kind"] == "baseline" and r["share"] == round(5 / 6, 3) and r["value"] is True
    assert [a["id"] for a in r["about"]] == [
        store.conn.execute("SELECT key FROM item WHERE id = %s", (world.items["t5"],)).fetchone()[0]
    ]
    assert r["effect"]["opens"] == 1 and r["owner"]["observed"]["untrusted_label"] == "ana"
    assert r["norm"] == "nomos.norms.baseline.aws_dynamodb_table_point_in_time_recovery"

    # Ana accepts; once Nomos's owners adopt it, she owns it.
    call(store, "ana", "decide_proposal", proposal=r["proposal"], approve=True)
    d = proposals.get(store, proposals.number(r["proposal"]))["payload"]["draft"]
    decide.bootstrap(store, store.item_id(evals.GRAPH, "ops"), by="test")
    drafts.commit(store, as_(store, "ops"), drafts.number(d))
    from nomos import answers

    assert answers.norm_owner(store, r["norm"]) == world.people["ana"]
    rules.evaluate(store, opa)
    # Read by a norm now, the setting is no longer a candidate.
    assert [u["predicate"] for u in jobs._usual(store)] == ["billing_on_demand"]


def test_a_norm_job_is_given_disputes_unbound_expectations_and_usual_settings(store, opa):  # noqa: F811
    expectation = {
        "key": "pallas:expected:sys_1:CC-BK-01", "source": "pallas", "class": "ExpectedControl",
        "type": "pallas_expected_control",
        "attrs": {"system": "sys_1", "sub_control": "CC-BK-01", "relevant_to": "Datastore",
                  "statement": "Datastores can be restored"},
    }  # fmt: skip
    history = [{"do": "dispute", "finding": "deploy", "why": "no console"}]
    world = run(store, opa, USERS + TABLES + [expectation], lambda c, f, p: None, history)
    job = world.job
    assert {jobs.ident(job)} and set(jobs.findings(store, job)) == {world.findings["deploy"]}
    why = jobs.items(store, job)
    assert why[world.items[expectation["key"]]] == "CC-BK-01 has no binding for Datastore"
    # Each usual setting an item shares is said.
    assert why[world.items["t0"]] == (
        "usual: billing_on_demand is true on 5 of 6 Datastore/aws_dynamodb_table items; "
        "usual: point_in_time_recovery is true on 5 of 6 Datastore/aws_dynamodb_table items"
    )
    assert jobs.queue_norm(store) == []  # each given once
    # The job sees what the disputed norm selects, and the Datastores the
    # expectation is about.
    scope = tools.authority.job_scope(store, job)
    assert scope.sees(world.items["ana-console"]) and scope.sees(world.items["t3"])

    # The agent may propose a binding; the sub-control's owner decides it.
    agent = auth.job_principal(job, "norm")
    b = decide.propose_binding(store, agent, "CC-BK-01", "Account", ["nomos.norms.local.user_mfa"],
                               "x")  # fmt: skip
    assert controls.binding(store, controls.binding_id(b))["versions"][0]["proposed_by"] == (
        "platform:norm"
    )


def test_get_norm_shows_the_module_and_counts_what_the_caller_sees(store, opa):  # noqa: F811
    run(store, opa, USERS, lambda c, f, p: None,
        [{"do": "dispute", "finding": "deploy", "why": "x"}])  # fmt: skip
    got = call(store, "bob", "get_norm", norm="nomos.norms.local.user_mfa")
    assert got["module"] == MFA and got["results"] == {"conforms": 0, "deviates": 1, "unknown": 0}
    assert got["owner"]["observed"]["untrusted_label"] == "ana" and not got["owned_by_caller"]
    with pytest.raises(tools.ToolError):
        call(store, "bob", "get_norm", norm="nomos.norms.nope")


def test_tests_must_show_a_case_of_each_kind(store, opa):  # noqa: F811
    got = {}
    no_unknown = TESTS.split("test_not_known")[0]
    # A missing fact the rule deviates on is not an unknown case.
    deviates_on_missing = TESTS.replace(
        'count(user_mfa.deviation) == 0 with input as {"item": {"attrs": {}}}',
        'count(user_mfa.deviation) == 0 with input as {"item": {"attrs": {"x": 1}}}',
    )

    def act(call, fnd, per):
        got["a"] = call("propose_norm", rego=NARROWER, tests=no_unknown, **W)
        got["b"] = call("propose_norm", rego=NARROWER, tests=deviates_on_missing,
                        **W | {"idempotency_key": "k2"})  # fmt: skip

    run(store, opa, USERS, act, [{"do": "dispute", "finding": "deploy", "why": "x"}])
    assert got["a"]["_failed"] and "unknown" in got["a"]["message"]
    assert not got["b"].get("_failed")  # {"x": 1} lacks mfa_devices: unknown, not deviating
    n = whatif._norm(NARROWER, opa)
    # An input the norm's `where` would not select is not counted.
    unselected = TESTS.replace('{"mfa_devices": 0}', '{"mfa_devices": 0, "console_access": false}')
    assert proposals.cases(n, unselected, opa)["cases"] == {
        "deviating": 0, "conforming": 1, "unknown": 1,
    }  # fmt: skip


BUCKET_NORM = """# METADATA
# title: Buckets block public access
# custom:
#   nomos:
#     select: {class: Datastore, type: aws_s3_bucket}
#     reads:
#       public: one
#     severity: high
#     action: ACTION
package nomos.norms.local.bucket_public

deviation contains d if {
	input.item.attrs.public == true
	d := {"reason": "public", "cites": ["public"]}
}
"""
BUCKET_TESTS = """package nomos.norms.local.bucket_public_test

import data.nomos.norms.local.bucket_public

test_public if {
	count(bucket_public.deviation) == 1 with input as {"item": {"attrs": {"public": true}}}
}

test_private if {
	count(bucket_public.deviation) == 0 with input as {"item": {"attrs": {"public": false}}}
}

test_not_known if {
	count(bucket_public.deviation) == 0 with input as {"item": {"attrs": {}}}
}
"""


def test_a_norm_may_name_the_action_that_remedies_it(store, opa):  # noqa: F811
    from nomos import actuate

    (s3,) = actuate.ACTIONS
    got = {}

    def act(call, fnd, per):
        got["none"] = call("propose_norm", rego=BUCKET_NORM.replace("ACTION", "act_nope"),
                           tests=BUCKET_TESTS, **W)  # fmt: skip
        wrong = BUCKET_NORM.replace("ACTION", s3).replace("aws_s3_bucket", "gcp_storage_bucket")
        got["type"] = call("propose_norm", rego=wrong, tests=BUCKET_TESTS,
                           **W | {"idempotency_key": "k2"})  # fmt: skip
        got["ok"] = call("propose_norm", rego=BUCKET_NORM.replace("ACTION", s3),
                         tests=BUCKET_TESTS, owner=per["ana"],
                         **W | {"idempotency_key": "k3"})  # fmt: skip

    items = [{"key": "pub", "class": "Datastore", "type": "aws_s3_bucket", "owned_by": ["bob"],
              "attrs": {"public": True}}]  # fmt: skip
    run(store, opa, items + USERS, act, [{"do": "dispute", "finding": "deploy", "why": "x"}])
    assert "no action act_nope" in got["none"]["message"]
    assert "aws_s3_bucket" in got["type"]["message"]
    assert got["ok"]["action"] == s3

    # Adopted, its findings can be remedied by the action it names.
    rules.adopt(store, [whatif._norm(BUCKET_NORM.replace("ACTION", s3), opa)], "test")
    rules.evaluate(store, opa)
    f = store.conn.execute(
        "SELECT id FROM finding WHERE norm = 'nomos.norms.local.bucket_public'"
    ).fetchone()[0]
    assert [a.name for a in actuate.applicable(store, f)] == [s3]
    assert "nomos.norms.local.bucket_public" in actuate.norms_for(store, actuate.ACTIONS[s3])


def test_a_retirement_goes_to_the_norms_owner_and_nomoss_owners_retire_it(store, opa):  # noqa: F811
    got = {}

    def act(call, fnd, per):
        got["r"] = call("propose_retirement", norm="nomos.norms.local.user_mfa",
                        evidence="replaced", **W)  # fmt: skip
        got["again"] = call("propose_norm", rego=NARROWER, tests=TESTS,
                            **W | {"idempotency_key": "k2"})  # fmt: skip
        got["nope"] = call("propose_retirement", norm="nomos.norms.nope", evidence="x",
                           **W | {"idempotency_key": "k3"})  # fmt: skip

    run(store, opa, USERS, act, [{"do": "dispute", "finding": "deploy", "why": "x"}])
    r = got["r"]
    assert r["kind"] == "retirement" and r["effect"] == {"opens": 0, "closes": 2, "changes": 0}
    assert got["again"]["_failed"] and got["nope"]["_failed"]  # one change at a time
    call(store, "ana", "decide_proposal", proposal=r["proposal"], approve=True)
    d = proposals.get(store, proposals.number(r["proposal"]))["payload"]["draft"]
    decide.bootstrap(store, store.item_id(evals.GRAPH, "ops"), by="test")
    drafts.commit(store, as_(store, "ops"), drafts.number(d))
    assert rules.adopted(store) == []


CITING = """# METADATA
# title: T
# custom:
#   nomos:
#     select: {class: Account, type: aws_iam_user}
#     reads:
#       mfa_devices: one
#     severity: high
#     references:
#       - {benchmark: Example Benchmark, version: VERSION, recommendation: "REC"}
package nomos.norms.local.NAME

deviation contains d if {
	input.item.attrs.mfa_devices == 0
	d := {"reason": "no MFA device", "cites": ["mfa_devices"]}
}
"""


def _citing(name, version, rec):
    return CITING.replace("NAME", name).replace("VERSION", version).replace("REC", rec)


def test_a_benchmark_release_gives_a_norm_job_the_norms_citing_older_versions(store, opa):  # noqa: F811
    from nomos import benchmarks

    modules = [_citing("a", "1.0.0", "1.1"), _citing("b", "1.0.0", "1.2"),
               _citing("c", "2.0.0", "1.4"), _citing("d", "1.0.0", "1.5")]  # fmt: skip
    history = [{"do": "release", "benchmark": "Example Benchmark", "version": "2.0.0",
                "moved": {"1.1": "1.3"}, "removed": ["1.2"]}]  # fmt: skip
    world = run(store, opa, USERS, lambda c, f, p: None, history, modules=modules)
    q = jobs.get(store, world.job)["question"]
    assert "Example Benchmark 2.0.0 is published" in q
    assert "- nomos.norms.local.a: 1.1 is now 1.3" in q
    assert "- nomos.norms.local.b: 1.2 is removed" in q
    assert "- nomos.norms.local.d: 1.5 keeps its number" in q
    assert "local.c" not in q  # cites the release already
    assert jobs.queue_norm(store) == []  # given once
    (r,) = benchmarks.releases(store)
    assert r["job"] == world.job

    # Recorded by Nomos's owners only, and named by number.
    with pytest.raises(auth.Forbidden):
        benchmarks.record(store, as_(store, "bob"), "Example Benchmark", "3.0.0")
    with pytest.raises(ValueError):
        benchmarks.record(store, as_(store, "ops"), "Example Benchmark", "3.0.0",
                          removed=["Ensure buckets are private"])  # fmt: skip
    assert benchmarks.order("3.0.0") > benchmarks.order("2.10") > benchmarks.order("2.9.1")
