from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import actuate, answers, decide, reconcile, rules
from nomos.collect import aws
from tests.test_auth import issuer  # noqa: F401
from tests.test_aws import ACCT, KEY, NORMS, ON, recorded
from tests.test_rules import opa  # noqa: F401
from tests.test_tools import use as _use

_keys = iter(range(10**6))


def use(store, issuer, name, tool, **args):  # noqa: F811
    """As test_tools.use, with a fresh idempotency key and a rationale where needed."""
    from nomos import tools

    if tools.TOOLS[tool].tier != "Read":
        args = {"idempotency_key": f"k{next(_keys)}", "rationale": "testing"} | args
    return _use(store, issuer, name, tool, **args)


NAME = "aws.s3.block_public_access"
OFF = {"PublicAccessBlockConfiguration": {}}
# The account blocks nothing, so `public`, which dana owns, deviates. cy
# owns only their own user.
OPEN = {
    f"s3control:GetPublicAccessBlock AccountId={ACCT}": OFF,
    "s3:GetBucketTagging Bucket=public": {"TagSet": [{"Key": "owner", "Value": "dana@example.org"}]},
    "iam:ListUserTags UserName=cy": {"Tags": [{"Key": "owner", "Value": "cy@example.org"}]},
}  # fmt: skip
CLOSED = OPEN | {"s3:GetPublicAccessBlock Bucket=public": ON}


class S3:
    """The bucket `public` as the action's write identity sees it."""

    def __init__(self, conf=None):
        self.conf, self.calls = conf, []

    def __call__(self, service, operation, **p):
        assert service == "s3" and p["Bucket"] == "public" and p["ExpectedBucketOwner"] == ACCT
        self.calls.append(operation)
        if operation == "GetPublicAccessBlock":
            if self.conf is None:
                raise aws.Missing("NoSuchPublicAccessBlockConfiguration")
            return {"PublicAccessBlockConfiguration": self.conf}
        if operation == "PutPublicAccessBlock":
            self.conf = dict(p["PublicAccessBlockConfiguration"])
        elif operation == "DeletePublicAccessBlock":
            self.conf = None
        return {}

    @property
    def blocked(self):
        return self.conf is not None and all(self.conf.values())


def observe(store, opa, over):  # noqa: F811
    """A collector reads the account, and the norms are evaluated."""
    aws.collect(store, aws.dict_fetch(recorded(**over)))
    reconcile.reconcile(store)
    rules.evaluate(store, opa)


def open_finding(store):
    (f,) = [f["id"] for f in rules.findings(store) if f["norm"].endswith("bucket_public_access")]
    return f


@pytest.fixture
def estate(store, opa, issuer):  # noqa: F811
    """ana is Nomos's owner and has enabled the action; dana owns `public`."""
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    observe(store, opa, OPEN)
    ana = answers.record(store, aws.GRAPH, f"aws:person:{KEY}/iam:ana@example.org")
    decide.bootstrap(store, ana, by="operator")
    got = use(store, issuer, "ana", "enable_action", action=NAME, enabled=True)
    assert got.get("enabled"), got
    return open_finding(store)


def asked_and_approved(store, issuer, f):  # noqa: F811
    r = use(store, issuer, "dana", "request_remediation", finding=str(f), action=NAME,
            _actor="remediation-agent")  # fmt: skip
    assert r.get("state") == "requested", r
    got = use(store, issuer, "dana", "approve_remediation", remediation=r["remediation"],
              approve=True)  # fmt: skip
    assert got["state"] == "approved"
    return r["remediation"]


def state(store, rid):
    return actuate.get(store, rid)["state"]


def test_the_plan_shows_the_exact_change_and_what_it_could_affect(store, estate, issuer):  # noqa: F811
    out = use(store, issuer, "dana", "plan_remediation", finding=str(estate))
    (plan,) = out["actions"]
    assert plan["action"] == NAME and plan["enabled"] and plan["stopped"] is None
    assert plan["params"] == {"bucket": "public", "account": ACCT}
    assert "PutPublicAccessBlock" in plan["change"] and "put back" in plan["undo"]
    related = {r["label"]: r["relation"] for r in plan["blast_radius"]["related"]}
    assert related[KEY] == "part_of"
    assert any("without signing in" in n for n in plan["notes"])
    # Planning changes nothing.
    assert (
        out["remediations"] == [] and not store.conn.execute("SELECT 1 FROM remediation").fetchone()
    )


def test_approved_applied_and_verified_by_a_collector(store, opa, estate, issuer):  # noqa: F811
    rid = asked_and_approved(store, issuer, estate)
    # Without its write identity the actuator does nothing.
    assert actuate.run(store, {})["held"] == 1 and state(store, rid) == "approved"

    s3 = S3()
    assert actuate.run(store, {"aws": s3})["applied"] == 1
    assert s3.calls == ["GetPublicAccessBlock", "PutPublicAccessBlock"] and s3.blocked
    r = actuate.get(store, rid)
    assert r["state"] == "applied" and r["previous"] == {"configuration": None}
    (record, result) = store.conn.execute("SELECT record, result FROM change_record").fetchone()
    assert record["action"] == NAME and record["item"] == r["item_key"] and result is None
    assert record["approved"] is not None and record["undo"]

    # The call returning is not enough: it waits for a collector.
    assert actuate.run(store, {"aws": s3})["verified"] == 0 and state(store, rid) == "applied"
    observe(store, opa, CLOSED)
    assert actuate.run(store, {"aws": s3})["verified"] == 1
    assert state(store, rid) == "verified"
    assert store.conn.execute("SELECT result FROM change_record").fetchone() == ("verified",)
    steps = use(store, issuer, "dana", "get_remediation", remediation=rid)["steps"]
    assert [s["state"] for s in steps] == ["requested", "approved", "applied", "verified"]
    assert steps[0]["by"] and steps[2]["by"] is None  # the actuator, not a person


def test_what_is_not_seen_to_conform_in_time_is_undone(store, estate, issuer):  # noqa: F811
    rid = asked_and_approved(store, issuer, estate)
    s3 = S3({"BlockPublicAcls": True, "IgnorePublicAcls": False,
             "BlockPublicPolicy": True, "RestrictPublicBuckets": False})  # fmt: skip
    actuate.run(store, {"aws": s3})
    assert s3.blocked
    store.clock.now += timedelta(hours=25)
    assert actuate.run(store, {"aws": s3})["undone"] == 1
    # What was there before is put back.
    assert s3.conf == {"BlockPublicAcls": True, "IgnorePublicAcls": False,
                       "BlockPublicPolicy": True, "RestrictPublicBuckets": False}  # fmt: skip
    assert state(store, rid) == "undone"
    assert store.conn.execute("SELECT result FROM change_record").fetchone() == ("undone",)


def test_already_as_the_action_would_leave_it(store, estate, issuer):  # noqa: F811
    rid = asked_and_approved(store, issuer, estate)
    s3 = S3(dict.fromkeys(["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
                           "RestrictPublicBuckets"], True))  # fmt: skip
    assert actuate.run(store, {"aws": s3})["not_needed"] == 1
    assert s3.calls == ["GetPublicAccessBlock"] and state(store, rid) == "not_needed"


class Unreachable:
    def raise_record(self, remediation, record):
        raise ConnectionError("the change service did not answer")

    def frozen(self):
        return None

    def close(self, ref, result, detail):
        raise AssertionError("nothing was raised to close")


def test_no_change_record_no_change(store, estate, issuer):  # noqa: F811
    rid = asked_and_approved(store, issuer, estate)
    s3 = S3()
    assert actuate.run(store, {"aws": s3}, Unreachable())["no_change_record"] == 1
    assert s3.calls == [] and state(store, rid) == "approved"


def test_who_may_ask_approve_enable_and_stop(store, estate, issuer):  # noqa: F811
    f = str(estate)
    r = use(store, issuer, "dana", "request_remediation", finding=f, action=NAME)
    rid = r["remediation"]
    # Only one at a time for a finding.
    again = use(store, issuer, "dana", "request_remediation", finding=f, action=NAME)
    assert again["error"] == "conflict"
    # Not an agent, not a Nomos owner who does not own the item, not a stale sign-in.
    for who, extra in (("dana", {"_actor": "agent"}), ("ana", {}),
                       ("dana", {"_ago": timedelta(hours=1)})):  # fmt: skip
        got = use(store, issuer, who, "approve_remediation", remediation=rid, approve=True, **extra)
        assert got["error"] == "not_permitted_for_tier", (who, extra)
    assert use(store, issuer, "dana", "approve_remediation", remediation=rid,
               approve=False)["state"] == "refused"  # fmt: skip

    # Only a Nomos owner enables, signed in recently, and an unknown action is no input.
    assert use(store, issuer, "dana", "enable_action", action=NAME, enabled=False)["error"] == (
        "not_permitted_for_tier"
    )
    assert use(store, issuer, "ana", "enable_action", action="x", enabled=True)["error"] == (
        "invalid_input"
    )
    assert (
        use(store, issuer, "ana", "enable_action", action=NAME, enabled=False)["enabled"] is False
    )
    got = use(store, issuer, "dana", "request_remediation", finding=f, action=NAME)
    assert got["error"] == "conflict" and "not enabled" in got["message"]
    use(store, issuer, "ana", "enable_action", action=NAME, enabled=True)
    actions = [d["action"] for d in decide.ledger(store)]
    assert actions[:3] == ["enable_action", "withdraw_action", "enable_action"]

    # Anyone may stop actions on what they own; only a Nomos owner, all of them.
    rid = asked_and_approved(store, issuer, estate)
    got = use(store, issuer, "dana", "suspend_actions", scope="all", why="x")
    assert got["error"] == "not_permitted_for_tier"
    mine = use(store, issuer, "dana", "suspend_actions", scope="mine", why="a migration this week")
    s3 = S3()
    assert actuate.run(store, {"aws": s3})["held"] == 1 and s3.calls == []
    assert use(store, issuer, "dana", "suspend_actions", lift=mine["stop"],
               _ago=timedelta(hours=1))["error"] == "not_permitted_for_tier"  # fmt: skip
    use(store, issuer, "dana", "suspend_actions", lift=mine["stop"])
    everything = use(store, issuer, "ana", "suspend_actions", scope="all", why="an incident")
    assert actuate.run(store, {"aws": s3})["held"] == 1 and s3.calls == []
    assert use(store, issuer, "dana", "list_actions")["stopped_everywhere"] is True
    use(store, issuer, "ana", "suspend_actions", lift=everything["stop"])
    assert actuate.run(store, {"aws": s3})["applied"] == 1 and state(store, rid) == "applied"


def test_two_reversals_stop_the_action_on_that_item(store, opa, estate, issuer):  # noqa: F811
    s3 = S3()
    for _ in range(actuate.REVERSALS):
        rid = asked_and_approved(store, issuer, open_finding(store))
        actuate.run(store, {"aws": s3})
        observe(store, opa, CLOSED)
        actuate.run(store, {"aws": s3})
        assert state(store, rid) == "verified"
        # Someone turns the block off again, and a new finding opens.
        s3.conf = None
        observe(store, opa, OPEN)
        actuate.run(store, {"aws": s3})
        assert state(store, rid) == "reverted"
    (stop,) = actuate.stops(store)
    assert stop["scope"] == "item" and stop["action"] == NAME and "reverted 2" in stop["why"]
    got = use(store, issuer, "dana", "request_remediation", finding=str(open_finding(store)),
              action=NAME)  # fmt: skip
    assert got["error"] == "conflict" and "stopped" in got["message"]
    # The item's owner may lift it: it is their disagreement to settle.
    use(store, issuer, "dana", "suspend_actions", lift=stop["id"])
    assert actuate.stops(store) == []


def test_what_the_caller_cannot_see(store, estate, issuer):  # noqa: F811
    got = use(store, issuer, "cy", "plan_remediation", finding=str(estate))
    assert got["error"] == "not_found"
    rid = asked_and_approved(store, issuer, estate)
    assert use(store, issuer, "cy", "get_remediation", remediation=rid)["error"] == "not_found"
    got = use(store, issuer, "cy", "suspend_actions", scope="mine", why="nothing of dana's")
    s3 = S3()
    assert actuate.run(store, {"aws": s3})["applied"] == 1 and "stop" in got


def test_the_commands(store, estate, issuer, monkeypatch, capsys):  # noqa: F811
    from nomos import cli
    from nomos.store import Store
    from tests.conftest import TEST_DSN

    asked_and_approved(store, issuer, estate)
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    monkeypatch.setattr(cli, "Store", lambda dsn: Store(dsn, store.clock))
    assert cli.main(["actuate"]) == 0
    out = capsys.readouterr().out
    assert "verifying only" in out and "held" in out
    assert cli.main(["remediations"]) == 0
    assert f"approved   {NAME} on itm_" in capsys.readouterr().out


@pytest.mark.parametrize(
    "error, says",
    [(aws.Refused("s3:GetPublicAccessBlock"), "cannot read the bucket"),
     (aws.Throttled("s3:GetPublicAccessBlock"), "throttled the check; nothing was changed")],
)  # fmt: skip
def test_a_check_aws_would_not_answer_changes_nothing(error, says):
    def fetch(service, operation, **params):
        raise error

    with pytest.raises(actuate.Precondition, match=says):
        actuate._s3_check(fetch, {"bucket": "b", "account": "1"})
