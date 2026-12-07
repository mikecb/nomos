"""The automatic tier, and owners' exclusions from it (DESIGN 9.3, STACK 88)."""

from __future__ import annotations

import dataclasses

from nomos import actuate
from tests.test_actuate import NAME, S3, estate, state, use  # noqa: F401
from tests.test_auth import issuer  # noqa: F401
from tests.test_rules import opa  # noqa: F401


def with_record(store, f, n=actuate.AUTO_RECORD, how="verified"):
    """n past runs of the action, approved by owners and ended `how`."""
    for _ in range(n):
        store.conn.execute(
            "INSERT INTO remediation (action, version, finding, item, params, blast, state) "
            "SELECT %s, '1', id, item, '{}', '[]', %s FROM finding WHERE id = %s",
            (NAME, how, f),
        )


def automatic(store, issuer, on=True, who="ana", **extra):  # noqa: F811
    return use(store, issuer, who, "enable_action", action=NAME, automatic=on, **extra)


def ask(store, issuer, f):  # noqa: F811
    return use(store, issuer, "dana", "request_remediation", finding=str(f), action=NAME,
               _actor="remediation-agent")  # fmt: skip


def test_making_an_action_automatic(store, estate, issuer):  # noqa: F811
    # Only on its record: three verified runs approved by owners.
    got = automatic(store, issuer)
    assert got["field"] == "automatic" and "3 are needed" in got["message"]
    with_record(store, estate)
    # A separate decision, by a person, a Nomos owner.
    both = use(store, issuer, "ana", "enable_action", action=NAME, enabled=True, automatic=True)
    assert both["error"] == "invalid_input"
    assert automatic(store, issuer, who="dana")["error"] == "not_permitted_for_tier"
    assert automatic(store, issuer, _actor="agent:x")["error"] == "not_permitted_for_tier"
    got = automatic(store, issuer)
    assert got["automatic"] and got["record"]["approved_by_owners"] == {"verified": 3}
    listed = use(store, issuer, "dana", "list_actions")["actions"][0]
    assert listed["automatic"] and listed["reversible"]
    # Withdrawing the action withdraws its being automatic.
    use(store, issuer, "ana", "enable_action", action=NAME, enabled=False)
    assert not actuate.automatic(store)
    use(store, issuer, "ana", "enable_action", action=NAME, enabled=True)
    # A run undone lately keeps it from being automatic.
    with_record(store, estate, 1, "undone")
    got = automatic(store, issuer)
    assert got["field"] == "automatic" and "undone" in got["message"]


def test_applied_without_waiting_and_shown_to_the_owner(store, estate, issuer):  # noqa: F811
    with_record(store, estate)
    assert automatic(store, issuer)["automatic"]
    r = ask(store, issuer, estate)
    assert r["state"] == "approved" and r["automatic"], r
    assert [s["state"] for s in r["steps"]] == ["requested", "approved"]
    assert r["steps"][1]["by"] is None and "not_automatic" not in r["steps"][0]
    s3 = S3()
    assert actuate.run(store, {"aws": s3})["applied"] == 1 and s3.blocked
    (record,) = store.conn.execute("SELECT record FROM change_record").fetchone()
    assert record["approved"] == "automatically, as a standard change"
    # The owner sees what was done to their item without them.
    mine = use(store, issuer, "dana", "list_my_actions")["applied_automatically"]
    assert [x["remediation"] for x in mine] == [r["remediation"]]
    assert use(store, issuer, "cy", "list_my_actions")["applied_automatically"] == []


def test_an_owner_keeps_their_items_from_it(store, estate, issuer):  # noqa: F811
    with_record(store, estate)
    automatic(store, issuer)
    # dana's agent may exclude for her; everything she owns.
    got = use(store, issuer, "dana", "set_auto_exclusion", excluded=True, _actor="agent:x")
    assert got["outcome"] == "applied" and got["exclusions"][0]["item"] == "all"
    assert use(store, issuer, "dana", "set_auto_exclusion", excluded=True)["outcome"] == (
        "unchanged"
    )
    r = ask(store, issuer, estate)
    assert r["state"] == "requested" and not r["automatic"]
    assert "keeps all their items" in r["steps"][0]["not_automatic"]
    # Only she may lift it, herself.
    got = use(store, issuer, "dana", "set_auto_exclusion", excluded=False, _actor="agent:x")
    assert got["error"] == "not_permitted_for_tier"
    item = r["item"]
    assert use(store, issuer, "cy", "set_auto_exclusion", item=item, excluded=True)["error"] in (
        "not_found", "not_permitted_for_tier")  # fmt: skip
    assert use(store, issuer, "dana", "set_auto_exclusion", excluded=False)["outcome"] == "applied"
    assert use(store, issuer, "dana", "set_auto_exclusion", excluded=False)["field"] == "item"
    assert actuate.not_automatic(store, actuate.action(NAME), estate) is None


def test_the_actuator_checks_again_before_it_acts(store, estate, issuer):  # noqa: F811
    with_record(store, estate)
    automatic(store, issuer)
    r = ask(store, issuer, estate)
    assert r["automatic"]
    # Excluded after it was approved automatically: handed back to dana.
    use(store, issuer, "dana", "set_auto_exclusion", item=r["item"], excluded=True)
    s3 = S3()
    assert actuate.run(store, {"aws": s3})["handed_back"] == 1 and not s3.calls
    got = use(store, issuer, "dana", "get_remediation", remediation=r["remediation"])
    assert got["state"] == "requested" and not got["automatic"]
    assert "keeps it" in got["steps"][-1]["not_automatic"]
    # She approves it herself, and it is applied as any other.
    use(store, issuer, "dana", "approve_remediation", remediation=r["remediation"], approve=True)
    assert actuate.run(store, {"aws": s3})["applied"] == 1


def test_each_condition(store, estate, issuer, monkeypatch):  # noqa: F811
    a = actuate.action(NAME)
    assert actuate.not_automatic(store, a, estate) == "the action is enabled but not automatic"
    with_record(store, estate)
    automatic(store, issuer)
    assert actuate.not_automatic(store, a, estate) is None
    for change, says in (
        ({"blast_limit": 0}, "over the action's limit"),
        ({"reversible": False}, "cannot be undone"),
        ({"ceiling": 0}, "limit of 0"),
    ):
        assert says in actuate.not_automatic(store, dataclasses.replace(a, **change), estate)
    # The norm must name the action itself.
    store.conn.execute("UPDATE norm SET meta = meta - 'action'")
    assert "does not name" in actuate.not_automatic(store, a, estate)
    r = ask(store, issuer, estate)
    assert r["state"] == "requested" and "does not name" in r["steps"][0]["not_automatic"]
