"""Telling people what is not a finding, and their digest (STACK 89)."""

from __future__ import annotations

import io
from datetime import timedelta

from nomos import actuate, notify, route
from tests.test_actuate import S3, asked_and_approved, estate, state, use  # noqa: F401
from tests.test_auth import issuer  # noqa: F401
from tests.test_automatic import ask, automatic, with_record
from tests.test_rules import opa  # noqa: F401


class Kept:
    """A channel that keeps what it is given."""

    def __init__(self, name="print"):
        self.name, self.given = name, []

    def send(self, notice, previous):
        self.given.append(("finding", notice.to.label, notice.title))
        return f"{self.name}:{notice.finding}"

    def close(self, ref, notice):
        self.given.append(("closed", ref))

    def deliver(self, to, subject, body):
        self.given.append((to.label, subject, body))
        return f"{self.name}:{len(self.given)}"


def test_an_undone_remediation_is_told_to_the_owner_once(store, estate, issuer):  # noqa: F811
    rid = asked_and_approved(store, issuer, estate)
    s3 = S3({"BlockPublicAcls": True, "IgnorePublicAcls": False,
             "BlockPublicPolicy": True, "RestrictPublicBuckets": False})  # fmt: skip
    actuate.run(store, {"aws": s3})
    store.clock.now += timedelta(hours=25)
    actuate.run(store, {"aws": s3})
    assert state(store, rid) == "undone"
    # dana chose to be told at once.
    got = use(store, issuer, "dana", "set_notifications", cadence="now")
    assert got["notifications"]["cadence"] == "now"
    kept = Kept()
    assert notify.send(store, {"print": kept}, "print")["messages"] == 1
    (to, subject, body) = kept.given[0]
    assert "undone" in subject and "not seen to conform in time" in body
    # Once.
    assert notify.send(store, {"print": kept}, "print")["messages"] == 0
    (mine,) = notify.sent_to(store, _person(store, issuer))
    assert mine["kind"] == "remediation_undone" and mine["channel"] == "print"


def _person(store, issuer):  # noqa: F811
    key = use(store, issuer, "dana", "whoami")["person"]["id"]
    return store.conn.execute("SELECT id FROM item WHERE key = %s", (key,)).fetchone()[0]


def test_a_digest_carries_what_happened_and_what_waits(store, estate, issuer):  # noqa: F811
    with_record(store, estate)
    automatic(store, issuer)
    ask(store, issuer, estate)
    actuate.run(store, {"aws": S3()})
    kept = Kept()
    # By default, a daily digest, through the run's channel.
    got = notify.send(store, {"print": kept}, "print")
    assert got["digests"] >= 1 and got["messages"] == 0
    (digest,) = [g for g in kept.given if g[0] != "finding" and "dana" in g[0].lower()]
    assert digest[1].startswith("Nomos digest")
    assert "applied to" in digest[2] and "automatically" in digest[2]
    assert "Waiting on you" in digest[2]
    # Not again within the day.
    store.clock.now += timedelta(hours=2)
    assert notify.send(store, {"print": kept}, "print")["digests"] == 0
    store.clock.now += timedelta(days=1)
    # The next day there is nothing new, but something may still wait.
    again = notify.send(store, {"print": kept}, "print", dry_run=True)
    assert again["messages"] == 0


def test_a_failed_channel_is_tried_again(store, estate, issuer):  # noqa: F811
    with_record(store, estate)
    automatic(store, issuer)
    ask(store, issuer, estate)
    actuate.run(store, {"aws": S3()})

    class Broken(Kept):
        def deliver(self, to, subject, body):
            raise RuntimeError("down")

    use(store, issuer, "dana", "set_notifications", cadence="now")
    assert notify.send(store, {"print": Broken()}, "print")["failed"] >= 1
    (m,) = [m for m in notify.sent_to(store, _person(store, issuer)) if m["kind"] != "briefing"]
    assert m["failed"] == "down" and m["sent_at"] is None
    assert notify.send(store, {"print": Kept()}, "print")["messages"] == 1


def test_who_may_choose_and_what(store, estate, issuer):  # noqa: F811
    # Not an agent for them; and no choice of nothing.
    got = use(store, issuer, "dana", "set_notifications", cadence="now", _actor="agent:x")
    assert got["error"] == "not_permitted_for_tier"
    assert use(store, issuer, "dana", "set_notifications", cadence="never")["error"] == (
        "invalid_input"
    )
    got = use(store, issuer, "dana", "set_notifications", cadence="weekly",
              channel="github-issues")  # fmt: skip
    assert got["notifications"] == {"channel": "github-issues", "cadence": "weekly",
                                    "set": got["notifications"]["set"]}  # fmt: skip
    assert use(store, issuer, "dana", "whoami")["notifications"]["cadence"] == "weekly"


def test_findings_go_through_the_channel_each_person_chose(store, estate, issuer):  # noqa: F811
    use(store, issuer, "dana", "set_notifications", cadence="daily", channel="github-issues")
    printed, issues = Kept("print"), Kept("github-issues")
    route.route(store, printed, channels={"github-issues": issues})
    assert any(g[0] == "finding" and "dana" in g[1].lower() for g in issues.given)
    assert not any(g[0] == "finding" and "dana" in g[1].lower() for g in printed.given)
    # Without that channel in the run, the run's own.
    alone = Kept("print")
    assert notify.channel_for(store, _person(store, issuer), {"print": alone}, "print") is alone


def test_printed_messages(store):
    out = io.StringIO()
    to = route.Recipient(item=1, key="per_1", label="dana", class_="Person", basis="owner",
                         email="dana@example.org")  # fmt: skip
    route.Printed(out).deliver(to, "Subject", "line one\nline two")
    assert "dana (dana@example.org): Subject" in out.getvalue()
    assert "  line two" in out.getvalue()
