from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import answers, feeds, route, rules
from tests.test_route import Fake
from tests.test_rules import NORMS, opa  # noqa: F401
from tests.test_systems import G, estate, thing

PLACED = "nomos.norms.inventory.placed"


def world():
    """`w2` is part of `other`, which bob owns through his account; `other` is
    part of `org`, which cy owns. Nothing is in a system, so all deviate from
    `placed`, and w2's finding goes to bob, then up to cy."""
    return estate(
        thing("acct", "Account", owned_by=("bob",)),
        thing("org", "Account", owned_by=("cy",)),
        thing("bob", "Person", login="bob", verified_email="bob@example.org"),
        thing("cy", "Person", login="cy", verified_email="cy@example.org"),
        thing("dee", "Person", login="dee", verified_email="dee@example.org"),
        thing("w2", "Workload", part_of=("other",)),
        [
            a
            for a in thing("other", "Repository", owned_by=("acct",), part_of=("org",))
            if a.p in ("owned_by", "part_of")
        ],
    )


def rec(store, key):
    return store.item_id(G, key)


def who(store, key):
    """The person a record stands for, as a sign-in would find them."""
    return answers.person_of(store, rec(store, key))


@pytest.fixture
def w2(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "inventory", opa), "ana")
    store.collect(G, ["s1"], world())
    rules.evaluate(store, opa)
    answers.set_norm_owner(store, PLACED, rec(store, "dee"), by="ana")
    (f,) = [f["id"] for f in rules.findings(store) if f["item"] == "w2" and f["norm"] == PLACED]
    return f


def state(store, f):
    return answers.standing(store, [f])[f]["state"]


def published(store, f):
    from nomos.feeds import b32

    lines = feeds.changes(store, "findings")
    return [x for x in lines if x["key"]["finding"] == f"fnd_{b32(f)}"][-1]["record"]


def test_only_the_owner_acknowledges_and_it_shows_in_the_feed(store, w2):
    with pytest.raises(ValueError, match="only the owner of the item"):
        answers.acknowledge(store, w2, who(store, "cy"))
    # An account stands for the person behind it.
    assert who(store, "acct") == who(store, "bob")
    answers.acknowledge(store, w2, who(store, "bob"), note="on it")
    assert state(store, w2) == "acknowledged"
    assert published(store, w2)["state"] == "acknowledged"
    with pytest.raises(ValueError, match="already acknowledged"):
        answers.acknowledge(store, w2, who(store, "bob"))


def test_a_waiver_is_asked_for_approved_by_the_norm_owner_and_lapses(store, w2):
    bob, now = who(store, "bob"), store.clock()
    with pytest.raises(ValueError, match="what is done instead"):
        answers.request_waiver(store, w2, bob, "moving soon", "", now + timedelta(days=30))
    with pytest.raises(ValueError, match="within 365 days"):
        answers.request_waiver(store, w2, bob, "why", "instead", now + timedelta(days=400))
    with pytest.raises(ValueError, match="within 365 days"):
        answers.request_waiver(store, w2, bob, "why", "instead", now - timedelta(days=1))
    answers.request_waiver(
        store, w2, bob, "being retired", "watched by hand", now + timedelta(days=30)
    )
    assert state(store, w2) == "open"
    with pytest.raises(ValueError, match="only the owner of the norm"):
        answers.decide_waiver(store, w2, bob, True)
    answers.decide_waiver(store, w2, who(store, "dee"), True, note="fine for a month")
    assert state(store, w2) == "waived"
    waiver = published(store, w2)["waiver"]
    assert published(store, w2)["state"] == "waived" and waiver["until"].startswith("2026-12-31")

    # Thirty-one days on, it has ended on its own.
    store.clock.now += timedelta(days=31)
    assert answers.lapse(store) == 1 and answers.lapse(store) == 0
    feeds.publish(store)
    assert state(store, w2) == "open"
    assert published(store, w2)["state"] == "open" and published(store, w2)["waiver"] is None


def test_a_waiver_is_never_approved_by_whoever_asked(store, w2):
    answers.set_norm_owner(store, PLACED, rec(store, "acct"), by="ana")
    bob = who(store, "bob")
    answers.request_waiver(store, w2, bob, "why", "instead", store.clock() + timedelta(days=9))
    with pytest.raises(ValueError, match="never approved by whoever asked"):
        answers.decide_waiver(store, w2, bob, True)
    answers.decide_waiver(store, w2, bob, False, note="I should not decide my own")
    assert state(store, w2) == "open"


def test_answers_reach_the_norm_owner_and_come_back(store, w2):
    channel = Fake()
    route.route(store, channel)
    answers.dispute(store, w2, who(store, "bob"), why="a workload here is a test fixture")
    answers.request_waiver(
        store, w2, who(store, "bob"), "why", "instead", store.clock() + timedelta(days=9)
    )
    route.route(store, channel)
    # Both go to the norm's owner, each on what was sent about the finding before.
    first = 1 + [i for i, _, _ in channel.sent].index("w2")
    assert channel.sent[-2:] == [
        ("w2", "dee", f"ref-{first}"),
        ("w2", "dee", f"ref-{len(channel.sent) - 1}"),
    ]
    answers.answer_dispute(store, w2, who(store, "dee"), upheld=True, note="tests are estate too")
    answers.decide_waiver(store, w2, who(store, "dee"), False)
    route.route(store, channel)
    assert [to for item, to, _ in channel.sent[-2:]] == ["bob", "bob"]
    assert route.route(store, channel)["sent"] == 0
    assert state(store, w2) == "open"
    kinds = [a["kind"] for a in answers.history(store, w2)]
    assert kinds == ["disputed", "waiver_requested", "dispute_upheld", "waiver_refused"]


def test_a_request_with_no_norm_owner_is_held(store, w2):
    store.conn.execute("DELETE FROM norm_owner")
    route.route(store, Fake())
    answers.request_waiver(
        store, w2, who(store, "bob"), "why", "instead", store.clock() + timedelta(days=9)
    )
    assert route.route(store, Fake())["held"] == 1
    (held,) = [r for r in route.routing(store) if r["finding"] == w2]
    assert held["event"] == "held" and held["detail"]["why"] == "no owner of the norm is named"


def test_an_unanswered_finding_is_reported_up_the_ownership_path(store, w2):
    channel = Fake()
    route.route(store, channel)
    assert ("w2", "bob") in {(i, t) for i, t, _ in channel.sent}
    # `placed` is low: ninety days before anyone further up hears of it.
    store.clock.now += timedelta(days=89)
    assert route.route(store, channel)["sent"] == 0
    store.clock.now += timedelta(days=2)
    route.route(store, channel)
    assert ("w2", "cy") in {(i, t) for i, t, _ in channel.sent}
    # There is nobody above cy, so nothing more however long it waits.
    store.clock.now += timedelta(days=400)
    assert route.route(store, channel)["sent"] == 0


def test_an_acknowledged_finding_is_not_reported_up(store, w2):
    channel = Fake()
    route.route(store, channel)
    answers.acknowledge(store, w2, who(store, "bob"))
    store.clock.now += timedelta(days=200)
    route.route(store, channel)
    assert "cy" not in {t for i, t, _ in channel.sent if i == "w2"}


def test_a_finding_is_named_by_number_or_key(store, w2):
    from nomos.feeds import b32

    assert answers.finding_id(store, f"fnd_{b32(w2)}") == w2
    assert answers.finding_id(store, f"#{w2}") == w2


def test_the_record_of_answers_cannot_be_changed(store, w2):
    answers.acknowledge(store, w2, who(store, "bob"))
    for sql in ("UPDATE finding_answer SET kind = 'disputed'", "DELETE FROM finding_answer"):
        with pytest.raises(Exception, match="append"), store.conn.transaction():
            store.conn.execute(sql)


def test_a_record_asked_for_in_the_wrong_graph_says_where_it_is(store, w2):  # noqa: F811
    with pytest.raises(ValueError, match=f"it is in {G}"):
        answers.record(store, "observed/elsewhere", "bob")
