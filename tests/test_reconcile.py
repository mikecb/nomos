from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from nomos import reconcile
from nomos.collect import lit
from nomos.store import Assertion
from tests.conftest import make_store

HR, DIR, MDM = "observed/hr", "observed/directory", "observed/mdm"


def rec(key, class_="Person", scope="all", **facts):
    """Assertions for one record. A value that is a tuple names another record."""
    out = []
    for pred, value in facts.items():
        for v in value if isinstance(value, list) else [value]:
            is_item = isinstance(v, tuple)
            out.append(
                Assertion(
                    "+",
                    key,
                    class_,
                    class_.lower(),
                    scope,
                    pred,
                    is_item,
                    v[0] if is_item else lit(v),
                )
            )
    return out


def seen(store, graph, key):
    """The view of the thing a source record is part of: {(predicate, value)}."""
    item = reconcile.view_item(store, graph, key)
    return {(f.predicate, f.o) for f in store.facts(item)} if item else None


def whole_view(store):
    return set(
        store.conn.execute(
            "SELECT s, p, o_is_item, o, valid_from FROM fact_current WHERE g = %s",
            (store.graph(reconcile.VIEW),),
        )
    )


def test_a_record_alone_is_its_own_item(store):
    store.collect(HR, ["all"], rec("e1", name="Ana", verified_email="ana@example.com"))
    counts = reconcile.reconcile(store)
    assert counts["views_created"] == 1
    assert seen(store, HR, "e1") == {("name", '"Ana"'), ("verified_email", '"ana@example.com"')}
    key = store.conn.execute(
        "SELECT key FROM item WHERE id = %s", (reconcile.view_item(store, HR, "e1"),)
    ).fetchone()[0]
    assert key.startswith("per_")


def test_a_rule_links_records_that_share_an_identifying_key(store):
    store.collect(HR, ["all"], rec("e1", name="Ana", verified_email="Ana@Example.com"))
    store.collect(DIR, ["all"], rec("u9", login="ana", verified_email="ana@example.com"))
    counts = reconcile.reconcile(store)
    assert counts["links_made"] == 1
    assert reconcile.view_item(store, HR, "e1") == reconcile.view_item(store, DIR, "u9")
    assert {p for p, _ in seen(store, HR, "e1")} == {"name", "login", "verified_email"}


def test_a_key_that_changes_withdraws_the_link_it_made(store):
    store.collect(HR, ["all"], rec("e1", verified_email="ana@example.com"))
    store.collect(DIR, ["all"], rec("u9", verified_email="ana@example.com"))
    reconcile.reconcile(store)
    one = reconcile.view_item(store, HR, "e1")
    store.collect(DIR, ["all"], rec("u9", verified_email="someone.else@example.com"))
    counts = reconcile.reconcile(store)
    assert counts["links_withdrawn"] == 1
    assert reconcile.view_item(store, HR, "e1") == one  # the older record keeps the item
    assert reconcile.view_item(store, DIR, "u9") != one
    assert seen(store, HR, "e1") == {("verified_email", '"ana@example.com"')}


def test_a_key_held_twice_in_one_source_links_nothing(store):
    store.collect(
        MDM,
        ["all"],
        rec("h1", "Host", serial_number="C02X") + rec("h2", "Host", serial_number="C02X"),
    )
    store.collect(DIR, ["all"], rec("d7", "Host", serial_number="C02X"))
    counts = reconcile.reconcile(store)
    assert (counts["links_made"], counts["doubts"]) == (0, 1)
    views = {reconcile.view_item(store, g, k) for g, k in ((MDM, "h1"), (MDM, "h2"), (DIR, "d7"))}
    assert len(views) == 3
    (doubt,) = reconcile.doubts(store)
    assert doubt[:3] == ("host-by-serial-number", '"c02x"', ["d7", "h1", "h2"])
    # Corrected at the source, the doubt goes and the link is made.
    store.collect(
        MDM,
        ["all"],
        rec("h1", "Host", serial_number="C02X") + rec("h2", "Host", serial_number="C02Y"),
    )
    counts = reconcile.reconcile(store)
    assert (counts["links_made"], counts["doubts"]) == (1, 0)
    assert reconcile.view_item(store, MDM, "h1") == reconcile.view_item(store, DIR, "d7")


def test_a_key_in_two_scopes_of_one_source_links(store):
    # One cloud naming the same person in two accounts it reads: an owner
    # tag in one, a sign-in in the other. Two places, not two claims.
    store.collect(
        "observed/cloud",
        ["acct-1", "acct-2"],
        rec("p1", scope="acct-1", verified_email="ana@example.com")
        + rec("p2", scope="acct-2", verified_email="ana@example.com"),
    )
    store.collect(DIR, ["all"], rec("d1", verified_email="ana@example.com"))
    counts = reconcile.reconcile(store)
    assert (counts["links_made"], counts["doubts"]) == (2, 0)
    assert len({reconcile.view_item(store, g, k)
                for g, k in (("observed/cloud", "p1"), ("observed/cloud", "p2"), (DIR, "d1"))}) == 1  # fmt: skip


def test_a_person_can_link_and_undoing_it_restores_what_was(store):
    store.collect(HR, ["all"], rec("e1", name="Ana"))
    store.collect(DIR, ["all"], rec("u9", login="ana", manages=("u1",)))
    reconcile.reconcile(store)
    before = whole_view(store)
    a, b = store.item_id(HR, "e1"), store.item_id(DIR, "u9")
    link = reconcile.link(store, a, b, "sam", {"why": "same person, checked with HR"})
    reconcile.reconcile(store)
    assert reconcile.view_item(store, HR, "e1") == reconcile.view_item(store, DIR, "u9")
    assert whole_view(store) != before
    reconcile.withdraw(store, link, "sam")
    reconcile.reconcile(store)
    assert whole_view(store) == before


def test_not_same_stops_a_rule(store):
    store.collect(HR, ["all"], rec("e1", verified_email="shared@example.com"))
    store.collect(DIR, ["all"], rec("u9", verified_email="shared@example.com"))
    reconcile.separate(store, store.item_id(HR, "e1"), store.item_id(DIR, "u9"), "sam")
    counts = reconcile.reconcile(store)
    assert counts["links_blocked"] == 1
    assert reconcile.view_item(store, HR, "e1") != reconcile.view_item(store, DIR, "u9")


def test_the_higher_ranking_source_gives_the_value(store):
    reconcile.rank_source(store, MDM, 10)
    reconcile.rank_source(store, DIR, 20)
    store.collect(MDM, ["all"], rec("h1", "Host", serial_number="C02X", os="macOS 15.2"))
    store.collect(DIR, ["all"], rec("d7", "Host", serial_number="C02X", os="macOS", site="Lisbon"))
    reconcile.reconcile(store)
    view = seen(store, MDM, "h1")
    assert ("os", '"macOS 15.2"') in view and ("os", '"macOS"') not in view
    assert ("site", '"Lisbon"') in view  # what only one source says is kept
    ((_key, pred, detail, tied, _since),) = reconcile.conflicts(store)
    assert (pred, tied) == ("os", False)
    assert detail == {MDM: ['"macOS 15.2"'], DIR: ['"macOS"']}

    # For one predicate the order can be the other way round.
    reconcile.prefer(store, "Host", "os", [DIR])
    reconcile.reconcile(store)
    assert ("os", '"macOS"') in seen(store, MDM, "h1")


def test_sources_of_equal_standing_that_disagree_are_both_shown(store):
    store.collect(MDM, ["all"], rec("h1", "Host", serial_number="C02X", os="macOS 15.2"))
    store.collect(DIR, ["all"], rec("d7", "Host", serial_number="C02X", os="macOS"))
    reconcile.reconcile(store)
    assert {v for p, v in seen(store, MDM, "h1") if p == "os"} == {'"macOS 15.2"', '"macOS"'}
    assert reconcile.conflicts(store)[0][3] is True


def test_relationships_point_at_reconciled_items(store):
    store.collect(HR, ["all"], rec("e1", verified_email="ana@example.com"))
    store.collect(DIR, ["all"], rec("u9", verified_email="ana@example.com"))
    store.collect(
        MDM, ["all"], rec("h1", "Host", serial_number="C02X", held_by=("u9",)), observed_at=None
    )
    reconcile.reconcile(store)
    ana = reconcile.view_item(store, HR, "e1")
    ana_key = store.conn.execute("SELECT key FROM item WHERE id = %s", (ana,)).fetchone()[0]
    # MDM names a record in its own graph that nothing describes: a lead.
    assert ("held_by", ana_key) not in seen(store, MDM, "h1")
    lead = store.item_id(MDM, "u9")
    reconcile.link(store, lead, store.item_id(DIR, "u9"), "sam")
    reconcile.reconcile(store)
    assert ("held_by", ana_key) in seen(store, MDM, "h1")


def test_ownership_is_found_along_part_of(store):
    store.collect(
        DIR,
        ["all"],
        rec("team", "Team", name="Payments", owns=("svc",))
        + rec("svc", "Application", name="ledger")
        + rec("db", "Datastore", name="ledger-db", part_of=("svc",))
        + rec("stray", "Datastore", name="nobody's"),
    )
    reconcile.reconcile(store)
    v = lambda k: reconcile.view_item(store, DIR, k)  # noqa: E731
    assert reconcile.owner(store, v("svc")) == (v("team"), [v("svc")])
    assert reconcile.owner(store, v("db")) == (v("team"), [v("db"), v("svc")])
    assert reconcile.owner(store, v("stray")) is None


# -- properties (STACK 12) ----------------------------------------------------

EMAILS = st.sampled_from(["a@x", "b@x", "c@x", None])
RECORD = st.tuples(st.sampled_from(["r1", "r2", "r3"]), EMAILS, st.sampled_from(["x", "y"]))
STEP = st.one_of(
    st.tuples(st.just("run"), st.sampled_from([HR, DIR, MDM]), st.lists(RECORD, max_size=3)),
    st.tuples(st.just("link"), st.integers(0, 8), st.integers(0, 8)),
    st.tuples(st.just("separate"), st.integers(0, 8), st.integers(0, 8)),
    st.tuples(st.just("withdraw"), st.integers(0, 8)),
)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(STEP, min_size=1, max_size=10))
def test_an_incremental_pass_leaves_what_a_full_pass_would(steps):
    """After any sequence of runs and judgements, reconciling everything
    again from the records changes nothing."""
    store = make_store()
    try:
        for step in steps:
            if step[0] == "run":
                _, graph, recs = step
                facts = []
                for key, email, team in {r[0]: r for r in recs}.values():
                    facts += rec(key, verified_email=email, team=team, peer=("r1",))
                store.collect(graph, ["all"], facts)
            else:
                ids = [
                    r[0]
                    for r in store.conn.execute(
                        "SELECT id FROM item WHERE g <> %s ORDER BY id",
                        (store.graph(reconcile.VIEW),),
                    )
                ]
                if step[0] == "withdraw":
                    links = [
                        r[0]
                        for r in store.conn.execute(
                            "SELECT id FROM identity_link WHERE withdrawn_at IS NULL AND rule IS NULL ORDER BY id"
                        )
                    ]
                    if links:
                        reconcile.withdraw(store, links[step[1] % len(links)], "sam")
                elif len(ids) >= 2:
                    a, b = ids[step[1] % len(ids)], ids[step[2] % len(ids)]
                    if a != b:
                        (reconcile.link if step[0] == "link" else reconcile.separate)(
                            store, a, b, "sam"
                        )
            reconcile.reconcile(store)
        before = whole_view(store), dict(store.conn.execute("SELECT source, view FROM view_of"))
        again = reconcile.reconcile(store, full=True)
        after = whole_view(store), dict(store.conn.execute("SELECT source, view FROM view_of"))
        assert before == after
        assert (again["facts_written"], again["facts_closed"]) == (0, 0)
    finally:
        store.close()
