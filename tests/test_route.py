from __future__ import annotations

import io

import pytest

from nomos import route, rules, systems
from nomos.collect import github
from tests.test_github import said
from tests.test_rules import NORMS, opa  # noqa: F401
from tests.test_systems import REPO, G, estate, thing

OTHER = {"under": {"graph": G, "key": "other"}}


def people():
    return (
        thing("acct", "Account", owned_by=("bob",))
        + thing("bob", "Person", login="bob", verified_email="bob@example.org")
        + thing("cy", "Person", login="cy")
    )


class Fake:
    name = "fake"

    def __init__(self):
        self.sent, self.closed, self.fail = [], [], False

    def send(self, notice, previous):
        if self.fail:
            raise RuntimeError("unreachable")
        self.sent.append((notice.item, notice.to.label, previous))
        return f"ref-{len(self.sent)}"

    def close(self, ref, notice):
        if self.fail:
            raise RuntimeError("unreachable")
        self.closed.append((notice.item, ref))


def setup(store, opa, other_owner="acct"):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "inventory", opa), "ana")
    facts = estate(people()) + [
        a for a in thing("other", "Repository", owned_by=(other_owner,)) if a.p == "owned_by"
    ]
    store.collect(G, ["s1"], facts)
    rules.evaluate(store, opa)


def sent_to(channel):
    return {(item, to) for item, to, _ in channel.sent}


def test_a_finding_goes_to_the_person_behind_its_owner(store, opa):  # noqa: F811
    setup(store, opa)
    channel = Fake()
    counts = route.route(store, channel)
    # `other` is owned, through its account, by bob; it is not placed.
    assert sent_to(channel) == {("other", "bob")}
    # The rest have nobody, and are held rather than sent anywhere.
    assert counts["held"] == 6 and counts["sent"] == 1
    (line,) = [r for r in route.routing(store) if r["event"] == "sent"]
    assert line["basis"] == "owner" and line["detail"]["via"] == ["other", "acct"]

    # Asking again sends nothing again, and holds nothing again.
    assert route.route(store, channel) | {"unchanged": 0} == dict.fromkeys(
        ("sent", "closed", "held", "failed", "unchanged"), 0
    )


def test_a_default_takes_what_has_no_owner(store, opa):  # noqa: F811
    setup(store, opa)
    channel = Fake()
    route.route(store, channel)
    route.route(store, channel, default=_view(store, "cy"))
    assert sent_to(channel) == {("other", "bob")} | {(k, "cy") for k in ("repo", "flow", "job")}
    assert {r["basis"] for r in route.routing(store) if r["recipient"]} == {"owner", "default"}


def test_a_resolved_finding_is_closed_and_a_system_owner_is_found_for_its_members(store, opa):  # noqa: F811
    setup(store, opa)
    channel = Fake()
    route.route(store, channel)
    # A system for `other`, owned by cy, places it: its finding resolves and is closed.
    id_ = systems.propose(store, "other", OTHER, by="ana", owner=store.item_id(G, "cy"))
    systems.confirm(store, id_, by="ana")
    rules.evaluate(store, opa)
    route.route(store, channel)
    assert channel.closed == [("other", "ref-1")]
    assert route.route(store, channel)["closed"] == 0

    # A system for `repo`, owned by bob: its members' unowned findings
    # resolve; nothing was sent for them, so nothing is closed.
    shop = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "acct"))
    systems.confirm(store, shop, by="ana")
    rules.evaluate(store, opa)
    assert route.route(store, channel)["closed"] == 0

    # A member is owned by the system's owner, and so by the person behind it.
    job = route.recipients(store, [_view(store, "job")])[_view(store, "job")]
    assert job.label == "bob" and job.email == "bob@example.org"
    assert job.via == ["job", f"system:{shop}", "acct"]


def test_when_the_owner_changes_the_finding_is_sent_to_the_new_one(store, opa):  # noqa: F811
    setup(store, opa)
    channel = Fake()
    route.route(store, channel)
    store.collect(
        G,
        ["s1"],
        estate(people())
        + [a for a in thing("other", "Repository", owned_by=("cy",)) if a.p == "owned_by"],
    )
    rules.evaluate(store, opa)
    route.route(store, channel)
    assert channel.sent[-1] == ("other", "cy", "ref-1")


def test_a_failure_is_logged_and_tried_again(store, opa):  # noqa: F811
    setup(store, opa)
    channel = Fake()
    channel.fail = True
    assert route.route(store, channel)["failed"] == 1
    (failed,) = [r for r in route.routing(store) if r["event"] == "failed"]
    assert failed["detail"]["error"] == "unreachable"
    channel.fail = False
    assert route.route(store, channel)["sent"] == 1


def test_a_dry_run_writes_nothing(store, opa):  # noqa: F811
    setup(store, opa)
    counts = route.route(store, Fake(), dry_run=True)
    assert counts["sent"] == 1 and counts["held"] == 6
    assert route.routing(store) == []


def test_the_log_cannot_be_changed(store, opa):  # noqa: F811
    setup(store, opa)
    route.route(store, Fake())
    for sql in ("UPDATE route_log SET event = 'sent'", "DELETE FROM route_log"):
        with pytest.raises(Exception, match="append"), store.conn.transaction():
            store.conn.execute(sql)


def test_the_printed_channel_says_who_and_what(store, opa):  # noqa: F811
    setup(store, opa)
    out = io.StringIO()
    route.route(store, route.Printed(out))
    assert "→ bob (owner, bob@example.org)" in out.getvalue()


def test_an_issue_is_opened_assigned_and_closed():
    calls = []

    def call(method, path, body=None):
        calls.append((method, path, body))
        return {"number": 7} if path == "repos/a/b/issues" else {}

    to = route.Recipient(1, "per_1", "bob", "Person", "owner", ["x", "acct"], login="bob")
    notice = route.Notice(
        1, "fnd_0001", "nomos.norms.x", "A title", "low", "x",
        [{"reason": "it is wrong"}], __import__("datetime").datetime(2026, 12, 1), "a fact changed",
        False, to, why_resolved="conforms",
    )  # fmt: skip
    issues = route.GitHubIssues("a/b", call)
    assert issues.send(notice, None) == "a/b#7"
    assert calls[0][0:2] == ("POST", "repos/a/b/issues") and calls[0][2]["labels"] == ["nomos"]
    assert "it is wrong" in calls[0][2]["body"] and "x → acct" in calls[0][2]["body"]
    assert calls[1] == ("POST", "repos/a/b/issues/7/assignees", {"assignees": ["bob"]})
    issues.close("a/b#7", notice)
    assert calls[-1] == (
        "PATCH",
        "repos/a/b/issues/7",
        {"state": "closed", "state_reason": "completed"},
    )


def test_a_user_is_read_as_a_person_and_their_email_only_by_themselves():
    pages = {
        "users/ana": {"login": "ana", "name": "Ana"},
        "users/bo": {"login": "bo"},
        "user": {"login": "ana"},
        "user/emails": [
            {"email": "Old@x.org", "verified": True, "primary": False},
            {"email": "Ana@x.org", "verified": True, "primary": True},
        ],
    }

    def fetch(path):
        return (200, pages[path]) if path in pages else (404, None)

    ana = github.person_reading(fetch, "ana")
    assert said(ana, "github:user:ana") == {
        "login": ["ana"],
        "github_login": ["ana"],
        "name": ["Ana"],
        "verified_email": ["ana@x.org"],
    }
    # A code host never says whether someone has left.
    assert ana.uncovered == {"active"}
    bo = github.person_reading(fetch, "bo")
    assert "verified_email" not in said(bo, "github:user:bo")
    assert bo.uncovered == {"verified_email", "active"}


def _view(store, key):
    from nomos import reconcile

    return reconcile.view_item(store, G, key)


def test_the_catalog_names_the_person_behind_an_owning_account(store, opa):  # noqa: F811
    from nomos import feeds

    setup(store, opa)
    shop = systems.propose(store, "shop", REPO, by="ana", owner=store.item_id(G, "acct"))
    systems.confirm(store, shop, by="ana")
    rules.evaluate(store, opa)
    owner = feeds.snapshot(store, "catalog")[0]["record"]["owner"]
    assert owner["class"] == "Account" and owner["email"] == "bob@example.org"
    assert owner["person"].startswith("per_")
