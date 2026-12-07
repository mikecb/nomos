"""Telling people by email, and answering a finding where it was sent
(STACK 93)."""

from __future__ import annotations

from datetime import datetime

import pytest

from nomos import answers, auth, notify, replies, route
from tests.test_route import setup
from tests.test_rules import opa  # noqa: F401


class GitHub:
    """Issues and their comments, as GitHub would keep them."""

    def __init__(self):
        self.issues, self.comments, self.said, self.n = {}, {}, [], 0

    def comment(self, number, login, body):
        self.n += 1
        self.comments.setdefault(number, []).append({
            "id": 1000 + self.n, "user": {"login": login}, "body": body,
            "html_url": f"https://github.com/a/b/issues/{number}#c{self.n}",
            "created_at": "2026-12-01T10:00:00Z",
        })  # fmt: skip

    def __call__(self, method, path, body=None):
        parts = path.split("?")[0].split("/")
        if method == "POST" and parts[-1] == "issues":
            number = len(self.issues) + 1
            self.issues[number] = body
            return {"number": number}
        if parts[-1] == "comments":
            number = int(parts[-2])
            if method == "GET":
                page = int(path.rsplit("page=", 1)[1])
                return self.comments.get(number, [])[(page - 1) * 100 : page * 100]
            self.said.append((number, body["body"]))
            return {}
        return {}


def sent(store, opa):  # noqa: F811
    setup(store, opa)
    gh = GitHub()
    route.route(store, route.GitHubIssues("a/b", gh))
    (number,) = gh.issues
    (finding,) = [r["finding"] for r in route.routing(store) if r["event"] == "sent"]
    return gh, number, finding


def test_an_owner_answers_on_the_issue_and_it_is_their_answer(store, opa):  # noqa: F811
    gh, number, finding = sent(store, opa)
    gh.comment(number, "bob", "Looking at it.")  # no command: not an answer
    gh.comment(number, "BOB", "/nomos acknowledge on it this week")
    got = replies.read(store, gh)
    assert got == {"recorded": 1, "refused": 0, "seen": 1}
    assert answers.standing(store, [finding])[finding]["state"] == "acknowledged"
    (a,) = answers.history(store, finding)
    assert a["kind"] == "acknowledged" and a["detail"]["note"] == "on it this week"
    # The ledger says how: a comment, by its URL, not a sign-in to Nomos.
    via = a["detail"]["via"]
    assert via["iss"] == "github" and via["channel"]["kind"] == "github-comment"
    assert via["channel"]["url"].endswith(f"/issues/{number}#c2")
    assert gh.said == [(number, "Recorded for @BOB: acknowledge. The finding is acknowledged.")]
    # Read once.
    assert replies.read(store, gh) == {"recorded": 0, "refused": 0, "seen": 0}


def test_who_is_not_known_or_may_not_answer_is_refused_and_told(store, opa):  # noqa: F811
    gh, number, finding = sent(store, opa)
    gh.comment(number, "mallory", "/nomos acknowledge")
    gh.comment(number, "cy", "/nomos dispute this norm is wrong here")
    gh.comment(number, "bob", "/nomos waive 2027-03-01 a migration is under way")
    gh.comment(number, "bob", "/nomos approve")
    got = replies.read(store, gh)
    assert got == {"recorded": 0, "refused": 4, "seen": 4}
    said = [s for _, s in gh.said]
    assert (
        said[0] == "Not recorded for @mallory: @mallory is not a person Nomos knows by that login"
    )
    assert said[1].startswith("Not recorded for @cy:")
    assert "instead" in said[2]
    assert said[3] == "Not recorded for @bob: /nomos approve: say acknowledge, dispute or waive"
    assert answers.standing(store, [finding])[finding]["state"] == "open"


def test_a_waiver_asked_for_on_the_issue_goes_to_the_norm_owner(store, opa):  # noqa: F811
    gh, number, finding = sent(store, opa)
    gh.comment(number, "bob", "/nomos waive 2027-03-01 a migration is under way\n"
                              "instead: the bucket is behind the VPN")  # fmt: skip
    assert replies.read(store, gh)["recorded"] == 1
    s = answers.standing(store, [finding])[finding]
    assert s["request"]["instead"] == "the bucket is behind the VPN"
    assert str(s["request"]["until"]).startswith("2027-03-01")


def test_parsing_commands():
    assert replies.parse("thanks") is None
    assert replies.parse("/nomos acknowledge") == ("acknowledge", {"note": None})
    assert replies.parse("  /NOMOS Dispute\nit is a test bucket") == (
        "dispute", {"why": "it is a test bucket"},
    )  # fmt: skip
    with pytest.raises(replies.Unanswerable, match="says why"):
        replies.parse("/nomos dispute")
    with pytest.raises(replies.Unanswerable, match="date it ends"):
        replies.parse("/nomos waive soon because\ninstead: x")


class Mailbox:
    def __init__(self):
        self.mail = []

    def __call__(self, msg):
        self.mail.append(msg)


def test_a_finding_by_email_threads_what_follows_and_says_where_to_answer(store, opa, monkeypatch):  # noqa: E501, F811
    monkeypatch.setenv("NOMOS_PUBLIC_URL", "https://nomos.example")
    setup(store, opa)
    box = Mailbox()
    email = route.Email("Nomos <nomos@example.org>", box, "example.org")
    assert route.route(store, email)["sent"] == 1
    (m,) = box.mail
    assert m["To"] == "bob@example.org" and m["Subject"].startswith("[")
    assert m["Message-ID"].endswith("@example.org>") and m["Auto-Submitted"] == "auto-generated"
    body = m.get_content()
    (finding,) = [r["finding"] for r in route.routing(store) if r["event"] == "sent"]
    from nomos.feeds import b32

    assert f"https://nomos.example/findings/fnd_{b32(finding)}" in body
    assert "Replies to this mail are not read." in body
    (line,) = [r for r in route.routing(store) if r["event"] == "sent"]
    assert line["channel"] == "email" and line["ref"] == m["Message-ID"]


def test_email_closes_in_the_thread_and_a_person_without_one_fails_and_is_retried():
    to = route.Recipient(1, "per_1", "bob", "Person", "owner", [], email="bob@example.org")
    notice = route.Notice(
        1, "fnd_0001", "nomos.norms.x", "A title", "low", "x", [{"reason": "it is wrong"}],
        datetime(2026, 12, 1), "a fact changed", False, to, why_resolved="it conforms",
    )  # fmt: skip
    box = Mailbox()
    email = route.Email("nomos@example.org", box)
    ref = email.send(notice, None)
    assert email.send(notice, ref) == ref
    email.close(ref, notice)
    assert [m["In-Reply-To"] for m in box.mail] == [None, ref, ref]
    assert box.mail[2].get_content().strip() == "Resolved: it conforms."
    notice.to = route.Recipient(2, "per_2", "cy", "Person", "owner", [])
    with pytest.raises(RuntimeError, match="no verified email"):
        email.send(notice, None)
    assert email.deliver(to, "Digest", "x").startswith("<")


def test_smtp_will_not_send_in_the_clear_except_to_this_machine(monkeypatch):
    s = route.SMTP("smtps://nomos%40example.org@mail.example.org", "pw")
    assert (s.host, s.port, s.user) == ("mail.example.org", 465, "nomos@example.org")
    assert route.SMTP("smtp://mail.example.org").port == 587
    assert route.SMTP("smtp+insecure://localhost:1025").port == 1025
    with pytest.raises(ValueError, match="this machine only"):
        route.SMTP("smtp+insecure://mail.example.org")
    with pytest.raises(ValueError, match="smtps://"):
        route.SMTP("http://mail.example.org")
    monkeypatch.delenv("NOMOS_SMTP_URL", raising=False)
    assert route.Email.from_env() is None
    monkeypatch.setenv("NOMOS_SMTP_URL", "smtps://mail.example.org")
    monkeypatch.setenv("NOMOS_EMAIL_FROM", "Nomos <nomos@example.org>")
    assert route.Email.from_env().domain == "example.org"


def test_a_person_may_choose_email(store, opa):  # noqa: F811
    setup(store, opa)
    bob = store.conn.execute(
        "SELECT v.id FROM item v JOIN view_anchor a ON a.view = v.id JOIN item r "
        "ON r.id = a.anchor WHERE r.key = 'bob'"
    ).fetchone()[0]
    assert notify.prefer(store, bob, "email", "now")["channel"] == "email"
    assert auth.Principal("i", "s", "person", channel={"kind": "x"}).record()["channel"] == {
        "kind": "x"
    }
