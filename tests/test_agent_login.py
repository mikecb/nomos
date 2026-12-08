"""Agents acting for a person: tokens issued to agent clients, and signing
in an agent on a person's own machine by device code (STACK 96)."""

from __future__ import annotations

import json
import stat

import pytest

from nomos import agentlogin, answers, api, auth
from tests.test_answers import w2, who  # noqa: F401
from tests.test_rules import opa  # noqa: F401

AUD = "nomos"
ISSUER = "https://id.example.test"


@pytest.fixture
def issuer(tmp_path):
    return auth.DevIssuer(tmp_path / "dev.pem")


def laptop(issuer, email="bob@example.org", **kw) -> str:
    """What a provider like Pocket ID issues to an agent client by the
    device grant: the person's claims, for that client alone."""
    return issuer.token(
        kw.pop("audience", "claude-laptop"),
        email=email,
        subject=kw.pop("subject", "u-bob"),
        client=kw.pop("client", "claude-laptop"),
        **kw,
    )


def signed_in(store, issuer, token, agents=("claude-laptop",)):
    v = issuer.verifier(AUD, agents)
    return auth.authenticate(store, v, f"Bearer {token}")


def test_agent_clients_come_from_the_environment(monkeypatch, issuer):
    monkeypatch.setenv("NOMOS_ISSUER", issuer.issuer)
    monkeypatch.setenv("NOMOS_AUDIENCE", AUD)
    monkeypatch.setenv("NOMOS_AGENT_CLIENTS", " claude-laptop, managed ,,")
    assert auth.Verifier.from_env().agent_clients == ("claude-laptop", "managed")
    monkeypatch.setenv("NOMOS_AGENT_CLIENTS", "")
    assert auth.Verifier.from_env().agent_clients == ()


def test_a_token_issued_to_an_agent_client_acts_for_its_person(store, w2, issuer):  # noqa: F811
    p = signed_in(store, issuer, laptop(issuer))
    assert p.kind == "agent" and p.person == who(store, "bob") and p.actor == "claude-laptop"
    # Not a listed agent client: the audience is not Nomos's, so it is refused.
    with pytest.raises(auth.Unauthenticated):
        signed_in(store, issuer, laptop(issuer), agents=())
    # Made out to the agent client, but issued to another.
    with pytest.raises(auth.Unauthenticated, match="agent client it is for"):
        signed_in(store, issuer, laptop(issuer, client="some-other-app"))


def test_a_listed_clients_token_is_an_agents_whatever_its_audience(store, w2, issuer):  # noqa: F811
    # Made out to Nomos itself, by a provider that lets a client ask for it.
    p = signed_in(store, issuer, laptop(issuer, audience=AUD))
    assert p.kind == "agent" and p.actor == "claude-laptop"
    # The act claim names the agent where a provider sends one.
    p = signed_in(store, issuer, laptop(issuer, actor="claude-code-on-bobs-mac"))
    assert p.kind == "agent" and p.actor == "claude-code-on-bobs-mac"
    # A person's own token is read as before.
    p = signed_in(store, issuer, issuer.token(AUD, email="bob@example.org", client="web"))
    assert p.kind == "person"


def test_an_agent_clients_own_token_acts_for_nobody(store, w2, issuer):  # noqa: F811
    for subject in ("claude-laptop", "client-claude-laptop"):
        with pytest.raises(auth.Unauthenticated, match="does not act for a person"):
            signed_in(store, issuer, laptop(issuer, email=None, subject=subject))
    with pytest.raises(auth.Unauthenticated, match="names no person"):
        signed_in(store, issuer, laptop(issuer, email=None, subject="u-none"))


def test_an_agent_answers_for_its_person_but_never_approves(store, w2, issuer):  # noqa: F811
    agent = signed_in(store, issuer, laptop(issuer))
    assert api.answer(store, agent, w2, "acknowledge", {})["state"] == "acknowledged"
    via = answers.history(store, w2)[0]["detail"]["via"]
    assert via["kind"] == "agent" and via["actor"] == "claude-laptop"
    dee = signed_in(store, issuer, laptop(issuer, email="dee@example.org", audience=AUD))
    with pytest.raises(auth.Forbidden, match="not an agent"):
        api.answer(store, dee, w2, "approve", {})


# --- signing in on a laptop ---------------------------------------------------------------


class Provider:
    """The device grant as a provider answers it, scripted."""

    def __init__(self, token_answers: list[tuple[int, dict]], device=True):
        self.token_answers = token_answers
        self.device = device
        self.posts: list[tuple[str, dict]] = []

    def fetch(self, url: str) -> dict:
        assert url == f"{ISSUER}/.well-known/openid-configuration"
        config = {"issuer": ISSUER, "token_endpoint": f"{ISSUER}/token"}
        if self.device:
            config["device_authorization_endpoint"] = f"{ISSUER}/device"
        return config

    def post(self, url: str, fields: dict) -> tuple[int, dict]:
        self.posts.append((url, fields))
        if url.endswith("/device"):
            return 200, {
                "device_code": "dc-1",
                "user_code": "ABCD-EFGH",
                "verification_uri": f"{ISSUER}/device",
                "interval": 2,
                "expires_in": 60,
            }
        return self.token_answers.pop(0)


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def login(provider, clock, secret=None):
    return agentlogin.DeviceLogin(
        ISSUER, "claude-laptop", secret, provider.fetch, provider.post, clock, clock.sleep
    )


def test_device_login_waits_for_approval_and_slows_down_when_asked():
    provider = Provider(
        [
            (400, {"error": "authorization_pending"}),
            (400, {"error": "slow_down"}),
            (200, {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600}),
        ]
    )
    clock = Clock()
    flow = login(provider, clock)
    started = flow.start()
    assert started["user_code"] == "ABCD-EFGH"
    kept = flow.wait(started)
    assert clock.slept == [2, 2, 7]
    assert kept["access_token"] == "at-1" and kept["refresh_token"] == "rt-1"
    assert kept["expires_at"] == clock.now + 3600
    device, *polls = provider.posts
    assert device[1] == {"client_id": "claude-laptop", "scope": agentlogin.DEFAULT_SCOPE}
    assert all(f["grant_type"] == agentlogin.DEVICE_GRANT for _, f in polls)
    assert all("client_secret" not in f for _, f in provider.posts)


def test_device_login_stops_when_declined_or_out_of_time():
    flow = login(Provider([(400, {"error": "access_denied"})]), Clock())
    with pytest.raises(auth.Unauthenticated, match="declined"):
        flow.wait(flow.start())
    flow = login(Provider([(400, {"error": "authorization_pending"})] * 40), Clock())
    with pytest.raises(auth.Unauthenticated, match="ran out"):
        flow.wait(flow.start())
    with pytest.raises(auth.Unauthenticated, match="device_authorization_endpoint"):
        login(Provider([], device=False), Clock()).start()


def test_the_token_is_kept_for_its_owner_alone_and_renewed_near_its_end(tmp_path):
    path = tmp_path / "nomos" / "agent-token.json"
    clock = Clock()
    agentlogin.save(
        path,
        {
            "issuer": ISSUER,
            "client_id": "claude-laptop",
            "access_token": "at-1",
            "refresh_token": "rt-1",
            "expires_at": clock.now + 600,
        },
    )
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    provider = Provider([(200, {"access_token": "at-2", "expires_in": 600})])
    make = lambda issuer, client: login(provider, clock)  # noqa: E731
    assert agentlogin.current(path, login=make, clock=clock) == "at-1"
    clock.now += 560
    assert agentlogin.current(path, login=make, clock=clock) == "at-2"
    kept = json.loads(path.read_text())
    assert kept["access_token"] == "at-2" and kept["refresh_token"] == "rt-1"
    with pytest.raises(auth.Unauthenticated, match="agent-login"):
        agentlogin.current(tmp_path / "missing.json")


def test_agent_token_prints_headers_for_claude_code_without_a_database(
    tmp_path, capsys, monkeypatch
):
    from nomos.cli import main

    monkeypatch.delenv("NOMOS_DATABASE_URL", raising=False)
    path = tmp_path / "t.json"
    agentlogin.save(
        path, {"issuer": ISSUER, "client_id": "c", "access_token": "at-9", "expires_at": 9e12}
    )
    assert main(["agent-token", "--file", str(path), "--headers"]) == 0
    assert json.loads(capsys.readouterr().out) == {"Authorization": "Bearer at-9"}
    assert main(["agent-login", "--issuer", "file:x", "--client", "c"]) == 2


# --- who an agent's token is for, from the provider's userinfo (STACK 97) -------------

USERINFO = "https://id.example.test/api/oidc/userinfo"


def provider(issuer, answers: dict, asked: list, endpoint=USERINFO):
    """A verifier reading `issuer`'s keys as a provider publishes them, whose
    userinfo endpoint answers from `answers` by token subject."""

    def fetch(url):
        if url.endswith("/.well-known/openid-configuration"):
            meta = {"issuer": issuer.issuer, "jwks_uri": "https://id.example.test/jwks"}
            return meta | ({"userinfo_endpoint": endpoint} if endpoint else {})
        return issuer.jwks()

    def userinfo(url, token):
        assert url == endpoint
        sub = auth.jwt.decode(token, options={"verify_signature": False})["sub"]
        asked.append(sub)
        if isinstance(answers.get(sub), Exception):
            raise answers[sub]
        return answers.get(sub, {"sub": sub})

    return auth.Verifier(
        issuer.issuer, AUD, fetch=fetch, agent_clients=("claude-laptop",), userinfo=userinfo
    )


def test_an_agent_token_without_email_is_asked_of_userinfo_once(store, w2, issuer):  # noqa: F811
    asked: list = []
    v = provider(
        issuer,
        {"u-bob": {"sub": "u-bob", "email": "Bob@example.org", "email_verified": True}},
        asked,
    )
    token = laptop(issuer, email=None, subject="u-bob")
    for _ in range(2):
        p = auth.authenticate(store, v, f"Bearer {token}")
        assert p.kind == "agent" and p.person == who(store, "bob") and p.actor == "claude-laptop"
    assert asked == ["u-bob"]  # kept until the token expires
    # A token that carries the email is read with no call.
    auth.authenticate(store, v, f"Bearer {laptop(issuer)}")
    assert asked == ["u-bob"]
    # A person's own token, or a service's, is not looked up.
    p = auth.authenticate(store, v, f"Bearer {issuer.token(AUD, client='feeds')}")
    assert p.kind == "service" and asked == ["u-bob"]


def test_userinfo_must_be_for_the_tokens_own_subject_and_verified(store, w2, issuer):  # noqa: F811
    import urllib.error

    asked: list = []
    answers = {
        "u-eve": {"sub": "u-bob", "email": "bob@example.org", "email_verified": True},
        "u-unv": {"sub": "u-unv", "email": "bob@example.org", "email_verified": False},
        "u-none": {"sub": "u-none"},
        "u-401": urllib.error.HTTPError(USERINFO, 401, "no", {}, None),
        "u-down": OSError("refused"),
    }
    v = provider(issuer, answers, asked)
    cases = {
        "u-eve": "for someone else",
        "u-unv": "names no person",
        "u-none": "names no person",
        "u-401": r"refused the token \(HTTP 401\)",
        "u-down": r"could not be asked \(OSError\)",
    }
    for sub, why in cases.items():
        with pytest.raises(auth.Unauthenticated, match=why):
            auth.authenticate(store, v, f"Bearer {laptop(issuer, email=None, subject=sub)}")
    # A refusal is not kept: asked again next time.
    with pytest.raises(auth.Unauthenticated):
        auth.authenticate(store, v, f"Bearer {laptop(issuer, email=None, subject='u-unv')}")
    assert asked.count("u-unv") == 2
    # A client's own token is refused before anything is asked.
    asked.clear()
    with pytest.raises(auth.Unauthenticated, match="does not act for a person"):
        auth.authenticate(store, v, f"Bearer {laptop(issuer, email=None, subject='claude-laptop')}")
    assert asked == []


def test_userinfo_endpoint_must_be_published_and_https(store, w2, issuer):  # noqa: F811
    token = laptop(issuer, email=None, subject="u-bob")
    for endpoint, why in ((None, "names no person"), ("http://id.example.test/ui", "not https")):
        v = provider(issuer, {}, [], endpoint=endpoint)
        with pytest.raises(auth.Unauthenticated, match=why):
            auth.authenticate(store, v, f"Bearer {token}")
