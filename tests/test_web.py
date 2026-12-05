from __future__ import annotations

import time
import urllib.parse

import jwt
import pytest
from starlette.testclient import TestClient

from nomos import api, auth, web
from tests.test_answers import w2  # noqa: F401
from tests.test_rules import opa  # noqa: F401

SECRET = "s" * 32
IDP = "https://idp.example"
CLIENT = "nomos-web"


@pytest.fixture
def dev(tmp_path):
    return auth.DevIssuer(tmp_path / "dev.pem")


def dev_client(store, dev) -> TestClient:
    settings = web.WebSettings(issuer=dev.issuer, session_secret=SECRET)
    return TestClient(web.create_app(store, settings), follow_redirects=False)


def sign_in(client: TestClient, email: str, next_: str = "/") -> None:
    page = client.get(f"/login?next={urllib.parse.quote(next_)}")
    state = page.text.split('name="state" value="')[1].split('"')[0]
    r = client.post("/login", data={"email": email, "state": state, "next": next_})
    assert r.status_code == 303 and r.headers["location"] == next_


def test_a_person_signs_in_and_sees_what_is_waiting_on_them(store, w2, dev):  # noqa: F811
    client = dev_client(store, dev)
    r = client.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/"
    sign_in(client, "Bob@example.org")
    home = client.get("/")
    assert home.status_code == 200
    assert "Findings to answer" in home.text and "w2" in home.text
    assert "development issuer" in home.text and "bob@example.org" in home.text
    # No script runs here, and the page is not kept.
    assert home.headers["content-security-policy"].startswith("default-src 'none'")
    assert home.headers["cache-control"] == "no-store"
    # The page asked the tools, as Bob, and the ledger says so.
    ((subject, person),) = store.conn.execute(
        "SELECT subject, person FROM tool_call WHERE tool = 'list_my_actions'"
    ).fetchall()
    assert subject == "bob@example.org" and person is not None


def test_the_norm_owner_sees_what_is_theirs_to_decide(store, w2, dev):  # noqa: F811
    bob = auth.principal(
        store,
        {"iss": dev.issuer, "sub": "b", "email": "bob@example.org", "email_verified": True},
    )
    api.answer(store, bob, w2, "dispute", {"why": "it is placed"})
    client = dev_client(store, dev)
    sign_in(client, "dee@example.org")
    home = client.get("/").text
    assert "To decide, as the norm" in home and "A dispute of the norm" in home
    assert "Findings to answer" not in home


def test_someone_nomos_does_not_know_is_told_so(store, w2, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "nobody@example.org")
    r = client.get("/")
    assert r.status_code == 403 and "No person in Nomos" in r.text


def test_a_session_cannot_be_forged_or_sent_elsewhere(store, w2, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    cookie = client.cookies[web.SESSION_COOKIE]
    body, mac = cookie.rsplit(".", 1)
    forged = dev_client(store, dev)
    forged.cookies.set(web.SESSION_COOKIE, body[:-2] + "xx." + mac)
    assert forged.get("/").status_code == 303
    whole = dev_client(store, dev)
    whole.cookies.set(web.SESSION_COOKIE, cookie)
    assert whole.get("/").status_code == 200  # the same cookie, unaltered, is good
    # Only ever back to a page of ours.
    other = dev_client(store, dev)
    sign_in(other, "bob@example.org", next_="/")
    page = other.get("/login?next=//evil.example/")
    assert 'name="next" value="/"' in page.text


def test_the_web_view_does_not_start_without_what_it_needs(store, dev):
    with pytest.raises(SystemExit, match="NOMOS_SESSION_SECRET"):
        web.create_app(store, web.WebSettings(issuer=dev.issuer, session_secret="short"))
    with pytest.raises(SystemExit, match="NOMOS_WEB_CLIENT_ID"):
        web.create_app(store, web.WebSettings(issuer=IDP, session_secret=SECRET))


class Provider:
    """An identity provider, as far as the web view sees one: its discovery
    document and its token endpoint, signing with a key it publishes."""

    def __init__(self, dev: auth.DevIssuer):
        self.dev, self.asked, self.claims = dev, [], {}

    def config(self) -> dict:
        return {"authorization_endpoint": f"{IDP}/authorize", "token_endpoint": f"{IDP}/token"}

    def exchange(self, endpoint: str, fields: dict) -> dict:
        self.asked.append(fields)
        now = int(time.time())
        claims = {
            "iss": IDP,
            "aud": CLIENT,
            "sub": "u-1",
            "iat": now,
            "exp": now + 300,
            "email": "bob@example.org",
            "email_verified": True,
            "auth_time": now - 30,
            "nonce": self.nonce,
        } | self.claims
        token = jwt.encode(claims, self.dev.key, algorithm="ES256", headers={"kid": "dev"})
        return {"id_token": token}


def oidc_client(store, dev) -> tuple[TestClient, Provider]:
    provider = Provider(dev)
    settings = web.WebSettings(
        issuer=IDP, client_id=CLIENT, client_secret="cs", session_secret=SECRET
    )
    app = web.create_app(
        store,
        settings,
        id_verifier=auth.Verifier(IDP, CLIENT, jwks=dev.jwks()),
        config=provider.config,
        exchange=provider.exchange,
    )
    return TestClient(app, follow_redirects=False), provider


def go_to_provider(client: TestClient, provider: Provider, path: str = "/login") -> dict:
    r = client.get(path)
    assert r.status_code == 303 and r.headers["location"].startswith(f"{IDP}/authorize?")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))
    provider.nonce = query["nonce"]
    return query


def test_a_person_signs_in_at_the_identity_provider(store, w2, dev):  # noqa: F811
    client, provider = oidc_client(store, dev)
    query = go_to_provider(client, provider, "/login?next=/")
    assert query["client_id"] == CLIENT and query["code_challenge_method"] == "S256"
    assert "prompt" not in query
    r = client.get(f"/callback?code=c1&state={query['state']}")
    assert r.status_code == 303 and r.headers["location"] == "/"
    # The code was traded with the proof only this browser held.
    (asked,) = provider.asked
    assert asked["code"] == "c1" and asked["code_verifier"]
    home = client.get("/")
    assert home.status_code == 200 and "w2" in home.text and "development" not in home.text
    # Asked to be fresh, the provider is told to sign the person in again.
    assert go_to_provider(client, provider, "/login?fresh=1")["prompt"] == "login"


@pytest.mark.parametrize(
    ("claims", "says"),
    [
        ({"nonce": "another"}, "not for this request"),
        ({"email_verified": False}, "verified email"),
        ({"aud": "someone-else"}, "Sign-in failed"),
    ],
)
def test_a_sign_in_that_does_not_hold_is_refused(store, w2, dev, claims, says):  # noqa: F811
    client, provider = oidc_client(store, dev)
    query = go_to_provider(client, provider)
    provider.claims = claims
    r = client.get(f"/callback?code=c&state={query['state']}")
    assert r.status_code == 400 and says in r.text
    assert web.SESSION_COOKIE not in client.cookies


def test_a_response_this_browser_did_not_ask_for_is_refused(store, w2, dev):  # noqa: F811
    client, provider = oidc_client(store, dev)
    go_to_provider(client, provider)
    r = client.get("/callback?code=c&state=forged")
    assert r.status_code == 400 and "did not match" in r.text and not provider.asked


def test_the_web_view_and_the_tools_are_served_together(store, w2, dev):  # noqa: F811
    verifier = dev.verifier("nomos")
    settings = web.WebSettings(issuer=dev.issuer, session_secret=SECRET)
    client = TestClient(
        web.server(store, api.app(store, verifier, {}), settings), follow_redirects=False
    )
    assert client.get("/").status_code == 303  # the web view
    r = client.get("/answers/v1/findings/fnd_x")  # the answers, untouched
    assert r.status_code == 401 and r.json()["error"]
    # Without the web view, the same paths are the API's alone.
    bare = TestClient(web.server(store, api.app(store, verifier, {}), None))
    assert bare.get("/").status_code == 404
