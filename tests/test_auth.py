from __future__ import annotations

import io
import json
import time
from datetime import timedelta

import jwt
import pytest

from nomos import answers, api, auth
from tests.test_answers import w2, who  # noqa: F401
from tests.test_rules import opa  # noqa: F401

AUD = "nomos"


@pytest.fixture
def issuer(tmp_path):
    return auth.DevIssuer(tmp_path / "dev.pem")


def test_a_good_token_is_accepted_and_a_bad_one_is_not(issuer, tmp_path):
    v = issuer.verifier(AUD)
    claims = v.verify(issuer.token(AUD, email="Bob@Example.org"))
    assert claims["email"] == "Bob@Example.org" and claims["iss"] == issuer.issuer

    with pytest.raises(auth.Unauthenticated, match="(?i)audience"):
        v.verify(issuer.token("someone-else", email="bob@example.org"))
    with pytest.raises(auth.Unauthenticated, match="(?i)expired"):
        v.verify(issuer.token(AUD, email="b@x", now=time.time() - 7200))
    # A token signed by another key, though it names our issuer.
    other = auth.DevIssuer(tmp_path / "other.pem")
    forged = jwt.encode(
        jwt.decode(other.token(AUD, email="b@x"), options={"verify_signature": False}),
        other.key,
        algorithm="ES256",
        headers={"kid": "dev"},
    )
    with pytest.raises(auth.Unauthenticated, match="Signature"):
        v.verify(forged)
    # A shared secret, or no signature at all, is never accepted.
    unsigned = jwt.encode({"iss": issuer.issuer, "aud": AUD, "sub": "b"}, None, algorithm="none")
    with pytest.raises(auth.Unauthenticated, match="not accepted"):
        v.verify(unsigned)
    hs = jwt.encode({"iss": issuer.issuer, "aud": AUD, "sub": "b"}, "k" * 32, algorithm="HS256")
    with pytest.raises(auth.Unauthenticated, match="not accepted"):
        v.verify(hs)
    with pytest.raises(auth.Unauthenticated, match="not a token"):
        v.verify("rubbish")


def test_keys_are_found_from_the_issuer_and_found_again_when_they_turn(issuer):
    jwks = issuer.jwks()
    served = {"keys": []}
    calls = []

    def fetch(url):
        calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": "https://id.example", "jwks_uri": "https://id.example/keys"}
        return served

    v = auth.Verifier("https://id.example", AUD, fetch=fetch)
    token = jwt.encode(
        {"iss": "https://id.example", "aud": AUD, "sub": "b", "iat": int(time.time()),
         "exp": int(time.time()) + 60},
        issuer.key, algorithm="ES256", headers={"kid": "dev"},
    )  # fmt: skip
    with pytest.raises(auth.Unauthenticated, match="does not publish"):
        v.verify(token)
    served["keys"] = jwks["keys"]  # the issuer turns its keys
    assert v.verify(token)["sub"] == "b"
    assert calls[0] == "https://id.example/.well-known/openid-configuration"

    def lying(url):
        return {"issuer": "https://evil.example", "jwks_uri": "x"}

    with pytest.raises(auth.Unauthenticated, match="another issuer"):
        auth.Verifier("https://id.example", AUD, fetch=lying).verify(token)


def principal(store, issuer, **kw):
    v = issuer.verifier(AUD)
    return auth.authenticate(store, v, f"Bearer {issuer.token(AUD, **kw)}")


def test_a_person_is_found_by_their_verified_email(store, w2, issuer):  # noqa: F811
    p = principal(store, issuer, email="BOB@example.org")
    assert p.kind == "person" and p.person == who(store, "bob") and p.fresh
    assert principal(store, issuer, email="nobody@example.org").person is None
    # An email the provider has not verified names nobody.
    claims = jwt.decode(
        issuer.token(AUD, email="bob@example.org"), options={"verify_signature": False}
    ) | {"email_verified": False}
    assert auth.principal(store, claims).kind == "service"

    agent = principal(store, issuer, email="bob@example.org", actor="agent:triage")
    assert agent.kind == "agent" and agent.person == p.person and agent.actor == "agent:triage"
    service = principal(store, issuer, client="pallas")
    assert service.kind == "service" and service.client == "pallas"


def test_approving_a_waiver_is_for_a_person_signed_in_themselves_and_recently(
    store,
    w2,  # noqa: F811
    issuer,
):
    bob = principal(store, issuer, email="bob@example.org")
    until = (store.clock() + timedelta(days=9)).date().isoformat()
    api.answer(store, bob, w2, "waive", {"why": "why", "instead": "instead", "until": until})

    agent = principal(store, issuer, email="dee@example.org", actor="agent:triage")
    with pytest.raises(auth.Forbidden, match="not an agent"):
        api.answer(store, agent, w2, "approve", {})
    stale = principal(store, issuer, email="dee@example.org", signed_in_ago=timedelta(minutes=30))
    with pytest.raises(auth.Forbidden, match="sign in again"):
        api.answer(store, stale, w2, "approve", {})
    dee = principal(store, issuer, email="dee@example.org")
    assert api.answer(store, dee, w2, "approve", {"note": "ok"})["state"] == "waived"
    # How each was said is kept; the token is not.
    said = [a["detail"]["via"] for a in answers.history(store, w2)]
    assert said == [
        {"iss": issuer.issuer, "sub": "bob@example.org", "kind": "person"},
        {"iss": issuer.issuer, "sub": "dee@example.org", "kind": "person"},
    ]


def test_an_agent_may_answer_for_its_person_but_a_service_may_not(store, w2, issuer):  # noqa: F811
    agent = principal(store, issuer, email="bob@example.org", actor="agent:triage")
    assert api.answer(store, agent, w2, "acknowledge", {})["state"] == "acknowledged"
    assert answers.history(store, w2)[0]["detail"]["via"]["actor"] == "agent:triage"
    with pytest.raises(auth.Forbidden, match="service"):
        api.answer(store, principal(store, issuer, client="pallas"), w2, "dispute", {"why": "x"})
    with pytest.raises(auth.Forbidden, match="no person"):
        api.answer(store, principal(store, issuer, email="x@example.org"), w2, "dispute", {})


def call(app, method, path, token=None, body=None):
    raw = json.dumps(body).encode() if body is not None else b""
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.input": io.BytesIO(raw),
    }
    if token:
        environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    got = {}
    out = b"".join(app(environ, lambda status, headers: got.update(status=status)))
    status = int(got["status"][:3])
    try:
        return status, json.loads(out) if out else None
    except ValueError:
        return status, out


def test_answers_over_http(store, w2, issuer):  # noqa: F811
    app = api.app(store, issuer.verifier(AUD), {})
    bob = issuer.token(AUD, email="bob@example.org")
    cy = issuer.token(AUD, email="cy@example.org")
    dee = issuer.token(AUD, email="dee@example.org")
    path = f"/answers/v1/findings/{w2}"

    assert call(app, "POST", f"{path}/acknowledge")[0] == 401
    assert call(app, "POST", f"{path}/acknowledge", "rubbish")[0] == 401
    assert call(app, "POST", f"{path}/acknowledge", cy)[0] == 403
    status, got = call(app, "POST", f"{path}/acknowledge", bob, {"note": "on it"})
    assert status == 200 and got["state"] == "acknowledged"
    assert call(app, "POST", f"{path}/acknowledge", bob)[0] == 409
    assert call(app, "POST", f"{path}/waive", bob, {"why": "w", "instead": "i"})[0] == 409
    assert call(app, "POST", f"{path}/shrug", bob)[0] == 404
    assert call(app, "POST", "/answers/v1/findings/99999/acknowledge", bob)[0] == 404
    assert call(app, "POST", f"{path}/dispute", bob, ["not", "an", "object"])[0] == 400
    assert call(app, "DELETE", path, bob)[0] == 405

    # The norm's owner and the item's owner can read it; nobody else.
    status, got = call(app, "GET", path, dee)
    assert status == 200 and got["answers"][0]["kind"] == "acknowledged"
    assert got["answers"][0]["by"].startswith("per_") and "token" not in json.dumps(got)
    assert call(app, "GET", path, bob)[0] == 200
    assert call(app, "GET", path, cy)[0] == 403


def test_feeds_are_read_by_services_granted_them(store, w2, issuer):  # noqa: F811
    readers = auth.feed_readers(store, issuer.verifier(AUD), {"pallas": {"catalog"}})
    app = api.app(store, issuer.verifier(AUD), readers)
    pallas = issuer.token(AUD, client="pallas")
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", pallas)[0] == 200
    assert call(app, "GET", "/feeds/v1/findings/snapshot", pallas)[0] == 403
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", issuer.token(AUD, client="x"))[0] == 403
    # A person's token is not a reader's, whoever the person is.
    person = issuer.token(AUD, email="bob@example.org")
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", person)[0] == 403
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", "rubbish")[0] == 401


def test_readers_are_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("NOMOS_FEED_READERS", "pallas=catalog,inventory-changes; aletheia=findings")
    assert auth.readers_from_env() == {
        "pallas": {"catalog", "inventory-changes"},
        "aletheia": {"findings"},
    }
