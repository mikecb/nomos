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
    path, _, query = path.partition("?")
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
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


def client_token(issuer, client, aud=None, now=None, **extra):
    """A client-credentials token as Pocket ID issues one: made out to the
    client that asked for it, with no person in it."""
    now = time.time() if now is None else now
    claims = {
        "iss": issuer.issuer,
        "aud": [client if aud is None else aud],
        "client_id": client,
        "sub": f"client-{client}",
        "iat": int(now),
        "exp": int(now + 3600),
        "scope": "",
        "scp": [],
    } | extra
    return jwt.encode(claims, issuer.key, algorithm="ES256", headers={"kid": "dev"})


def test_a_reader_s_own_client_token_reads_only_the_feeds_listed_for_it(store, w2, issuer):  # noqa: F811
    from nomos import feeds, web

    verifier = issuer.verifier(AUD)
    readers = auth.feed_readers(store, verifier, {"pallas-client": {"catalog"}})
    app = api.app(store, verifier, readers)
    own = client_token(issuer, "pallas-client")
    with pytest.raises(auth.WrongAudience):
        verifier.verify(own)  # still not made out to Nomos
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", own)[0] == 200
    assert call(app, "GET", "/feeds/v1/catalog/changes?after=0", own)[0] == 200
    assert call(app, "GET", "/feeds/v1/findings/snapshot", own)[0] == 403
    assert call(app, "GET", "/exports/v1/ocsf", own)[0] == 403

    # A client not listed, or a token made out to a client other than its
    # own, reads nothing.
    for token in [
        client_token(issuer, "stranger"),
        client_token(issuer, "pallas-client", aud="stranger"),
        client_token(issuer, "stranger", aud="pallas-client"),
        client_token(issuer, "pallas-client", aud="nomos-web"),
    ]:
        assert call(app, "GET", "/feeds/v1/catalog/snapshot", token)[0] == 401
    # Nor one with a person in it, one an agent holds, an expired one, or one
    # signed by another key.
    for token in [
        client_token(issuer, "pallas-client", email="bob@example.org", email_verified=True),
        client_token(issuer, "pallas-client", act={"sub": "agent:x"}),
        client_token(issuer, "pallas-client", now=time.time() - 7200),
        client_token(auth.DevIssuer(issuer.path.parent / "other.pem"), "pallas-client"),
    ]:
        assert call(app, "GET", "/feeds/v1/catalog/snapshot", token)[0] == 401
    # The client may be named in azp instead, but not differently in both.
    azp = client_token(issuer, "x", aud="pallas-client", client_id=None, azp="pallas-client")
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", azp)[0] == 200
    both = client_token(issuer, "x", aud="pallas-client", azp="pallas-client")
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", both)[0] == 401

    # Only the feeds take it: the tools, answers and the web view still
    # require a token made out to Nomos.
    status, got = call(app, "POST", "/mcp", own, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert status == 401
    assert call(app, "GET", f"/answers/v1/findings/{w2}", own)[0] == 401
    assert call(app, "POST", f"/answers/v1/findings/{w2}/acknowledge", own)[0] == 401
    with pytest.raises(auth.Unauthenticated):
        auth.authenticate(store, verifier, f"Bearer {own}")
    settings = web.WebSettings(issuer=issuer.issuer, session_secret="s" * 32)
    from starlette.testclient import TestClient

    client = TestClient(web.server(store, app, settings), follow_redirects=False)
    assert client.get("/", headers={"Authorization": f"Bearer {own}"}).status_code == 303
    r = client.get("/feeds/v1/catalog/snapshot", headers={"Authorization": f"Bearer {own}"})
    assert r.status_code == 200

    # A token made out to Nomos is read as before; static development
    # tokens take no identity provider's token at all.
    assert call(app, "GET", "/feeds/v1/catalog/snapshot", issuer.token(AUD, client="x"))[0] == 403
    static = api.app(store, verifier, feeds.tokens_from_env() or {"dev": {"catalog"}})
    assert call(static, "GET", "/feeds/v1/catalog/snapshot", own)[0] == 401
    assert call(static, "GET", "/feeds/v1/catalog/snapshot", "dev")[0] == 200


def test_nomos_gets_its_own_token_by_client_credentials(monkeypatch):
    idp = "https://idp.example"
    clock = [1000.0]
    posted = []

    def fetch(url):
        assert url == f"{idp}/.well-known/openid-configuration"
        return {"issuer": idp, "token_endpoint": f"{idp}/api/oidc/token"}

    def post(url, fields):
        posted.append((url, fields))
        claims = {"exp": int(clock[0]) + 3600, "n": len(posted)}
        return {"access_token": jwt.encode(claims, "k" * 32), "expires_in": 3600}

    cc = auth.ClientCredentials(
        idp, "reader", "s3cret", fetch=fetch, post=post, clock=lambda: clock[0]
    )
    first = cc.token()
    assert posted == [
        (
            f"{idp}/api/oidc/token",
            {"grant_type": "client_credentials", "client_id": "reader", "client_secret": "s3cret"},
        )
    ]
    clock[0] += 3600 - 61
    assert cc.token() == first and len(posted) == 1  # kept until a minute before it ends
    clock[0] += 2
    assert cc.token() != first and len(posted) == 2
    assert "s3cret" not in repr(cc)

    # A token that is not a JWT is kept for expires_in.
    opaque = auth.ClientCredentials(
        idp, "reader", "s3cret", fetch=fetch, post=lambda u, f: {"access_token": "opaque", "expires_in": 120},
        clock=lambda: clock[0],
    )  # fmt: skip
    assert opaque.token() == "opaque" and opaque._until == clock[0] + 60

    # Refused, or no token: said without the secret.
    def refuse(url, fields):
        raise OSError("HTTP Error 401: Unauthorized")

    for bad in [refuse, lambda u, f: {"error": "invalid_client"}]:
        with pytest.raises(auth.Unauthenticated) as e:
            auth.ClientCredentials(idp, "reader", "s3cret", fetch=fetch, post=bad).token()
        assert "s3cret" not in str(e.value) and "reader" in str(e.value)
    with pytest.raises(auth.Unauthenticated, match="another issuer"):
        auth.ClientCredentials(
            idp, "reader", "s", fetch=lambda u: {"issuer": "https://evil"}, post=post
        ).token()

    # From the environment: none without a client id, and a client id needs
    # its secret and an identity provider.
    monkeypatch.delenv("NOMOS_PALLAS_CLIENT_ID", raising=False)
    assert auth.ClientCredentials.from_env("NOMOS_PALLAS") is None
    monkeypatch.setenv("NOMOS_PALLAS_CLIENT_ID", "reader")
    monkeypatch.setenv("NOMOS_ISSUER", idp)
    monkeypatch.delenv("NOMOS_PALLAS_CLIENT_SECRET", raising=False)
    with pytest.raises(auth.Unauthenticated, match="SECRET"):
        auth.ClientCredentials.from_env("NOMOS_PALLAS")
    monkeypatch.setenv("NOMOS_PALLAS_CLIENT_SECRET", "s3cret")
    got = auth.ClientCredentials.from_env("NOMOS_PALLAS")
    assert (got.issuer, got.client_id) == (idp, "reader")
    monkeypatch.setenv("NOMOS_ISSUER", "file:/tmp/dev.pem")
    with pytest.raises(auth.Unauthenticated, match="identity provider"):
        auth.ClientCredentials.from_env("NOMOS_PALLAS")
