from __future__ import annotations

import time
import urllib.parse

import jwt
import pytest
from starlette.testclient import TestClient

from nomos import api, auth, web
from tests.test_actuate import estate  # noqa: F401
from tests.test_answers import PLACED, w2  # noqa: F401
from tests.test_auth import issuer  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_tools import db9_finding, fnd, item_key, world  # noqa: F401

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


def test_from_what_is_waiting_to_the_finding_and_its_item(store, w2, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    home = client.get("/").text
    finding = home.split('href="/findings/')[1].split('"')[0]
    page = client.get(f"/findings/{finding}")
    assert page.status_code == 200
    text = page.text
    assert "Everything that runs" in text and "in no confirmed system" in text
    assert "You answer for its item" in text and "opened" in text
    item = text.split('href="/items/')[1].split('"')[0]
    i = client.get(f"/items/{item}").text
    # Its owner and who answers for it, what it is part of, its attribute,
    # and the finding it came from.
    assert "acct" in i and "bob" in i and "you answer for this" in i
    assert "part_of" in i and "org" in i and ">name<" in i and "current" in i
    assert f'href="/findings/{finding}"' in i
    # Ordered by what Aletheia says is at stake, though nothing is read yet.
    listed = client.get("/findings?order=at_stake")
    assert listed.status_code == 200 and "most at stake first" in listed.text
    assert f'href="/findings/{finding}"' in listed.text


def test_what_a_person_may_not_see_is_not_found(store, world, dev):  # noqa: F811
    db9, f = item_key(store, "db9"), fnd(db9_finding(store))
    cy = dev_client(store, dev)
    sign_in(cy, "cy@example.org")
    assert cy.get(f"/findings/{f}").status_code == 200
    assert cy.get(f"/items/{db9}").status_code == 200
    bob = dev_client(store, dev)
    sign_in(bob, "bob@example.org")
    for path in (f"/findings/{f}", f"/items/{db9}", "/findings/fnd_zzzz"):
        r = bob.get(path)
        assert r.status_code == 404 and "That could not be done" in r.text


def test_what_a_source_says_is_shown_as_text(store, w2, dev):  # noqa: F811
    from nomos import reconcile
    from nomos.collect import lit
    from nomos.store import Assertion
    from tests.test_answers import G

    store.collect(
        G,
        ["s3"],
        [Assertion("+", "w2", "Workload", "t", "s3", "note", False, lit("<script>x()</script>"))],
    )
    reconcile.reconcile(store)
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    page = client.get(f"/items/{item_key(store, 'w2')}").text
    assert "<script>x()" not in page and "&lt;script&gt;x()&lt;/script&gt;" in page


def test_a_person_searches_what_they_may_see(store, world, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    w2_, db9 = item_key(store, "w2"), item_key(store, "db9")
    assert "Text in the label" in client.get("/search").text
    page = client.get("/search?text=w2").text
    assert f'href="/items/{w2_}"' in page
    assert w2_ in client.get("/search?where=name+%3D+w2").text
    assert w2_ in client.get("/search?owner=me&class=Workload").text
    assert w2_ in client.get(f"/search?norm={PLACED}&severity=low").text
    # What only cy owns is not found by bob, by any way of asking.
    for q in ("text=db9", "where=name+%3D+db9", "class=Datastore"):
        assert db9 not in client.get(f"/search?{q}").text
    assert "not `name = value`" in client.get("/search?where=colour").text
    unknown = client.get("/search?where=colour+%3D+red").text
    assert "could not be told" in unknown


def test_a_person_asks_what_reaches_an_item(store, world, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    w2_, other = item_key(store, "w2"), item_key(store, "other")
    r = client.get(f"/reach?item={w2_}&direction=from&along=part_of")
    assert r.status_code == 200 and f'href="/items/{other}"' in r.text and "part_of" in r.text
    # An item bob may not see is not found here either.
    db9 = item_key(store, "db9")
    assert client.get(f"/reach?item={db9}&along=part_of").status_code == 404
    bad = client.get(f"/reach?item={w2_}&along=")
    assert bad.status_code == 400


def test_the_item_page_draws_its_neighbourhood(store, world, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    other, org, w2_ = (item_key(store, k) for k in ("other", "org", "w2"))
    page = client.get(f"/items/{other}")
    # Scripts run here, and only from Nomos; on every other page, none.
    policy = page.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "unsafe" not in policy and "http" not in policy
    assert "script-src" not in client.get("/").headers["content-security-policy"]
    assert f'<script src="/static/{web.CYTOSCAPE}">' in page.text
    assert f'data-item="{other}"' in page.text
    # The same neighbourhood is listed, both ways, for a browser without scripts.
    rows = page.text.split("<h2>Neighbours</h2>")[1]
    assert f'href="/items/{org}"' in rows and f'href="/items/{w2_}"' in rows
    assert "← part_of" in rows and "→ part_of" in rows and "1 open finding" in rows
    # What the script reads, as bob would through the tools.
    n = client.get(f"/items/{other}/neighbourhood")
    assert n.status_code == 200 and n.headers["content-type"] == "application/json"
    assert {e["verb"] for e in n.json()["edges"]} >= {"part_of"}
    assert client.get(f"/items/{org}/neighbourhood").json()["not_visible"] >= 1
    db9 = item_key(store, "db9")
    assert client.get(f"/items/{db9}/neighbourhood").status_code == 404


def test_the_graph_library_is_the_one_pinned(store, dev):
    import hashlib

    client = dev_client(store, dev)
    lib = client.get(f"/static/{web.CYTOSCAPE}")
    assert lib.status_code == 200 and lib.headers["content-type"].startswith("text/javascript")
    assert hashlib.sha256(lib.content).hexdigest() == (
        "71fa9ebec21a7ca2c40cff6aacc30d1f6464e363662ad4b2c197e1adc770cd94"
    )
    assert client.get("/static/graph.js").status_code == 200
    assert client.get("/static/web.py").status_code == 404
    assert client.get("/static/..%2Fweb.py").status_code == 404


def form_of(page: str, kind: str) -> dict:
    """The hidden fields of the form for `kind` on a page."""
    part = page.split(f'name="kind" value="{kind}"')[0].rsplit("<form", 1)[1]
    after = page.split(f'name="kind" value="{kind}"')[1]
    return {
        "csrf": part.split('name="csrf" value="')[1].split('"')[0],
        "kind": kind,
        "idem": after.split('name="idem" value="')[1].split('"')[0],
    }


def test_the_owner_answers_a_finding_on_its_page(store, w2, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    home = client.get("/").text
    f = home.split('href="/findings/')[1].split('"')[0]
    page = client.get(f"/findings/{f}").text
    assert "Acknowledge" in page and "Ask for a waiver" in page and "Dispute the norm" in page
    fields = form_of(page, "dispute")
    # Without the session's token, nothing is said.
    forged = fields | {"csrf": "x" * 32, "why": "placed"}
    r = client.post(f"/findings/{f}/answer", data=forged)
    assert r.status_code == 403
    r = client.post(f"/findings/{f}/answer", data=fields | {"why": "it is placed"})
    assert r.status_code == 303 and r.headers["location"] == f"/findings/{f}?done=dispute"
    after = client.get(r.headers["location"]).text
    assert "The norm is disputed" in after and "it is placed" in after
    # Sent twice, the same form says it once.
    client.post(f"/findings/{f}/answer", data=fields | {"why": "it is placed"})
    ((n,),) = store.conn.execute(
        "SELECT count(*) FROM tool_call WHERE tool = 'dispute_norm' AND outcome = 'ok'"
    ).fetchall()
    assert n == 1
    # The norm's owner, dee, sees it waiting, and is offered no answer of the owner's.
    dee = dev_client(store, dev)
    sign_in(dee, "dee@example.org")
    assert "Ask for a waiver" not in dee.get(f"/findings/{f}").text


def test_a_waiver_asked_for_on_the_web(store, w2, dev):  # noqa: F811
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    f = client.get("/").text.split('href="/findings/')[1].split('"')[0]
    fields = form_of(client.get(f"/findings/{f}").text, "waiver")
    bad = client.post(
        f"/findings/{f}/answer",
        data=fields | {"why": "w", "instead": "i", "until": "not a date"},
    )
    assert bad.status_code == 400
    r = client.post(
        f"/findings/{f}/answer",
        data=fields | {"why": "a migration", "instead": "reviewed weekly", "until": "2027-01-31"},
    )
    assert r.status_code == 303
    page = client.get(r.headers["location"]).text
    assert "A waiver is asked for, until 2027-01-31" in page


def test_someone_else_cannot_answer_for_the_item(store, world, dev):  # noqa: F811
    bob = dev_client(store, dev)
    sign_in(bob, "bob@example.org")
    mine = bob.get("/").text.split('href="/findings/')[1].split('"')[0]
    fields = form_of(bob.get(f"/findings/{mine}").text, "dispute")  # bob's own token
    # db9's finding is cy's to answer; bob may not even see it.
    r = bob.post(f"/findings/{fnd(db9_finding(store))}/answer", data=fields | {"why": "no"})
    assert r.status_code == 404
    # Signed out, a form is sent to sign in, and says nothing.
    out = dev_client(store, dev)
    r = out.post(f"/findings/{mine}/answer", data=fields | {"why": "no"})
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_the_owner_confirms_a_candidate_system(store, world, dev):  # noqa: F811
    from nomos import systems

    systems.suggest(store)
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    home = client.get("/").text
    path = "/systems/candidates/" + home.split('href="/systems/candidates/')[1].split('"')[0]
    page = client.get(path).text
    assert "tier_1" in page and "Not now" in page
    fields = form_of(page, "confirm")
    r = client.post(path, data=fields | {"name": "the shop", "criticality": "tier_2",
                                         "rationale": "mine"})  # fmt: skip
    assert r.status_code == 303 and r.headers["location"].startswith("/items/sys_")
    system = client.get(r.headers["location"])
    assert system.status_code == 200 and "the shop" in system.text
    (confirmed,) = [x for x in systems.listing(store) if x["state"] == "confirmed"]
    assert confirmed["attributes"]["criticality"]["value"] == "tier_2"
    # Where Aletheia says the outages since then suggest another tier, the
    # owner sees it among what waits on them (issue #128).
    from nomos.collect import aletheia
    from tests.test_aletheia import snapshot
    from tests.test_aletheia import system as exposure

    assert "Tiers to look at again" not in client.get("/").text
    said = {"asserted": "tier_2", "suggests": "tier_1", "outages": 4,
            "since": confirmed["attributes"]["criticality"]["since"]}  # fmt: skip
    aletheia.collect(
        store, lambda: snapshot(exposure(1, confirmed["identifier"], tier_evidence=said))
    )
    home = client.get("/").text
    assert "Tiers to look at again" in home and "the shop" in home
    assert "<td>tier_1" in home and "<td>4</td>" in home
    # Now it is no candidate, and cy never could confirm it.
    assert client.get(path).status_code == 404
    cy = dev_client(store, dev)
    sign_in(cy, "cy@example.org")
    assert cy.get(path).status_code == 404


def test_a_site_with_no_likely_owner_is_taken_by_whoever_confirms_it(store, world, dev, opa):  # noqa: F811
    from nomos import reconcile, rules, systems
    from nomos.collect import unifi
    from tests.test_unifi import AT, NORMS, C, recorded, uid

    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    unifi.collect(store, unifi.dict_fetch(recorded()), "home", "default")
    rules.evaluate(store, opa)
    systems.suggest(store)
    (site,) = [s for s in systems.listing(store) if s["name"] == C]
    assert site["owner"] is None
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    assert "wlan_wpa3" not in client.get("/").text  # nobody's yet
    listed = client.get("/systems").text
    path = f"/systems/candidates/{site['id']}"
    assert f'href="{path}"' in listed and "no likely owner" in listed
    page = client.get(path).text
    assert "found no likely owner" in page
    r = client.post(path, data=form_of(page, "confirm") | {"rationale": "my network"})
    assert r.status_code == 303 and r.headers["location"].startswith("/items/sys_")
    (confirmed,) = [s for s in systems.listing(store) if s["name"] == C]
    assert confirmed["state"] == "confirmed" and confirmed["owner"] == "bob"
    assert client.get(path).status_code == 404
    # The site's WPA2-only WLAN is now bob's to answer.
    rules.evaluate(store, opa)
    home = client.get("/").text
    assert "nomos.norms.unifi.wlan_wpa3" in home
    wlan = reconcile.view_item(store, unifi.graph_of(C), f"unifi:wlan:{AT}/{uid(303)}")
    assert store.conn.execute("SELECT key FROM item WHERE id = %s", (wlan,)).fetchone()[0] in home


class Later:
    """The web view's clock, which a test can move on."""

    def __init__(self):
        self.ahead = 0.0

    def __call__(self) -> float:
        return time.time() + self.ahead


def timed_client(store, dev) -> tuple[TestClient, Later]:
    clock = Later()
    settings = web.WebSettings(issuer=dev.issuer, session_secret=SECRET)
    return TestClient(web.create_app(store, settings, clock=clock), follow_redirects=False), clock


def as_person(store, dev, email, actor=None):
    claims = {"iss": dev.issuer, "sub": email, "email": email, "email_verified": True}
    if actor:
        claims["act"] = {"sub": actor}
    return auth.principal(store, claims)


def test_a_draft_is_committed_on_its_card(store, w2, dev):  # noqa: F811
    from nomos import decide, drafts, rules
    from tests.test_answers import rec

    decide.bootstrap(store, rec(store, "dee"), by="operator")
    n = drafts.prepare(store, as_person(store, dev, "bob@example.org"), "retire_norm",
                       {"norm": PLACED}, "nobody uses it")  # fmt: skip
    ident = drafts.ident(n)
    client, clock = timed_client(store, dev)
    sign_in(client, "dee@example.org")
    assert "1 approval to commit" in client.get("/").text
    page = client.get("/approvals").text
    assert f'id="{ident}"' in page and "Retire the norm" in page and "nobody uses it" in page
    assert "close: <strong>5</strong>" in page  # what retiring it would close
    # Ten minutes on, committing needs a fresh sign-in, and comes back to the card.
    clock.ahead = web.FRESH_SECONDS + 60
    assert "Sign in again to commit" in client.get(f"/approvals/{ident}").text
    fields = form_of(client.get(f"/approvals/{ident}").text, "decline") | {"kind": "commit"}
    r = client.post(f"/approvals/{ident}", data=fields)
    assert r.status_code == 303 and r.headers["location"].startswith("/login?fresh=1")
    assert urllib.parse.quote(f"/approvals/{ident}", safe="") in r.headers["location"]
    assert PLACED in {x.name for x in rules.adopted(store)}
    sign_in(client, "dee@example.org", next_=f"/approvals/{ident}")
    page = client.get(f"/approvals/{ident}").text
    r = client.post(f"/approvals/{ident}", data=form_of(page, "commit"))
    assert r.status_code == 303 and r.headers["location"] == f"/approvals/{ident}"
    assert "It is committed" in client.get(f"/approvals/{ident}").text
    assert PLACED not in {x.name for x in rules.adopted(store)}
    assert "approval to commit" not in client.get("/").text
    # Its preparer reads it; someone else does not find it.
    bob = dev_client(store, dev)
    sign_in(bob, "bob@example.org")
    assert "It is committed" in bob.get(f"/approvals/{ident}").text
    cy = dev_client(store, dev)
    sign_in(cy, "cy@example.org")
    assert cy.get(f"/approvals/{ident}").status_code == 404


def test_a_draft_is_declined_or_withdrawn(store, w2, dev):  # noqa: F811
    from nomos import decide, drafts
    from tests.test_answers import rec

    decide.bootstrap(store, rec(store, "dee"), by="operator")
    bob_p = as_person(store, dev, "bob@example.org")
    one = drafts.ident(drafts.prepare(store, bob_p, "retire_norm", {"norm": PLACED}, "r"))
    two = drafts.ident(drafts.prepare(store, bob_p, "retire_norm", {"norm": PLACED}, "r"))
    dee = dev_client(store, dev)
    sign_in(dee, "dee@example.org")
    page = dee.get(f"/approvals/{one}").text
    r = dee.post(f"/approvals/{one}", data=form_of(page, "decline") | {"why": "not yet"})
    assert r.status_code == 303 and "It is declined" in dee.get(f"/approvals/{one}").text
    # bob may withdraw what he prepared, but not commit it.
    bob = dev_client(store, dev)
    sign_in(bob, "bob@example.org")
    page = bob.get(f"/approvals/{two}").text
    assert ">Commit<" not in page and "withdraw" in page
    fields = form_of(page, "decline")
    assert bob.post(f"/approvals/{two}", data=fields | {"kind": "commit"}).status_code == 403
    assert bob.post(f"/approvals/{two}", data=fields | {"why": "wrong"}).status_code == 303
    assert drafts.get(store, drafts.number(two))["state"] == "declined"


def test_the_norms_owner_grants_a_waiver_on_its_card(store, w2, dev):  # noqa: F811
    bob = as_person(store, dev, "bob@example.org")
    api.answer(store, bob, w2, "waive", {"why": "a migration", "instead": "weekly review",
                                         "until": "2027-01-31"})  # fmt: skip
    client = dev_client(store, dev)
    sign_in(client, "dee@example.org")
    page = client.get("/approvals").text
    assert "Grant the waiver" in page and "a migration" in page and "2027-01-31" in page
    f = page.split('action="/findings/')[1].split("/waiver")[0]
    r = client.post(f"/findings/{f}/waiver", data=form_of(page, "grant"))
    assert r.status_code == 303
    assert "Waived until 2027-01-31" in client.get(f"/findings/{f}").text
    assert "Grant the waiver" not in client.get("/approvals").text


def test_the_items_owner_approves_a_remediation_on_its_card(store, dev, estate, issuer):  # noqa: F811
    from nomos import actuate
    from tests.test_actuate import NAME
    from tests.test_actuate import use as use_tool

    r = use_tool(store, issuer, "dana", "request_remediation", finding=str(estate), action=NAME,
                 _actor="remediation-agent")  # fmt: skip
    rid = r["remediation"]
    client, clock = timed_client(store, dev)
    sign_in(client, "dana@example.org")
    page = client.get("/approvals").text
    assert f'id="rem-{rid}"' in page and "Approve this change" in page
    assert actuate.action(NAME).change in page
    clock.ahead = web.FRESH_SECONDS + 60
    stale = client.get("/approvals").text
    assert "Sign in again to approve" in stale
    late = client.post(f"/remediations/{rid}", data=form_of(page, "approve"))
    assert late.status_code == 303 and late.headers["location"].startswith("/login?fresh=1")
    assert actuate.get(store, rid)["state"] == "requested"
    sign_in(client, "dana@example.org", next_="/approvals")
    page = client.get("/approvals").text
    r = client.post(f"/remediations/{rid}", data=form_of(page, "approve"))
    assert r.status_code == 303 and actuate.get(store, rid)["state"] == "approved"
    assert f'id="rem-{rid}"' not in client.get("/approvals").text


def test_the_lists(store, world, dev):  # noqa: F811
    from nomos import systems

    systems.suggest(store)
    bob = dev_client(store, dev)
    sign_in(bob, "bob@example.org")
    w2_, db9 = item_key(store, "w2"), item_key(store, "db9")
    findings = bob.get("/findings").text
    assert f'href="/items/{w2_}"' in findings and db9 not in findings
    assert f'href="/items/{w2_}"' in bob.get("/findings?owner=me&severity=low").text
    assert "None." in bob.get("/findings?severity=critical").text
    assert "None." in bob.get("/findings?owner=per_zzzz").text
    assert "candidate 1" in bob.get("/systems").text
    norms = bob.get("/norms").text
    assert PLACED in norms and f"/findings?norm={PLACED}" in norms
    assert PLACED not in bob.get("/norms?origin=cis").text
    assert PLACED in bob.get("/norms?class=Workload").text
    assert "Repository, Workload" in norms
    assert PLACED not in bob.get("/norms?class=Credential").text
    actions = bob.get("/actions").text
    assert "aws.s3.block_public_access" in actions and "None that you can see." in actions
    # cy, who owns db9, sees it listed; bob never does.
    cy = dev_client(store, dev)
    sign_in(cy, "cy@example.org")
    assert f'href="/items/{db9}"' in cy.get("/findings").text


def test_an_owner_reads_what_an_agent_wrote_to_them_as_text(store, w2, dev):  # noqa: F811
    from datetime import timedelta

    from nomos import jobs, tools

    j = jobs.queue(store, "triage", "one", [w2])
    jobs.start(store, j, "test", timedelta(days=1))
    p = auth.job_principal(j, "triage")
    (bob,) = tools.call(store, p, "get_job", {})["may_brief"]
    tools.call(
        store,
        p,
        "post_briefing",
        {
            "to": bob["person"]["id"],
            "subject": "w2 is in no system",
            "body": "Confirm a system for it.\n<img src=x onerror=alert(1)>",
            "findings": [fnd(w2)],
            "idempotency_key": "k",
            "rationale": "r",
        },
    )
    client = dev_client(store, dev)
    sign_in(client, "bob@example.org")
    home = client.get("/").text
    assert "From Nomos's agents" in home and "w2 is in no system" in home
    assert f'href="/findings/{fnd(w2)}"' in home
    assert "<img src=x" not in home and "&lt;img src=x" in home


# -- the first-run claim (STACK 100) ------------------------------------------------------


def _code(err: str) -> str:
    return err.rsplit("setup code ", 1)[1].strip()


def test_the_first_person_with_the_setup_code_owns_nomos(store, w2, dev, capsys, monkeypatch):  # noqa: F811
    from nomos import decide

    monkeypatch.delenv("NOMOS_SETUP_CODE", raising=False)
    client, clock = timed_client(store, dev)
    err = capsys.readouterr().err
    assert "once a directory that lists you has been read" in err
    code = _code(err)
    # Before the directory lists them, /claim says what to do first.
    stranger = dev_client(store, dev)
    capsys.readouterr()  # its own app prints its own code
    sign_in(stranger, "nobody@example.org")
    first = stranger.get("/claim")
    assert first.status_code == 403 and "come back to /claim" in first.text
    sign_in(client, "bob@example.org")
    page = client.get("/claim").text
    assert "Enter the setup code" in page
    csrf = page.split('name="csrf" value="')[1].split('"')[0]
    wrong = client.post("/claim", data={"csrf": csrf, "code": "not-the-code"})
    assert wrong.status_code == 403 and "not the setup code" in wrong.text
    assert decide.holders(store) == []
    clock.ahead = web.FRESH_SECONDS + 60
    late = client.post("/claim", data={"csrf": csrf, "code": code})
    assert late.status_code == 303 and late.headers["location"].startswith("/login?fresh=1")
    assert decide.holders(store) == []
    clock.ahead = 0
    done = client.post("/claim", data={"csrf": csrf, "code": code})
    assert done.status_code == 303 and done.headers["location"] == "/"
    (owner,) = decide.holders(store)
    again = client.post("/claim", data={"csrf": csrf, "code": code})
    assert again.status_code == 403 and "already has an owner" in again.text
    assert decide.holders(store) == [owner]
    assert "Nomos has an owner" in client.get("/claim").text
    # Once there is an owner, someone the directory does not list is not sent to /claim.
    stranger = dev_client(store, dev)
    sign_in(stranger, "nobody@example.org")
    assert "come back to /claim" not in stranger.get("/claim").text
    timed_client(store, dev)
    assert "has no owner" not in capsys.readouterr().err


def test_a_setup_code_can_be_given_and_must_be_long(store, w2, dev, capsys, monkeypatch):  # noqa: F811
    monkeypatch.setenv("NOMOS_SETUP_CODE", "short")
    with pytest.raises(SystemExit, match="at least 16"):
        timed_client(store, dev)
    monkeypatch.setenv("NOMOS_SETUP_CODE", "a-long-enough-setup-code")
    client, _ = timed_client(store, dev)
    assert "a-long-enough-setup-code" not in capsys.readouterr().err
    sign_in(client, "bob@example.org")
    csrf = client.get("/claim").text.split('name="csrf" value="')[1].split('"')[0]
    r = client.post("/claim", data={"csrf": csrf, "code": "a-long-enough-setup-code"})
    assert r.status_code == 303 and r.headers["location"] == "/"
