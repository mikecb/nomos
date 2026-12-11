"""Who is asking: tokens from an identity provider, and what they may do
(STACK 10).

Nomos does not sign anyone in. It accepts a bearer token issued by the
company's identity provider, checks it as Aletheia does (keys found from
the issuer, an asymmetric signature, the audience, the expiry), and works
out a principal from it:

- a **person**, matched to a Person in the view by the token's verified
  email, which is the key the identity rule links people by;
- an **agent** acting for a person: a token carrying an `act` claim
  (RFC 8693), or one issued to a client registered for agents
  (NOMOS_AGENT_CLIENTS), as a provider without token exchange issues them.
  It may do what the person may, except what is human only;
- a **service**: a token with no person in it, such as a feed reader's,
  known by its client.

What is human only is committed by a person signed in themselves, recently,
and never with an agent's token (DESIGN 10, STACK 10).

For running without an identity provider there is a development issuer: a
key pair on disk that signs tokens for anyone. It is named as such in every
token it issues, and is for development only.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import jwt

from nomos.store import Store

ALGORITHMS = [
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "PS256",
    "EdDSA",
]  # never HS*, never none
FRESH = timedelta(minutes=10)
LEEWAY = 60
EARLY = 60  # a token of our own is fetched again this many seconds before it expires
DEV = "nomos-dev"
# The most answers from the provider's userinfo endpoint kept at once, each
# until its token expires (STACK 97).
USERINFO_CACHE = 1024
MAX_USERINFO = 1 << 20


class Unauthenticated(Exception):
    """The token is missing, malformed, expired, or not ours."""


class WrongAudience(Unauthenticated):
    """A good token from our issuer, but made out to someone other than Nomos."""


class Forbidden(Exception):
    """The principal is known and may not do this."""


@dataclass
class Principal:
    issuer: str
    subject: str
    kind: str  # 'person', 'agent' or 'service'
    person: int | None = None  # the person's view item, where one matches
    email: str | None = None
    client: str | None = None
    actor: str | None = None  # for an agent: who is acting
    auth_age: float | None = None  # seconds since the person signed in
    claims: dict = field(default_factory=dict, repr=False)
    # A platform agent's job (DESIGN 10.2). Set only by the worker, which made
    # the job; never from a token.
    job: int | None = None
    role: str | None = None
    # Where an answer was given, when not through Nomos itself: a comment on
    # the issue a finding was sent as (replies.py). Kept in the ledger.
    channel: dict | None = None

    @property
    def fresh(self) -> bool:
        return self.auth_age is not None and self.auth_age <= FRESH.total_seconds()

    def record(self) -> dict:
        """What the ledger keeps of how this was said: never the token."""
        out = {"iss": self.issuer, "sub": self.subject, "kind": self.kind}
        if self.actor:
            out["actor"] = self.actor
        if self.job is not None:
            out |= {"job": self.job, "role": self.role}
        if self.channel is not None:
            out["channel"] = self.channel
        return out


def job_principal(job: int, role: str) -> Principal:
    """The identity a platform agent acts under for one job: the platform in
    a named role, not a person, so it can never do more than the job allows."""
    return Principal(
        issuer="nomos",
        subject=f"job:{job}",
        kind="agent",
        actor=f"platform:{role}",
        job=job,
        role=role,
    )


# -- checking a token --------------------------------------------------------------------


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310 - an https URL from config
        return json.load(r)


def _get_userinfo(url: str, token: str) -> dict:
    """GET the provider's userinfo endpoint (OpenID Connect Core 5.3) with an
    access token as the bearer, and read the JSON object answered."""
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "Authorization": f"Bearer {token}"}
    )
    with urllib.request.urlopen(request, timeout=10) as r:  # noqa: S310 - checked https below
        body = r.read(MAX_USERINFO + 1)
    if len(body) > MAX_USERINFO:
        raise Unauthenticated("the identity provider's answer is too large")
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise Unauthenticated("the identity provider's answer is not a JSON object")
    return doc


def discover(issuer: str, fetch=_get_json) -> dict:
    """The issuer's OpenID discovery document, which must name the issuer."""
    meta = fetch(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if meta.get("issuer") != issuer:
        raise Unauthenticated("the issuer's discovery document names another issuer")
    return meta


class Verifier:
    """Checks tokens from one issuer for one audience."""

    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks: dict | None = None,
        fetch=_get_json,
        agent_clients: tuple[str, ...] = (),
        userinfo=_get_userinfo,
        wall=time.time,
    ):
        self.issuer, self.audience, self.fetch = issuer, audience, fetch
        self._userinfo, self._wall = userinfo, wall
        # Who an agent's token without an email is for, as the userinfo
        # endpoint said: by a hash of the token (never the token), with the
        # token's expiry.
        self._who: dict[str, tuple[float, str, bool]] = {}
        self._who_lock = threading.Lock()
        self._jwks = jwks
        self._fixed = jwks is not None
        # Clients registered at the provider for agents (STACK 96). A token
        # issued to one, for a person, is that client acting for the person:
        # never the person's own sign-in.
        self.agent_clients = tuple(agent_clients)

    @classmethod
    def from_env(cls) -> Verifier:
        issuer, audience = os.environ.get("NOMOS_ISSUER"), os.environ.get("NOMOS_AUDIENCE")
        if not issuer or not audience:
            raise Unauthenticated("NOMOS_ISSUER and NOMOS_AUDIENCE are not set")
        agents = agent_clients_from_env()
        if issuer.startswith("file:"):
            return DevIssuer(issuer.removeprefix("file:")).verifier(audience, agents)
        return cls(issuer, audience, agent_clients=agents)

    def verify_caller(self, token: str) -> dict:
        """The claims of a token on the tools, the API or the CLI: made out
        to Nomos, as always, or to a client registered for agents and issued
        to that same client. A provider that puts the asking client in `aud`,
        as Pocket ID does, issues an agent client's tokens for that client
        alone. Either way, a client's own token (got with no person signed
        in) is refused here; `principal` makes a listed client's token an
        agent's."""
        try:
            claims = self.verify(token)
        except WrongAudience:
            if not self.agent_clients:
                raise
            claims = self.verify(token, any_audience=True)
            client = _client(claims)
            if client not in self.agent_clients or client not in _audiences(claims):
                raise WrongAudience(
                    "the token was not issued to the agent client it is for"
                ) from None
        client = _client(claims)
        if client in self.agent_clients and claims.get("sub") in (client, f"client-{client}"):
            raise Unauthenticated("a client's own token does not act for a person")
        agent = bool(claims.get("act")) or (client is not None and client in self.agent_clients)
        if agent and not (isinstance(claims.get("email"), str) and claims["email"].strip()):
            claims = claims | self._person(token, claims)
        return claims

    def _person(self, token: str, claims: dict) -> dict:
        """The email an agent's access token is for, where the token carries
        none, as Pocket ID's never do: asked of the provider's userinfo
        endpoint with the token, whose `sub` must be the token's (STACK 97)."""
        key = hashlib.sha256(token.encode()).hexdigest()
        now = self._wall()
        with self._who_lock:
            held = self._who.get(key)
        if held is not None and held[0] > now:
            return {"email": held[1], "email_verified": held[2]}
        sub = claims.get("sub")
        endpoint = (
            ""
            if self._fixed
            else str(discover(self.issuer, self.fetch).get("userinfo_endpoint") or "")
        )
        if not isinstance(sub, str) or not sub or not endpoint:
            raise Unauthenticated("an agent's token names no person it acts for")
        if not endpoint.startswith("https://") and not endpoint.startswith("http://localhost"):
            raise Unauthenticated("the identity provider's userinfo endpoint is not https")
        try:
            info = self._userinfo(endpoint, token)
        except Unauthenticated:
            raise
        except urllib.error.HTTPError as e:
            raise Unauthenticated(
                f"the identity provider's userinfo endpoint refused the token (HTTP {e.code})"
            ) from None
        except Exception as e:  # noqa: BLE001 - any failure refuses, naming only its kind
            raise Unauthenticated(
                f"the identity provider's userinfo endpoint could not be asked ({type(e).__name__})"
            ) from None
        if info.get("sub") != sub:
            raise Unauthenticated("the identity provider's userinfo is for someone else")
        email = info.get("email")
        if not isinstance(email, str) or not email.strip():
            raise Unauthenticated("an agent's token names no person it acts for")
        verified = info.get("email_verified") is True
        exp = claims.get("exp")
        until = float(exp) if isinstance(exp, int | float) else now
        if verified:  # a refusal is not kept
            with self._who_lock:
                for k in [k for k, (t, _, _) in self._who.items() if t <= now]:
                    del self._who[k]
                while len(self._who) >= USERINFO_CACHE:
                    del self._who[next(iter(self._who))]
                self._who[key] = (until, email, verified)
        return {"email": email, "email_verified": verified}

    def _keys(self, refresh: bool = False) -> list:
        if self._jwks is None or (refresh and not self._fixed):
            meta = discover(self.issuer, self.fetch)
            self._jwks = self.fetch(meta["jwks_uri"])
        if not self._jwks.get("keys"):
            return []  # an issuer between keys publishes none for a moment
        return jwt.PyJWKSet.from_dict(self._jwks).keys

    def verify(self, token: str, any_audience: bool = False) -> dict:
        """The token's claims, if our issuer signed it, it has not expired and
        it is made out to Nomos. `any_audience` leaves the audience to the
        caller to judge: only the feeds do (`feed_readers`)."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as e:
            raise Unauthenticated(f"not a token: {e}") from e
        if header.get("alg") not in ALGORITHMS:
            raise Unauthenticated(f"signature algorithm {header.get('alg')} is not accepted")
        key = self._find(header.get("kid")) or self._find(header.get("kid"), refresh=True)
        if key is None:
            raise Unauthenticated("signed with a key the issuer does not publish")
        try:
            return jwt.decode(
                token,
                key.key,
                algorithms=[header["alg"]],
                audience=None if any_audience else self.audience,
                issuer=self.issuer,
                leeway=LEEWAY,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub"],
                    "verify_aud": not any_audience,
                },
            )
        except jwt.InvalidAudienceError as e:
            raise WrongAudience(str(e)) from e
        except jwt.InvalidTokenError as e:
            raise Unauthenticated(str(e)) from e

    def _find(self, kid, refresh: bool = False):
        try:
            keys = self._keys(refresh)
        except (OSError, ValueError, jwt.PyJWKSetError) as e:
            raise Unauthenticated(f"the issuer's keys could not be read: {e}") from e
        for k in keys:
            if kid is None or k.key_id == kid:
                return k
        return None


# -- who it is ---------------------------------------------------------------------------


def people_by_email(store: Store, email: str) -> list[int]:
    """Person view items whose verified email is this one."""
    from nomos.collect import lit
    from nomos.reconcile import VIEW

    return [
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT f.s FROM fact_current f JOIN item i ON i.id = f.s "
            "JOIN dict_predicate dp ON dp.id = f.p AND dp.name = 'verified_email' "
            "JOIN dict_value dv ON dv.id = f.o AND NOT f.o_is_item "
            "WHERE f.g = %s AND i.class = 'Person' AND dv.v = %s",
            (store.graph(VIEW), lit(email.lower())),
        )
    ]


def agent_clients_from_env() -> tuple[str, ...]:
    """NOMOS_AGENT_CLIENTS: comma-separated client ids registered for agents."""
    raw = os.environ.get("NOMOS_AGENT_CLIENTS", "")
    return tuple(c.strip() for c in raw.split(",") if c.strip())


def _client(claims: dict) -> str | None:
    client = claims.get("azp") or claims.get("client_id")
    return client.strip() if isinstance(client, str) and client.strip() else None


def principal(
    store: Store, claims: dict, now: float | None = None, agent_clients: tuple[str, ...] = ()
) -> Principal:
    """Who the claims are. A token with an `act` claim, or issued to one of
    `agent_clients`, is an agent's: it is never the person's own sign-in,
    whatever audience it was made out to. The agent is the `act` subject
    where there is one, and otherwise the client."""
    now = time.time() if now is None else now
    client = _client(claims)
    act = claims.get("act")
    actor = act.get("sub") if isinstance(act, dict) else None
    actor = actor.strip() if isinstance(actor, str) and actor.strip() else None
    agent = bool(act) or (client is not None and client in agent_clients)
    email = claims.get("email") if claims.get("email_verified") is True else None
    p = Principal(
        issuer=claims["iss"],
        subject=claims["sub"],
        kind="agent" if agent else "person" if email else "service",
        email=email.lower() if email else None,
        client=client,
        actor=actor or (client if agent else None),
        auth_age=now - claims["auth_time"] if "auth_time" in claims else None,
        claims=claims,
    )
    if p.kind == "agent" and not email:
        raise Unauthenticated("an agent's token names no person it acts for")
    if email:
        found = people_by_email(store, email)
        if len(found) > 1:
            # The identity rule should have made them one; until it has, no one.
            raise Forbidden(f"{len(found)} people have the email {email}; reconcile first")
        p.person = found[0] if found else None
    return p


def authenticate(store: Store, verifier: Verifier, header: str | None) -> Principal:
    """A principal from an `Authorization: Bearer ...` header."""
    scheme, _, token = (header or "").partition(" ")
    if scheme != "Bearer" or not token:
        raise Unauthenticated("no bearer token")
    return principal(
        store, verifier.verify_caller(token.strip()), agent_clients=verifier.agent_clients
    )


# -- what they may do --------------------------------------------------------------------

# DESIGN 10.3: agents may draft these; only a person with authority, signed in
# themselves and recently, commits them.
HUMAN_ONLY = {
    "approve_waiver",
    "approve_remediation",
    "enable_action",
    "make_automatic",
    "lift_stop",
    "adopt_norms",
    "retire_norm",
    "set_norm_owner",
    "set_team_lead",
    "set_severity_rule",
    "grant_role",
    "revoke_role",
    "grant_feed",
    "revoke_feed",
    "approve_source_scope",
    "set_source_owner",
    "add_source",
    "retire_source",
}
# An owner's own act: a person, not an agent, but no fresh sign-in needed.
PERSON_ONLY = {
    "set_notifications",
    "record_eval",
    "lift_auto_exclusion",
    "assert_attribute",
    "assert_not_same",
    "confirm_system",
    "amend_system",
    "retire_system",
    "decide_binding",
    "retire_binding",
    "mark_unbindable",
}


def require_person(p: Principal, action: str) -> int:
    """The person a principal stands for, who must be one Nomos knows. A
    human-only action needs that person, signed in themselves and recently."""
    if p.kind == "service":
        raise Forbidden("a service cannot answer for a person")
    if p.person is None:
        raise Forbidden(f"no person in the inventory has the email {p.email}")
    if action in HUMAN_ONLY | PERSON_ONLY:
        if p.kind != "person":
            raise Forbidden("only a person, not an agent acting for them, can do this")
        if action in HUMAN_ONLY and not p.fresh:
            minutes = int(FRESH.total_seconds() // 60)
            raise Forbidden(f"sign in again: this needs a sign-in within {minutes} minutes")
    return p.person


def _audiences(claims: dict) -> list:
    aud = claims.get("aud")
    return [aud] if isinstance(aud, str) else list(aud or [])


def self_audienced_client(claims: dict) -> str | None:
    """The client a service token is for, if it was made out to that client
    itself, as an identity provider such as Pocket ID issues a client's own
    client-credentials token: no person in it, no one acting, and an audience
    that names the client the token was issued to. Otherwise None."""
    named = {c for c in (claims.get("azp"), claims.get("client_id")) if c}
    if len(named) != 1 or "act" in claims:
        return None  # no client, or two that disagree
    client = named.pop()
    if not isinstance(client, str):
        return None
    if claims.get("email") and claims.get("email_verified") is True:
        return None
    return client if client in _audiences(claims) else None


def feed_readers(store: Store, verifier: Verifier, readers: dict[str, set[str]]):
    """For the feeds: a service token's client is granted the feeds named for it.

    A service token made out to Nomos is a reader's as before. A token made
    out to its own client instead (self-audienced) is accepted here, and only
    here, if that client is named in `readers`: Nomos's audience is then
    stood for by the list. The tools, answers and the web view keep the
    audience check."""

    def authorize(token: str) -> set[str] | None:
        try:
            p = principal(store, verifier.verify(token))
        except WrongAudience:
            return self_audienced(token)
        except (Unauthenticated, Forbidden):
            return None
        if p.kind != "service":
            return set()
        return readers.get(p.client or p.subject, set())

    def self_audienced(token: str) -> set[str] | None:
        try:
            claims = verifier.verify(token, any_audience=True)
        except Unauthenticated:
            return None
        client = self_audienced_client(claims)
        if client is None or client not in readers:
            return None
        try:
            if principal(store, claims).kind != "service":
                return None
        except (Unauthenticated, Forbidden):
            return None
        return readers[client]

    return authorize


def static_tokens_allowed() -> bool:
    """Static bearer tokens (NOMOS_FEED_TOKENS to read Nomos's feeds, and
    NOMOS_PALLAS_TOKEN and NOMOS_HORAE_TOKEN to read the siblings') are for
    development, and are used only when NOMOS_ALLOW_STATIC_TOKENS=1."""
    return os.environ.get("NOMOS_ALLOW_STATIC_TOKENS") == "1"


def readers_from_env() -> dict[str, set[str]]:
    """NOMOS_FEED_READERS is `client=feed,feed;client=feed`: grants that
    `serve` records in the ledger when it starts (decide.record_feed_readers)."""
    out: dict[str, set[str]] = {}
    for part in filter(None, os.environ.get("NOMOS_FEED_READERS", "").split(";")):
        client, _, names = part.partition("=")
        out[client.strip()] = {n.strip() for n in names.split(",") if n.strip()}
    return out


# -- Nomos's own token, as a client of another service ------------------------------------


def _post_form(url: str, fields: dict) -> dict:
    from nomos import web

    return web.exchange_code(url, fields)


class ClientCredentials:
    """A token for Nomos itself, as a service reading another's feeds: the
    client-credentials grant (RFC 6749 4.4) at the issuer's token endpoint,
    found by discovery, with the client's secret posted in the form
    (client_secret_post). The token is kept until a minute before it expires.
    Neither the secret nor the token is ever logged or put in an error."""

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        fetch=_get_json,
        post=_post_form,
        clock=time.time,
    ):
        self.issuer, self.client_id = issuer, client_id
        self._secret = client_secret
        self.fetch, self.post, self.clock = fetch, post, clock
        self._token: str | None = None
        self._until = 0.0

    def __repr__(self) -> str:
        return f"ClientCredentials({self.issuer!r}, {self.client_id!r})"

    @classmethod
    def from_env(cls, prefix: str) -> ClientCredentials | None:
        """From `{prefix}_CLIENT_ID` and `{prefix}_CLIENT_SECRET`, at NOMOS_ISSUER;
        None if no client is configured."""
        client_id = os.environ.get(f"{prefix}_CLIENT_ID", "").strip()
        if not client_id:
            return None
        secret = os.environ.get(f"{prefix}_CLIENT_SECRET", "").strip()
        issuer = os.environ.get("NOMOS_ISSUER", "")
        if not secret:
            raise Unauthenticated(f"{prefix}_CLIENT_ID is set and {prefix}_CLIENT_SECRET is not")
        if not issuer or issuer.startswith("file:"):
            raise Unauthenticated(f"{prefix}_CLIENT_ID needs NOMOS_ISSUER, an identity provider")
        return cls(issuer, client_id, secret)

    def token(self) -> str:
        if self._token and self.clock() < self._until:
            return self._token
        why = f"no token for client {self.client_id} from {self.issuer}"
        try:
            endpoint = discover(self.issuer, self.fetch)["token_endpoint"]
            answer = self.post(
                endpoint,
                {
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self._secret,
                },
            )
        except (OSError, ValueError, KeyError) as e:
            # Neither carries the form: an HTTP status, or what was missing.
            raise Unauthenticated(f"{why}: {type(e).__name__}: {e}") from None
        token = answer.get("access_token") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token:
            raise Unauthenticated(f"{why}: the answer held no access token")
        now = self.clock()
        try:
            exp = float(jwt.decode(token, options={"verify_signature": False})["exp"])
        except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
            exp = now + float(answer.get("expires_in") or 0)
        self._token, self._until = token, exp - EARLY
        return token


# -- a development issuer ------------------------------------------------------------------


class DevIssuer:
    """An issuer on disk, for development and tests: an EC key pair whose
    public half verifies the tokens its private half signs. Whoever holds the
    file can be anyone, as an identity provider's administrator can."""

    def __init__(self, path: str | Path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        self.path = Path(path)
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            key = ec.generate_private_key(ec.SECP256R1())
            pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            self.path.write_bytes(pem)
            self.path.chmod(0o600)
        self.key = serialization.load_pem_private_key(self.path.read_bytes(), None)
        self.issuer = f"file:{self.path}"

    def jwks(self) -> dict:
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))
        return {"keys": [public | {"kid": "dev", "alg": "ES256", "use": "sig"}]}

    def verifier(self, audience: str, agent_clients: tuple[str, ...] = ()) -> Verifier:
        return Verifier(self.issuer, audience, jwks=self.jwks(), agent_clients=agent_clients)

    def token(
        self,
        audience: str,
        email: str | None = None,
        subject: str | None = None,
        client: str | None = None,
        actor: str | None = None,
        signed_in_ago: timedelta = timedelta(0),
        lifetime: timedelta = timedelta(hours=1),
        now: float | None = None,
        nonce: str | None = None,
    ) -> str:
        now = time.time() if now is None else now
        claims = {
            "iss": self.issuer,
            "aud": audience,
            "sub": subject or email or client,
            "iat": int(now),
            "exp": int(now + lifetime.total_seconds()),
            DEV: True,
        }
        if email:
            claims |= {"email": email, "email_verified": True}
            claims["auth_time"] = int(now - signed_in_ago.total_seconds())
        if client:
            claims["azp"] = client
        if actor:
            claims["act"] = {"sub": actor}
        if nonce:
            claims["nonce"] = nonce
        return jwt.encode(claims, self.key, algorithm="ES256", headers={"kid": "dev"})
