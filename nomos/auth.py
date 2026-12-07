"""Who is asking: tokens from an identity provider, and what they may do
(STACK 10).

Nomos does not sign anyone in. It accepts a bearer token issued by the
company's identity provider, checks it as Aletheia does (keys found from
the issuer, an asymmetric signature, the audience, the expiry), and works
out a principal from it:

- a **person**, matched to a Person in the view by the token's verified
  email, which is the key the identity rule links people by;
- an **agent** acting for a person: a token carrying an `act` claim
  (RFC 8693). It may do what the person may, except what is human only;
- a **service**: a token with no person in it, such as a feed reader's,
  known by its client.

What is human only is committed by a person signed in themselves, recently,
and never with an agent's token (DESIGN 10, STACK 10).

For running without an identity provider there is a development issuer: a
key pair on disk that signs tokens for anyone. It is named as such in every
token it issues, and is for development only.
"""

from __future__ import annotations

import json
import os
import time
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
DEV = "nomos-dev"


class Unauthenticated(Exception):
    """The token is missing, malformed, expired, or not ours."""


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


class Verifier:
    """Checks tokens from one issuer for one audience."""

    def __init__(self, issuer: str, audience: str, jwks: dict | None = None, fetch=_get_json):
        self.issuer, self.audience, self.fetch = issuer, audience, fetch
        self._jwks = jwks
        self._fixed = jwks is not None

    @classmethod
    def from_env(cls) -> Verifier:
        issuer, audience = os.environ.get("NOMOS_ISSUER"), os.environ.get("NOMOS_AUDIENCE")
        if not issuer or not audience:
            raise Unauthenticated("NOMOS_ISSUER and NOMOS_AUDIENCE are not set")
        if issuer.startswith("file:"):
            return DevIssuer(issuer.removeprefix("file:")).verifier(audience)
        return cls(issuer, audience)

    def _keys(self, refresh: bool = False) -> list:
        if self._jwks is None or (refresh and not self._fixed):
            meta = self.fetch(self.issuer.rstrip("/") + "/.well-known/openid-configuration")
            if meta.get("issuer") != self.issuer:
                raise Unauthenticated("the issuer's discovery document names another issuer")
            self._jwks = self.fetch(meta["jwks_uri"])
        if not self._jwks.get("keys"):
            return []  # an issuer between keys publishes none for a moment
        return jwt.PyJWKSet.from_dict(self._jwks).keys

    def verify(self, token: str) -> dict:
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
                audience=self.audience,
                issuer=self.issuer,
                leeway=LEEWAY,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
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


def principal(store: Store, claims: dict, now: float | None = None) -> Principal:
    now = time.time() if now is None else now
    client = claims.get("azp") or claims.get("client_id")
    act = claims.get("act")
    email = claims.get("email") if claims.get("email_verified") is True else None
    p = Principal(
        issuer=claims["iss"],
        subject=claims["sub"],
        kind="agent" if act else "person" if email else "service",
        email=email.lower() if email else None,
        client=client,
        actor=(act or {}).get("sub") if isinstance(act, dict) else None,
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
    return principal(store, verifier.verify(token.strip()))


# -- what they may do --------------------------------------------------------------------

# DESIGN 10.3: agents may draft these; only a person with authority, signed in
# themselves and recently, commits them.
HUMAN_ONLY = {
    "approve_waiver",
    "approve_remediation",
    "enable_action",
    "lift_stop",
    "adopt_norms",
    "retire_norm",
    "set_norm_owner",
    "set_team_lead",
    "set_severity_rule",
    "grant_role",
    "revoke_role",
}
# An owner's own act: a person, not an agent, but no fresh sign-in needed.
PERSON_ONLY = {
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


def feed_readers(store: Store, verifier: Verifier, readers: dict[str, set[str]]):
    """For the feeds: a service token's client is granted the feeds named for it."""

    def authorize(token: str) -> set[str] | None:
        try:
            p = principal(store, verifier.verify(token))
        except (Unauthenticated, Forbidden):
            return None
        if p.kind != "service":
            return set()
        return readers.get(p.client or p.subject, set())

    return authorize


def readers_from_env() -> dict[str, set[str]]:
    """NOMOS_FEED_READERS is `client=feed,feed;client=feed`."""
    out: dict[str, set[str]] = {}
    for part in filter(None, os.environ.get("NOMOS_FEED_READERS", "").split(";")):
        client, _, names = part.partition("=")
        out[client.strip()] = {n.strip() for n in names.split(",") if n.strip()}
    return out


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

    def verifier(self, audience: str) -> Verifier:
        return Verifier(self.issuer, audience, jwks=self.jwks())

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
