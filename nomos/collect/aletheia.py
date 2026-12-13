"""The Aletheia reader: the `risk` feed Aletheia publishes (Aletheia DESIGN
10.8), read so that a finding can show what is at stake on its system.

Aletheia publishes two kinds of record, in the family's line
(FEED-CONVENTION v0.3):

- per Nomos system (key `system_id`): how many active risks name it, the
  scopes they belong to, its 12-month exposure as a band (low, medium, high,
  severe; null where no scope naming it has a budget), and whether a breach
  is open on those scopes;
- per obligation (key `system_id`, `sub_control`): whether any control on
  Aletheia's register meets it, and the band the system's exposure would be
  in if the controls meeting it failed.

The adapter is a collector and Aletheia is a source. The snapshot is read
whole into `observed/aletheia`, scope `aletheia:risk`, so what Aletheia stops
saying has its facts closed. Each record is one Exposure item
(`aletheia_exposure`). Money figures are never kept: Nomos is granted the
bands only, and if figures came they are dropped here.

What is at stake is shown beside a finding and may order a list of them. It
never changes a finding's severity or who is told of it (DESIGN 7.2): that
stays Nomos's own fixed rule.

This module is the only code that knows Aletheia's record format.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import NotSignedIn, http, lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/aletheia"
FEED = "risk"
SCHEMA = 1
SCOPE = "aletheia:risk"
CLASS, TYPE = "Exposure", "aletheia_exposure"
BANDS = ("low", "medium", "high", "severe")
_SYSTEM = re.compile(r"^sys_[0-9A-Za-z]{1,64}$")

# Returns the risk snapshot as its lines, trailer last.
Fetch = Callable[[], list[dict]]


def key_of(system: str, sub_control: str | None = None) -> str:
    return f"aletheia:risk:{system}" + (f":{sub_control}" if sub_control else "")


def token_from_env() -> str | Callable[[], str] | None:
    """How Nomos signs in to Aletheia: as a service, with a client-credentials
    token for NOMOS_ALETHEIA_CLIENT_ID (granted `risk` by Aletheia's risk
    function with `grant-feed`); where none is set, the client Nomos reads
    Pallas with, since both are Nomos signing in as itself; or else with
    NOMOS_ALETHEIA_TOKEN."""
    from nomos import auth

    client = auth.ClientCredentials.from_env("NOMOS_ALETHEIA") or auth.ClientCredentials.from_env(
        "NOMOS_PALLAS"
    )
    if client:
        return client.token
    # A static token is for development only (auth.static_tokens_allowed).
    return os.environ.get("NOMOS_ALETHEIA_TOKEN") if auth.static_tokens_allowed() else None


def url_fetch(
    base: str,
    token: str | Callable[[], str] | None = None,
    transport: http.Transport | None = None,
) -> Fetch:
    """Read the snapshot from Aletheia's web view over HTTPS with a bearer
    token, or a callable that gives one for each request."""
    token = token or token_from_env()
    transport = transport or http.Transport()

    def fetch() -> list[dict]:
        url = f"{base.rstrip('/')}/feeds/v1/{FEED}/snapshot"
        bearer = token() if callable(token) else token
        headers = {"Accept": "application/x-ndjson", "Authorization": f"Bearer {bearer}"}
        status, _, raw = transport.call(lambda: http.urlopen(url, headers))
        if status == 401:
            raise NotSignedIn("Aletheia", f"feeds/v1/{FEED}")
        if status != 200:
            raise OSError(f"Aletheia answered HTTP {status} for the {FEED} snapshot")
        return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]

    return fetch


def file_fetch(path: str) -> Fetch:
    """A snapshot saved to a file, as Aletheia serves it."""

    def fetch() -> list[dict]:
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]

    return fetch


class Incomplete(ValueError):
    """A snapshot without its trailer, or with fewer records than it counts."""


class Unreadable(ValueError):
    """Lines of another feed, or in another schema."""


@dataclass
class Reading:
    scope: str = SCOPE
    cursor: str | None = None
    assertions: list[Assertion] = field(default_factory=list)
    records: int = 0
    systems: int = 0
    obligations: int = 0
    skipped: list[str] = field(default_factory=list)


def _band(value) -> str | None:
    return value if value in BANDS else None


def read(fetch: Fetch) -> Reading:
    """Read Aletheia's risk snapshot into assertions."""
    lines = fetch()
    end = lines[-1] if lines else {}
    if not end.get("trailer"):
        raise Incomplete("the risk snapshot from Aletheia is incomplete; nothing was read")
    records = lines[:-1]
    for line in lines:
        if line.get("feed") != FEED:
            raise Unreadable(f"this is a line of {line.get('feed')!r}, not {FEED}")
        if line.get("v") != SCHEMA:
            raise Unreadable(f"Nomos reads schema {SCHEMA} of Aletheia's {FEED}")
    if (
        end.get("count") != len(records)
        or end.get("more")
        or any(r.get("trailer") for r in records)
    ):
        raise Incomplete("the risk snapshot from Aletheia is incomplete; nothing was read")
    out = Reading(cursor=end.get("cursor"), records=len(records))

    def say(subject, pred, value):
        if value is None or value == "":
            return
        out.assertions.append(Assertion("+", subject, CLASS, TYPE, SCOPE, pred, False, lit(value)))

    for line in records:
        if line.get("op") != "upsert":
            continue  # retired: what is no longer said has its facts closed
        key, r = line.get("key") or {}, line.get("record") or {}
        system, sub = key.get("system_id"), key.get("sub_control")
        kind = r.get("kind")
        if not (isinstance(system, str) and _SYSTEM.match(system)) or kind not in (
            "system",
            "obligation",
        ):
            out.skipped.append(json.dumps(key)[:200])
            continue
        if kind == "obligation" and not (isinstance(sub, str) and sub):
            out.skipped.append(json.dumps(key)[:200])
            continue
        k = key_of(system, sub if kind == "obligation" else None)
        say(k, "kind", kind)
        say(k, "system", system)
        if kind == "system":
            say(k, "band", _band(r.get("band")))
            say(k, "active_risks", r.get("active_risks"))
            say(k, "breach_open", bool(r.get("breach_open")))
            for scope in r.get("scopes") or []:
                if isinstance(scope, str):
                    say(k, "scope", scope)
            out.systems += 1
        else:
            say(k, "sub_control", sub)
            say(k, "met", bool(r.get("met")))
            say(k, "band_if_failed", _band(r.get("band_if_failed")))
            out.obligations += 1
    return out


def collect(store: Store, fetch: Fetch) -> tuple[RunStats, Reading]:
    reading = read(fetch)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions)
    return stats, reading
