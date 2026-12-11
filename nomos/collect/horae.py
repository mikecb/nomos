"""The Horae reader: the anomalies Horae publishes (Horae's docs/feeds.md).

Horae watches how a site behaves (sensors, the network, logs) and opens an
anomaly when a signal departs from its forecast. It publishes them in the
family's feed shape: one record per anomaly, an upsert when it opens and a
retiring line when it closes, and a snapshot that ends with a trailer
counting its records.

The adapter is a collector and Horae is a source. The snapshot is read whole
into `observed/horae`, in a scope per Horae instance, so an anomaly that has
closed has its facts closed:

- an open anomaly is one Anomaly item (`horae_anomaly`), with the system Horae
  says it belongs to (a Nomos `sys_` identifier, where Horae was told it), what
  it was seen on, and how far it departed;
- where Horae knows the device's MAC address, the anomaly is `observed_on` a
  Host record (`horae_host`) with that `mac_address`. Nomos's own collectors
  (UniFi above all) own what a device is; this record only says which device
  Horae saw, so that linking it to theirs is an identity question like any
  other, decided on the evidence and never by Horae.

Retired lines and anomalies that are not open are read as nothing. Horae says
what departed from a forecast, never why: no fact here is a cause.

This module is the only code that knows Horae's record format.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import NotSignedIn, http, lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/horae"
FEED = "anomalies"
SCHEMA = 1
CLASS, TYPE = "Anomaly", "horae_anomaly"
HOST, HOST_TYPE = "Host", "horae_host"
_SYSTEM = re.compile(r"^sys_[0-9A-Za-z]{1,64}$")
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

# Returns the anomalies snapshot as its lines, trailer last.
Fetch = Callable[[], list[dict]]


def scope_of(name: str) -> str:
    return f"horae:{name}"


def key_of(name: str, record_id: str) -> str:
    return f"horae:{name}:{record_id}"


def host_key(name: str, mac: str) -> str:
    return f"horae:host:{name}/{mac}"


def token_from_env() -> str | Callable[[], str] | None:
    """How Nomos signs in to Horae: as a service, with a client-credentials
    token for NOMOS_HORAE_CLIENT_ID (granted the feed in Horae's
    HORAE_FEED_READERS), or else with a Horae token in NOMOS_HORAE_TOKEN."""
    from nomos import auth

    client = auth.ClientCredentials.from_env("NOMOS_HORAE")
    if client:
        return client.token
    # A static token is for development only (auth.static_tokens_allowed).
    return os.environ.get("NOMOS_HORAE_TOKEN") if auth.static_tokens_allowed() else None


def url_fetch(
    base: str,
    token: str | Callable[[], str] | None = None,
    transport: http.Transport | None = None,
) -> Fetch:
    """Read the snapshot from Horae over HTTPS with a bearer token, or a
    callable that gives one for each request."""
    token = token or token_from_env()
    transport = transport or http.Transport()

    def fetch() -> list[dict]:
        url = f"{base.rstrip('/')}/feeds/v1/{FEED}/snapshot"
        bearer = token() if callable(token) else token
        headers = {"Accept": "application/x-ndjson", "Authorization": f"Bearer {bearer}"}
        status, _, raw = transport.call(lambda: http.urlopen(url, headers))
        if status == 401:
            raise NotSignedIn("Horae", f"feeds/v1/{FEED}")
        if status != 200:
            raise OSError(f"Horae answered HTTP {status} for the {FEED} snapshot")
        return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]

    return fetch


def file_fetch(path: str) -> Fetch:
    """A snapshot saved to a file, as Horae serves it."""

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
    scope: str
    cursor: str | None = None
    assertions: list[Assertion] = field(default_factory=list)
    records: int = 0
    open: int = 0
    skipped: list[str] = field(default_factory=list)


def _system(value) -> str | None:
    return value if isinstance(value, str) and _SYSTEM.match(value) else None


def read(fetch: Fetch, name: str) -> Reading:
    """Read the anomalies snapshot of one Horae instance into assertions."""
    lines = fetch()
    end = lines[-1] if lines else {}
    if not end.get("trailer"):
        raise Incomplete("the anomalies snapshot from Horae is incomplete; nothing was read")
    records = lines[:-1]
    for line in lines:
        if line.get("feed") != FEED:
            raise Unreadable(f"this is a line of {line.get('feed')!r}, not {FEED}")
        if line.get("v") != SCHEMA:
            raise Unreadable(f"Nomos reads schema {SCHEMA} of Horae's {FEED}")
    if end.get("count") != len(records) or any(r.get("trailer") for r in records):
        raise Incomplete("the anomalies snapshot from Horae is incomplete; nothing was read")
    scope = scope_of(name)
    out = Reading(scope=scope, cursor=end.get("cursor"), records=len(records))

    def say(subject, cls, typ, pred, value, is_item=False):
        if value is None or value == "":
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    for line in records:
        r = line.get("record") or {}
        if line.get("op") != "upsert" or r.get("status") != "open":
            continue  # closed: what is no longer said has its facts closed
        rid = r.get("id")
        score = r.get("peak_score")
        if not isinstance(rid, str) or not rid or not isinstance(score, int | float):
            out.skipped.append(json.dumps([rid, score])[:200])
            continue
        k = key_of(name, rid)
        system = r.get("system")
        mac = (r.get("mac") or "").strip().lower() if isinstance(r.get("mac"), str) else ""
        for pred, value in [
            ("site", r.get("site")),
            ("system", _system(system)),
            ("entity", r.get("entity")),
            ("entity_kind", r.get("entity_kind")),
            ("name", r.get("entity_name") or r.get("entity") or r.get("series")),
            ("series", r.get("series")),
            ("direction", r.get("direction")),
            ("peak_score", float(score)),
            ("peak_time", r.get("peak_time")),
            ("peak_observed", r.get("peak_observed")),
            ("peak_expected", r.get("peak_expected")),
            ("started", r.get("start_time")),
            ("model", r.get("model")),
            ("mac_address", mac if _MAC.match(mac) else None),
            ("site_system", _system(r.get("site_system"))),
        ]:
            say(k, CLASS, TYPE, pred, value)
        # The Nomos inventory changes Horae says this may follow (nomos#104):
        # a reader of both sees one event, not two.
        for event in r.get("nomos_events") or []:
            if isinstance(event, str) and event.startswith("evt_"):
                say(k, CLASS, TYPE, "nomos_event", event)
        if _MAC.match(mac):
            h = host_key(name, mac)
            say(h, HOST, HOST_TYPE, "mac_address", mac)
            say(h, HOST, HOST_TYPE, "name", r.get("entity_name"))
            say(k, CLASS, TYPE, "observed_on", h, is_item=True)
        out.open += 1
    return out


def collect(store: Store, fetch: Fetch, name: str) -> tuple[RunStats, Reading]:
    reading = read(fetch, name)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions)
    return stats, reading
