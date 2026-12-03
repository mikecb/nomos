"""The Pallas reader: the controls Pallas expects of each system (FEEDS 8).

Pallas has not yet specified its feeds. Until it does, this reads what
FEEDS 8 assumes: lines in Nomos's own feed convention, one record per system
and sub-control, read as a snapshot.

    {"feed": "expected-controls", "op": "upsert", "cursor": "...",
     "key": {"system": "sys_...", "sub_control": "CC-ENC-01.2"},
     "record": {"statement": "...", "type": "technical",
                "common_control": {"id": "CC-ENC-01", "name": "..."},
                "relevant_to": ["Datastore", "Workload"],
                "basis": "obligation" | "policy" | "both",
                "effective_from": "2026-12-01T00:00:00Z",
                "exception": {"id": "EXC-2026-0141", "until": "..."} | null,
                "owner": {"email": "..."}}}

The adapter is a collector and Pallas is a source: every record lands in
`observed/pallas`, one ExpectedControl item per system and sub-control, in
one scope read whole, so a control Pallas stops expecting has its facts
closed. This module is the only code that knows Pallas's record format.
"""

from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/pallas"
SCOPE = "pallas:expected-controls"
CLASS, TYPE = "ExpectedControl", "pallas_expected_control"

# Returns the snapshot's lines, ending with its trailer (FEEDS 2.3).
Fetch = Callable[[], list[dict]]


def key_of(system: str, sub_control: str) -> str:
    return f"pallas:expected:{system}:{sub_control}"


def url_fetch(base: str, token: str | None = None) -> Fetch:
    """Read the snapshot from Pallas over HTTPS, with a bearer token
    (NOMOS_PALLAS_TOKEN if none is given)."""
    token = token or os.environ.get("NOMOS_PALLAS_TOKEN")

    def fetch() -> list[dict]:
        req = urllib.request.Request(
            base.rstrip("/") + "/feeds/v1/expected-controls/snapshot",
            headers={"Accept": "application/x-ndjson", "Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - a configured URL
            return [json.loads(line) for line in r.read().decode().splitlines() if line.strip()]

    return fetch


def file_fetch(path: str) -> Fetch:
    """A snapshot saved to a file, one line per record."""

    def fetch() -> list[dict]:
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]

    return fetch


@dataclass
class Reading:
    assertions: list[Assertion] = field(default_factory=list)
    expected: int = 0
    skipped: list[str] = field(default_factory=list)


class Incomplete(ValueError):
    """A snapshot without its trailer, or with fewer lines than it counts."""


def read(fetch: Fetch) -> Reading:
    """Read a whole snapshot. One cut short is refused outright: read as it
    stands it would close every expectation it lost, and retire their results."""
    out = Reading()
    lines = fetch()
    trailer = next((x for x in lines if x.get("trailer")), None)
    body = [x for x in lines if not x.get("trailer")]
    if trailer is None or trailer.get("count") != len(body):
        raise Incomplete("the snapshot from Pallas is incomplete; nothing was read")
    for line in body:
        key, record = line.get("key") or {}, line.get("record") or {}
        system, sub = key.get("system"), key.get("sub_control")
        if line.get("op", "upsert") != "upsert" or not record:
            continue  # a retired line: the snapshot holds what is current
        if not (isinstance(system, str) and system.startswith("sys_") and sub):
            out.skipped.append(json.dumps(key)[:200])
            continue
        subject = key_of(system, sub)
        out.expected += 1

        def say(pred, value, subject=subject):
            if value is not None and value != "" and value != []:
                out.assertions.append(
                    Assertion("+", subject, CLASS, TYPE, SCOPE, pred, False, lit(value))
                )

        say("system", system)
        say("sub_control", sub)
        say("statement", record.get("statement"))
        say("control_type", record.get("type"))
        common = record.get("common_control") or {}
        say("common_control", common.get("id"))
        say("common_control_name", common.get("name"))
        for kind in record.get("relevant_to") or []:
            say("relevant_to", kind)
        say("basis", record.get("basis"))
        say("effective_from", record.get("effective_from"))
        exc = record.get("exception") or {}
        say("exception", exc.get("id"))
        say("exception_until", exc.get("until"))
        say("owner_email", ((record.get("owner") or {}).get("email") or "").strip().lower())
    return out


def collect(store: Store, fetch: Fetch) -> tuple[RunStats, Reading]:
    reading = read(fetch)
    stats = store.collect(GRAPH, [SCOPE], reading.assertions)
    return stats, reading
