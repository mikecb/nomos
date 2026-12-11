"""The Pallas reader: the feeds Pallas publishes for Nomos (Pallas's
FEEDS.md, read in the family's common line, schema 2, under /feeds/v1;
schema 1 is still read from a file saved before Pallas served schema 2).

    expected-controls    which sub-controls each system is expected to meet,
                         and why
    acknowledgements     who is required to have accepted which document,
                         and whether they have
    criticality-tiers    what each of the three criticality tiers means

Each is read as a snapshot: record lines and a trailer that counts them
(schema 1: a header line, record lines and an end line). A snapshot without
its trailer, or with fewer records than it counts, is refused and nothing is
read from it, because reading it would close everything it lost.

The adapter is a collector and Pallas is a source. Every feed lands in
`observed/pallas`, in a scope of its own read whole, so what Pallas stops
saying has its facts closed:

- an expected control is one ExpectedControl item per system and
  sub-control;
- an acknowledgement is one Acknowledgement item per person and document,
  owned by that person, who is a Person item keyed by the email Pallas gives
  (the identity rule on verified email links them to the directory's);
- a tier is one CriticalityTier item;
- a third party in Pallas's register is one ThirdParty item, keyed by
  Pallas's identifier, and each system decided to depend on it is one
  SupplierLink item naming the system and the third party. A system with
  no link is not "a system with no suppliers": Pallas has none recorded,
  which is unknown (Pallas DESIGN 4.7).

This module is the only code that knows Pallas's record format.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import NotSignedIn, http, lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/pallas"
FEEDS = ("expected-controls", "acknowledgements", "criticality-tiers", "third-parties")
SCHEMA = 2  # the common line (FEED-CONVENTION v0.3)
OLD_SCHEMA = 1
SCOPES = {f: f"pallas:{f}" for f in FEEDS}
SCOPE = SCOPES["expected-controls"]
CLASS, TYPE = "ExpectedControl", "pallas_expected_control"
ACK, ACK_TYPE = "Acknowledgement", "pallas_acknowledgement"
TIER, TIER_TYPE = "CriticalityTier", "pallas_criticality_tier"
PARTY, PARTY_TYPE = "ThirdParty", "pallas_third_party"
LINK, LINK_TYPE = "SupplierLink", "pallas_supplier_link"

# Returns a feed's snapshot as its lines, header first and end line last.
Fetch = Callable[[str], list[dict]]


def key_of(system: str, sub_control: str) -> str:
    return f"pallas:expected:{system}:{sub_control}"


def person_key(email: str) -> str:
    return f"pallas:person:{email}"


def ack_key(email: str, document: str) -> str:
    return f"pallas:ack:{email}:{document}"


def party_key(third_party: str) -> str:
    return f"pallas:third-party:{third_party}"


def link_key(system: str, third_party: str) -> str:
    return f"pallas:supplier-link:{system}:{third_party}"


def token_from_env() -> str | Callable[[], str] | None:
    """How Nomos signs in to Pallas: as a service, with a client-credentials
    token for NOMOS_PALLAS_CLIENT_ID (Pallas knows the reader as
    `client:<id>`), or else with the static NOMOS_PALLAS_TOKEN."""
    from nomos import auth

    client = auth.ClientCredentials.from_env("NOMOS_PALLAS")
    if client:
        return client.token
    # A static token is for development only (auth.static_tokens_allowed).
    return os.environ.get("NOMOS_PALLAS_TOKEN") if auth.static_tokens_allowed() else None


def url_fetch(
    base: str,
    token: str | Callable[[], str] | None = None,
    transport: http.Transport | None = None,
) -> Fetch:
    """Read snapshots from Pallas over HTTPS, with a bearer token, or a
    callable that gives one for each request (`token_from_env()` if none is
    given)."""
    token = token or token_from_env()
    transport = transport or http.Transport()

    def fetch(feed: str) -> list[dict]:
        url = f"{base.rstrip('/')}/feeds/v1/{feed}/snapshot"
        bearer = token() if callable(token) else token
        headers = {"Accept": "application/x-ndjson", "Authorization": f"Bearer {bearer}"}
        status, _, raw = transport.call(lambda: http.urlopen(url, headers))
        if status == 401:
            raise NotSignedIn("Pallas", f"feeds/{feed}")
        if status != 200:
            raise OSError(f"Pallas answered HTTP {status} for the {feed} snapshot")
        return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]

    return fetch


def file_fetch(path: str) -> Fetch:
    """A snapshot saved to a file, as `pallas feed <name>` prints it. The
    header says which feed it is."""

    def fetch(feed: str) -> list[dict]:
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]

    return fetch


class Incomplete(ValueError):
    """A snapshot without its header or end line, or with fewer records
    than the end line counts."""


class Unreadable(ValueError):
    """A snapshot of another feed, in another schema, or not a snapshot."""


@dataclass
class Reading:
    feed: str
    cursor: str | None = None
    assertions: list[Assertion] = field(default_factory=list)
    records: int = 0
    skipped: list[str] = field(default_factory=list)

    @property
    def expected(self) -> int:  # what the expected-controls feed has always reported
        return self.records


def _records(lines: list[dict], feed: str) -> tuple[list[dict], str | None]:
    end = lines[-1] if lines else {}
    if end.get("trailer"):
        return _common(lines, feed)
    return _old_records(lines, feed)


def _common(lines: list[dict], feed: str) -> tuple[list[dict], str | None]:
    """A snapshot in the common line: each line's record, and the trailer's
    cursor. A retired record is not current, so it is not read."""
    *body, end = lines
    if end.get("feed") != feed or any(x.get("feed") != feed for x in body):
        raise Unreadable(f"this is not a snapshot of {feed}")
    if end.get("v") != SCHEMA or any(x.get("v") != SCHEMA for x in body):
        raise Unreadable(f"Nomos reads schema {SCHEMA} snapshots of {feed}")
    if end.get("count") != len(body) or end.get("more"):
        raise Incomplete(f"the {feed} snapshot from Pallas is incomplete; nothing was read")
    records = [x["record"] for x in body if x.get("op") == "upsert"]
    return records, end.get("cursor")


def _old_records(lines: list[dict], feed: str) -> tuple[list[dict], str | None]:
    """A schema-1 snapshot, as files saved before Pallas served schema 2."""
    head = lines[0] if lines else {}
    end = lines[-1] if lines else {}
    if head.get("type") != "header" or end.get("type") != "end":
        raise Incomplete(f"the {feed} snapshot from Pallas is incomplete; nothing was read")
    if head.get("feed") != feed:
        raise Unreadable(f"this is a snapshot of {head.get('feed')!r}, not {feed}")
    if head.get("schema") != OLD_SCHEMA or head.get("kind", "snapshot") != "snapshot":
        raise Unreadable(f"Nomos reads schema {OLD_SCHEMA} snapshots of {feed} from a file")
    records = [x for x in lines[1:-1] if x.get("type") == "record"]
    if end.get("count") != len(records) or end.get("more"):
        raise Incomplete(f"the {feed} snapshot from Pallas is incomplete; nothing was read")
    return records, head.get("cursor")


def _email(person) -> str:
    return (((person or {}).get("email")) or "").strip().lower()


def read(fetch: Fetch, feed: str = "expected-controls") -> Reading:
    """Read one feed's whole snapshot into assertions."""
    if feed not in FEEDS:
        raise ValueError(f"Pallas publishes {', '.join(FEEDS)}")
    records, cursor = _records(fetch(feed), feed)
    out = Reading(feed=feed, cursor=cursor)
    scope = SCOPES[feed]

    def say(subject, cls, typ, pred, value, is_item=False):
        if value is None or value == "" or value == []:
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, scope, pred, is_item, o))

    for r in records:
        if feed == "expected-controls":
            system, sub = r.get("system_id"), (r.get("sub_control") or {})
            if not (isinstance(system, str) and system.startswith("sys_") and sub.get("id")):
                out.skipped.append(json.dumps([system, sub.get("id")])[:200])
                continue
            k = key_of(system, sub["id"])
            common = r.get("common_control") or {}
            exc = r.get("exception") or {}
            for pred, value in [
                ("system", system),
                ("sub_control", sub["id"]),
                ("statement", sub.get("statement")),
                ("control_type", sub.get("type")),
                ("owner_email", _email(sub.get("owner"))),
                ("common_control", common.get("id")),
                ("common_control_name", common.get("name")),
                ("basis", r.get("basis")),
                ("effective_from", r.get("effective_from")),
                ("provisional", bool(r.get("provisional"))),
                ("provisional_because", r.get("provisional_because")),
                ("exception", exc.get("id")),
                ("exception_until", exc.get("until")),
            ]:
                say(k, CLASS, TYPE, pred, value)
            # Null names no kind. Nomos's kinds are Nomos's: partial is judged
            # only on the kinds Pallas names.
            for kind in sub.get("relevant_kinds") or []:
                say(k, CLASS, TYPE, "relevant_to", kind)

        elif feed == "acknowledgements":
            email, doc = _email(r.get("person")), r.get("document_id")
            if "@" not in email or not doc:
                out.skipped.append(json.dumps([email, doc])[:200])
                continue
            # Only what DESIGN 6.7 allows: the required item, met or not, since when.
            p, k = person_key(email), ack_key(email, doc)
            say(p, "Person", "pallas_person", "verified_email", email)
            say(k, ACK, ACK_TYPE, "owned_by", p, is_item=True)
            for pred in ("document_id", "required_version", "required_since", "met", "met_since"):
                say(k, ACK, ACK_TYPE, pred.removesuffix("_id"), r.get(pred))

        elif feed == "third-parties":
            party = r.get("third_party")
            if not (isinstance(party, str) and party.startswith("ent_")):
                out.skipped.append(json.dumps(party)[:200])
                continue
            k = party_key(party)
            contract = r.get("contract") or {}
            for pred, value in [
                ("third_party", party),
                ("name", r.get("name")),
                ("parent", r.get("parent")),
                ("contract", contract.get("reference")),
                ("contract_start", contract.get("start")),
                ("contract_end", contract.get("end")),
                ("ended", bool(r.get("ended"))),
            ]:
                say(k, PARTY, PARTY_TYPE, pred, value)
            for pred, field_ in (
                ("jurisdiction", "jurisdictions"),
                ("data_kind", "data_kinds"),
                ("service", "services"),
            ):
                for value in r.get(field_) or []:
                    say(k, PARTY, PARTY_TYPE, pred, value)
            for link in r.get("systems") or []:
                system = (link or {}).get("system_id")
                if not (isinstance(system, str) and system.startswith("sys_")):
                    out.skipped.append(json.dumps([party, system])[:200])
                    continue
                lk = link_key(system, party)
                say(lk, LINK, LINK_TYPE, "system", system)
                say(lk, LINK, LINK_TYPE, "supplier", k, is_item=True)
                say(lk, LINK, LINK_TYPE, "service", link.get("service"))
                say(lk, LINK, LINK_TYPE, "ended", bool(r.get("ended")))

        else:  # criticality-tiers
            tier = r.get("tier")
            if tier not in ("tier_1", "tier_2", "tier_3"):
                out.skipped.append(json.dumps(tier)[:200])
                continue
            k = f"pallas:tier:{tier}"
            for pred in ("tier", "rank", "definition", "version", "effective_from"):
                say(k, TIER, TIER_TYPE, pred, r.get(pred))
            for rule in r.get("rules") or []:
                say(k, TIER, TIER_TYPE, "rule", rule)
        out.records += 1
    return out


def collect(
    store: Store, fetch: Fetch, feed: str = "expected-controls"
) -> tuple[RunStats, Reading]:
    reading = read(fetch, feed)
    # Pallas names people by email and says nothing of whether they have left.
    blind = {"active"} if feed == "acknowledgements" else set()
    stats = store.collect(GRAPH, [SCOPES[feed]], reading.assertions, uncovered=blind)
    return stats, reading
