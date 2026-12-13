"""Connections outside the company, made known (STACK 112).

A lead whose reference points outside the company (a vendor's service, a
public package, another company's account) is never resolved by a run. Mike's
rule (2026-12-10) is that such a connection must be investigated and made
known. The discovery agent, or a person, checks it against the suppliers
Pallas's register records for the system (`list_leads`), and where none
accounts for it, reports it here: the system, the lead, who the third party
seems to be and what it seems to provide, and why.

A reported connection is published on `inventory-changes` as
`dependency.external_added`, which Pallas reads as something its register must
account for. It is published as `dependency.external_removed` when the system
no longer names the reference (the lead is gone, or nothing in the system
names it now), or when someone withdraws it as not a connection outside the
company. Nothing here decides who the third party is: that is the governance
function's, in Pallas. Who the third party seems to be is the reporter's
reading of what the estate wrote, and is published as a hint.
"""

from __future__ import annotations

from psycopg.types.json import Jsonb

from nomos import sources
from nomos.auth import Forbidden, Principal
from nomos.feeds import b32, unb32
from nomos.store import Store

ADDED, REMOVED = "dependency.external_added", "dependency.external_removed"
TEXT = 512  # characters of a hint or a reason


def ident(n: int) -> str:
    return f"ext_{b32(n)}"


def number(text: str) -> int:
    if not text.startswith("ext_"):
        raise ValueError(f"no connection {text}")
    return unb32(text.removeprefix("ext_"))


def _text(value, name: str, required: bool = False) -> str | None:
    value = (value or "").strip() if isinstance(value, str) or value is None else None
    if value is None:
        raise ValueError(f"{name} is text")
    if required and not value:
        raise ValueError(f"say {name}")
    return value[:TEXT] or None


def _systems_of_lead(store: Store, lead: int) -> tuple[dict | None, set[str]]:
    """The lead, and the confirmed systems whose members name it."""
    found = sources.leads(store, only={lead})
    if not found:
        return None, set()
    placed = sources.systems_of(store, {n["item"] for n in found[0]["named_by"]})
    return found[0], {x["system"] for xs in placed.values() for x in xs}


def report(
    store: Store,
    p: Principal,
    lead: int,
    system: str,
    *,
    provider: str | None,
    service: str | None,
    why: str,
) -> dict:
    """Record that a system connects, through a lead, to something outside
    the company that no recorded supplier accounts for. An open report of the
    same lead from the same system is returned, not repeated."""
    if p.kind == "service":
        raise Forbidden("a service does not report connections")
    why = _text(why, "why", required=True)
    held, systems = _systems_of_lead(store, lead)
    if held is None:
        raise ValueError("no such lead: a reference no source describes")
    if system not in systems:
        raise ValueError(f"nothing in {system} names this lead")
    row = store.conn.execute(
        "SELECT id FROM external_connection WHERE system = %s AND lead = %s AND ended_at IS NULL",
        (system, lead),
    ).fetchone()
    if row:
        return get(store, row[0]) | {"already": True}
    (n,) = store.conn.execute(
        "INSERT INTO external_connection (system, lead, reference, provider, service, why, "
        "reported_by, via, job, at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (
            system, lead, held["ref"], _text(provider, "provider"), _text(service, "service"),
            why, sources._by(store, p), Jsonb(p.record()), p.job, store.clock(),
        ),
    ).fetchone()  # fmt: skip
    return get(store, n)


def withdraw(store: Store, p: Principal, n: int, why: str) -> dict:
    """Say that a reported connection is not one outside the company. A
    person's word: an agent reports, and does not take a report back."""
    if p.kind == "service" or p.job is not None or p.actor:
        raise Forbidden("a connection is withdrawn by a person, in person")
    why = _text(why, "why", required=True)
    held = get(store, n)
    if held["state"] != "open":
        raise ValueError(f"{held['id']} is already {held['state']}")
    store.conn.execute(
        "UPDATE external_connection SET ended_at = %s, ended_why = %s WHERE id = %s",
        (store.clock(), f"withdrawn by {sources._by(store, p)}: {why}", n),
    )
    return get(store, n)


def end_gone(store: Store) -> int:
    """End each open connection whose system no longer names its lead."""
    ended = 0
    for n, lead, system in store.conn.execute(
        "SELECT id, lead, system FROM external_connection WHERE ended_at IS NULL"
    ).fetchall():
        held, systems = _systems_of_lead(store, lead)
        if held is not None and system in systems:
            continue
        store.conn.execute(
            "UPDATE external_connection SET ended_at = %s, ended_why = %s WHERE id = %s",
            (store.clock(), "the system no longer names it", n),
        )
        ended += 1
    return ended


_COLS = "id system lead reference provider service why reported_by job at ended_at ended_why"


def _row(r) -> dict:
    out = dict(zip(_COLS.split(), r, strict=True))
    out["state"] = "open" if out["ended_at"] is None else "ended"
    out["number"], out["id"] = out["id"], ident(out["id"])
    return out


def get(store: Store, n: int) -> dict:
    row = store.conn.execute(
        f"SELECT {_COLS.replace(' ', ', ')} FROM external_connection WHERE id = %s", (n,)
    ).fetchone()
    if not row:
        raise ValueError(f"no connection {ident(n)}")
    return _row(row)


def listing(store: Store, open_only: bool = False) -> list[dict]:
    rows = store.conn.execute(
        f"SELECT {_COLS.replace(' ', ', ')} FROM external_connection "
        "WHERE (NOT %s OR ended_at IS NULL) ORDER BY id",
        (open_only,),
    ).fetchall()
    return [_row(r) for r in rows]


def events(store: Store, published: dict[str, str], lead_key) -> list[dict]:
    """The dependency events the connections are, against the type last
    published for each (`published`, by connection id)."""
    out = []
    for c in listing(store):
        last = published.get(c["id"])
        want = ADDED if c["state"] == "open" else REMOVED
        if last == want or (last is None and want == REMOVED):
            continue
        out.append(
            {
                "type": want,
                "system": c["system"],
                "subject": {
                    "item": lead_key(c["lead"]),
                    "class": "Lead",
                    "type": "lead",
                    "label": c["reference"],
                    "connection": c["id"],
                },
                "sources": [],
                # The reporter's reading of what the estate wrote: hints.
                "provider_hint": c["provider"],
                "service_hint": c["service"],
                "why": c["why"] if want == ADDED else c["ended_why"],
                "reported_by": c["reported_by"],
            }
        )
    return out
