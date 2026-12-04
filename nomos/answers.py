"""What the people a finding reaches say back (DESIGN 8.3, 8.4).

An item's owner acknowledges a finding, disputes the norm behind it, or
asks for a waiver. The norm's owner approves or refuses the waiver, and
upholds or accepts the dispute. A waiver states why and what is done
instead, always ends, and is never approved by whoever asked for it. A
waived finding is still a finding: it stays in every count and feed, marked
as waived, and lapses back to open on its own.

Everything said is kept in `finding_answer`, which is append-only, and a
finding's answered state is worked out from it in order. Who is answering
is a person in the view, found from their sign-in (`nomos.auth`); each
line keeps how they signed in.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from psycopg.types.json import Jsonb

from nomos import graph
from nomos.store import Store

LONGEST_WAIVER = timedelta(days=365)
STATES = ("open", "acknowledged", "waived", "resolved")


# -- who is who ----------------------------------------------------------------------


def _view(store: Store, record: int) -> int:
    row = store.conn.execute("SELECT view FROM view_of WHERE source = %s", (record,)).fetchone()
    if not row:
        raise ValueError("that record is not in the view; reconcile first")
    return row[0]


class NotAllowed(ValueError):
    """The person is not the one who may say this."""


def person_of(store: Store, record: int) -> int:
    """The view item a record stands for, followed to the person behind it."""
    sight = graph.Sight(store, store.clock())
    return graph.person_behind(store, sight, _view(store, record))[0]


def set_norm_owner(store: Store, name: str, owner: int, by: str) -> None:
    """Name the owner of a norm, by its package name. `owner` is a source record."""
    if not store.conn.execute("SELECT 1 FROM norm WHERE name = %s", (name,)).fetchone():
        raise ValueError(f"no norm {name}")
    store.conn.execute(
        "INSERT INTO norm_owner (name, owner, set_by, set_at) VALUES (%s, %s, %s, %s) "
        "ON CONFLICT (name) DO UPDATE SET owner = EXCLUDED.owner, set_by = EXCLUDED.set_by, "
        "set_at = EXCLUDED.set_at",
        (name, owner, by, store.clock()),
    )


def norm_owner(store: Store, name: str) -> int | None:
    """The person (or team) who owns a norm, as a view item."""
    row = store.conn.execute("SELECT owner FROM norm_owner WHERE name = %s", (name,)).fetchone()
    return person_of(store, row[0]) if row else None


def item_owner(store: Store, finding: int) -> int | None:
    """Who answers for a finding: the person its routing finds."""
    from nomos import route

    item = _finding(store, finding)["item"]
    to = route.recipients(store, [item])[item]
    return to.item if to else None


# -- state ---------------------------------------------------------------------------


def _finding(store: Store, finding: int) -> dict:
    row = store.conn.execute(
        "SELECT id, norm, item, state, opened_at, resolved_at FROM finding WHERE id = %s",
        (finding,),
    ).fetchone()
    if not row:
        raise ValueError(f"no finding {finding}")
    return dict(zip(("id", "norm", "item", "state", "opened_at", "resolved_at"), row, strict=True))


def history(store: Store, finding: int) -> list[dict]:
    rows = store.conn.execute(
        "SELECT seq, at, kind, by_item, detail FROM finding_answer WHERE finding = %s ORDER BY seq",
        (finding,),
    )
    return [dict(zip(("seq", "at", "kind", "by", "detail"), r, strict=True)) for r in rows]


def standing(store: Store, findings: list[int]) -> dict[int, dict]:
    """{finding: {state, since, waiver, request, dispute}}. `request` is a
    waiver asked for and not yet decided; `dispute` one not yet answered."""
    out = {}
    rows = store.conn.execute(
        "SELECT f.id, f.state, f.opened_at, f.resolved_at, a.seq, a.at, a.kind, a.by_item, a.detail "
        "FROM finding f LEFT JOIN finding_answer a ON a.finding = f.id "
        "WHERE f.id = ANY(%s) ORDER BY f.id, a.seq",
        (list(findings),),
    ).fetchall()
    for fid, fstate, opened_at, resolved_at, seq, at, kind, by, detail in rows:
        s = out.setdefault(
            fid,
            {"state": "open", "since": opened_at, "waiver": None, "request": None,
             "dispute": None, "acknowledged": None, "resolved": (fstate, resolved_at)},
        )  # fmt: skip
        if kind is None:
            continue
        entry = {"seq": seq, "at": at, "by": by} | detail
        if kind == "acknowledged" and s["state"] == "open":
            s["state"], s["since"], s["acknowledged"] = "acknowledged", at, entry
        elif kind == "disputed":
            s["dispute"] = entry
        elif kind in ("dispute_upheld", "dispute_accepted"):
            s["dispute"] = None
        elif kind == "waiver_requested":
            s["request"] = entry
        elif kind == "waiver_refused":
            s["request"] = None
        elif kind == "waiver_approved":
            s["waiver"] = s["request"] | {"approved_at": at, "approved_by": by}
            s["request"] = None
            s["state"], s["since"] = "waived", at
        elif kind == "waiver_lapsed":
            s["waiver"], s["acknowledged"] = None, None
            s["state"], s["since"] = "open", at
    for s in out.values():
        fstate, resolved_at = s.pop("resolved")
        if fstate == "resolved":
            s["state"], s["since"] = "resolved", resolved_at
    return out


# -- saying something ----------------------------------------------------------------


def _say(store: Store, finding: int, kind: str, by: int | None, via: dict | None, **detail) -> int:
    if via:
        detail["via"] = via
    seq = store.conn.execute(
        "INSERT INTO finding_answer (finding, at, kind, by_item, detail) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING seq",
        (finding, store.clock(), kind, by, Jsonb(detail)),
    ).fetchone()[0]
    from nomos import feeds

    feeds.publish(store)
    return seq


def _open(store: Store, finding: int) -> tuple[dict, dict]:
    f = _finding(store, finding)
    if f["state"] != "open":
        raise ValueError(f"finding {finding} is resolved")
    return f, standing(store, [finding])[finding]


def _as_owner(store: Store, finding: int, by: int) -> int:
    if by != item_owner(store, finding):
        raise NotAllowed("only the owner of the item can answer this finding")
    return by


def acknowledge(
    store: Store, finding: int, by: int, note: str | None = None, via: dict | None = None
) -> None:
    """The owner has seen it and means to fix it. Stops it being reported upward."""
    _, s = _open(store, finding)
    who = _as_owner(store, finding, by)
    if s["state"] != "open":
        raise ValueError(f"finding {finding} is already {s['state']}")
    _say(store, finding, "acknowledged", who, via, **({"note": note} if note else {}))


def dispute(store: Store, finding: int, by: int, why: str, via: dict | None = None) -> None:
    """The owner says the norm is wrong for this item. It goes to the norm's owner."""
    f, s = _open(store, finding)
    who = _as_owner(store, finding, by)
    if not why:
        raise ValueError("a dispute says why")
    if s["dispute"]:
        raise ValueError("a dispute of this finding is already waiting for an answer")
    _say(store, finding, "disputed", who, via, why=why)


def request_waiver(
    store: Store,
    finding: int,
    by: int,
    why: str,
    instead: str,
    until: datetime,
    via: dict | None = None,
) -> None:
    """The owner asks for the finding to be accepted for a while."""
    _, s = _open(store, finding)
    who = _as_owner(store, finding, by)
    now = store.clock()
    if not why or not instead:
        raise ValueError("a waiver says why, and what is done instead")
    if not now < until <= now + LONGEST_WAIVER:
        raise ValueError(f"a waiver ends, in the future and within {LONGEST_WAIVER.days} days")
    if s["request"] or s["waiver"]:
        raise ValueError("this finding already has a waiver, or a request for one")
    _say(
        store,
        finding,
        "waiver_requested",
        who,
        via,
        why=why,
        instead=instead,
        until=until.isoformat(),
    )


def _as_norm_owner(store: Store, f: dict, by: int) -> int:
    if by != norm_owner(store, f["norm"]):
        raise NotAllowed("only the owner of the norm can decide this")
    return by


def decide_waiver(
    store: Store,
    finding: int,
    by: int,
    approve: bool,
    note: str | None = None,
    via: dict | None = None,
):
    f, s = _open(store, finding)
    who = _as_norm_owner(store, f, by)
    if not s["request"]:
        raise ValueError("no waiver of this finding is waiting for a decision")
    if approve and who == s["request"]["by"]:
        raise NotAllowed("a waiver is never approved by whoever asked for it")
    kind = "waiver_approved" if approve else "waiver_refused"
    _say(
        store,
        finding,
        kind,
        who,
        via,
        request=s["request"]["seq"],
        **({"note": note} if note else {}),
    )


def answer_dispute(
    store: Store, finding: int, by: int, upheld: bool, note: str, via: dict | None = None
) -> None:
    """Upheld: the norm stands and so does the finding. Accepted: the norm's
    owner agrees, and will change the norm; the finding stands until they do."""
    f, s = _open(store, finding)
    who = _as_norm_owner(store, f, by)
    if not s["dispute"]:
        raise ValueError("no dispute of this finding is waiting for an answer")
    if not note:
        raise ValueError("an answer to a dispute says why")
    kind = "dispute_upheld" if upheld else "dispute_accepted"
    _say(store, finding, kind, who, via, dispute=s["dispute"]["seq"], note=note)


def lapse(store: Store) -> int:
    """End every waiver whose date has passed. Run at every evaluation."""
    now = store.clock()
    rows = store.conn.execute(
        "SELECT DISTINCT finding FROM finding_answer WHERE kind = 'waiver_approved'"
    ).fetchall()
    n = 0
    for finding, s in standing(store, [r[0] for r in rows]).items():
        w = s["waiver"]
        if s["state"] == "waived" and datetime.fromisoformat(w["until"]) <= now:
            store.conn.execute(
                "INSERT INTO finding_answer (finding, at, kind, detail) VALUES (%s, %s, %s, %s)",
                (finding, now, "waiver_lapsed", Jsonb({"waiver": w["seq"], "until": w["until"]})),
            )
            n += 1
    return n


def finding_id(store: Store, text: str) -> int:
    """A finding named by its number or its feed key."""
    if text.startswith("fnd_"):
        from nomos.feeds import unb32

        return unb32(text.removeprefix("fnd_"))
    return int(text.lstrip("#"))


def record(store: Store, graph_name: str, key: str) -> int:
    rid = store.item_id(graph_name, key)
    if rid is None:
        found = [
            g
            for (g,) in store.conn.execute(
                "SELECT g.name FROM item i JOIN dict_graph g ON g.id = i.g WHERE i.key = %s "
                "ORDER BY 1",
                (key,),
            )
        ]
        where = f"; it is in {', '.join(found)}" if found else ""
        raise ValueError(f"no record {key} in {graph_name}{where}")
    return rid
