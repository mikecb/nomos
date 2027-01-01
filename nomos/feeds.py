"""What Nomos publishes to its siblings (FEEDS.md).

A feed is a projection of what Nomos holds. `publish` works out every
record as it stands now, compares it with the last line published for the
same key, and appends a line where they differ. Lines are never changed, and
all feeds draw their cursors from one sequence.

Built: `catalog`, `control-results`, `findings`, the system and asset
events of `inventory-changes`, `readings` (FEEDS 6a): counts about the
estate, and about each third party in Pallas's register, that a risk
register can read as indicators, and `structure` (FEEDS
6b): the relationships between items, with which end rests on the other,
and `agent-work` (FEEDS 6c, nomos/agentwork.py): what the platform's agents
did and what became of it.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from urllib.parse import parse_qs

from psycopg.types.json import Jsonb

from nomos import graph, reconcile, severity, systems
from nomos.store import Store

V = 1
FEEDS = (
    "catalog",
    "control-results",
    "findings",
    "inventory-changes",
    "readings",
    "structure",
    "agent-work",
)
EVENT_WINDOW = timedelta(days=90)
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CAUSE = {
    "a fact changed": "fact_change",
    "the norm changed": "norm_change",
    "coverage arrived": "coverage_arrived",
    "first evaluated": "first_evaluation",
}
_RESOLVED = {
    "conforms": "world_changed",
    "the item left the norm's scope": "world_changed",
    "the norm changed": "norm_changed",
    "the norm was retired": "norm_changed",
}


def unb32(text: str) -> int:
    n = 0
    for ch in text:
        n = n * 32 + _ALPHABET.index(ch)
    return n


def b32(n: int) -> str:
    out = ""
    while n:
        n, r = divmod(n, 32)
        out = _ALPHABET[r] + out
    return out.rjust(4, "0")


def _when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _t(at: datetime | None) -> str | None:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ") if at else None


# -- the records as they stand ---------------------------------------------------


def _catalog(store: Store, members_of: dict | None = None) -> dict[str, tuple]:
    """{system identifier: (key, record, effective_at, ended)}. Where
    `members_of` is given, it is filled with each active system's members,
    {system identifier: {item key: {item, class, type, label}}}."""
    out = {}
    rows = store.conn.execute(
        "SELECT id, name, state, owner, attributes, confirmed_at, retired_at FROM system "
        "WHERE state <> 'candidate' ORDER BY id"
    ).fetchall()
    for id_, name, state, owner, attributes, confirmed_at, retired_at in rows:
        key = systems.identifier(store, id_)
        if key is None:
            continue
        members = [
            r[0]
            for r in store.conn.execute("SELECT view FROM system_member WHERE system = %s", (id_,))
        ]
        who = graph.describe(store, members)
        if members_of is not None and state != "retired":
            macs = store.attributes(members, ["mac_address"])
            members_of[key] = {
                who[m]["key"]: {"item": who[m]["key"]}
                | {k: who[m][k] for k in ("class", "type", "label")}
                | {"mac": _first(macs.get(m, {}).get("mac_address"))}
                for m in members
            }
        classes: dict[str, int] = {}
        for m in members:
            classes[who[m]["class"]] = classes.get(who[m]["class"], 0) + 1
        # The accounts, organisations and tenants the members sit in.
        parents = graph.edges(store, members, [graph.UP_OUT], "out")
        seen = graph.describe(store, {p for ps in parents.values() for p in ps})
        sits: dict[tuple, int] = {}
        for m in members:
            for p in parents.get(m, []):
                if seen[p]["class"] == "Account":
                    k = (seen[p]["type"], seen[p]["label"].rsplit(":", 1)[-1])
                    sits[k] = sits.get(k, 0) + 1
        attrs = {}
        for a in systems.ATTRIBUTES:
            attrs[a] = attributes.get(a) or {"value": None, "basis": "absent"}
        record = {
            "name": name,
            "status": "retired" if state == "retired" else "active",
            "confirmed_at": _t(confirmed_at),
            "retired_at": _t(retired_at),
            "owner": _owner(store, owner, confirmed_at),
            "attributes": attrs,
            "composition": [{"class": c, "count": n} for c, n in sorted(classes.items())],
            "operator_evidence": [
                {"kind": kind, "id": ident, "items": n} for (kind, ident), n in sorted(sits.items())
            ],
        }
        out[key] = ({"system": key}, record, retired_at or confirmed_at, state == "retired")
    return out


def _first(values: list | None):
    """The first of an item's current values under one predicate, or None."""
    return json.loads(values[0][0]) if values else None


def _owner(store: Store, record: int | None, since) -> dict | None:
    """The owner as the feeds name people: Nomos's identifier, and a verified
    email where one is held. `person` is null for an owner that is not a person."""
    row = store.conn.execute(
        "SELECT i.id, i.key, i.class FROM view_of v JOIN item i ON i.id = v.view "
        "WHERE v.source = %s",
        (record,),
    ).fetchone()
    if not row:
        return None
    item, key, class_ = row
    # An account or a team is followed to the person behind it, where known.
    person, _ = graph.person_behind(store, graph.Sight(store, store.clock()), item)
    person = graph.describe(store, [person])[person]
    found = person["class"] == "Person"
    email = store.attributes([person["id"]], ["verified_email"]).get(person["id"], {})
    email = email.get("verified_email") if found else None
    return {
        "person": person["key"] if found else None,
        "item": key,
        "class": class_,
        "email": json.loads(email[0][0]) if email else None,
        "basis": "asserted",
        "since": _t(since),
    }


# Findings on these are about one person's own required items (DESIGN 6.7).
PERSONAL = "Acknowledgement"


def _findings(store: Store) -> dict[str, tuple]:
    out = {}
    rows = store.conn.execute(
        "SELECT f.id, f.kind, f.state, f.severity, f.opened_at, f.why_opened, f.resolved_at, "
        "  f.why_resolved, i.key, i.class, i.type, n.title, n.meta, "
        "  (SELECT min(id) FROM norm WHERE name = f.norm), "
        "  (SELECT count(*) FROM norm o WHERE o.name = f.norm AND o.id <= n.id), "
        "  (SELECT min(m.system) FROM system_member m WHERE m.view = f.item), f.norm, "
        "  f.deviations "
        "FROM finding f JOIN item i ON i.id = f.item "
        "JOIN norm n ON n.name = f.norm AND n.version = f.norm_version ORDER BY f.id"
    ).fetchall()
    from nomos import answers, controls

    standing = answers.standing(store, [r[0] for r in rows])
    bears_on = controls.sub_controls_of(store)
    rater = severity.Rater(store)
    for (
        id_, kind, state, base_severity, opened_at, why_opened, resolved_at, why_resolved,
        item, class_, type_, title, meta, norm_id, norm_version, system, norm_name, deviations,
    ) in rows:  # fmt: skip
        if class_ == PERSONAL:
            continue  # a person's own required item is never published (FEEDS 5)
        if any(d.get("personal") for d in deviations or []):
            continue  # nor what rests on a person's use (DESIGN 6.8)
        key = f"fnd_{b32(id_)}"
        sys_ident = systems.identifier(store, system) if system else None
        record = {
            "kind": kind,
            "state": standing[id_]["state"],
            "state_since": _t(standing[id_]["since"]),
            "opened_at": _t(opened_at),
            "norm": {
                "id": f"nrm_{b32(norm_id)}",
                "version": norm_version,
                "title": title,
                "origin": meta.get("origin", "person"),
            },
            "severity": rater.rate(base_severity, sys_ident, class_, norm_name),
            "system": sys_ident,
            "items": [{"item": item, "class": class_, "type": type_}],
            # Sub-controls Pallas expects of the system, bound to this norm for this class.
            "sub_controls": bears_on.get((sys_ident, class_, norm_name), []),
            "cause": {
                "kind": _CAUSE.get(why_opened, "fact_change"),
                "at": _t(opened_at),
                "actor_kind": "unknown",
            },
            "group": None,
            "waiver": _waiver(standing[id_]["waiver"]),
            "remediation": None,
            "resolved_at": _t(resolved_at),
            "resolved_by": _RESOLVED.get(why_resolved) if resolved_at else None,
        }
        out[key] = ({"finding": key}, record, resolved_at or opened_at, state == "resolved")
    return out


def _waiver(w: dict | None) -> dict | None:
    """Nomos's own waiver: when it was approved and when it ends. Never who."""
    if not w:
        return None
    return {"approved_at": _t(w["approved_at"]), "until": _t(datetime.fromisoformat(w["until"]))}


def _events(before: dict | None, after: dict, system: str) -> list[dict]:
    """The inventory events that the difference between two catalog records is."""

    def event(type_, **detail):
        return {"type": type_, "system": system, "subject": None, "sources": []} | detail

    if before is None:
        return [event("system.confirmed")]
    if after["status"] == "retired":
        return [event("system.retired")] if before["status"] != "retired" else []
    out = []
    if (before["owner"] or {}).get("item") != (after["owner"] or {}).get("item"):
        out.append(event("system.owner_changed"))
    for name in systems.ATTRIBUTES:
        b, a = before["attributes"][name], after["attributes"][name]
        if (b["value"], b["basis"]) != (a["value"], a["basis"]):
            out.append(event("system.attribute_changed", attribute=name))
    classes = lambda r: {c["class"] for c in r["composition"]}  # noqa: E731
    if classes(before) != classes(after):
        out.append(
            event(
                "system.composition_changed",
                added=sorted(classes(after) - classes(before)),
                removed=sorted(classes(before) - classes(after)),
            )
        )
    if before["operator_evidence"] != after["operator_evidence"]:
        out.append(event("system.operator_evidence_changed"))
    return out


ASSET_EVENTS = ("asset.added", "asset.removed")


def _assets_published(conn) -> dict[str, dict[str, tuple[str, dict]]]:
    """{system: {item: (type, subject) of the last asset event published for
    it}}: the members each system had as far as the feed has said."""
    out: dict[str, dict[str, tuple[str, dict]]] = {}
    rows = conn.execute(
        "SELECT DISTINCT ON (record->>'system', record->'subject'->>'item') "
        "  record->>'system', record->'subject'->>'item', record->>'type', record->'subject' "
        "FROM feed_log WHERE feed = 'inventory-changes' AND record->>'type' = ANY(%s) "
        "ORDER BY record->>'system', record->'subject'->>'item', cursor DESC",
        (list(ASSET_EVENTS),),
    )
    for system, item, type_, subject in rows:
        out.setdefault(system, {})[item] = (type_, subject)
    return out


DEPENDENCY_EVENTS = ("dependency.external_added", "dependency.external_removed")


def _dependencies_published(conn) -> dict[str, str]:
    """{connection: type of the last dependency event published for it}."""
    return dict(
        conn.execute(
            "SELECT DISTINCT ON (record->'subject'->>'connection') "
            "  record->'subject'->>'connection', record->>'type' FROM feed_log "
            "WHERE feed = 'inventory-changes' AND record->>'type' = ANY(%s) "
            "AND record->'subject'->>'connection' IS NOT NULL "
            "ORDER BY record->'subject'->>'connection', cursor DESC",
            (list(DEPENDENCY_EVENTS),),
        ).fetchall()
    )


def _key_of(conn, item: int) -> str | None:
    row = conn.execute("SELECT key FROM item WHERE id = %s", (item,)).fetchone()
    return row[0] if row else None


def _asset_events(
    published: dict | None, members: dict[str, dict], system: str, initial: bool
) -> list[dict]:
    """The asset events that a system's members are, against what the feed
    last said of them. `initial` marks the members a system already had when
    it was confirmed, or when asset events were first published: they were
    there already, not added then."""
    published = published or {}
    had = {item: subject for item, (t, subject) in published.items() if t == "asset.added"}

    def event(type_, subject):
        return {"type": type_, "system": system, "subject": subject, "sources": [],
                "initial": initial}  # fmt: skip

    out = [event("asset.added", members[i]) for i in sorted(set(members) - set(had))]
    out += [event("asset.removed", had[i]) for i in sorted(set(had) - set(members))]
    return out


def _control_results(store: Store) -> dict[str, tuple[dict, dict]]:
    from nomos import controls

    return {
        f"{system}|{sub}": ({"system": system, "sub_control": sub}, record)
        for (system, sub), record in controls.results(store).items()
    }


def _key_text(key: dict) -> str:
    """One string per key, for finding the last line of the same key."""
    return "|".join(str(v) for v in key.values())


# -- structure (FEEDS 6b) ----------------------------------------------------------

# The verbs published, and which end the other needs in order to work.
RESTS_ON = {
    "runs_on": "object",
    "part_of": "object",
    "contains": "subject",
    "connects_to": "object",
    "depends_on": "object",
}
# No fact about a person leaves Nomos (FEEDS 2.5), and membership of a system
# is said on each end, never as a line.
NOT_AN_END = ("Person", "Team", "Identity", "Entitlement", "System")
# A connection is published once it has held this long and retired once it has
# been gone this long, so that a client moving between access points does not
# fill the feed.
SETTLE = {"connects_to": timedelta(hours=1)}
_MIRROR = {"contains": "part_of"}


def _structure(store: Store, now: datetime) -> dict[str, tuple[dict, dict, bool]]:
    """{key text: (key, record, settled)}: every relationship of the view
    under a published verb with at least one end in an active system.
    `settled` is false while a relationship is too new to publish."""
    conn = store.conn
    view = store.graph(reconcile.VIEW)
    rows = conn.execute(
        "SELECT f.s, dp.name, f.o, f.valid_from FROM fact_current f "
        "JOIN dict_predicate dp ON dp.id = f.p AND dp.name = ANY(%s) "
        "JOIN item si ON si.id = f.s AND si.class <> ALL(%s) "
        "JOIN item oi ON oi.id = f.o AND oi.class <> ALL(%s) "
        "WHERE f.g = %s AND f.o_is_item AND f.s <> f.o AND ("
        "  EXISTS (SELECT 1 FROM system_member m JOIN system y ON y.id = m.system "
        "          WHERE m.view = f.s AND y.state = 'confirmed') OR "
        "  EXISTS (SELECT 1 FROM system_member m JOIN system y ON y.id = m.system "
        "          WHERE m.view = f.o AND y.state = 'confirmed')) "
        "ORDER BY 1, 2, 3",
        (list(RESTS_ON), list(NOT_AN_END), list(NOT_AN_END), view),
    ).fetchall()
    if not rows:
        return {}
    said = {(s, verb, o) for s, verb, o, _ in rows}
    ends = sorted({x for s, _, o, _ in rows for x in (s, o)})
    who = graph.describe(store, ends)
    macs = store.attributes(ends, ["mac_address"])
    member: dict[int, list[str]] = {}
    for item, system in conn.execute(
        "SELECT m.view, m.system FROM system_member m JOIN system y ON y.id = m.system "
        "WHERE y.state = 'confirmed' AND m.view = ANY(%s) ORDER BY 1, 2",
        (ends,),
    ):
        ident = systems.identifier(store, system)
        if ident:
            member.setdefault(item, []).append(ident)
    # The sources behind the subject that state the verb, or a predicate
    # mapped to it.
    stating: dict[str, set[str]] = {}
    for verb, name in conn.execute(
        "SELECT DISTINCT coalesce(vm.verb, dp.name), dg.name FROM predicate_source ps "
        "JOIN dict_predicate dp ON dp.id = ps.p JOIN dict_graph dg ON dg.id = ps.g "
        "LEFT JOIN verb_mapping vm ON vm.predicate = dp.name "
        "WHERE coalesce(vm.verb, dp.name) = ANY(%s)",
        (list(RESTS_ON),),
    ):
        stating.setdefault(verb, set()).add(name)
    behind = reconcile.records(store, sorted({s for s, _, _, _ in rows}))

    def end(item: int) -> dict:
        return (
            {"item": who[item]["key"]}
            | {k: who[item][k] for k in ("class", "type", "label")}
            | {
                "mac": _first(macs.get(item, {}).get("mac_address")),
                "systems": sorted(member.get(item, [])),
            }
        )

    out = {}
    for s, verb, o, valid_from in rows:
        # Stated from both ends, it is published once, from the part.
        if verb in _MIRROR and (o, _MIRROR[verb], s) in said:
            continue
        key = {"subject": who[s]["key"], "verb": verb, "object": who[o]["key"]}
        graphs = {g for _rid, g, *_ in behind.get(s, [])} & stating.get(verb, set())
        record = {
            "verb": verb,
            # Two things that each connect to the other are peers.
            "rests_on": None if (o, verb, s) in said else RESTS_ON[verb],
            "subject": end(s),
            "object": end(o),
            "sources": sorted(g.partition("/")[2] or g for g in graphs),
            "since": _t(valid_from),
            "ended": None,
        }
        settled = now - valid_from >= SETTLE.get(verb, timedelta(0))
        out[_key_text(key)] = (key, record, settled)
    return out


# -- readings (FEEDS 6a) -----------------------------------------------------------

LIVE = ["open", "acknowledged", "remediating"]
HIGH = ["high", "critical"]
BACKLOG_DAYS = 30
CHANGE_DAYS = 7
NOT_SEEN = ("unknown", "partial", "unbound")


def _measures() -> list[tuple[str, str, str, dict]]:
    """(measure, label, unit, what it counts) for every reading, before
    narrowing to a place."""
    findings = {"feed": "findings", "state": LIVE, "severity": None, "older_than_days": None}
    return [
        ("findings.open", "Open findings", "count", findings),
        ("findings.open_high", "Open high or critical findings", "count",
         findings | {"severity": HIGH}),
        (f"findings.open_high_over_{BACKLOG_DAYS}d",
         f"Open high or critical findings older than {BACKLOG_DAYS} days", "count",
         findings | {"severity": HIGH, "older_than_days": BACKLOG_DAYS}),
        ("findings.waived", "Waived findings", "count",
         findings | {"state": ["waived"]}),
        ("coverage.unknown_share",
         "Share of expected control results Nomos cannot see or does not check", "share",
         {"feed": "control-results", "result": list(NOT_SEEN)}),
        (f"inventory.changes_{CHANGE_DAYS}d",
         f"Inventory changes in the last {CHANGE_DAYS} days", "count",
         {"feed": "inventory-changes", "within_days": CHANGE_DAYS, "initial": False}),
    ]  # fmt: skip


def _readings(
    conn, now: datetime, catalog: dict, findings: dict, results: dict
) -> dict[str, tuple[dict, dict, bool]]:
    """{indicator: (key, record, ended)}: each measure for the whole estate,
    each criticality tier and each active system. Nomos counts; what a count
    means for risk is the reader's (FEEDS 6a)."""
    active = {s: rec for s, (_, rec, _, ended) in catalog.items() if not ended}
    tier_of = {
        s: (rec["attributes"]["criticality"] or {}).get("value") for s, rec in active.items()
    }
    places: list[tuple[str, str, set[str] | None, dict]] = [("all", "all systems", None, {})]
    for tier in sorted({t for t in tier_of.values() if t}):
        members = {s for s, t in tier_of.items() if t == tier}
        places.append((tier, f"{tier} systems", members, {"tier": tier}))
    for s, rec in sorted(active.items()):
        places.append((s, rec["name"], {s}, {"system": s}))

    # The raw material, each once.
    live_findings = []
    for _, rec, _, _ in findings.values():
        opened = datetime.fromisoformat(rec["opened_at"].replace("Z", "+00:00"))
        live_findings.append((rec["system"], rec["state"], rec["severity"]["effective"], opened))
    since = now - timedelta(days=CHANGE_DAYS)
    events = [
        r[0]
        for r in conn.execute(
            "SELECT record->>'system' FROM feed_log WHERE feed = 'inventory-changes' "
            "AND recorded_at >= %s AND coalesce((record->>'initial')::boolean, false) = false",
            (since,),
        )
    ]

    def value(measure: str, counts: dict, inside) -> float | None:
        if counts["feed"] == "findings":
            n = 0
            for system, state, sev, opened in live_findings:
                if not inside(system) or state not in counts["state"]:
                    continue
                if counts["severity"] and sev not in counts["severity"]:
                    continue
                if counts["older_than_days"] and now - opened <= timedelta(
                    days=counts["older_than_days"]
                ):
                    continue
                n += 1
            return n
        if counts["feed"] == "control-results":
            mine = [rec["result"] for (key, rec) in results.values() if inside(key["system"])]
            if not mine:
                return None  # nothing expected here: not known, not none
            return round(sum(r in NOT_SEEN for r in mine) / len(mine), 4)
        return sum(1 for system in events if inside(system))

    out = {}
    for where, label, members, narrowed in places:
        inside = (lambda s: True) if members is None else (lambda s, m=members: s in m)
        for measure, what, unit, counts in _measures():
            ident = f"nomos:{where}:{measure}"
            record = {
                "indicator": ident,
                "name": f"{what}, {label}",
                "value": value(measure, counts, inside),
                "unit": unit,
                "at": _t(now),
                "ref": None,
                "where": where,
                "counts": counts | {"system": None, "tier": None} | narrowed,
            }
            out[ident] = ({"indicator": ident}, record, False)
    return out


# Third-party posture (FEEDS 6a): what Nomos can count today about a third
# party in Pallas's register, from what it already holds.
_LEGAL_FORMS = frozenset(
    "ab ag as bv co company corp corporation gmbh inc incorporated limited llc llp lp ltd "
    "nv oy plc pte pty sa sarl sas spa srl".split()
)


def _named(text) -> str:
    """A third party's name as it is compared with a reporter's hint: letters
    and digits, lower case, without the legal form at its end, so that "Acme
    Deploy" names "Acme Deploy Ltd."."""
    if not isinstance(text, str):
        return ""
    words = "".join(c if c.isalnum() else " " for c in text.casefold()).split()
    while len(words) > 1 and words[-1] in _LEGAL_FORMS:
        words.pop()
    return " ".join(words)


def _third_party_readings(store: Store, now: datetime, catalog: dict) -> dict:
    """{indicator: (key, record, ended)} for each third party in Pallas's
    register that has not ended, under `nomos:<ent_ id>:<measure>`. Each is
    counted alone: a parent's readings do not include its subsidiaries'.
    Nothing is published before the register is read, and a measure Nomos
    cannot take is not published: absent is unknown, never zero."""
    from nomos import external, sources
    from nomos.collect import pallas

    if not sources.register_read(store):
        return {}
    items = store.select_items(pallas.GRAPH, pallas.PARTY)
    facts = store.attributes([i[0] for i in items], ["third_party", "name", "ended"])

    def one(f: dict, pred: str):
        return json.loads(f[pred][0][0]) if f.get(pred) else None

    parties = {
        one(f, "third_party"): one(f, "name")
        for f in facts.values()
        if one(f, "third_party") and not one(f, "ended")
    }
    active = {s for s, (_, _, _, ended) in catalog.items() if not ended}
    linked: dict[str, set[str]] = {p: set() for p in parties}
    for system, recorded in sources.suppliers(store).items():
        for x in recorded:
            if x["third_party"] in linked and not x["ended"]:
                linked[x["third_party"]].add(system)
    # Who a reporter's hint names: the identifier itself, or the name. A hint
    # that names two third parties names neither.
    by_name: dict[str, set[str]] = {}
    for party, name in parties.items():
        for text in {party.casefold(), _named(name)} - {""}:
            by_name.setdefault(text, set()).add(party)
    unrecorded = dict.fromkeys(parties, 0)
    for c in external.listing(store, open_only=True):
        hint = (c["provider"] or "").strip()
        named = by_name.get(hint.casefold()) or by_name.get(_named(hint)) or set()
        if len(named) == 1:
            (party,) = named
            if c["system"] not in linked[party]:
                unrecorded[party] += 1

    out = {}
    for party, name in sorted(parties.items()):
        for measure, what, value, counts in (
            ("thirdparty.systems", "Systems recorded as depending on it",
             len(linked[party] & active),
             {"feed": "third-parties", "ended": False}),
            ("thirdparty.connections_unrecorded",
             "Reported connections outside the company naming it, from systems not recorded "
             "as depending on it",
             unrecorded[party],
             {"feed": "inventory-changes", "type": [external.ADDED], "open": True}),
        ):  # fmt: skip
            ident = f"nomos:{party}:{measure}"
            record = {
                "indicator": ident,
                "name": f"{what}, {name or party}",
                "value": value,
                "unit": "count",
                "at": _t(now),
                "ref": None,
                "where": party,
                "counts": counts | {"system": None, "tier": None, "third_party": party},
            }
            out[ident] = ({"indicator": ident}, record, False)
    return out


# -- publishing ------------------------------------------------------------------


def publish(store: Store) -> dict[str, int]:
    """Append a line for every record that differs from what was last
    published for its key. Publishing twice in a row adds nothing."""
    conn = store.conn
    now = store.clock()
    counts = dict.fromkeys(FEEDS, 0)
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('nomos.feeds'))")

        def last(feed):
            return {
                k: (op, rec)
                for k, op, rec in conn.execute(
                    "SELECT DISTINCT ON (key_text) key_text, op, record FROM feed_log "
                    "WHERE feed = %s ORDER BY key_text, cursor DESC",
                    (feed,),
                )
            }

        def write(feed, key, record, effective_at, ended):
            conn.execute(
                "INSERT INTO feed_log (feed, v, op, key, key_text, record, recorded_at, "
                "effective_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    feed,
                    V,
                    "retire" if ended else "upsert",
                    Jsonb(key),
                    _key_text(key),
                    Jsonb(record),
                    now,
                    effective_at or now,
                ),
            )
            counts[feed] += 1

        # Control results: a line when anything but the time of checking changes,
        # `since` kept while the result holds, and a retirement when Pallas stops
        # expecting the control or the system goes.
        before = last("control-results")
        current = _control_results_now = _control_results(store)
        for ident, (key, record) in current.items():
            was = before.get(ident)
            if was and was[0] == "upsert":
                old = {k: v for k, v in was[1].items() if k not in ("since", "evaluated_at")}
                if old == record:
                    continue
                since = was[1]["since"] if was[1]["result"] == record["result"] else _t(now)
            else:
                since = _t(now)
            record = {"result": record["result"], "since": since, "evaluated_at": _t(now)} | record
            write(
                "control-results",
                key,
                record,
                datetime.fromisoformat(since.replace("Z", "+00:00")),
                False,
            )
        for ident, (op, rec) in before.items():
            if op == "upsert" and ident not in current:
                system, sub = ident.split("|", 1)
                write("control-results", {"system": system, "sub_control": sub}, rec, now, True)

        members_of: dict[str, dict] = {}
        catalog = _catalog(store, members_of)
        confirmed_now: set[str] = set()

        def event_line(e):
            n = conn.execute("SELECT nextval('feed_event_seq')").fetchone()[0]
            write("inventory-changes", {"event": f"evt_{b32(n)}"}, e, now, False)

        findings_now = _findings(store)
        for feed, current in (("catalog", catalog), ("findings", findings_now)):
            before = last(feed)
            for ident, (key, record, effective_at, ended) in current.items():
                was = before.get(ident)
                if feed == "catalog" and ended and was:
                    # A retired system has no members; its record keeps what it last had.
                    for part in ("composition", "operator_evidence"):
                        record[part] = was[1][part]
                if was and was[1] == record:
                    continue
                if feed == "catalog":
                    if was is None:
                        confirmed_now.add(ident)
                    for e in _events(was[1] if was else None, record, ident):
                        event_line(e)
                write(feed, key, record, effective_at, ended)

        # Asset events: an item joining or leaving an active system. A retired
        # system's members are not published as removed: `system.retired` says it.
        published = _assets_published(conn)
        for ident, members in members_of.items():
            first = ident not in published and (ident in confirmed_now or not published)
            for e in _asset_events(published.get(ident), members, ident, first):
                event_line(e)

        # Connections outside the company (STACK 112): one reported is added,
        # and removed when the system stops naming it or it is withdrawn.
        from nomos import external

        external.end_gone(store)
        said = _dependencies_published(conn)
        for e in external.events(store, said, lambda lead: _key_of(conn, lead)):
            event_line(e)

        # Structure: a line when a relationship begins, when what is said of
        # either end changes, and a retirement when it ends. `since` is kept
        # while the rest holds. A connection waits out SETTLE both ways.
        before = last("structure")
        current = _structure(store, now)
        for ident, (key, record, settled) in current.items():
            was = before.get(ident)
            if was and was[0] == "upsert":
                if {k: v for k, v in was[1].items() if k != "since"} == {
                    k: v for k, v in record.items() if k != "since"
                }:
                    continue
                record = record | {"since": was[1]["since"]}
            elif not settled:
                continue
            write("structure", key, record, _when(record["since"]), False)
        gone = dict(conn.execute("SELECT key_text, since FROM structure_gone"))
        for ident, (op, rec) in before.items():
            if op != "upsert" or ident in current:
                continue
            wait = SETTLE.get(rec["verb"])
            if wait and now - gone.get(ident, now) < wait:
                conn.execute(
                    "INSERT INTO structure_gone (key_text, since) VALUES (%s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (ident, now),
                )
                continue
            ended = gone.get(ident, now)
            key = {"subject": rec["subject"]["item"], "verb": rec["verb"],
                   "object": rec["object"]["item"]}  # fmt: skip
            write("structure", key, rec | {"ended": _t(ended)}, ended, True)
        # What came back, or has been retired, is no longer waited for.
        conn.execute(
            "DELETE FROM structure_gone g WHERE key_text = ANY(%s) OR NOT EXISTS ("
            "  SELECT 1 FROM feed_log l WHERE l.feed = 'structure' AND l.key_text = g.key_text "
            "  AND l.op = 'upsert' AND l.cursor = (SELECT max(cursor) FROM feed_log m "
            "    WHERE m.feed = 'structure' AND m.key_text = g.key_text))",
            (list(current),),
        )

        # Readings: a line when a value (or what it counts) changes, not when
        # only the time does; a reader holds a reading until the feed says
        # otherwise. A place that goes, a retired system or a third party
        # that has ended or left Pallas's register, is retired.
        before = last("readings")
        current = _readings(conn, now, catalog, findings_now, _control_results_now)
        current |= _third_party_readings(store, now, catalog)
        for ident, (key, record, _) in current.items():
            was = before.get(ident)
            if was and was[0] == "upsert":
                if {k: v for k, v in was[1].items() if k != "at"} == {
                    k: v for k, v in record.items() if k != "at"
                }:
                    continue
            write("readings", key, record, now, False)
        for ident, (op, rec) in before.items():
            if op == "upsert" and ident not in current:
                write("readings", {"indicator": ident}, rec, now, True)
    # What the agents did (FEEDS 6c) is published on its own as well, when a
    # job ends, so it takes the lock for itself.
    from nomos import agentwork

    counts[agentwork.FEED] = agentwork.publish(store)
    return counts


# -- reading -----------------------------------------------------------------------


def _line(row) -> dict:
    cursor, feed, v, op, key, record, recorded_at, effective_at = row
    return {
        "feed": feed,
        "v": v,
        "cursor": str(cursor),
        "op": op,
        "recorded_at": _t(recorded_at),
        "effective_at": _t(effective_at),
        "key": key,
        "record": record,
    }


_COLS = "cursor, feed, v, op, key, record, recorded_at, effective_at"


LIMIT = 10_000  # the most lines in one page of changes (FEED-CONVENTION v0.3)


def changes(store: Store, feed: str, after: str = "0", limit: int | None = None) -> list[dict]:
    """The lines of a feed after a cursor, in order: all of them, or the
    first `limit`. The cursor may have come from any of Nomos's feeds."""
    _known(feed)
    sql = f"SELECT {_COLS} FROM feed_log WHERE feed = %s AND cursor > %s ORDER BY cursor"
    args: list = [feed, _cursor(after)]
    if limit is not None:
        sql += " LIMIT %s"
        args.append(limit)
    return [_line(r) for r in store.conn.execute(sql, args)]


def page(store: Store, feed: str, after: str, limit: int = LIMIT) -> list[dict]:
    """One page of changes after a cursor, ending with a trailer that names
    the last cursor covered and says whether there is more (FEEDS 2.3).
    Every cursor is one line, so a page never splits a change."""
    if not 1 <= limit <= LIMIT:
        raise ValueError("limit out of range")
    lines = changes(store, feed, after, limit + 1)
    more = len(lines) > limit
    lines = lines[:limit]
    cursor = lines[-1]["cursor"] if lines else str(_cursor(after))
    trailer = {"feed": feed, "v": V, "trailer": True, "cursor": cursor, "count": len(lines)}
    return [*lines, trailer | {"more": more}]


def snapshot(store: Store, feed: str, as_of: datetime | None = None) -> list[dict]:
    """The latest line for every key, then a trailer naming the cursor the
    snapshot is consistent with. `as_of` is in recorded time."""
    _known(feed)
    conn = store.conn
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        # The last cursor of any feed, so that snapshots of two feeds line up.
        at = conn.execute(
            "SELECT coalesce(max(cursor), 0) FROM feed_log WHERE recorded_at <= %s",
            (as_of or datetime.max.replace(tzinfo=store.clock().tzinfo),),
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT {_COLS} FROM (SELECT DISTINCT ON (key_text) * FROM feed_log "
            "WHERE feed = %s AND cursor <= %s ORDER BY key_text, cursor DESC) x ORDER BY cursor",
            (feed, at),
        ).fetchall()
    lines = [_line(r) for r in rows]
    if feed == "inventory-changes":
        # Events do not change; the snapshot is the last ninety days of them.
        end = as_of or store.clock()
        lines = [x for x in lines if x["recorded_at"] >= _t(end - EVENT_WINDOW)]
    if feed == "structure":
        # A relationship that ended stays for ninety days, and then leaves.
        end = _t((as_of or store.clock()) - EVENT_WINDOW)
        lines = [x for x in lines if x["op"] != "retire" or x["recorded_at"] >= end]
    trailer = {"feed": feed, "v": V, "trailer": True, "cursor": str(at), "count": len(lines)}
    return [*lines, trailer | {"more": False}]


def _known(feed: str) -> None:
    if feed not in FEEDS:
        raise KeyError(feed)


def _cursor(text: str) -> int:
    if not text.isdigit():
        raise ValueError("not a cursor")
    return int(text)


# -- over HTTP ---------------------------------------------------------------------


def tokens_from_env() -> dict[str, set[str]]:
    """NOMOS_FEED_TOKENS is `token=feed,feed;token=feed`. Static tokens, for
    development only: in use, readers are service identities (auth.feed_readers)."""
    out: dict[str, set[str]] = {}
    for part in filter(None, os.environ.get("NOMOS_FEED_TOKENS", "").split(";")):
        token, _, names = part.partition("=")
        out[token.strip()] = {n.strip() for n in names.split(",") if n.strip()}
    return out


def app(store: Store, readers):
    """A WSGI application serving the two endpoints of every feed, and
    nothing else. It accepts no writes.

    `readers` decides what a bearer token may read: a callable from token to
    the set of feeds it may read, or None for a token it does not accept
    (`nomos.auth.feed_readers`); or, for development, a dict of static
    tokens to feeds."""
    if isinstance(readers, dict):
        static = readers
        readers = static.get

    def respond(start, status, body=b"", kind="text/plain"):
        start(status, [("Content-Type", kind), ("Content-Length", str(len(body)))])
        return [body]

    def handle(environ, start):
        if environ["REQUEST_METHOD"] != "GET":
            return respond(start, "405 Method Not Allowed")
        parts = environ.get("PATH_INFO", "").strip("/").split("/")
        scheme, _, token = environ.get("HTTP_AUTHORIZATION", "").partition(" ")
        granted = readers(token) if scheme == "Bearer" and token else None
        if len(parts) == 3 and parts[:2] == ["exports", f"v{V}"]:
            return export(environ, start, parts[2], granted)
        if len(parts) != 4 or parts[:2] != ["feeds", f"v{V}"]:
            return respond(start, "404 Not Found")
        _, _, feed, what = parts
        if granted is None:
            return respond(start, "401 Unauthorized")
        if feed not in FEEDS or what not in ("snapshot", "changes"):
            return respond(start, "404 Not Found")
        if feed not in granted:
            return respond(start, "403 Forbidden")
        query = parse_qs(environ.get("QUERY_STRING", ""))
        allowed = {"as_of"} if what == "snapshot" else {"after", "limit"}
        if set(query) - allowed:
            return respond(start, "400 Bad Request", b"unknown parameter\n")
        if what == "changes" and "after" not in query:
            return respond(start, "400 Bad Request", b"after: a cursor, or 0 for everything\n")
        try:
            if what == "changes":
                limit = int(query.get("limit", [str(LIMIT)])[0])
                lines = page(store, feed, query["after"][0], limit)
            else:
                lines = snapshot(store, feed, _as_of(store, query.get("as_of", [None])[0]))
        except ValueError:
            return respond(start, "400 Bad Request", b"bad cursor or date\n")
        body = "".join(json.dumps(x, sort_keys=True) + "\n" for x in lines).encode()
        return respond(start, "200 OK", body, "application/x-ndjson")

    def export(environ, start, name, granted):
        """An export is read by whoever may read the feed it is built from."""
        from nomos import exports

        if granted is None:
            return respond(start, "401 Unauthorized")
        if name not in EXPORTS:
            return respond(start, "404 Not Found")
        if EXPORTS[name] not in granted:
            return respond(start, "403 Forbidden")
        query = parse_qs(environ.get("QUERY_STRING", ""))
        if set(query) - {"as_of"}:
            return respond(start, "400 Bad Request", b"unknown parameter\n")
        try:
            when = _as_of(store, query.get("as_of", [None])[0])
        except ValueError:
            return respond(start, "400 Bad Request", b"bad date\n")
        if name == "oscal":
            body = json.dumps(exports.oscal(store, when), sort_keys=True).encode()
            return respond(start, "200 OK", body, "application/json")
        lines = exports.ocsf(store, when)
        body = "".join(json.dumps(x, sort_keys=True) + "\n" for x in lines).encode()
        return respond(start, "200 OK", body, "application/x-ndjson")

    return handle


# Each export, and the feed whose readers may read it.
EXPORTS = {"oscal": "control-results", "ocsf": "findings"}


def _as_of(store: Store, text: str | None) -> datetime | None:
    if not text:
        return None
    when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return when if when.tzinfo else when.replace(tzinfo=store.clock().tzinfo)
