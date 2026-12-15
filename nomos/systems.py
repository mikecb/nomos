"""Systems: what Pallas scopes and Aletheia's risks concern (DESIGN 6.5).

A system is proposed as a candidate, by a person or an agent, and confirmed
by a person. Until then it places nothing. Its membership is a rule over the
view and is worked out again whenever the view changes, so nobody maintains
a list. A confirmed system's identifier never changes.

A rule is one of:

    {"under": {"graph": "observed/github", "key": "github:repo:acme/shop"}}
        that item and everything part of it, however deep
    {"class": "Datastore", "type": "...", "where": {"env": "prod"}}
        every item of a kind, optionally with these values
    {"any": [rule, rule]}
        the union
    {"all": [rule, rule]}
        what every rule holds: {"all": [{"under": ...}, {"type": "unifi_client"}]}
        is the clients of one site

and any of these may carry `"except": rule`, which leaves out what that rule
holds: {"under": ..., "except": {"type": "unifi_client"}} is a site without
its clients.
"""

from __future__ import annotations

import json
import re

from psycopg.types.json import Jsonb

from nomos import access, graph, reconcile
from nomos.collect import lit
from nomos.store import Assertion, Store

GRAPH = "declared/systems"
ATTRIBUTES = ("data_kinds", "hosted_in", "serves", "customer_facing", "criticality", "contains_ai")
TIERS = ("tier_1", "tier_2", "tier_3")
GRANT_ON = "on"


def tiers(store: Store) -> dict[str, dict]:
    """What each criticality tier means, as Pallas's governance function last
    worded it (Pallas's criticality-tiers feed). Empty until that is read."""
    from nomos.collect import pallas

    items = store.select_items(pallas.GRAPH, pallas.TIER)
    preds = ["tier", "rank", "definition", "version", "effective_from", "rule"]
    facts = store.attributes([i[0] for i in items], preds)
    out = {}
    for id_, *_ in items:
        f = {p: [json.loads(v) for v, *_ in facts.get(id_, {}).get(p, [])] for p in preds}
        if f["tier"]:
            one = {p: (v[0] if v else None) for p, v in f.items() if p not in ("tier", "rule")}
            out[f["tier"][0]] = one | {"rules": sorted(f["rule"])}
    return dict(sorted(out.items(), key=lambda t: t[1]["rank"] or 9))


_COUNTRY = re.compile(r"^[A-Z]{2}$")
_KIND = re.compile(r"^[a-z][a-z0-9_]{0,39}$")


def check_value(attr: str, value) -> None:
    """A catalog attribute's value, in the form the catalog feed publishes
    (FEEDS 3): `data_kinds` a set of lower-case names (open to more than the
    four FEEDS names), `hosted_in` and `serves` sets of ISO 3166-1 alpha-2
    codes, `customer_facing` and `contains_ai` true or false, `criticality`
    a tier."""
    if attr in ("customer_facing", "contains_ai"):
        if not isinstance(value, bool):
            raise ValueError(f"{attr}: true or false")
    elif attr == "criticality":
        if value not in TIERS:
            raise ValueError(f"criticality: one of {', '.join(TIERS)}")
    elif attr in ("data_kinds", "hosted_in", "serves"):
        form = _KIND if attr == "data_kinds" else _COUNTRY
        what = "lower-case names" if attr == "data_kinds" else "ISO 3166-1 alpha-2 codes, as DE"
        if not isinstance(value, list) or not all(
            isinstance(v, str) and form.match(v) for v in value
        ):
            raise ValueError(f"{attr}: a list of {what}")
        if len(set(value)) != len(value):
            raise ValueError(f"{attr}: each once")
    else:
        raise ValueError(f"{attr}: not a catalog attribute; one of {', '.join(ATTRIBUTES)}")


def _stamp(store: Store, attributes: dict | None, by: str) -> dict:
    """Check attributes, and record who said each and when. A tier records
    which version of its wording it was asserted against, where Pallas's
    wording has been read."""
    out = {}
    worded = tiers(store) if "criticality" in (attributes or {}) else {}
    for attr, v in (attributes or {}).items():
        if attr not in ATTRIBUTES:
            raise ValueError(f"{attr}: not a catalog attribute")
        if v.get("basis") not in ("asserted", "inferred", "observed"):
            raise ValueError(f"{attr}: basis must be asserted, observed or inferred")
        if attr == "criticality" and (v["basis"] != "asserted" or v.get("value") not in TIERS):
            raise ValueError("criticality is a tier, and only ever asserted")
        out[attr] = {"by": by, "since": store.clock().isoformat()} | v
        if attr == "criticality" and v["value"] in worded:
            out[attr]["tier_version"] = worded[v["value"]]["version"]
    return out


_DEPTH = 12


def _record(store: Store, id_: int) -> None:
    """Write a system's own record, which the reconciler turns into its item."""
    name, state, attributes = store.conn.execute(
        "SELECT name, state, attributes FROM system WHERE id = %s", (id_,)
    ).fetchone()
    key = f"system:{id_}"
    facts = {"name": name, "state": state}
    store.collect(
        GRAPH,
        [key],
        [Assertion("+", key, "System", "system", key, p, False, lit(v)) for p, v in facts.items()],
    )


def propose(
    store: Store,
    name: str,
    rule: dict,
    by: str,
    owner: int | None = None,
    evidence: dict | None = None,
) -> int:
    """Propose a candidate system. `owner` is the source record of a likely
    owner. Nothing is placed in it until a person confirms it."""
    _check(rule)
    id_ = store.conn.execute(
        "INSERT INTO system (name, state, rule, owner, evidence, proposed_by, proposed_at) "
        "VALUES (%s, 'candidate', %s, %s, %s, %s, %s) RETURNING id",
        (name, Jsonb(rule), owner, Jsonb(evidence or {}), by, store.clock()),
    ).fetchone()[0]
    _record(store, id_)
    return id_


def confirm(
    store: Store,
    id_: int,
    by: str,
    owner: int | None = None,
    name: str | None = None,
    rule: dict | None = None,
    attributes: dict | None = None,
) -> str:
    """Confirm a candidate, correcting its name, rule, owner or attributes.
    A system must have an owner to be confirmed. Returns its identifier.

    Attributes are {name: {"value": ..., "basis": "asserted" | "inferred"}}.
    """
    if rule is not None:
        _check(rule)
    attributes = _stamp(store, attributes, by)
    row = store.conn.execute(
        "UPDATE system SET state = 'confirmed', confirmed_by = %s, confirmed_at = %s, "
        "owner = coalesce(%s, owner), name = coalesce(%s, name), rule = coalesce(%s, rule), "
        "attributes = attributes || %s "
        "WHERE id = %s AND state = 'candidate' AND coalesce(%s, owner) IS NOT NULL RETURNING id",
        (
            by,
            store.clock(),
            owner,
            name,
            Jsonb(rule) if rule is not None else None,
            Jsonb(attributes or {}),
            id_,
            owner,
        ),
    ).fetchone()
    if not row:
        raise ValueError(f"system {id_} is not a candidate, or has no owner to confirm it with")
    _record(store, id_)
    place(store)
    return identifier(store, id_)


def amend(
    store: Store,
    id_: int,
    by: str,
    owner: int | None = None,
    name: str | None = None,
    rule: dict | None = None,
    attributes: dict | None = None,
) -> None:
    """Change a confirmed system's name, rule, owner or attributes. Its
    identifier does not change."""
    if rule is not None:
        _check(rule)
    attributes = _stamp(store, attributes, by)
    held = store.conn.execute("SELECT attributes FROM system WHERE id = %s", (id_,)).fetchone()
    for attr, v in attributes.items():
        # An assertion is a source, and outranks what is observed or inferred.
        was = ((held or [{}])[0] or {}).get(attr) or {}
        if was.get("basis") == "asserted" and v["basis"] != "asserted":
            raise ValueError(f"{attr} is asserted by the owner; only an assertion replaces it")
    done = store.conn.execute(
        "UPDATE system SET owner = coalesce(%s, owner), name = coalesce(%s, name), "
        "rule = coalesce(%s, rule), attributes = attributes || %s, "
        "evidence = evidence || %s WHERE id = %s AND state = 'confirmed' RETURNING id",
        (
            owner,
            name,
            Jsonb(rule) if rule is not None else None,
            Jsonb(attributes or {}),
            Jsonb({"amended_by": by}),
            id_,
        ),
    ).fetchone()
    if not done:
        raise ValueError(f"no confirmed system {id_}")
    _record(store, id_)
    place(store)


def retire(store: Store, id_: int, by: str) -> None:
    """Retire a system. Its identifier is kept and never reused."""
    done = store.conn.execute(
        "UPDATE system SET state = 'retired', retired_at = %s WHERE id = %s "
        "AND state <> 'retired' RETURNING id",
        (store.clock(), id_),
    ).fetchone()
    if not done:
        raise ValueError(f"no system {id_} to retire")
    _record(store, id_)
    place(store)


def identifier(store: Store, id_: int) -> str | None:
    """The system's `sys_` identifier, once the reconciler has seen it."""
    row = store.conn.execute(
        "SELECT i.key FROM item i WHERE i.id = %s",
        (reconcile.view_item(store, GRAPH, f"system:{id_}"),),
    ).fetchone()
    return row[0] if row else None


def _check(rule: dict) -> None:
    if "except" in rule:
        _check(rule["except"])
        rule = {k: v for k, v in rule.items() if k != "except"}
    if "any" in rule or "all" in rule:
        for r in rule.get("any") or rule.get("all") or []:
            _check(r)
    elif "under" in rule:
        if set(rule["under"]) != {"graph", "key"}:
            raise ValueError("`under` names a source record by graph and key")
    elif not ({"class", "type"} & set(rule)):
        raise ValueError("a rule needs `under`, `any`, or a class or type")


# What is observed about a system, not part of it: never a member, so never
# published as `asset.added` (nomos#104: an anomaly read from Horae would go
# back to Horae through the horae-nomos connector; what Aletheia says is at
# stake on a system is Aletheia's, STACK 111).
NOT_ASSETS = ("Anomaly", "Exposure")


def _assets(store: Store, items: set[int]) -> set[int]:
    if not items:
        return items
    rows = store.conn.execute(
        "SELECT id FROM item WHERE id = ANY(%s) AND class = ANY(%s)",
        (list(items), list(NOT_ASSETS)),
    )
    return items - {r[0] for r in rows}


def _members(store: Store, rule: dict) -> set[int]:
    if "except" in rule:
        held = _members(store, {k: v for k, v in rule.items() if k != "except"})
        return held - _members(store, rule["except"]) if held else held
    if "all" in rule:
        parts = [_members(store, r) for r in rule["all"]]
        return set.intersection(*parts) if parts else set()
    if "any" in rule:
        return set().union(*(_members(store, r) for r in rule["any"]))
    if "under" in rule:
        root = reconcile.view_item(store, rule["under"]["graph"], rule["under"]["key"])
        if root is None:
            return set()
        found, frontier = {root}, [root]
        for _ in range(_DEPTH):
            step = graph.edges(store, frontier, [graph.UP_OUT], "in")
            for node, kids in graph.edges(store, frontier, [graph.UP_IN], "out").items():
                step.setdefault(node, []).extend(kids)
            frontier = list({k for kids in step.values() for k in kids} - found)
            if not frontier:
                break
            found.update(frontier)
        # Who has access to a system is part of it: a grant `on` a member is
        # a member (an Entitlement, as GitHub's collaborators are read).
        found.update(k for kids in graph.edges(store, list(found), [GRANT_ON], "in").values()
                     for k in kids)  # fmt: skip
        return found
    items = store.select_items(reconcile.VIEW, rule.get("class"), rule.get("type"))
    ids = [i[0] for i in items]
    where = rule.get("where", {})
    if not where:
        return set(ids)
    attrs = store.attributes(ids, list(where))
    return {
        i
        for i in ids
        if all(
            [v for v, *_ in attrs.get(i, {}).get(p, [])] == [lit(want)] for p, want in where.items()
        )
    }


def place(store: Store) -> dict[str, int]:
    """Bring every confirmed system's membership into line with its rule,
    and say so in the view: each member is part of the system, and the
    system is owned by its owner. Team leads are placed here too: each team
    is owned by its lead."""
    reconcile.reconcile(store)
    conn = store.conn
    now = store.clock()
    counts = {"systems": 0, "placed": 0, "removed": 0}
    with conn.transaction():
        preds = {}
        for name in (graph.UP_OUT, graph.OWN_OUT, access.AS_ROLE):
            conn.execute(
                "INSERT INTO dict_predicate (name) VALUES (%s) ON CONFLICT DO NOTHING", (name,)
            )
            preds[name] = conn.execute(
                "SELECT id FROM dict_predicate WHERE name = %s", (name,)
            ).fetchone()[0]
        want: set[tuple[int, int, int, str]] = set()  # (s, p, o, origin)
        members: set[tuple[int, int]] = set()
        for id_, rule, owner in conn.execute(
            "SELECT id, rule, owner FROM system WHERE state = 'confirmed' ORDER BY id"
        ).fetchall():
            item = reconcile.view_item(store, GRAPH, f"system:{id_}")
            counts["systems"] += 1
            origin = f"system:{id_}"
            for member in _assets(store, _members(store, rule)) - {item}:
                members.add((id_, member))
                want.add((member, preds[graph.UP_OUT], item, origin))
            owner_item = conn.execute(
                "SELECT view FROM view_of WHERE source = %s", (owner,)
            ).fetchone()
            if owner_item:
                want.add((item, preds[graph.OWN_OUT], owner_item[0], origin))
        # A team is owned by its lead, so what the team owns reaches a person.
        for team, lead in conn.execute(
            "SELECT t.view, l.view FROM team_lead tl JOIN view_of t ON t.source = tl.team "
            "JOIN view_of l ON l.source = tl.lead"
        ).fetchall():
            if team != lead:
                want.add((team, preds[graph.OWN_OUT], lead, f"lead:{team}"))
        # An Identity Center assignment is the IAM role AWS makes for it (access.py).
        for grant, role in access.sso_roles(store):
            want.add((grant, preds[access.AS_ROLE], role, access.ORIGIN))
        have = {
            tuple(r)
            for r in conn.execute(
                "SELECT s, p, o, origin FROM view_edge "
                "WHERE origin LIKE 'system:%%' OR origin LIKE 'lead:%%' OR origin = %s",
                (access.ORIGIN,),
            )
        }
        if want != have:
            run = conn.execute(
                "INSERT INTO run (g, kind, scopes, observed_at, started_at, finished_at, complete) "
                "VALUES (%s, 'diff', '{}', %s, %s, %s, true) RETURNING id",
                (store.graph(reconcile.VIEW), now, now, now),
            ).fetchone()[0]
            for s, p, o, _origin in have - want:
                conn.execute("DELETE FROM view_edge WHERE s = %s AND p = %s AND o = %s", (s, p, o))
            for s, p, o, origin in want - have:
                conn.execute(
                    "INSERT INTO view_edge (s, p, o, origin, since, run) "
                    "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                    (s, p, o, origin, now, run),
                )
            reconcile.queue_views(store, {e[0] for e in want ^ have})
            counts["placed"] = len(want - have)
            counts["removed"] = len(have - want)
        conn.execute("DELETE FROM system_member")
        for id_, member in members:
            conn.execute("INSERT INTO system_member (system, view) VALUES (%s, %s)", (id_, member))
    if counts["placed"] or counts["removed"]:
        reconcile.reconcile(store)
    return counts


def _repository_name(key: str) -> str:
    return key.rsplit("/", 1)[-1].rsplit(":", 1)[-1]


def _unifi_site_name(key: str) -> str:
    """`unifi:site:home/default` is `home`: the name the console was given
    when it was collected, with the site's own where it is not UniFi's
    `default`."""
    console, _, site = key.removeprefix("unifi:site:").partition("/")
    return console if site in ("", "default") else f"{console}/{site}"


# What a candidate is suggested around, one per item of each kind that is in
# no system and has no candidate yet: (class, type, rule, what the evidence
# calls it, how it is named). Each candidate is the item and everything part
# of it.
ROOTS = (
    ("Repository", None, "one-system-per-repository", "repository", _repository_name),
    ("Account", "unifi_site", "one-system-per-unifi-site", "unifi_site", _unifi_site_name),
)


def suggest(store: Store) -> list[int]:
    """Propose a candidate for every repository, and every UniFi site, that
    is in no system and has no candidate yet. A stand-in for the agent of
    DESIGN 6.5: it groups by the one piece of evidence each source gives (the
    repository a code host holds, the site a network console runs), and names
    the declared owner of the root as the likely owner, where there is one.
    UniFi records none, so a site's candidate is taken by whoever confirms
    it."""
    reconcile.reconcile(store)
    made = []
    taken = {
        (r[0]["under"]["graph"], r[0]["under"]["key"])
        for r in store.conn.execute(
            "SELECT rule FROM system WHERE state <> 'retired' AND rule ? 'under'"
        )
    }
    for class_, type_, rule, called, name_of in ROOTS:
        for item, *_ in store.select_items(reconcile.VIEW, class_, type_):
            (record, graph_name, key, _scope, _g) = reconcile.records(store, [item])[item][0]
            if (graph_name, key) in taken:
                continue
            owners = graph.edges(store, [item], [graph.OWN_OUT], "out").get(item, [])
            owner = reconcile.records(store, owners[:1]).get(owners[0])[0][0] if owners else None
            made.append(
                propose(
                    store,
                    name_of(key),
                    {"under": {"graph": graph_name, "key": key}},
                    f"rule:{rule}",
                    owner=owner,
                    evidence={called: key, "record": record},
                )
            )
    return made


def listing(store: Store) -> list[dict]:
    rows = store.conn.execute(
        "SELECT s.id, s.name, s.state, s.rule, s.attributes, s.proposed_by, s.confirmed_by, "
        "  (SELECT key FROM item WHERE id = s.owner), "
        "  (SELECT count(*) FROM system_member m WHERE m.system = s.id) "
        "FROM system s ORDER BY s.id"
    ).fetchall()
    cols = "id name state rule attributes proposed_by confirmed_by owner members".split()
    out = [dict(zip(cols, r, strict=True)) for r in rows]
    for s in out:
        s["identifier"] = identifier(store, s["id"]) if s["state"] != "candidate" else None
    return out
