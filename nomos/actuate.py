"""Remediation: Nomos changing the world, in narrow named pieces granted by
people, carried out by code, and checked by observation (DESIGN 9).

An action is a named, versioned procedure. It says which norm's findings it
remedies and on what kind of item. Its parameters come from facts in the
store, never from free text. It checks its preconditions on a fresh
observation, made with its own identity immediately before it runs. It says
how it is undone and how it is verified, and its blast radius is read from
the graph. The first is `aws.s3.block_public_access`.

Who may do what:

    enabling an action          a Nomos owner, signed in recently; for the
                                whole estate or not at all; in the ledger
    making it automatic         the same, as a separate decision, once it
                                has a record of verified runs
    excluding items from that   their owner, or their agent, at any time;
                                lifting it, the owner themselves
    asking for a remediation    anyone who can see the finding, an agent too
    approving or refusing one   the item's owner, signed in recently
    applying it                 the actuator (`nomos actuate`) and nothing else
    stopping actions            a Nomos owner, for all of them; anyone, for
                                the items they own
    lifting a stop              whoever could set it, signed in recently

An action may later be made automatic, by Nomos's owners again, as a
second decision (DESIGN 9.3). Then a remediation of it is approved without
waiting for the item's owner only when every condition holds: the
finding's norm names the action, the action is reversible, the item has an
owner and they have not excluded it, it is not built from a declaration,
its blast radius is within the action's limit, and this run has room under
the action's ceiling. Otherwise it waits for the owner as before, saying
why. The actuator checks again before it acts, and hands back to the owner
anything no longer automatic.

Only the actuator holds write credentials, and the tools never call it. It
takes approved remediations one at a time:

1. It raises a record in the change process. If it cannot, it does not act.
2. It reads the item fresh. If the item is already as the action would
   leave it, there is nothing to do.
3. It acts, and keeps what it replaced so the change can be undone.

A remediation is done when a collector, not the actuator, sees the item
conform. If that has not happened by the action's stated time, the
actuator undoes the change and says so.

A verified fix whose finding opens again has been reverted by someone, and
it is not re-applied. Two reversals of the same action on the same item
stop that action there, until the item's owner lifts the stop.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from psycopg.types.json import Jsonb

from nomos import answers, auth, decide, declarations, graph, reconcile, rules
from nomos.auth import Forbidden, Principal
from nomos.collect import aws
from nomos.store import Store

# fetch(service, operation, **params) -> the response, as the action's own
# write identity. The same shape as a collector's.
Fetch = Callable[..., dict]

IN_FLIGHT = ("requested", "approved", "applied")
REVERSALS = 2  # reversals of one action on one item that stop it there
# Before an action is made automatic: this many runs approved by owners and
# verified, and none of its last AUTO_LOOKBACK runs undone or reverted.
AUTO_RECORD = 3
AUTO_LOOKBACK = 10


class NotNeeded(Exception):
    """A fresh observation shows the item already as the action would leave it."""


class Precondition(ValueError):
    """Something the action needs does not hold, so it does not run."""


@dataclass(frozen=True)
class Action:
    name: str
    version: str
    title: str
    norms: tuple[str, ...]
    item_type: str
    change: str  # the exact change, as the owner reads it before approving
    undo: str
    verify_within: timedelta
    ceiling: int  # the most applied in one run
    identity: str  # the write identity it acts as
    params: Callable[[Store, int], dict]
    check: Callable[[Fetch, dict], dict]  # returns what is there now, for undo
    apply: Callable[[Fetch, dict], None]
    revert: Callable[[Fetch, dict, dict], None]
    notes: Callable[[Store, int], list[str]] = lambda store, item: []
    # The same change made to a declaration's text (declarations.py): the
    # new text, or None if the file does not declare the item.
    declared_fix: Callable[[str, dict], str | None] | None = None
    declaration_verify_within: timedelta = timedelta(days=7)
    reversible: bool = True  # only a reversible action may be automatic
    blast_limit: int = 5  # the most related items an automatic run may touch

    def describe(self) -> dict:
        return {
            "action": self.name,
            "version": self.version,
            "title": self.title,
            "norms": list(self.norms),
            "item_type": self.item_type,
            "change": self.change,
            "undo": self.undo,
            "verify_within_hours": int(self.verify_within.total_seconds() // 3600),
            "ceiling_per_run": self.ceiling,
            "identity": self.identity,
            "reversible": self.reversible,
            "blast_limit_automatic": self.blast_limit,
        }


# -- reading facts ----------------------------------------------------------------------


def _facts(store: Store, item: int, preds: list[str]) -> dict[str, list]:
    attrs = store.attributes([item], preds).get(item, {})
    return {p: [rules._decode(v, x) for v, x, _, _ in attrs.get(p, [])] for p in preds}


def _key(store: Store, item: int) -> str:
    return store.conn.execute("SELECT key FROM item WHERE id = %s", (item,)).fetchone()[0]


def _label(store: Store, view_key: str) -> str | None:
    row = store.conn.execute(
        "SELECT r.key FROM item v JOIN view_anchor a ON a.view = v.id JOIN item r ON r.id = a.anchor "
        "WHERE v.key = %s AND v.g = %s",
        (view_key, store.graph(reconcile.VIEW)),
    ).fetchone()
    return row[0] if row else None


def blast(store: Store, item: int) -> list[dict]:
    """What the graph relates to the item, which a change to it could
    affect: everything with an edge to it, and what it is part of."""
    rows = store.conn.execute(
        "SELECT DISTINCT dp.name, f.s, 'in' FROM fact_current f "
        "JOIN dict_predicate dp ON dp.id = f.p WHERE f.o_is_item AND f.o = %s "
        "UNION SELECT DISTINCT dp.name, f.o, 'out' FROM fact_current f "
        "JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE f.s = %s AND f.o_is_item AND dp.name IN ('part_of', 'built_from')",
        (item, item),
    ).fetchall()
    shown = graph.describe(store, [o for _, o, _ in rows])
    return sorted(
        (
            {
                "item": shown[o]["key"],
                "label": shown[o]["label"],
                "class": shown[o]["class"],
                "relation": pred if way == "out" else f"{pred} (to it)",
            }  # fmt: skip
            for pred, o, way in rows
            if o in shown and o != item
        ),
        key=lambda r: (r["relation"], r["label"]),
    )


def declarations_of(store: Store, item: int) -> list[dict]:
    """The files in repositories that declare the item: {repository, path}."""
    rows = store.conn.execute(
        "SELECT DISTINCT f.s FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE f.o = %s AND f.o_is_item AND dp.name = 'declares' AND f.g = %s",
        (item, store.graph(reconcile.VIEW)),
    ).fetchall()
    out = []
    for (d,) in rows:
        facts = _facts(store, d, ["repository", "path"])
        if facts["repository"] and facts["path"]:
            out.append({"repository": facts["repository"][0], "path": facts["path"][0]})
    return sorted(out, key=lambda x: (x["repository"], x["path"]))


def declared_by(store: Store, item: int) -> list[str]:
    """The declarations the item is built from (9.2): a change to the live
    item there would be undone by the next delivery."""
    rows = store.conn.execute(
        "SELECT f.o FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE f.s = %s AND f.o_is_item AND dp.name = 'built_from' "
        "UNION SELECT f.s FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE f.o = %s AND f.o_is_item AND dp.name = 'declares'",
        (item, item),
    ).fetchall()
    return sorted(d["label"] for d in graph.describe(store, [r[0] for r in rows]).values())


# -- the actions ------------------------------------------------------------------------

_S3_FIELDS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]


def _s3_params(store: Store, item: int) -> dict:
    facts = _facts(store, item, ["name", "part_of"])
    names, accounts = facts["name"], facts["part_of"]
    if len(names) != 1 or len(accounts) != 1:
        raise Precondition("the bucket's name and account are not both known")
    label = _label(store, accounts[0]) or ""
    if not label.startswith("aws:account:"):
        raise Precondition("the bucket's account is not known")
    return {"bucket": names[0], "account": label.removeprefix("aws:account:")}


def _s3_check(fetch: Fetch, params: dict) -> dict:
    # ExpectedBucketOwner: AWS refuses if the bucket is now another account's.
    try:
        got = fetch("s3", "GetPublicAccessBlock", Bucket=params["bucket"],
                    ExpectedBucketOwner=params["account"])  # fmt: skip
    except aws.Missing:
        return {"configuration": None}
    except aws.Throttled as e:
        raise Precondition(f"AWS throttled the check; nothing was changed: {e}") from e
    except aws.Refused as e:
        raise Precondition(f"the action's identity cannot read the bucket: {e}") from e
    conf = got.get("PublicAccessBlockConfiguration", {})
    now = {f: bool(conf.get(f, False)) for f in _S3_FIELDS}
    if all(now.values()):
        raise NotNeeded("all four public access blocks are already on")
    return {"configuration": now}


def _s3_apply(fetch: Fetch, params: dict) -> None:
    fetch("s3", "PutPublicAccessBlock", Bucket=params["bucket"],
          ExpectedBucketOwner=params["account"],
          PublicAccessBlockConfiguration=dict.fromkeys(_S3_FIELDS, True))  # fmt: skip


def _s3_revert(fetch: Fetch, params: dict, previous: dict) -> None:
    where = {"Bucket": params["bucket"], "ExpectedBucketOwner": params["account"]}
    if previous.get("configuration") is None:
        fetch("s3", "DeletePublicAccessBlock", **where)
    else:
        fetch("s3", "PutPublicAccessBlock", **where,
              PublicAccessBlockConfiguration=previous["configuration"])  # fmt: skip


def _s3_notes(store: Store, item: int) -> list[str]:
    out = ["Anything that reads the bucket without signing in, such as a website "
           "or a CDN without its own identity, will be refused."]  # fmt: skip
    if _facts(store, item, ["has_policy"])["has_policy"] == [True]:
        out.append("The bucket has a policy; any public access it grants stops.")
    return out


S3_BLOCK = Action(
    name="aws.s3.block_public_access",
    version="1",
    title="Turn on all four public access blocks for an S3 bucket",
    norms=("nomos.norms.aws.bucket_public_access",),
    item_type="aws_s3_bucket",
    change="PutPublicAccessBlock on the bucket, with BlockPublicAcls, IgnorePublicAcls, "
    "BlockPublicPolicy and RestrictPublicBuckets all true",
    undo="the bucket's previous public access block is put back, or deleted if it had none",
    verify_within=timedelta(hours=24),
    ceiling=10,
    identity="aws",
    params=_s3_params,
    check=_s3_check,
    apply=_s3_apply,
    revert=_s3_revert,
    notes=_s3_notes,
    declared_fix=declarations.s3_block_public_access,
)

ACTIONS = {a.name: a for a in (S3_BLOCK,)}


def action(name: str) -> Action:
    if name not in ACTIONS:
        raise KeyError(f"no action {name}; one of {', '.join(sorted(ACTIONS))}")
    return ACTIONS[name]


# -- enabling and stopping --------------------------------------------------------------


def enabled(store: Store) -> set[str]:
    return {r[0] for r in store.conn.execute("SELECT action FROM action_enabled")}


def enable(store: Store, p: Principal, name: str, on: bool = True) -> None:
    """Enable an action for the whole estate, or withdraw it at once."""
    me = decide._nomos_owner(store, p, "enable_action")
    a = action(name)
    with store.conn.transaction():
        if on:
            store.conn.execute(
                "INSERT INTO action_enabled (action, enabled_by, enabled_at) VALUES (%s, %s, %s) "
                "ON CONFLICT DO NOTHING",
                (name, me, store.clock()),
            )
        else:
            store.conn.execute("DELETE FROM action_enabled WHERE action = %s", (name,))
        what = "enable_action" if on else "withdraw_action"
        decide._record(store, what, name, me, p.record(), version=a.version)


def automatic(store: Store) -> set[str]:
    return {r[0] for r in store.conn.execute("SELECT action FROM action_automatic")}


def record(store: Store, name: str) -> dict:
    """An action's runs as approved by owners, by how they ended, and the
    ends of its latest runs of any kind."""
    by_state = dict(
        store.conn.execute(
            "SELECT state, count(*) FROM remediation WHERE action = %s AND NOT automatic "
            "GROUP BY 1",
            (name,),
        ).fetchall()
    )
    latest = [
        r[0]
        for r in store.conn.execute(
            "SELECT state FROM remediation WHERE action = %s AND state NOT IN "
            "('requested', 'approved', 'applied', 'refused') ORDER BY id DESC LIMIT %s",
            (name, AUTO_LOOKBACK),
        )
    ]
    return {"approved_by_owners": by_state, "latest": latest}


def make_automatic(store: Store, p: Principal, name: str, on: bool = True) -> None:
    """Make an enabled action automatic, or withdraw that at once. A second
    decision of Nomos's owners, apart from enabling it."""
    me = decide._nomos_owner(store, p, "make_automatic" if on else "enable_action")
    a = action(name)
    if on:
        if name not in enabled(store):
            raise ValueError(f"{name} is not enabled; enable it first")
        if not a.reversible:
            raise ValueError(f"{name} cannot be undone, so it is never automatic")
        rec = record(store, name)
        verified = rec["approved_by_owners"].get("verified", 0)
        if verified < AUTO_RECORD:
            raise ValueError(
                f"{name} has {verified} verified runs approved by owners; "
                f"{AUTO_RECORD} are needed before it is automatic"
            )
        if bad := [x for x in rec["latest"] if x in ("undone", "reverted")]:
            raise ValueError(f"{name} was {bad[0]} in its last {AUTO_LOOKBACK} runs")
    with store.conn.transaction():
        if on:
            store.conn.execute(
                "INSERT INTO action_automatic (action, made_by, made_at) VALUES (%s, %s, %s) "
                "ON CONFLICT DO NOTHING",
                (name, me, store.clock()),
            )
        else:
            store.conn.execute("DELETE FROM action_automatic WHERE action = %s", (name,))
        decide._record(store, "make_automatic" if on else "withdraw_automatic", name, me,
                       p.record(), version=a.version)  # fmt: skip


def exclusions(store: Store, person: int | None = None) -> list[dict]:
    rows = store.conn.execute(
        "SELECT id, person, item, at FROM auto_exclusion WHERE lifted_at IS NULL "
        "AND (%(p)s::bigint IS NULL OR person = %(p)s) ORDER BY id",
        {"p": person},
    ).fetchall()
    return [dict(zip(("id", "person", "item", "at"), r, strict=True)) for r in rows]


def exclude(store: Store, p: Principal, item: int | None, on: bool = True) -> bool:
    """An owner keeps their items, all of them or one, from automatic
    remediation, or lifts that. Excluding is easy on purpose: their agent
    may. Lifting is the owner's own act. Returns whether anything changed."""
    me = auth.require_person(p, "exclude_from_automatic" if on else "lift_auto_exclusion")
    if item is not None and _owner_of_item(store, item) != me:
        raise Forbidden("only the item's owner can keep it from automatic remediation")
    with store.conn.transaction():
        if on:
            changed = store.conn.execute(
                "INSERT INTO auto_exclusion (person, item, by_item, at) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (person, coalesce(item, 0)) WHERE lifted_at IS NULL DO NOTHING",
                (me, item, me, store.clock()),
            ).rowcount
        else:
            changed = store.conn.execute(
                "UPDATE auto_exclusion SET lifted_by = %s, lifted_at = %s WHERE person = %s "
                "AND item IS NOT DISTINCT FROM %s AND lifted_at IS NULL",
                (me, store.clock(), me, item),
            ).rowcount
        if changed:
            decide._record(store, "exclude_from_automatic" if on else "lift_auto_exclusion",
                           _key(store, item) if item else "all", me, p.record())  # fmt: skip
    return bool(changed)


def excluded(store: Store, item: int) -> str | None:
    """Why the item's owner keeps it from automatic remediation, if they do."""
    owner = _owner_of_item(store, item)
    for x in exclusions(store, owner) if owner else []:
        if x["item"] in (None, item):
            return (
                "its owner keeps "
                + ("all their items" if x["item"] is None else "it")
                + (" from automatic remediation")
            )
    return None


def stop(store: Store, p: Principal, everything: bool, why: str) -> int:
    """Stop every action (a Nomos owner), or every action on the items the
    caller owns (anyone). Stopping is easy on purpose: an agent may too."""
    me = auth.require_person(p, "stop_actions")
    if not why:
        raise ValueError("a stop says why")
    if everything and not decide.holds(store, me):
        raise Forbidden("only a Nomos owner can stop every action; stop your own with mine")
    with store.conn.transaction():
        (sid,) = store.conn.execute(
            "INSERT INTO action_stop (scope, person, why, by_item, at) VALUES (%s, %s, %s, %s, %s) "
            "RETURNING id",
            ("all" if everything else "owner", None if everything else me, why, me, store.clock()),
        ).fetchone()
        decide._record(store, "stop_actions", "all" if everything else _key(store, me), me,
                       p.record(), why=why, stop=sid)  # fmt: skip
    return sid


def lift(store: Store, p: Principal, sid: int) -> None:
    me = auth.require_person(p, "lift_stop")
    row = store.conn.execute(
        "SELECT scope, person, item FROM action_stop WHERE id = %s AND lifted_at IS NULL", (sid,)
    ).fetchone()
    if not row:
        raise ValueError(f"no stop {sid} in force")
    scope, person, item = row
    allowed = decide.holds(store, me) or (
        (scope == "owner" and person == me)
        or (scope == "item" and _owner_of_item(store, item) == me)
    )
    if not allowed:
        raise Forbidden("only whoever could set this stop can lift it")
    with store.conn.transaction():
        store.conn.execute(
            "UPDATE action_stop SET lifted_by = %s, lifted_at = %s WHERE id = %s",
            (me, store.clock(), sid),
        )
        decide._record(store, "lift_stop", str(sid), me, p.record(), scope=scope)


def stops(store: Store) -> list[dict]:
    rows = store.conn.execute(
        "SELECT id, scope, person, item, action, why, at FROM action_stop "
        "WHERE lifted_at IS NULL ORDER BY id"
    ).fetchall()
    cols = "id scope person item action why at".split()
    return [dict(zip(cols, r, strict=True)) for r in rows]


def _owner_of_item(store: Store, item: int) -> int | None:
    from nomos import route

    to = route.recipients(store, [item])[item]
    return to.item if to else None


def stopped(store: Store, name: str, item: int) -> str | None:
    """Why the action may not run on the item now, if a stop says so."""
    owner = _owner_of_item(store, item)
    for s in stops(store):
        if (
            s["scope"] == "all"
            or (s["scope"] == "owner" and s["person"] == owner)
            or (s["scope"] == "item" and s["item"] == item and s["action"] == name)
        ):
            return f"stopped ({s['scope']}, stop {s['id']}): {s['why']}"
    return None


# -- remediations -----------------------------------------------------------------------


def _finding(store: Store, finding: int) -> dict:
    row = store.conn.execute(
        "SELECT f.id, f.norm, f.item, f.state, i.type FROM finding f JOIN item i ON i.id = f.item "
        "WHERE f.id = %s",
        (finding,),
    ).fetchone()
    if not row:
        raise ValueError(f"no finding {finding}")
    return dict(zip(("id", "norm", "item", "state", "type"), row, strict=True))


def norms_for(store: Store, a: Action) -> list[str]:
    """The norms an action remedies: those it was written for, and adopted
    norms that name it in their declaration (`action:`), checked when they
    were proposed to select its type of item."""
    named = [
        r[0]
        for r in store.conn.execute(
            "SELECT name FROM norm WHERE retired_at IS NULL AND meta->>'action' = %s", (a.name,)
        )
    ]
    return sorted(set(a.norms) | set(named))


def applicable(store: Store, finding: int) -> list[Action]:
    f = _finding(store, finding)
    return [
        a for a in ACTIONS.values() if f["norm"] in norms_for(store, a) and f["type"] == a.item_type
    ]


def not_automatic(store: Store, a: Action, finding: int, queued: bool = True) -> str | None:
    """Why a remediation of the finding by the action must wait for the
    item's owner (DESIGN 9.3), or None if it may be applied automatically.
    `queued` counts the automatic remediations waiting on the actuator
    against the action's ceiling, as a request does; the actuator, which
    holds the ceiling itself, does not."""
    f = _finding(store, finding)
    if a.name not in automatic(store):
        return "the action is enabled but not automatic"
    if not a.reversible:
        return "the action cannot be undone"
    named = store.conn.execute(
        "SELECT 1 FROM norm WHERE name = %s AND retired_at IS NULL AND meta->>'action' = %s",
        (f["norm"], a.name),
    ).fetchone()
    if not named:
        return "the finding's norm does not name the action"
    if _owner_of_item(store, f["item"]) is None:
        return "the item has no owner, who could keep it from automatic remediation"
    if why := excluded(store, f["item"]):
        return why
    if declared_by(store, f["item"]):
        return "the item is built from a declaration, which is where to change it"
    if len(radius := blast(store, f["item"])) > a.blast_limit:
        return (
            f"its blast radius ({len(radius)} items) is over the action's limit ({a.blast_limit})"
        )
    if queued:
        (waiting,) = store.conn.execute(
            "SELECT count(*) FROM remediation WHERE action = %s AND automatic "
            "AND state = 'approved'",
            (a.name,),
        ).fetchone()
        if waiting >= a.ceiling:
            return f"the run's limit of {a.ceiling} automatic remediations is reached"
    return None


def _reversals(store: Store, name: str, item: int) -> int:
    return store.conn.execute(
        "SELECT count(*) FROM remediation WHERE action = %s AND item = %s AND state = 'reverted'",
        (name, item),
    ).fetchone()[0]


def plan(store: Store, finding: int) -> list[dict]:
    """For each action that remedies the finding: the exact change, its
    parameters, its blast radius and undo, and whether it may be asked for."""
    f = _finding(store, finding)
    on = enabled(store)
    out = []
    for a in applicable(store, finding):
        entry = a.describe() | {
            "norms": norms_for(store, a),
            "enabled": a.name in on,
            "blast_radius": blast(store, f["item"]),
            "notes": a.notes(store, f["item"]),
            "declared_by": declared_by(store, f["item"]),
            "source_first": _source_first(store, a, f["item"]),
            "stopped": stopped(store, a.name, f["item"]),
            "automatic": a.name in automatic(store),
            "not_automatic": not_automatic(store, a, finding),
            "reversals": _reversals(store, a.name, f["item"]),
        }
        try:
            entry["params"] = a.params(store, f["item"])
        except Precondition as e:
            entry["params"], entry["unavailable"] = None, str(e)
        out.append(entry)
    return out


def _step(store: Store, rid: int, state: str, by: int | None, **detail) -> None:
    store.conn.execute("UPDATE remediation SET state = %s WHERE id = %s", (state, rid))
    store.conn.execute(
        "INSERT INTO remediation_step (remediation, at, state, by_item, detail) "
        "VALUES (%s, %s, %s, %s, %s)",
        (rid, store.clock(), state, by, Jsonb(detail)),
    )


def _source_first(store: Store, a: Action, item: int) -> dict | None:
    """Where the item is declared, how the change is made there (9.2)."""
    found = declarations_of(store, item)
    if not found:
        return None
    return {
        "declared_in": found,
        "pull_request": "would be opened"
        if a.declared_fix
        else "cannot be: the action has no change for the declaration; only the live item",
    }


def request(
    store: Store,
    p: Principal,
    finding: int,
    name: str,
    why: str | None = None,
    live: bool = False,
) -> int:
    """Ask for an action on a finding. It waits for the item's owner, unless
    the action is automatic and every condition of 9.3 holds: then it is
    approved, as a standard change, for the actuator to apply.

    Where the item is declared and the action can change the declaration,
    the remediation is a pull request against it (9.2), unless `live` is
    asked for, with why; then the live item is changed and the pull request
    raised alongside."""
    # A person or their agent, or the remediation agent under its job (DESIGN
    # 10.3): either way it waits for the item's owner to approve it.
    if p.kind == "service" or (p.person is None and p.role != "remediation"):
        raise Forbidden("a remediation is asked for by a person or their agent")
    a = action(name)
    f = _finding(store, finding)
    if a not in applicable(store, finding):
        raise ValueError(f"{name} does not remedy this finding")
    if f["state"] != "open":
        raise ValueError("the finding is resolved")
    if name not in enabled(store):
        raise ValueError(f"{name} is not enabled; Nomos's owners enable actions")
    if why_not := stopped(store, name, f["item"]):
        raise ValueError(why_not)
    params = a.params(store, f["item"])
    declared = bool(a.declared_fix and declarations_of(store, f["item"]))
    if live and declared and not why:
        raise ValueError(
            "the item is declared in a repository, where the change belongs; a live change says why"
        )
    via = "declaration" if declared and not live else "live"
    with store.conn.transaction():
        if store.conn.execute(
            "SELECT 1 FROM remediation WHERE finding = %s AND state = ANY(%s)",
            (finding, list(IN_FLIGHT)),
        ).fetchone():
            raise ValueError("a remediation of this finding is already under way")
        (rid,) = store.conn.execute(
            "INSERT INTO remediation (action, version, finding, item, params, blast, state, via) "
            "VALUES (%s, %s, %s, %s, %s, %s, 'requested', %s) RETURNING id",
            (name, a.version, finding, f["item"], Jsonb(params),
             Jsonb(blast(store, f["item"])), via),
        ).fetchone()  # fmt: skip
        why_not = not_automatic(store, a, finding)
        _step(store, rid, "requested", p.person, via=p.record(),
              **({"why": why} if why else {}), **({"not_automatic": why_not} if why_not else {}))  # fmt: skip
        if why_not is None:
            store.conn.execute("UPDATE remediation SET automatic = true WHERE id = %s", (rid,))
            _step(store, rid, "approved", None, automatic=True)
    return rid


def _remediation(store: Store, rid: int) -> dict:
    row = store.conn.execute(
        "SELECT id, action, version, finding, item, params, blast, state, previous, change_ref, "
        "applied_at, due_by, automatic, via FROM remediation WHERE id = %s",
        (rid,),
    ).fetchone()
    if not row:
        raise ValueError(f"no remediation {rid}")
    cols = (
        "id action version finding item params blast state previous change_ref applied_at due_by "
        "automatic via"
    )
    return dict(zip(cols.split(), row, strict=True))


def decide_on(store: Store, p: Principal, rid: int, approve: bool, note: str | None = None) -> str:
    """The item's owner approves the exact change, or refuses it. Approving
    is the person's own act, signed in within ten minutes."""
    me = auth.require_person(p, "approve_remediation" if approve else "answer")
    r = _remediation(store, rid)
    if r["state"] != "requested":
        raise ValueError(f"remediation {rid} is {r['state']}, not waiting for approval")
    if me != answers.item_owner(store, r["finding"]):
        raise answers.NotAllowed("only the owner of the item can approve its remediation")
    if approve and r["version"] != action(r["action"]).version:
        raise ValueError("the action has changed since this was asked for; ask again")
    state = "approved" if approve else "refused"
    with store.conn.transaction():
        _step(store, rid, state, me, via=p.record(), **({"note": note} if note else {}))
    return state


def get(store: Store, rid: int) -> dict:
    r = _remediation(store, rid)
    steps = store.conn.execute(
        "SELECT s.at, s.state, i.key, s.detail FROM remediation_step s "
        "LEFT JOIN item i ON i.id = s.by_item WHERE s.remediation = %s ORDER BY s.seq",
        (rid,),
    ).fetchall()
    return r | {
        "item_key": _key(store, r["item"]),
        "steps": [dict(zip(("at", "state", "by", "detail"), s, strict=True)) for s in steps],
    }


def of_finding(store: Store, finding: int) -> list[int]:
    return [
        r[0]
        for r in store.conn.execute(
            "SELECT id FROM remediation WHERE finding = %s ORDER BY id", (finding,)
        )
    ]


# -- the change process -----------------------------------------------------------------


class ChangeProcess(Protocol):
    """The company's change process (9.4), through an adapter per product."""

    def raise_record(self, remediation: int, record: dict) -> str: ...

    def frozen(self) -> str | None:
        """Why no change may be made now, where a window or freeze says so."""

    def close(self, ref: str, result: str, detail: dict) -> None: ...


class TableChanges:
    """Records kept in Nomos's own table, where no product is connected.
    It has no windows or freezes."""

    def __init__(self, store: Store):
        self.store = store

    def raise_record(self, remediation: int, record: dict) -> str:
        (cid,) = self.store.conn.execute(
            "INSERT INTO change_record (remediation, raised_at, record) VALUES (%s, %s, %s) "
            "RETURNING id",
            (remediation, self.store.clock(), Jsonb(record)),
        ).fetchone()
        return f"nomos-change-{cid}"

    def frozen(self) -> str | None:
        return None

    def close(self, ref: str, result: str, detail: dict) -> None:
        self.store.conn.execute(
            "UPDATE change_record SET closed_at = %s, result = %s, "
            "record = record || %s WHERE id = %s",
            (self.store.clock(), result, Jsonb({"closed": detail}),
             int(ref.removeprefix("nomos-change-"))),
        )  # fmt: skip


# -- the actuator -----------------------------------------------------------------------


def _ids(store: Store, state: str) -> list[int]:
    return [
        r[0]
        for r in store.conn.execute(
            "SELECT id FROM remediation WHERE state = %s ORDER BY id", (state,)
        )
    ]


def _apply_one(store, r, a, writer, changes, counts, writers_in_run=None) -> None:
    rid = r["id"]
    f = _finding(store, r["finding"])
    if f["state"] != "open":
        _step(store, rid, "not_needed", None, why="the finding was resolved before it was applied")
        counts["not_needed"] += 1
        return
    record = {
        "summary": f"Nomos: {a.title}",
        "finding": r["finding"],
        "norm": f["norm"],
        "action": a.name,
        "version": a.version,
        "item": _key(store, r["item"]),
        "params": r["params"],
        "change": a.change,
        "blast_radius": r["blast"],
        "undo": a.undo,
        "via": r["via"],
        "declared_in": declarations_of(store, r["item"]),
        "approved": "automatically, as a standard change"
        if r["automatic"]
        else [s for s in get(store, rid)["steps"] if s["state"] == "approved"][-1]["by"],
    }
    try:
        ref = changes.raise_record(rid, record)
    except Exception as e:  # noqa: BLE001 - whatever the adapter raises, nothing runs
        counts["no_change_record"] += 1
        store.conn.execute(
            "INSERT INTO remediation_step (remediation, at, state, by_item, detail) "
            "VALUES (%s, %s, 'approved', NULL, %s)",
            (rid, store.clock(), Jsonb({"waiting": f"no change record could be raised: {e}"})),
        )
        return
    store.conn.execute("UPDATE remediation SET change_ref = %s WHERE id = %s", (ref, rid))
    if r["via"] == "declaration":
        _apply_declaration(store, r, a, writer, changes, ref, counts)
        return
    try:
        previous = a.check(writer, r["params"])
    except NotNeeded as e:
        _step(store, rid, "not_needed", None, why=str(e), change=ref)
        changes.close(ref, "not needed", {"why": str(e)})
        counts["not_needed"] += 1
        return
    except Exception as e:  # noqa: BLE001 - a precondition, or the read failing
        _step(store, rid, "failed", None, why=str(e), change=ref)
        changes.close(ref, "not run", {"why": str(e)})
        counts["failed"] += 1
        return
    try:
        a.apply(writer, r["params"])
    except Exception as e:  # noqa: BLE001 - recorded, and the record closed
        _step(store, rid, "failed", None, why=f"{type(e).__name__}: {e}", change=ref)
        changes.close(ref, "failed", {"error": str(e)})
        counts["failed"] += 1
        return
    now = store.clock()
    store.conn.execute(
        "UPDATE remediation SET previous = %s, applied_at = %s, due_by = %s WHERE id = %s",
        (Jsonb(previous), now, now + a.verify_within, rid),
    )
    alongside = {}
    if declarations_of(store, r["item"]) and a.declared_fix:
        # Changed live, so the declaration says otherwise: raise its change
        # too, or delivery undoes this one (9.2). Its failing is recorded,
        # not the live change's.
        github = (writers_in_run or {}).get("github")
        if github is None:
            alongside = {"declaration": "not raised: the actuator has no GitHub identity"}
        else:
            try:
                alongside = {"declaration": _pull_request(store, r, a, github)}
            except Exception as e:  # noqa: BLE001 - recorded for a person
                alongside = {"declaration": f"not raised: {e}"}
    _step(store, rid, "applied", None, change=ref, previous=previous, **alongside)
    counts["applied"] += 1


def _pull_request(store: Store, r: dict, a: Action, call: Callable) -> dict:
    """Open a pull request that makes the action's change in the first file
    that declares the item. Raises NotNeeded where the declaration already
    says so, and ValueError where no file declares it now."""
    import base64

    for d in declarations_of(store, r["item"]):
        repo, path = d["repository"], d["path"]
        branch = call("GET", f"repos/{repo}")["default_branch"]
        got = call("GET", f"repos/{repo}/contents/{path}?ref={branch}")
        text = base64.b64decode(got["content"]).decode()
        new = a.declared_fix(text, r["params"])
        if new is None:
            continue  # this file no longer declares it
        if new == text:
            raise NotNeeded(
                f"{repo}/{path} already says so; the live item differs, so delivery has not "
                "applied it"
            )
        head = f"nomos/remediation-{r['id']}"
        base_sha = call("GET", f"repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]
        call("POST", f"repos/{repo}/git/refs", {"ref": f"refs/heads/{head}", "sha": base_sha})
        call("PUT", f"repos/{repo}/contents/{path}", {
            "message": f"Nomos: {a.title} ({_key(store, r['item'])})",
            "content": base64.b64encode(new.encode()).decode(),
            "sha": got["sha"],
            "branch": head,
        })  # fmt: skip
        pr = call("POST", f"repos/{repo}/pulls", {
            "title": f"Nomos: {a.title}",
            "head": head,
            "base": branch,
            "body": (
                f"Remediation {r['id']} of finding {r['finding']}, approved in Nomos.\n\n"
                f"{a.change}.\n\nUndo: revert this pull request.\n\n"
                "Nomos sees it done when a collector sees the item conform after delivery."
            ),
        })  # fmt: skip
        return {"repository": repo, "path": path, "branch": head,
                "pull_request": pr["number"], "url": pr.get("html_url")}  # fmt: skip
    raise ValueError("no file declares the item now")


def _apply_declaration(store, r, a, call, changes, ref, counts) -> None:
    rid = r["id"]
    try:
        opened = _pull_request(store, r, a, call)
    except NotNeeded as e:
        _step(store, rid, "failed", None, why=str(e), change=ref)
        changes.close(ref, "not run", {"why": str(e)})
        counts["failed"] += 1
        return
    except Exception as e:  # noqa: BLE001 - recorded, and the record closed
        _step(store, rid, "failed", None, why=f"{type(e).__name__}: {e}", change=ref)
        changes.close(ref, "failed", {"error": str(e)})
        counts["failed"] += 1
        return
    now = store.clock()
    store.conn.execute(
        "UPDATE remediation SET previous = %s, applied_at = %s, due_by = %s WHERE id = %s",
        (Jsonb(opened), now, now + a.declaration_verify_within, rid),
    )
    _step(store, rid, "applied", None, change=ref, pull_request=opened)
    counts["applied"] += 1


def _identity(a: Action, r: dict) -> str:
    """The write identity a remediation acts as: the action's own on the
    live item, GitHub's on a declaration."""
    return "github" if r["via"] == "declaration" else a.identity


def _withdraw_pull_request(store, r, call, changes, why, counts) -> None:
    """A declaration's change not seen to work in time. Still open, the
    pull request is closed and its branch deleted: undone. Merged, it cannot
    be taken back by Nomos, and a person is told it did not work."""
    rid, pr = r["id"], r["previous"] or {}
    repo, number = pr.get("repository"), pr.get("pull_request")
    try:
        state = call("GET", f"repos/{repo}/pulls/{number}")
        if state.get("merged"):
            said = f"{why}: the pull request was merged, and delivery may not have applied it"
            _step(store, rid, "failed", None, why=said)
            changes.close(r["change_ref"], "failed", {"why": said})
            counts["failed"] += 1
            return
        call("PATCH", f"repos/{repo}/pulls/{number}", {"state": "closed"})
        call("DELETE", f"repos/{repo}/git/refs/heads/{pr.get('branch')}")
    except Exception as e:  # noqa: BLE001 - recorded for a person
        _step(store, rid, "failed", None, why=f"{why}, and closing the pull request failed: {e}")
        changes.close(r["change_ref"], "failed", {"why": why, "undo": str(e)})
        counts["failed"] += 1
        return
    said = f"{why}: the pull request was not merged, and is closed"
    _step(store, rid, "undone", None, why=said)
    changes.close(r["change_ref"], "undone", {"why": said})
    counts["undone"] += 1


def _verify(store: Store, writers: dict[str, Fetch], changes: ChangeProcess, counts) -> None:
    now = store.clock()
    for rid in _ids(store, "applied"):
        r = _remediation(store, rid)
        a = action(r["action"])
        state, resolved_at = store.conn.execute(
            "SELECT state, resolved_at FROM finding WHERE id = %s", (r["finding"],)
        ).fetchone()
        if state == "resolved" and resolved_at >= r["applied_at"]:
            _step(store, rid, "verified", None, seen=resolved_at.isoformat())
            changes.close(r["change_ref"], "verified", {"seen": resolved_at.isoformat()})
            counts["verified"] += 1
        elif now >= r["due_by"]:
            writer = writers.get(_identity(a, r))
            if writer is None:
                counts["overdue"] += 1  # undone when the actuator next has its identity
                continue
            why = "not seen to conform in time"
            if r["via"] == "declaration":
                _withdraw_pull_request(store, r, writer, changes, why, counts)
                continue
            try:
                a.revert(writer, r["params"], r["previous"] or {})
            except Exception as e:  # noqa: BLE001 - recorded for a person
                _step(store, rid, "failed", None, why=f"{why}, and undoing failed: {e}")
                changes.close(r["change_ref"], "failed", {"why": why, "undo": str(e)})
                counts["failed"] += 1
                continue
            _step(store, rid, "undone", None, why=why)
            changes.close(r["change_ref"], "undone", {"why": why})
            counts["undone"] += 1
    # A fix that held and then a new finding on the same norm and item:
    # someone or something reverted it. It is not re-applied.
    for rid in _ids(store, "verified"):
        r = _remediation(store, rid)
        reopened = store.conn.execute(
            "SELECT f.id FROM finding f JOIN remediation r ON r.id = %s "
            "JOIN finding o ON o.id = r.finding "
            "WHERE f.norm = o.norm AND f.item = o.item AND f.id > o.id AND f.opened_at > r.applied_at "
            "ORDER BY f.id LIMIT 1",
            (rid,),
        ).fetchone()
        if not reopened:
            continue
        with store.conn.transaction():
            _step(store, rid, "reverted", None, finding=reopened[0])
            counts["reverted"] += 1
            if _reversals(store, r["action"], r["item"]) >= REVERSALS and not any(
                s["scope"] == "item" and s["item"] == r["item"] and s["action"] == r["action"]
                for s in stops(store)
            ):
                store.conn.execute(
                    "INSERT INTO action_stop (scope, item, action, why, at) "
                    "VALUES ('item', %s, %s, %s, %s)",
                    (r["item"], r["action"],
                     f"reverted {REVERSALS} times: something else holds a different view",
                     store.clock()),
                )  # fmt: skip
                counts["stopped"] += 1


def run(store: Store, writers: dict[str, Fetch], changes: ChangeProcess | None = None) -> Counter:
    """One pass of the actuator: verify what it applied, then apply what has
    been approved. `writers` holds a fetch per write identity it has."""
    changes = changes or TableChanges(store)
    counts: Counter = Counter()
    _verify(store, writers, changes, counts)
    if freeze := changes.frozen():
        counts[f"held (frozen: {freeze})"] = len(_ids(store, "approved"))
        return counts
    on, done = enabled(store), Counter()
    for rid in _ids(store, "approved"):
        r = _remediation(store, rid)
        a = action(r["action"])
        if r["version"] != a.version:
            with store.conn.transaction():
                _step(store, rid, "failed", None, why="the action changed after it was approved")
            counts["failed"] += 1
            continue
        writer = writers.get(_identity(a, r))
        if a.name not in on or stopped(store, a.name, r["item"]) or writer is None:
            counts["held"] += 1
            continue
        if done[a.name] >= a.ceiling:
            counts["held"] += 1
            continue
        # Approved automatically: every condition again, now. One that no
        # longer holds hands it back to the item's owner.
        if r["automatic"] and (why := not_automatic(store, a, r["finding"], queued=False)):
            with store.conn.transaction():
                store.conn.execute("UPDATE remediation SET automatic = false WHERE id = %s", (rid,))
                _step(store, rid, "requested", None, not_automatic=why)
            counts["handed_back"] += 1
            continue
        # No transaction around it: each step is kept as it happens, since
        # the change in the world cannot be rolled back with the database.
        _apply_one(store, r, a, writer, changes, counts, writers)
        done[a.name] += 1
    return counts
