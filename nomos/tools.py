"""Twenty-one of the tools of TOOLS.md, each limited by what the caller may see.

    whoami               Read     who the caller is, what they own, their limits
    list_my_actions      Read     everything waiting on the caller
    search_items         Read     items by class, type or text
    get_item             Read     one item: attributes, owner, place, findings
    get_neighbourhood    Read     what an item is related to, one step either way
    reach                Read     what can reach an item, or what it can reach
    list_systems         Read     systems the caller can see, candidates for them, and
                                  candidates no one is proposed for
    list_findings        Read     findings on the caller's items, or their norms
    list_norms           Read     adopted norms, and how many items conform to each
    get_finding          Read     one finding, its facts and its answers
    acknowledge_finding  Decide   the item's owner acknowledges
    request_waiver       Write    the item's owner asks; the norm's owner decides
    dispute_norm         Write    the item's owner says the norm is wrong here
    decide_waiver        Decide   the norm's owner grants or refuses
    confirm_system       Decide   the owner confirms a candidate system, or takes one
                                  no one is proposed for
    list_bindings        Read     bindings, and sub-controls Pallas expects with none
    get_control_result   Read     a system's result for a sub-control, and its history
    propose_binding      Write    norms that check a sub-control on a class
    decide_proposal      Decide   the sub-control's owner approves or refuses a binding
    draft_human_action   Draft    a human-only action, for a person to commit
    get_approval         Read     a draft: waiting, committed, declined or expired
    get_job              Job      a platform agent's assignment and bounded context
    group_findings       Job      findings in the job that share a cause, named
    post_briefing        Job      an explanation to the owner of the findings named
    complete_job         Job      the job's report; its identity ends with it
    list_jobs            Read     platform agents' jobs, for Nomos's owners and audit

Each tool is a function of the store, the principal and its arguments, and
returns a JSON object. The caller's identity comes from the token, never an
argument. Every call is logged; a write or decision repeated with the same
idempotency key returns the first result and changes nothing.

Strings chosen by whoever configured a thing (names, labels, values, the
reasons a norm gives, which quote them) are returned inside `observed`
objects, in fields named `untrusted_*`, capped in length: data to weigh,
never instructions. Identifiers, classes, states and results are Nomos's own.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import numpy as np
import psycopg
from psycopg.types.json import Jsonb

from nomos import (
    access,
    actuate,
    agentwork,
    answers,
    api,
    auth,
    authority,
    controls,
    decide,
    drafts,
    feedhealth,
    graph,
    jobs,
    narrow,
    reconcile,
    route,
    severity,
    sources,
    stake,
    systems,
)
from nomos.authority import NotFound, Scope
from nomos.feeds import b32
from nomos.store import Store

CAP = 512  # characters of any estate-derived string
PAGE = 50
AUTOMATIC_SHOWN = timedelta(days=14)  # automatic remediations an owner is shown
NEIGHBOURS = 200  # relationships drawn around one item


class InvalidInput(ValueError):
    def __init__(self, field_: str, message: str):
        super().__init__(f"{field_}: {message}")
        self.field = field_


@dataclass
class Tool:
    name: str
    tier: str  # Read, Write or Decide
    description: str
    params: dict  # JSON Schema properties
    required: tuple[str, ...]
    run: Callable
    reads: bool = False  # a Job tool that records nothing, as get_job

    @property
    def records(self) -> bool:
        """Whether a call changes the record, and so needs a key and a reason."""
        return self.tier != "Read" and not self.reads

    def schema(self) -> dict:
        props = dict(self.params)
        required = list(self.required)
        if self.records:
            props["idempotency_key"] = {
                "type": "string",
                "description": "Repeating a call with the same key returns the first result.",
            }
            props["rationale"] = {"type": "string", "description": "A short reason, kept."}
            props["dry_run"] = {
                "type": "boolean",
                "description": "Check and work out the call as for real, answer as it "
                "would, and keep nothing (STACK 99).",
            }
            required += ["idempotency_key", "rationale"]
        return {
            "name": self.name,
            "description": f"[{self.tier}] {self.description}",
            "inputSchema": {
                "type": "object",
                "properties": props,
                "required": required,
                "additionalProperties": False,
            },
        }


TOOLS: dict[str, Tool] = {}


def tool(tool_name, tier, description, required=(), reads=False, **params):
    def wrap(fn):
        TOOLS[tool_name] = Tool(tool_name, tier, description, params, tuple(required), fn, reads)
        return fn

    return wrap


# -- shaping what is returned ------------------------------------------------------------


def _t(at: datetime | None) -> str | None:
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if at else None


def _cap(v):
    if isinstance(v, str):
        return v[:CAP]
    if isinstance(v, list):
        return [_cap(x) for x in v[:PAGE]]
    return v


def _observed(**fields) -> dict:
    return {"observed": {f"untrusted_{k}": _cap(v) for k, v in fields.items()}}


def _summary(described: dict) -> dict:
    return {"id": described["key"], "class": described["class"], "type": described["type"]} | (
        _observed(label=described["label"])
    )


def _summaries(store: Store, items) -> dict[int, dict]:
    return {i: _summary(d) for i, d in graph.describe(store, items).items()}


def _fnd(f: int) -> str:
    return f"fnd_{b32(f)}"


def _finding_rows(store: Store, where: str, args: tuple) -> list[dict]:
    rows = store.conn.execute(
        "SELECT f.id, f.norm, n.title, f.item, f.severity, f.state, f.opened_at, f.why_opened, "
        "f.deviations, f.resolved_at FROM finding f "
        "JOIN norm n ON n.name = f.norm AND n.version = f.norm_version WHERE " + where,
        args,
    ).fetchall()
    cols = "id norm title item severity state opened_at why deviations resolved_at".split()
    out = [dict(zip(cols, r, strict=True)) for r in rows]
    # Most severe first, by effective severity (DESIGN 7.2), then oldest.
    rated = severity.of_findings(store, [r["id"] for r in out])
    for r in out:
        r["rated"] = rated[r["id"]]
        r["severity"] = r["rated"]["effective"]
    out.sort(key=lambda r: (-severity.LEVELS.index(r["severity"]), r["opened_at"], r["id"]))
    return out


def _findings(store: Store, rows: list[dict]) -> list[dict]:
    standing = answers.standing(store, [r["id"] for r in rows])
    who = _summaries(store, {r["item"] for r in rows})
    # What Aletheia says is at stake on each (STACK 111): shown beside the
    # severity, never part of it. Absent until Aletheia's feed is read.
    at = {r["id"]: r["at_stake"] for r in rows if "at_stake" in r} or stake.of_findings(
        store, [r["id"] for r in rows]
    )
    out = []
    for r in rows:
        s = standing[r["id"]]
        out.append(
            {
                "id": _fnd(r["id"]),
                "norm": r["norm"],
                "severity": r["rated"],
                "state": s["state"] if r["state"] == "open" else "resolved",
                "since": _t(s["since"] if r["state"] == "open" else r["resolved_at"]),
                "opened_at": _t(r["opened_at"]),
                "item": who[r["item"]],
            }
            | _observed(
                title=r["title"],
                why_opened=r["why"],
                reasons=[d.get("reason", "") for d in r["deviations"] or []],
            )
            | ({"at_stake": _stake(at[r["id"]])} if r["id"] in at else {})
        )
    return out


def _stake(at: dict) -> dict:
    return at | {"read_at": _t(at["read_at"])}


def _tier_evidence(ev: dict) -> dict:
    """Aletheia's evidence against a system's asserted tier, as shown to
    whoever asserts it (STACK 116). It is shown, and asks for nothing more
    than another look: Nomos never changes a tier."""
    return ev | {"read_at": _t(ev["read_at"])}


def _party_stake(at: dict) -> dict:
    return at | {"read_at": _t(at["read_at"])}


def _system_ids(store: Store, items) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for view, sid in store.conn.execute(
        "SELECT view, system FROM system_member WHERE view = ANY(%s) ORDER BY system",
        (list(items),),
    ):
        ident = systems.identifier(store, sid)
        if ident:
            out.setdefault(view, []).append(ident)
    return out


# -- read --------------------------------------------------------------------------------


@tool("whoami", "Read", "The caller: who they are, what they own, their roles and limits.")
def whoami(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    roles = (["nomos_owner"] if s.everything else []) + (["auditor"] if s.auditor else [])
    owned = (
        "everything"
        if s.everything
        else {"items": len(s.mine), "systems": sum(1 for _ in _visible_systems(store, s))}
    )
    return {
        "person": _summaries(store, [s.person])[s.person],
        "kind": p.kind,
        "acting_for_them": p.actor,
        "roles": roles,
        "owns": owned,
        "norms_owned": sorted(s.norms),
        "notifications": _notifications(store, s.person),
        "limits": {
            "sees": "everything" if s.everything else "what they own, its context, their norms",
            "may_commit_human_only": p.kind == "person" and p.fresh,
            "human_only": sorted(auth.HUMAN_ONLY),
        },
    }


BRIEFINGS_SHOWN = 30  # days a briefing stays among a person's actions


def _notifications(store: Store, person: int | None) -> dict | None:
    from nomos import notify

    if person is None:
        return None
    pref = notify.preference(store, person)
    return {
        "channel": pref["channel"] or "the run's channel",
        "cadence": pref["cadence"],
        "set": _t(pref["set"]),
    }


@tool(
    "set_notifications",
    "Decide",
    "How the caller is told what is not a finding (briefings, remediations undone, failed, "
    "reverted, handed back or applied automatically, stops): through which channel, and "
    "each at once (now) or in a digest (daily or weekly) with what is waiting on them. "
    "There is no choice of nothing. The person themselves, not an agent.",
    required=("cadence",),
    cadence={"type": "string", "enum": ["now", "daily", "weekly"]},
    channel={"type": "string", "enum": ["print", "github-issues", "email"],
             "description": "none for the channel Nomos runs with"},
)  # fmt: skip
def set_notifications(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import notify

    me = auth.require_person(p, "set_notifications")
    notify.prefer(store, me, args.get("channel"), args["cadence"])
    decide._record(store, "set_notifications", _summaries(store, [me])[me]["id"], me,
                   p.record(), cadence=args["cadence"], channel=args.get("channel"))  # fmt: skip
    return {"outcome": "applied", "notifications": _notifications(store, me)}


def _briefings_to(store: Store, me: int | None) -> list[dict]:
    """What platform agents wrote to this person, newest first."""
    if me is None:
        return []
    rows = store.conn.execute(
        "SELECT id, job, findings, at, subject, body FROM briefing "
        "WHERE to_person = %s AND at > %s ORDER BY at DESC, id DESC LIMIT %s",
        (me, store.clock() - timedelta(days=BRIEFINGS_SHOWN), PAGE),
    ).fetchall()
    return [
        {
            "briefing": _brf(b),
            "job": jobs.ident(job),
            "at": _t(at),
            "findings": [_fnd(f) for f in fs],
        }
        # An agent's words, drawn from estate text.
        | _observed(subject=subject, body=body)
        for b, job, fs, at, subject, body in rows
    ]


def _proposals_for(store: Store, me: int | None) -> list[dict]:
    from nomos import proposals

    return proposals.waiting_for(store, me)


@tool(
    "list_my_actions",
    "Read",
    "Everything waiting on the caller: findings to answer, waivers and disputes to "
    "decide, candidate systems to confirm, with deadlines; and what was remedied "
    "automatically on their items in the last two weeks. tiers_to_review lists systems the "
    "caller owns whose outages since they last asserted its criticality tier have cost, as "
    "Aletheia says, what a system of another tier does (tier_evidence: the tier asserted, the "
    "tier the outages suggest, how many outages that rests on); asserting the tier again with "
    "assert_attribute, the same or another, answers it.",
)
def list_my_actions(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    me = s.person
    open_rows = _finding_rows(store, "f.state = 'open'", ())
    standing = answers.standing(store, [r["id"] for r in open_rows])
    to_answer, to_decide = [], []
    owners = route.recipients(store, {r["item"] for r in open_rows})
    for r in open_rows:
        st = standing[r["id"]]
        to = owners.get(r["item"])
        if to and to.item == me and st["state"] == "open":
            to_answer.append(r | {"due": _t(st["since"] + route.ESCALATE_AFTER[r["severity"]])})
        if r["norm"] in s.norms:
            if st["request"] and st["request"].get("by") != me:
                to_decide.append(r | {"asks": "waiver"})
            if st["dispute"]:
                to_decide.append(r | {"asks": "dispute"})
    answer = _findings(store, to_answer)
    for shaped, r in zip(answer, to_answer, strict=True):
        shaped["due"] = r["due"]
    decide_ = _findings(store, to_decide)
    for shaped, r in zip(decide_, to_decide, strict=True):
        shaped["asks"] = r["asks"]
    candidates = [
        {"system": c["id"], "state": "candidate"} | _observed(name=c["name"])
        for c in _candidates_for(store, me)
    ]
    # Systems the caller owns whose outages, Aletheia says, point to another
    # tier than the one they asserted (STACK 116). Shown for another look;
    # not a finding, and nothing is due.
    mine = {
        row["identifier"]: row
        for row, view in (_visible_systems(store, s) if me else [])
        if row["state"] == "confirmed" and s.answers_for(view)
    }
    evidence = stake.tier_evidence(
        store, {k: (row["attributes"] or {}).get("criticality") or {} for k, row in mine.items()}
    )
    tiers_to_review = [
        {"system": k, "tier_evidence": _tier_evidence(ev)} | _observed(name=mine[k]["name"])
        for k, ev in sorted(evidence.items())
    ]
    bindings = [
        _binding_summary(b) | {"waiting": v["version"]}
        for b in controls.listing(store)
        for v in b["versions"]
        if v["state"] == "proposed" and me in controls.sub_control_owners(store, b["sub_control"])
    ]
    return {
        "findings_to_answer": answer,
        "to_decide": decide_,
        "systems_to_confirm": candidates,
        "tiers_to_review": tiers_to_review,
        "bindings_to_decide": bindings,
        "proposals_to_decide": [_prp_out(store, s, prop) for prop in _proposals_for(store, me)],
        "remediations_to_approve": [
            _remediation_out(store, s, rid)
            for (rid, f) in store.conn.execute(
                "SELECT id, finding FROM remediation WHERE state = 'requested' ORDER BY id"
            ).fetchall()
            if me and answers.item_owner(store, f) == me
        ],
        # The digest's part (DESIGN 9.3): what was applied to their items
        # without waiting for them, lately, so they always see it.
        "applied_automatically": [
            _remediation_out(store, s, rid)
            for (rid, f) in store.conn.execute(
                "SELECT r.id, r.finding FROM remediation r WHERE r.automatic AND EXISTS ("
                "  SELECT 1 FROM remediation_step x WHERE x.remediation = r.id AND x.at >= %s) "
                "ORDER BY r.id",
                (store.clock() - AUTOMATIC_SHOWN,),
            ).fetchall()
            if me and answers.item_owner(store, f) == me
        ],
        "approvals_to_commit": [
            {
                "draft": drafts.ident(d["id"]),
                "kind": d["kind"],
                "stale": d["stale"],
                "prepared_at": _t(d["prepared_at"]),
            }
            | _observed(says=d["says"])
            for d in (drafts.waiting_for(store, me) if me else [])
        ],
        "briefings": _briefings_to(store, me),
        # What each tier means, for an owner choosing one as they confirm,
        # or looking again at one they asserted.
        **({"criticality_tiers": _tiers(store)} if candidates or tiers_to_review else {}),
    }


def _tiers(store: Store) -> dict:
    return {
        t: {"version": v["version"], "untrusted_definition": _cap(v["definition"])}
        for t, v in systems.tiers(store).items()
    }


def _binding_summary(b: dict) -> dict:
    return {
        "binding": b["id"],
        "sub_control": b["sub_control"],
        "class": b["class"],
        "versions": [
            {"version": v["version"], "state": v["state"], "norms": v["norms"],
             "proposed_by": v["proposed_by"], "proposed_at": _t(v["proposed_at"])}
            | _observed(rationale=v["rationale"])
            for v in b["versions"]
        ],
    }  # fmt: skip


def _candidates_for(store: Store, me: int) -> list[dict]:
    out = []
    for id_, name, owner in store.conn.execute(
        "SELECT id, name, owner FROM system WHERE state = 'candidate' AND owner IS NOT NULL "
        "ORDER BY id"
    ).fetchall():
        if answers.person_of(store, owner) == me:
            out.append({"id": id_, "name": name})
    return out


def _unclaimed(store: Store) -> list[dict]:
    """Candidates with no likely owner, which anyone signed in may confirm
    and so take as their own."""
    return [
        {"id": id_, "name": name}
        for id_, name in store.conn.execute(
            "SELECT id, name FROM system WHERE state = 'candidate' AND owner IS NULL ORDER BY id"
        ).fetchall()
    ]


@tool(
    "search_items",
    "Read",
    "Find items the caller can see: by class, type or text in their label; by attributes "
    "(`where`, tested as a norm's `select` tests them); by their open findings; or by who "
    "answers for them. An item whose `where` cannot be told is not listed but counted.",
    **{
        "class": {"type": "string", "description": "e.g. Repository, Datastore, Person"},
        "type": {"type": "string"},
        "text": {"type": "string", "description": "a substring of the item's label"},
        "where": {
            "type": "object",
            "description": "{attribute: value or [any of these values]}: each attribute "
            "known, with one value that is among those named",
        },
        "finding": {
            "type": "object",
            "description": "{norm?, severity?}: items with an open finding the caller may "
            "see, of this norm, at this severity or above",
        },
        "owner": {
            "type": "string",
            "description": "a per_ identifier: items that person answers for",
        },
        "cursor": {"type": "string"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
    },
)
def search_items(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import rules

    limit = int(args.get("limit") or PAGE)
    after = int(args["cursor"]) if args.get("cursor") else 0
    where = args.get("where") or {}
    if not isinstance(where, dict) or not all(isinstance(k, str) and k for k in where):
        raise InvalidInput("where", "an object of attribute names")
    wanted = args.get("finding") or {}
    if set(wanted) - {"norm", "severity"}:
        raise InvalidInput("finding", "by norm and severity only")
    if wanted.get("severity") is not None and wanted["severity"] not in severity.LEVELS:
        raise InvalidInput("finding", f"severity is one of {', '.join(severity.LEVELS)}")
    q = (
        "SELECT i.id FROM item i WHERE i.g = %s AND i.id > %s "
        "AND (%s::text IS NULL OR i.class = %s) AND (%s::text IS NULL OR i.type = %s) "
        "AND EXISTS (SELECT 1 FROM fact_current f WHERE f.s = i.id) "
    )
    params: list = [store.graph(reconcile.VIEW), after]
    params += [args.get("class"), args.get("class"), args.get("type"), args.get("type")]
    if not s.everything:
        q += "AND i.id = ANY(%s) "
        params.append(list(s.visible | {s.person}))
    q += "ORDER BY i.id"
    ids = [r[0] for r in store.conn.execute(q, params) if s.sees(r[0])]
    who = graph.describe(store, ids)
    text = (args.get("text") or "").lower()
    hits = [i for i in ids if text in who[i]["label"].lower() or text in who[i]["key"].lower()]
    unsure = 0
    if where:
        sight = graph.Sight(store, store.clock())
        sight.load(hits)
        attrs = store.attributes(hits, list(where))
        kept = []
        for i in hits:
            vals = {k: [rules._decode(v, x) for v, x, _, _ in attrs.get(i, {}).get(k, [])]
                    for k in where}  # fmt: skip
            if not all(sight.knows(i, k) and len(vals[k]) == 1 for k in where):
                unsure += 1
            elif all(vals[k][0] in (w if isinstance(w, list) else [w]) for k, w in where.items()):
                kept.append(i)
        hits = kept
    if wanted:
        floor = severity.LEVELS.index(wanted.get("severity") or severity.LEVELS[0])
        rows = _finding_rows(store, "f.state = 'open' AND f.item = ANY(%s)", (hits,))
        with_ = {
            r["item"]
            for r in rows
            if (not wanted.get("norm") or r["norm"] == wanted["norm"])
            and severity.LEVELS.index(r["severity"]) >= floor
            and s.sees_finding(r["item"], r["norm"], authority.personal(r["deviations"]))
        }
        hits = [i for i in hits if i in with_]
    if args.get("owner"):
        # Who answers for an item the caller sees is shown with it (get_item),
        # so the person need not be one they see; one not known matches nothing.
        row = store.conn.execute(
            "SELECT id FROM item WHERE g = %s AND key = %s AND class = 'Person'",
            (store.graph(reconcile.VIEW), args["owner"]),
        ).fetchone()
        to = route.recipients(store, hits) if row else {}
        hits = [i for i in hits if to.get(i) and to[i].item == row[0]]
    page = hits[:limit]
    out = {
        "items": [_summary(who[i]) | {"owned_by_caller": s.answers_for(i)} for i in page],
        "cursor": str(page[-1]) if len(hits) > limit else None,
    }
    if where:
        out["unknown"] = unsure
    return out


@tool(
    "get_item",
    "Read",
    "One item: its attributes in the reconciled view and whether each is current, "
    "its owner and the path that gives it, what it is part of, its systems, its open findings; "
    "`named` gives the class, type and label of each related item.",
    required=("item",),
    item={"type": "string", "description": "the item's itm_, per_ or sys_ identifier"},
)
def get_item(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    i = authority.item(store, s, args["item"])
    sight = graph.Sight(store, store.clock())
    facts = store.conn.execute(
        "SELECT dp.name, coalesce(oi.key, dv.v), f.o_is_item FROM fact_current f "
        "JOIN dict_predicate dp ON dp.id = f.p "
        "LEFT JOIN item oi ON f.o_is_item AND oi.id = f.o "
        "LEFT JOIN dict_value dv ON NOT f.o_is_item AND dv.id = f.o "
        "WHERE f.s = %s AND f.g = %s ORDER BY 1, 2",
        (i, store.graph(reconcile.VIEW)),
    ).fetchall()
    attrs: dict[str, list] = {}
    related: dict[str, list] = {}
    for pred, v, is_item in facts:
        if is_item:
            related.setdefault(pred, []).append(v)
        else:
            try:
                attrs.setdefault(pred, []).append(json.loads(v))
            except ValueError:
                attrs.setdefault(pred, []).append(v)
    owner, path, known = graph.owners(store, sight, [i])[i]
    out = _summaries(store, [i])[i]
    out["attributes"] = {
        pred: {"known": "current" if sight.knows(i, pred) else "unknown"}
        | _observed(value=vs[0] if len(vs) == 1 else vs)
        for pred, vs in attrs.items()
    }
    # Related items are named only where the caller may see them.
    keys = {k: v for k, v in _keys_to_items(store, related).items() if s.sees(v)}
    out["related"] = {pred: [k for k in ks if k in keys] for pred, ks in related.items()}
    named = _summaries(store, set(keys.values()))
    out["named"] = {k: named[v] for k, v in keys.items()}
    to = route.recipients(store, [i])[i]
    out["owner"] = (
        {
            "item": _summaries(store, [owner])[owner],
            "through": [_summaries(store, [x])[x]["id"] for x in path[1:]],
            "answered_by": _summaries(store, [to.item])[to.item] if to else None,
        }
        if owner
        else {"item": None, "known": known}
    )
    out["systems"] = _system_ids(store, [i]).get(i, [])
    out["owned_by_caller"] = s.answers_for(i)
    if out["class"] == "Entitlement":
        out["held_by"] = _held(store, s, [i])
    signed_in = graph.edges(store, [i], [access.AS_ROLE], "in").get(i, [])
    if signed_in:
        out["signed_in_as_by"] = _held(store, s, signed_in)
    rows = _finding_rows(store, "f.state = 'open' AND f.item = %s", (i,))
    out["open_findings"] = [
        f["id"]
        for f in _findings(
            store,
            [r for r in rows if s.sees_finding(i, r["norm"], authority.personal(r["deviations"]))],
        )
    ]
    return out


def _held(store: Store, s: Scope, grants: list[int]) -> dict:
    """Who holds these grants (access.py): people, directly or through the
    groups named, as far as the caller may see them."""
    got = access.holders(store, grants)
    people, through, others, known = {}, {}, [], True
    for h in got.values():
        known = known and h.known
        for person in h.people:
            people.setdefault(person, h.groups.get(person, []))
        others += [o for o in h.others if o not in others]
    seen = [x for x in people if s.sees(x)]
    named = _summaries(store, seen + [g for x in seen for g in people[x]] + others)
    for x in seen:
        if people[x]:
            through[named[x]["id"]] = [named[g]["id"] for g in people[x] if g in named]
    return {
        "people": [named[x] for x in seen],
        "through_groups": through,
        "not_people": [named[o] for o in others if o in named],
        "not_visible": len(people) - len(seen),
        "known": "current" if known else "unknown",
    }


@tool(
    "get_neighbourhood",
    "Read",
    "What an item is related to, one step either way: each neighbour the caller may see, "
    "with its open findings, and each relationship, which way it points and how well it "
    "is known (current, stale or uncovered). Neighbours the caller may not see are counted, "
    "not named.",
    required=("item",),
    item={"type": "string", "description": "the item's itm_, per_ or sys_ identifier"},
    along={
        "type": "array",
        "items": {"type": "string"},
        "description": "only these relationships; all of them without it",
    },
)
def get_neighbourhood(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    i = authority.item(store, s, args["item"])
    along = args.get("along") or None
    rows = store.conn.execute(
        "SELECT f.s, dp.name, f.o FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE f.g = %s AND f.o_is_item AND (f.s = %s OR f.o = %s) "
        "AND (%s::text[] IS NULL OR dp.name = ANY(%s)) ORDER BY 2, 1, 3",
        (store.graph(reconcile.VIEW), i, i, along, along),
    ).fetchall()
    unseen = {(a if b == i else b) for a, _v, b in rows} - {i}
    seen = {x for x in unseen if s.sees(x)}
    edges = [(a, v, b) for a, v, b in rows if a in seen | {i} and b in seen | {i}]
    shown = edges[:NEIGHBOURS]
    nodes = {i} | {x for a, _v, b in shown for x in (a, b)}
    named = _summaries(store, nodes)
    open_ = _finding_rows(store, "f.state = 'open' AND f.item = ANY(%s)", (sorted(nodes),))
    marks: dict[int, list[str]] = {}
    for r in open_:  # most severe first
        if s.sees_finding(r["item"], r["norm"], authority.personal(r["deviations"])):
            marks.setdefault(r["item"], []).append(r["severity"])
    coverage, now = store.coverage(), store.clock()
    return {
        "item": named[i]["id"],
        "nodes": [
            named[x]
            | {
                "open_findings": len(marks.get(x, [])),
                "worst": marks[x][0] if x in marks else None,
                "owned_by_caller": s.answers_for(x),
            }
            for x in sorted(nodes, key=lambda x: (x != i, named[x]["id"]))
        ],
        "edges": [
            {"from": named[a]["id"], "to": named[b]["id"]} | _hop(store, coverage, a, v, b, now)
            for a, v, b in shown
        ],
        "not_visible": len(unseen - seen),
        "truncated": len(edges) > len(shown),
    }


_ENDS = {
    "type": "object",
    "description": "the far end: {class, type?, where?}, `where` testing attributes as a "
    "norm's `select` does. Without it, every item reached is counted.",
}
_STATES = ("current", "stale", "uncovered")  # best first


def _hop(store: Store, coverage: dict, s: int, verb: str, o: int, now) -> dict:
    """One step of a path: the relationship, who said so, and how well it is
    known. A hop is the subject's statement, so it is as current as the
    freshest source record behind the subject that states it."""
    rows = store.conn.execute(
        "SELECT dg.name, i.scope, i.g FROM view_of v JOIN item i ON i.id = v.source "
        "JOIN dict_graph dg ON dg.id = i.g JOIN fact_current f ON f.s = i.id AND f.o_is_item "
        "JOIN dict_predicate dp ON dp.id = f.p AND dp.name = %s "
        "WHERE v.view = %s AND (SELECT view FROM view_of WHERE source = f.o) = %s "
        "ORDER BY 1",
        (verb, s, o),
    ).fetchall()
    state, last = "uncovered", None
    for name, scope, g in rows:
        seen = coverage.get((g, scope))
        if seen is None:
            continue
        fresh = name.startswith("declared/") or now - seen[0] <= graph.STALE_AFTER
        here = "current" if fresh else "stale"
        if _STATES.index(here) < _STATES.index(state):
            state = here
        last = max(last or seen[0], seen[0])
    return {
        "verb": verb,
        "sources": sorted({r[0] for r in rows}),
        "known": state,
        "last_seen": _t(last),
    }


def _step(proj, steps, a: int, b: int) -> tuple[str, str]:
    """Which of the steps joins a to b, and in which direction it was walked."""
    for verb, direction in steps:
        if verb not in proj.verbs:
            continue
        indptr, indices, labels = proj._fwd if direction == "out" else proj._rev
        for k in range(int(indptr[a]), int(indptr[a + 1])):
            if indices[k] == b and labels[k] == proj.verbs[verb]:
                return verb, direction
    raise AssertionError("a path step that is no edge")


def _hops(store: Store, proj, steps, path: list[int], coverage: dict, now) -> list[dict]:
    """Each step of a path as `_hop` describes it, in the order walked."""
    hops = []
    for x, y in zip(path, path[1:], strict=False):
        verb, walked = _step(proj, steps, x, y)
        # A hop is stated by its subject: where it was walked from, or to if backwards.
        subj, obj = (x, y) if walked == "out" else (y, x)
        hops.append(_hop(store, coverage, subj, verb, obj, now))
    return hops


def _out_of_sight(s: Scope, proj, start: int):
    """A mask of what a search on the caller's behalf may not enter, or None."""
    stop = None
    if not s.everything:
        stop = np.ones(proj.n, dtype=bool)
        seen = np.asarray(
            [x for x in s.visible | {s.person, start} if x is not None and x < proj.n],
            dtype=np.int64,
        )
        stop[seen] = False
    hidden = [x for x in s.personal_items if x < proj.n and not s.sees(x)]
    if hidden:
        stop = np.zeros(proj.n, dtype=bool) if stop is None else stop
        stop[np.asarray(hidden, dtype=np.int64)] = True
    return stop


@tool(
    "reach",
    "Read",
    "What can reach an item (direction `to`), or what it can reach (`from`), along named "
    "relationships, `^verb` walking one backwards; optionally only to items of a kind, and "
    "avoiding classes or systems. Each hop says how well it is known. The search stops at "
    "what the caller may not see, and says that it stopped.",
    required=("item", "along"),
    item={"type": "string", "description": "the item's itm_, per_ or sys_ identifier"},
    direction={"type": "string", "enum": ["to", "from"]},
    along={"type": "array", "items": {"type": "string"}},
    **{"from": _ENDS, "to": _ENDS},
    avoiding={
        "type": "object",
        "description": "{class: [...], system: [sys_ identifiers]}: a path may not pass "
        "through or end at these",
    },
    max_depth={"type": "integer", "minimum": 1, "maximum": 12},
    paths={"type": "integer", "minimum": 0, "maximum": 20},
)
def reach(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import rules
    from nomos.projection import Projection

    i = authority.item(store, s, args["item"])
    direction = args.get("direction", "to")
    far = args.get("from" if direction == "to" else "to")
    if args.get("to" if direction == "to" else "from") is not None:
        side = "to" if direction == "to" else "from"
        raise InvalidInput(side, f"with direction `{direction}` the item is the `{side}` end")
    if far is not None and not (isinstance(far.get("class"), str) and far["class"]):
        raise InvalidInput("from" if direction == "to" else "to", "names a class")
    if not args["along"] or not all(v.lstrip("^") for v in args["along"]):
        raise InvalidInput("along", "each names a relationship")
    avoid = args.get("avoiding") or {}
    if set(avoid) - {"class", "system"}:
        raise InvalidInput("avoiding", "by class or system only")
    sys_ids = []
    for ident in rules._listed(avoid.get("system", [])):
        row = next((r for r in systems.listing(store) if r["identifier"] == ident), None)
        if row is None:
            raise NotFound(f"no system {ident}")
        sys_ids.append(row["id"])

    now = store.clock()
    sight = graph.Sight(store, now)
    proj = Projection.build(store.conn, store.graph(reconcile.VIEW))
    steps = rules.path_steps(args["along"], backwards=direction == "to")
    goals, unsure = rules.far_end(store, sight, far) if far else (None, set())
    mask = rules.avoided(store, proj, rules._listed(avoid.get("class", [])), sys_ids)
    if mask is not None and i < proj.n:
        mask[i] = False
    stop = _out_of_sight(s, proj, i)
    got, visited, stopped = proj.paths(i, steps, goals, mask, int(args.get("max_depth") or 8), stop)
    gaps = rules.path_gaps(store, sight, steps, visited.tolist(), unsure)

    want = int(args["paths"]) if args.get("paths") is not None else 3
    order = sorted(got.items(), key=lambda x: (len(x[1]), x[0]))
    who = _summaries(store, {n for _, path in order[:want] for n in path})
    coverage = store.coverage()
    shown, worst = [], "current"
    for g, path in order[:want]:
        hops = _hops(store, proj, steps, path, coverage, now)
        for h in hops:
            if _STATES.index(h["known"]) > _STATES.index(worst):
                worst = h["known"]
        items = [who[n]["id"] for n in (path[::-1] if direction == "to" else path)]
        shown.append(
            {"items": items, "far": who[g], "hops": hops[::-1] if direction == "to" else hops}
        )
    count = "reachable_from" if direction == "to" else "reaches"
    return {
        "item": args["item"],
        "direction": direction,
        count: len(got),
        "paths": shown,
        # Nothing found is believed only where nothing searched was out of sight.
        "known": worst if got else ("current" if not gaps else "unknown"),
        "complete": not gaps,
        "gaps": gaps[:PAGE],
        "stopped_at_authority": stopped,
        "truncated": len(got) > len(shown),
    }


def _keys_to_items(store: Store, related: dict[str, list]) -> dict[str, int]:
    keys = sorted({k for ks in related.values() for k in ks})
    return dict(
        store.conn.execute(
            "SELECT key, id FROM item WHERE g = %s AND key = ANY(%s)",
            (store.graph(reconcile.VIEW), keys),
        ).fetchall()
    )


def _visible_systems(store: Store, s: Scope):
    for row in systems.listing(store):
        if row["state"] == "candidate":
            continue
        view = reconcile.view_item(store, systems.GRAPH, f"system:{row['id']}")
        if view is not None and (s.everything or view in s.visible):
            yield row, view


@tool(
    "list_systems",
    "Read",
    "Systems the caller can see, with tier, owner and open findings by severity "
    "(those the caller may see), candidates proposed to them, and candidates with no "
    "likely owner (`unclaimed`), which confirming makes the caller's.",
)
def list_systems(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    out = []
    seen = list(_visible_systems(store, s))
    owners = _summaries(
        store,
        [r[0] for r in store.conn.execute(
            "SELECT id FROM item WHERE g = %s AND key = ANY(%s)",
            (store.graph(reconcile.VIEW), [row["owner"] for row, _ in seen if row["owner"]]),
        )],
    )  # fmt: skip
    owner_of = {o["id"]: o for o in owners.values()}
    rows = [
        r
        for r in _finding_rows(store, "f.state = 'open'", ())
        if s.sees_finding(r["item"], r["norm"], authority.personal(r["deviations"]))
    ]
    in_systems = _system_ids(store, {r["item"] for r in rows})
    counts: dict[str, dict] = {}
    for r in rows:
        for ident in in_systems.get(r["item"], []):
            c = counts.setdefault(ident, {lv: 0 for lv in severity.LEVELS})
            c[r["severity"]] += 1
    for row, view in seen:
        tier = (row["attributes"] or {}).get("criticality") or {}
        out.append(
            {
                "system": row["identifier"],
                "state": row["state"],
                "members": row["members"],
                "criticality": tier.get("value"),
                "owner": owner_of.get(row["owner"]),
                "open_findings": counts.get(row["identifier"], {lv: 0 for lv in severity.LEVELS}),
                "owned_by_caller": s.answers_for(view),
            }
            | _observed(name=row["name"])
        )
    candidates = [(c, False) for c in _candidates_for(store, s.person)]
    candidates += [(c, True) for c in (_unclaimed(store) if s.person else [])]
    for c, unclaimed in candidates:
        out.append(
            {"system": c["id"], "state": "candidate"}
            | ({"unclaimed": True} if unclaimed else {})
            | _observed(name=c["name"])
        )
    return {"systems": out} | ({"criticality_tiers": _tiers(store)} if candidates else {})


@tool(
    "list_findings",
    "Read",
    "Findings on the caller's items or under norms they own, most severe and oldest first. "
    "Severity is effective severity: the norm's base, raised by the rule shown. Once "
    "Aletheia's risk feed is read, each carries at_stake: the band of its system's exposure "
    "and the band if what it bears on failed, as Aletheia says; order=at_stake lists the most "
    "at stake first.",
    state={"type": "string", "enum": ["open", "resolved", "all"]},
    severity={"type": "string", "enum": ["critical", "high", "medium", "low"]},
    norm={"type": "string"},
    owner={"type": "string", "description": "only those this person (per_) answers for"},
    order={
        "type": "string",
        "enum": ["severity", "at_stake"],
        "description": "severity (the default), or what Aletheia says is at stake on the "
        "finding's system, most first, then severity; severity itself is unchanged",
    },
    cursor={"type": "string"},
    limit={"type": "integer", "minimum": 1, "maximum": 200},
)
def list_findings(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    state = args.get("state") or "open"
    where, params = ["true"], []
    if state != "all":
        where.append("f.state = %s")
        params.append(state)
    if args.get("norm"):
        where.append("f.norm = %s")
        params.append(args["norm"])
    if not s.everything:
        where.append("(f.item = ANY(%s) OR f.norm = ANY(%s))")
        params += [list(s.mine), list(s.norms)]
    rows = [
        r
        for r in _finding_rows(store, " AND ".join(where), tuple(params))
        if s.sees_finding(r["item"], r["norm"], authority.personal(r["deviations"]))
    ]
    if args.get("severity"):
        rows = [r for r in rows if r["severity"] == args["severity"]]
    if args.get("owner"):
        row = store.conn.execute(
            "SELECT id FROM item WHERE g = %s AND key = %s AND class = 'Person'",
            (store.graph(reconcile.VIEW), args["owner"]),
        ).fetchone()
        to = route.recipients(store, {r["item"] for r in rows}) if row else {}
        rows = [r for r in rows if to.get(r["item"]) and to[r["item"]].item == row[0]]
    if args.get("order") == "at_stake":
        at = stake.of_findings(store, [r["id"] for r in rows])
        for r in rows:
            if r["id"] in at:
                r["at_stake"] = at[r["id"]]
        # Stable: within one band, most severe and oldest first, as before.
        rows.sort(key=lambda r: stake.rank(r.get("at_stake")), reverse=True)
    start = int(args["cursor"]) if args.get("cursor") else 0
    limit = int(args.get("limit") or PAGE)
    page = rows[start : start + limit]
    return {
        "findings": _findings(store, page),
        "cursor": str(start + limit) if len(rows) > start + limit else None,
    }


@tool(
    "list_norms",
    "Read",
    "Every adopted norm: its title, owner, base severity, origin and references, the class "
    "classes it selects, and how many items it selects conform, deviate or are unknown, counting "
    "only items the caller may see.",
    origin={"type": "string", "description": "e.g. cis, or nomos for Nomos's own"},
    **{"class": {"type": "string"}},
)
def list_norms(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    norms = store.conn.execute(
        "SELECT name, version, title, severity, meta FROM norm WHERE retired_at IS NULL "
        "ORDER BY name"
    ).fetchall()
    counts: dict[str, dict] = {}
    for norm, item, result in store.conn.execute("SELECT norm, item, result FROM evaluation"):
        if s.sees(item):
            c = counts.setdefault(norm, {"conforms": 0, "deviates": 0, "unknown": 0})
            c[result] += 1
    owners = {n: answers.norm_owner(store, n) for n, *_ in norms}
    named = _summaries(store, {o for o in owners.values() if o})
    out = []
    for name, version, title, base, meta in norms:
        origin = meta.get("origin") or "nomos"
        cls = (meta.get("select") or {}).get("class") or []
        classes = cls if isinstance(cls, list) else [cls]
        if args.get("origin") and origin != args["origin"]:
            continue
        if args.get("class") and args["class"] not in classes:
            continue
        out.append(
            {
                "norm": name,
                "version": version,
                "severity": base,
                "origin": origin,
                "references": meta.get("references") or [],
                "classes": classes,
                "owner": named.get(owners[name]) if owners[name] else None,
                "owned_by_caller": name in s.norms,
                "results": counts.get(name, {"conforms": 0, "deviates": 0, "unknown": 0}),
            }
            | _observed(title=title)
        )
    return {"norms": out}


@tool(
    "get_finding",
    "Read",
    "One finding: the norm, the item, the facts that produced it (as they stood when it "
    "last deviated), why it opened, its answers and its history.",
    required=("finding",),
    finding={"type": "string", "description": "its fnd_ identifier"},
)
def get_finding(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = authority.finding(store, s, args["finding"])
    (row,) = _finding_rows(store, "f.id = %s", (f,))
    (shaped,) = _findings(store, [row])
    cites = store.conn.execute(
        "SELECT dp.name, coalesce(oi.key, dv.v), dg.name FROM finding_cite c "
        "JOIN dict_predicate dp ON dp.id = c.p JOIN item si ON si.id = c.s "
        "JOIN dict_graph dg ON dg.id = si.g "
        "LEFT JOIN item oi ON c.o_is_item AND oi.id = c.o "
        "LEFT JOIN dict_value dv ON NOT c.o_is_item AND dv.id = c.o "
        "WHERE c.finding = %s ORDER BY 3, 1, 2",
        (f,),
    ).fetchall()
    history = store.conn.execute(
        "SELECT at, event, detail FROM finding_event WHERE finding = %s ORDER BY seq", (f,)
    ).fetchall()
    answered = api.view(store, f)
    return shaped | {
        "answers": {k: answered[k] for k in ("waiver", "request", "dispute", "answers")},
        "facts": [
            {"predicate": pred, "source": src} | _observed(value=v) for pred, v, src in cites
        ],
        # A resolved finding keeps the facts that made it deviate; what is true
        # now is the item's (get_item).
        "facts_are": "as they stood when it last deviated; get_item shows them now",
        "history": [{"at": _t(at), "event": ev} | _observed(detail=d) for at, ev, d in history],
        "narrower": narrow.proposals(row["norm"], row["deviations"] or [], narrow.namer(store)),
        "groups": [
            {"group": _grp(g), "job": jobs.ident(job), "with": [_fnd(x) for x in others if x != f]}
            | _observed(cause=cause)
            for g, job, cause, others in store.conn.execute(
                "SELECT g.id, g.job, g.cause, array_agg(m2.finding ORDER BY m2.finding) "
                "FROM finding_group_member m JOIN finding_group g ON g.id = m.grp "
                "JOIN finding_group_member m2 ON m2.grp = g.id WHERE m.finding = %s "
                "GROUP BY g.id ORDER BY g.id",
                (f,),
            ).fetchall()
        ],
        "answered_by_caller": s.answers_for(row["item"]),
        "norm_owned_by_caller": row["norm"] in s.norms or s.everything,
    }


@tool(
    "list_bindings",
    "Read",
    "Bindings by sub-control and class, with their versions, and the sub-controls Pallas "
    "expects that have none, with why.",
    sub_control={"type": "string"},
)
def list_bindings(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    want = args.get("sub_control")
    listed = [b for b in controls.listing(store) if not want or b["sub_control"] == want]
    bound = {b["sub_control"] for b in controls.listing(store)
             if any(v["state"] == "approved" for v in b["versions"])}  # fmt: skip
    notes = dict(store.conn.execute("SELECT sub_control, reason FROM unbindable").fetchall())
    unbound = sorted({e["sub_control"] for e in controls.expected(store)} - bound)
    return {
        "expectations": _feed_out(feedhealth.expectations(store)),
        "bindings": [_binding_summary(b) for b in listed],
        "unbound": [
            {"sub_control": sub, "reason": notes.get(sub, "no_binding")}
            for sub in unbound
            if not want or sub == want
        ],
    }


@tool(
    "get_control_result",
    "Read",
    "For a system and sub-control: the result, each binding's result, coverage counts, "
    "the evidence, and the history of the result.",
    required=("system", "sub_control"),
    system={"type": "string", "description": "its sys_ identifier"},
    sub_control={"type": "string"},
)
def get_control_result(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    system, sub = args["system"], args["sub_control"]
    try:
        view = authority.item(store, s, system)
    except NotFound:
        view = None
    if view is None and s.person not in controls.sub_control_owners(store, sub):
        raise NotFound(f"no result for {system} and {sub}")
    record = controls.results(store).get((system, sub))
    if record is None:
        raise NotFound(f"no result for {system} and {sub}")
    history = [
        {"at": _t(at), "op": op, "result": (rec or {}).get("result"),
         "since": (rec or {}).get("since")}
        for at, op, rec in store.conn.execute(
            "SELECT effective_at, op, record FROM feed_log WHERE feed = 'control-results' "
            "AND key_text = %s ORDER BY cursor",
            (f"{system}|{sub}",),
        )
    ]  # fmt: skip
    return (
        {"system": system, "sub_control": sub}
        | record
        | {"history": history, "expectations": _feed_out(feedhealth.expectations(store))}
    )


# -- write and decide --------------------------------------------------------------------


def _answerable(store: Store, s: Scope, args: dict) -> int:
    return authority.finding(store, s, args["finding"])


@tool(
    "acknowledge_finding",
    "Decide",
    "The item's owner acknowledges a finding, optionally with a plan.",
    required=("finding",),
    finding={"type": "string"},
    plan={"type": "string", "description": "what will be done, and by when"},
)
def acknowledge_finding(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = _answerable(store, s, args)
    body = {"note": args.get("plan") or args.get("rationale")}
    return _state(api.answer(store, p, f, "acknowledge", body))


@tool(
    "request_waiver",
    "Write",
    "Ask to accept one finding for a period: why, what is done instead, until when. "
    "Goes to the norm's owner.",
    required=("finding", "why", "instead", "until"),
    finding={"type": "string"},
    why={"type": "string"},
    instead={"type": "string", "description": "what is done in its place"},
    until={"type": "string", "description": "an ISO 8601 date, at most a year away"},
)
def request_waiver(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = _answerable(store, s, args)
    body = {k: args[k] for k in ("why", "instead", "until")}
    return _state(api.answer(store, p, f, "waive", body), "proposed")


@tool(
    "dispute_norm",
    "Write",
    "The item's owner says the norm is wrong for this item, and why. Goes to the norm's owner.",
    required=("finding", "why"),
    finding={"type": "string"},
    why={"type": "string"},
)
def dispute_norm(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = _answerable(store, s, args)
    return _state(api.answer(store, p, f, "dispute", {"why": args["why"]}), "proposed")


@tool(
    "decide_waiver",
    "Decide",
    "The norm's owner grants or refuses a waiver asked for. Granting is human-only: "
    "the person, signed in themselves within ten minutes.",
    required=("finding", "grant"),
    finding={"type": "string"},
    grant={"type": "boolean"},
)
def decide_waiver(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = _answerable(store, s, args)
    what = "approve" if args["grant"] else "refuse"
    return _state(api.answer(store, p, f, what, {"note": args.get("rationale")}))


@tool(
    "confirm_system",
    "Decide",
    "Confirm a candidate system proposed to the caller, or one with no likely owner, "
    "which the caller then owns. It then has a permanent identifier and enters the "
    "catalog. A criticality tier may be asserted as it is confirmed; list_my_actions "
    "shows what each tier means.",
    required=("system",),
    system={"type": "integer", "description": "the candidate's number"},
    name={"type": "string", "description": "a corrected name"},
    criticality={"type": "string", "enum": list(systems.TIERS), "description": "its tier"},
)
def confirm_system(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    mine = {c["id"] for c in _candidates_for(store, s.person) + _unclaimed(store)}
    if args["system"] not in mine and not s.everything:
        raise NotFound(f"no candidate system {args['system']} proposed to you")
    tier = args.get("criticality")
    attributes = {"criticality": {"value": tier, "basis": "asserted"}} if tier else None
    ident = decide.confirm_system(
        store, p, args["system"], name=args.get("name"), attributes=attributes
    )
    out = {"outcome": "applied", "system": ident}
    if tier:
        out["criticality"] = {"tier": tier, "version": _tiers(store).get(tier, {}).get("version")}
    return out


@tool(
    "propose_binding",
    "Write",
    "Which norms together show that a Pallas sub-control is in place for a class of item. "
    "Refused if a norm is not adopted or does not look at that class. Always a proposal "
    "to the sub-control's owner.",
    required=("sub_control", "class", "norms"),
    sub_control={"type": "string"},
    norms={"type": "array", "items": {"type": "string"}, "description": "norm package names"},
    **{"class": {"type": "string", "description": "e.g. Repository, Datastore"}},
)
def propose_binding(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    ident = decide.propose_binding(
        store, p, args["sub_control"], args["class"], args["norms"], args["rationale"]
    )
    return {"outcome": "proposed", "binding": ident}


@tool(
    "decide_proposal",
    "Decide",
    "Approve or refuse a proposal addressed to you: a binding (bnd_) as the sub-control's "
    "owner, or a prp_ proposal (an identity link, inferred fact, source change, norm, "
    "baseline, retirement or mapping) as its decider. A person, not an agent. Accepting a norm, "
    "baseline or retirement prepares the draft Nomos's owners commit. An owner proposed to "
    "you is accepted with accept_ownership.",
    required=("proposal", "approve"),
    proposal={"type": "string", "description": "a bnd_ or prp_ identifier"},
    approve={"type": "boolean"},
    note={"type": "string"},
)
def decide_proposal(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    if str(args["proposal"]).startswith("prp_"):
        return _decide_prp(store, p, args["proposal"], args["approve"], args.get("note"),
                           not_owner=True)  # fmt: skip
    try:
        b = controls.binding_id(args["proposal"])
        controls.binding(store, b)
    except ValueError as e:
        raise NotFound(f"no proposal {args['proposal']}") from e
    v = decide.decide_binding(store, p, b, args["approve"])
    return {"outcome": "applied", "binding": controls.bnd(b), "version": v,
            "state": "approved" if args["approve"] else "refused"}  # fmt: skip


def _state(view: dict, outcome: str = "applied") -> dict:
    return {"outcome": outcome, "finding": view["finding"], "state": view["state"]}


# -- remediation (DESIGN 9, nomos/actuate.py) --------------------------------------------


def _action(name: str):
    try:
        return actuate.action(name)
    except KeyError as e:
        raise InvalidInput("action", str(e.args[0])) from e


def _blast_seen(store: Store, s: Scope, entries: list[dict]) -> dict:
    """A blast radius limited to what the caller may see; the rest counted."""
    ids = dict(
        store.conn.execute(
            "SELECT key, id FROM item WHERE key = ANY(%s)", ([e["item"] for e in entries],)
        ).fetchall()
    )
    shown = [e for e in entries if e["item"] in ids and s.sees(ids[e["item"]])]
    return {"related": shown, "not_shown": len(entries) - len(shown)}


def _remediation_out(store: Store, s: Scope, rid: int) -> dict:
    r = actuate.get(store, rid)
    return {
        "remediation": r["id"],
        "action": r["action"],
        "version": r["version"],
        "finding": _fnd(r["finding"]),
        "item": r["item_key"],
        "state": r["state"],
        "automatic": r["automatic"],
        "via": r["via"],
        "params": r["params"],
        "blast_radius": _blast_seen(store, s, r["blast"]),
        "change_record": r["change_ref"],
        "applied_at": _t(r["applied_at"]),
        "verify_by": _t(r["due_by"]),
        "steps": [
            {"at": _t(x["at"]), "state": x["state"], "by": x["by"]}
            | {k: v for k, v in x["detail"].items() if k != "via"}
            for x in r["steps"]
        ],
    }


def _visible_remediation(store: Store, s: Scope, rid: int) -> int:
    row = store.conn.execute("SELECT finding FROM remediation WHERE id = %s", (rid,)).fetchone()
    if not row:
        raise NotFound(f"no remediation {rid}")
    authority.finding(store, s, str(row[0]))
    return rid


@tool(
    "list_actions",
    "Read",
    "The actions Nomos can take to remedy a finding: what each changes, how it is undone, "
    "whether Nomos's owners have enabled it and made it automatic, and its record of runs; "
    "the stops in force; the caller's exclusions from automatic remediation; and the "
    "remediations of findings the caller may see.",
)
def list_actions(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    on, auto = actuate.enabled(store), actuate.automatic(store)
    stops = actuate.stops(store)
    # The remediations of findings the caller may see, latest first.
    remediations = [
        r
        for r in store.conn.execute(
            "SELECT r.id, r.action, r.state, r.finding, r.item, "
            "(SELECT max(at) FROM remediation_step WHERE remediation = r.id), "
            "f.norm, f.deviations FROM remediation r JOIN finding f ON f.id = r.finding "
            "ORDER BY r.id DESC LIMIT 200"
        ).fetchall()
        if s.sees_finding(r[4], r[6], authority.personal(r[7]))
    ]
    remediations = [r[:6] for r in remediations]
    who = _summaries(store, {r[4] for r in remediations})
    return {
        "actions": [
            a.describe()
            | {
                "norms": actuate.norms_for(store, a),
                "enabled": a.name in on,
                "automatic": a.name in auto,
                "record": actuate.record(store, a.name),
            }
            for a in actuate.ACTIONS.values()
        ],
        "my_exclusions": [
            {
                "item": _summaries(store, [x["item"]])[x["item"]] if x["item"] else "all",
                "since": _t(x["at"]),
            }
            for x in (actuate.exclusions(store, p.person) if p.person else [])
        ],  # fmt: skip
        "stopped_everywhere": any(x["scope"] == "all" for x in stops),
        "my_stops": [
            {"stop": x["id"], "why": x["why"], "at": _t(x["at"])}
            for x in stops
            if x["scope"] == "owner" and x["person"] == p.person
        ],
        "stops": [
            {"stop": x["id"], "scope": x["scope"], "at": _t(x["at"])} | _observed(why=x["why"])
            for x in stops
            if s.everything or x["scope"] == "all" or x["person"] == p.person
        ],
        "remediations": [
            {
                "remediation": rid,
                "action": action_,
                "state": state,
                "finding": _fnd(f),
                "item": who[item]["id"],
                "at": _t(at),
            }
            for rid, action_, state, f, item, at in remediations
        ],
    }


@tool(
    "plan_remediation",
    "Read",
    "For a finding: each action that would remedy it, with the exact change, its "
    "parameters as read from the facts, its blast radius, how it is undone, and anything "
    "that stops it. Changes nothing.",
    required=("finding",),
    finding={"type": "string"},
)
def plan_remediation(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = authority.finding(store, s, args["finding"])
    plans = actuate.plan(store, f)
    for x in plans:
        x["blast_radius"] = _blast_seen(store, s, x["blast_radius"])
    return {
        "finding": _fnd(f),
        "actions": plans,
        "remediations": [_remediation_out(store, s, r) for r in actuate.of_finding(store, f)],
    }


@tool(
    "request_remediation",
    "Write",
    "Ask for an enabled action to remedy a finding. It waits for the item's owner to "
    "approve it, unless the action is automatic and every condition holds (the norm names "
    "the action, it can be undone, the owner has not excluded the item, the item is not "
    "built from a declaration, its blast radius and the run are within limits); then it is "
    "approved for the actuator at once. `not_automatic` in the first step says why not. "
    "Where the item is declared in a repository, the change is a pull request against the "
    "declaration (`via`: declaration), unless `live` is asked for with `why`; then the live "
    "item is changed and the pull request raised alongside.",
    required=("finding", "action"),
    finding={"type": "string"},
    action={"type": "string"},
    why={"type": "string"},
    live={"type": "boolean", "description": "change the live item although it is declared"},
)
def request_remediation(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    f = authority.finding(store, s, args["finding"])
    rid = actuate.request(store, p, f, _action(args["action"]).name, args.get("why"),
                          live=bool(args.get("live")))  # fmt: skip
    return _remediation_out(store, s, rid)


@tool(
    "approve_remediation",
    "Decide",
    "The item's owner approves or refuses one remediation asked for. Approving is "
    "human-only: the person, signed in themselves within ten minutes.",
    required=("remediation", "approve"),
    remediation={"type": "integer"},
    approve={"type": "boolean"},
    note={"type": "string"},
)
def approve_remediation(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    rid = _visible_remediation(store, s, args["remediation"])
    actuate.decide_on(store, p, rid, args["approve"], args.get("note"))
    return _remediation_out(store, s, rid)


@tool(
    "get_remediation",
    "Read",
    "One remediation: its state, the change record, and each step and who took it.",
    required=("remediation",),
    remediation={"type": "integer"},
)
def get_remediation(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    return _remediation_out(store, s, _visible_remediation(store, s, args["remediation"]))


@tool(
    "enable_action",
    "Decide",
    "A Nomos owner enables an action for the whole estate, or withdraws it at once; or, "
    "as a separate decision, makes an enabled action automatic, or withdraws that. "
    "Human-only. Enabled, it may be applied to a finding its item's owner approves; "
    f"automatic, without waiting for them where every condition holds. Automatic needs "
    f"{actuate.AUTO_RECORD} verified runs approved by owners and none undone or reverted "
    "lately. Withdrawing an action withdraws its being automatic too.",
    required=("action",),
    action={"type": "string"},
    enabled={"type": "boolean"},
    automatic={"type": "boolean"},
)
def enable_action(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    a = _action(args["action"])
    if ("enabled" in args) == ("automatic" in args):
        raise InvalidInput("enabled", "one of enabled or automatic: they are separate decisions")
    if "enabled" in args:
        actuate.enable(store, p, a.name, args["enabled"])
    else:
        try:
            actuate.make_automatic(store, p, a.name, args["automatic"])
        except ValueError as e:
            raise InvalidInput("automatic", str(e)) from e
    return {
        "action": a.name,
        "enabled": a.name in actuate.enabled(store),
        "automatic": a.name in actuate.automatic(store),
        "record": actuate.record(store, a.name),
    }


@tool(
    "set_auto_exclusion",
    "Decide",
    "An owner keeps their items from automatic remediation, or lifts that: one item they "
    "own, or, with no item, everything they own now and later. Remediations of excluded "
    "items wait for the owner's approval, as any not automatic do. Anyone acting for the "
    "owner may exclude; only the owner may lift an exclusion.",
    required=("excluded",),
    item={"type": "string", "description": "an itm_ identifier; none for all you own"},
    excluded={"type": "boolean"},
)
def set_auto_exclusion(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    item = authority.item(store, s, args["item"]) if args.get("item") else None
    changed = actuate.exclude(store, p, item, args["excluded"])
    if not changed and not args["excluded"]:
        raise InvalidInput("item", "no exclusion of yours in force for that")
    return {
        "outcome": "applied" if changed else "unchanged",
        "item": args.get("item") or "all",
        "excluded": args["excluded"],
        "exclusions": [
            {
                "item": _summaries(store, [x["item"]])[x["item"]] if x["item"] else "all",
                "since": _t(x["at"]),
            }
            for x in actuate.exclusions(store, p.person)
        ],  # fmt: skip
    }


@tool(
    "suspend_actions",
    "Decide",
    "Stop actions at once: every action (a Nomos owner), or those on the items the caller "
    "owns (anyone). With `lift`, lift a stop instead: human-only.",
    scope={"type": "string", "enum": ["all", "mine"]},
    why={"type": "string"},
    lift={"type": "integer", "description": "the number of a stop to lift"},
)
def suspend_actions(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    if args.get("lift") is not None:
        actuate.lift(store, p, args["lift"])
        return {"lifted": args["lift"]}
    if not args.get("scope"):
        raise InvalidInput("scope", "required, unless lifting a stop")
    sid = actuate.stop(store, p, args["scope"] == "all", args.get("why") or "")
    return {"stop": sid, "scope": args["scope"]}


# -- calling -----------------------------------------------------------------------------

ERRORS = {
    NotFound: "not_found",
    sources.UnknownSource: "not_found",
    sources.OutsideScope: "outside_scope",
    InvalidInput: "invalid_input",
    auth.Forbidden: "not_permitted_for_tier",
    answers.NotAllowed: "not_permitted_for_tier",
}


class ToolError(Exception):
    def __init__(self, code: str, message: str, field_: str | None = None):
        super().__init__(message)
        self.code, self.message, self.field = code, message, field_

    def payload(self) -> dict:
        out = {"error": self.code, "message": self.message}
        if self.field:
            out["field"] = self.field
        return out


@tool(
    "what_if",
    "Read",
    "The effect of a hypothetical, evaluated against current facts and kept nowhere: a norm "
    "added, changed or retired (its Rego), a fact with another value, or two items said to "
    "be one thing or not. Returns the findings that would open, close or change, by owner "
    "and system, the control results that would change, and how much could be evaluated.",
    required=("changes",),
    changes={
        "type": "array",
        "items": {"type": "object"},
        "description": "each {type: add_norm|change_norm, rego} | {type: retire_norm, norm} | "
        "{type: change_fact, item, predicate, value} | {type: add_identity_link|"
        "remove_identity_link, a, b}; items by their itm_ or per_ identifier",
    },
    scope={"type": "object", "description": "{system: sys_ identifier}: only its items"},
)
def what_if(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import whatif

    changes = args["changes"]
    if not all(isinstance(c, dict) for c in changes):
        raise InvalidInput("changes", "each change is an object")
    for c in changes:
        for k in ("item", "a", "b"):
            if c.get(k) is not None:
                authority.item(store, s, str(c[k]))
    only = (args.get("scope") or {}).get("system")
    try:
        out = whatif.run(store, changes)
    except whatif.Unsupported as e:
        raise InvalidInput("changes", str(e)) from e
    return _what_if_seen(store, s, out, only)


def _what_if_seen(store: Store, s: Scope, out: dict, only: str | None = None) -> dict:
    """A what-if's result, limited to what the caller may see; the rest counted."""
    from nomos import route

    found = out["opened"] + out["closed"] + out["changed"]
    items = {f["item"] for f in found}
    in_systems = _system_ids(store, items)
    owners = route.recipients(store, items)
    who = _summaries(store, items)
    hidden = 0

    def shown(fs):
        nonlocal hidden
        kept = []
        for f in fs:
            personal = authority.personal(f["deviations"])
            if not s.sees_finding(f["item"], f["norm"], personal):
                hidden += 1
                continue
            if only and only not in in_systems.get(f["item"], []):
                continue
            owner = owners.get(f["item"])
            kept.append(
                {
                    "norm": f["norm"],
                    "severity": f["severity"],
                    "item": who[f["item"]],
                    "systems": in_systems.get(f["item"], []),
                    "owner": owner.key if owner else None,
                }
                | _observed(
                    title=f["title"],
                    reasons=[d.get("reason", "") for d in f["deviations"]],
                    owner=owner.label if owner else None,
                )
            )
        return kept

    opened, closed, changed = shown(out["opened"]), shown(out["closed"]), shown(out["changed"])
    by_owner: dict[str, dict] = {}
    by_system: dict[str, dict] = {}
    for what, fs in (("opened", opened), ("closed", closed), ("changed", changed)):
        for f in fs:
            k = f["owner"] or "nobody"
            by_owner.setdefault(k, {"opened": 0, "closed": 0, "changed": 0})[what] += 1
            for sys_ in f["systems"]:
                by_system.setdefault(sys_, {"opened": 0, "closed": 0, "changed": 0})[what] += 1
    controls = [c for c in out["control_results"] if not only or c["system"] == only]
    return {
        "hypothetical": True,
        "opened": opened,
        "closed": closed,
        "changed": changed,
        "by_owner": by_owner,
        "by_system": by_system,
        "control_results": controls,
        "evaluated": out["evaluated"],
        "not_shown": hidden,
    }


# -- drafts of human-only actions (DESIGN 13.4, nomos/drafts.py) --------------------------


def _approval(store: Store, s: Scope, d: dict) -> dict:
    out = {
        "draft": drafts.ident(d["id"]),
        "kind": d["kind"],
        "state": d["state"],
        "stale": d["stale"],
        "args": d["args"],
        "prepared_by": _summaries(store, [d["prepared_by"]])[d["prepared_by"]]
        if d["prepared_by"]
        else None,
        "prepared_at": _t(d["prepared_at"]),
        "expires_at": _t(d["expires_at"]),
        "may_commit": s.person in d["may"],
        "link": f"{os.environ.get('NOMOS_PUBLIC_URL', '').rstrip('/')}/approvals/"
        + drafts.ident(d["id"]),
    } | _observed(says=d["says"], rationale=d["rationale"])
    if d["what_if"]:
        out["what_if"] = _what_if_seen(store, s, d["what_if"])
    if d["state"] in ("committed", "declined"):
        out["decided"] = {"at": _t(d["decided_at"])} | _observed(why=d["decided_why"])
    return out


def _draft(store: Store, s: Scope, ident: str) -> dict:
    try:
        d = drafts.get(store, drafts.number(ident))
    except (ValueError, LookupError) as e:
        raise NotFound(f"no draft {ident}") from e
    if not drafts.visible(store, d, s.person):
        raise NotFound(f"no draft {ident}")
    return d


@tool(
    "draft_human_action",
    "Draft",
    "Prepare a human-only action for a person to commit in the web view after signing in: "
    "adopt_norms {rego: [modules]}, retire_norm {norm}, set_norm_owner {norm, owner}, "
    "set_team_lead {team, lead?}, set_severity_rule {reason, steps}, enable_action "
    "{action, on?}, lift_stop {stop}, grant_role {person}, revoke_role {person}, "
    "approve_source_scope {source, pattern}, set_source_owner {source, owner}, add_source "
    "{name, spec: {every, run, graph?, on_request?, timeout?}, as a [[source]] in the "
    "schedule file, whose run is a `collect` command}, retire_source {name}, amend_system "
    "{system: a sys_ identifier, name?, rule?: {under: {graph, key}}, {class, type?, where?} "
    "or {any: [rules]}}, which the system's owner commits. Nothing "
    "takes effect until they do. Returns what committing would do, its what-if for norms, "
    "who may commit it, and the link to send them.",
    required=("kind", "args"),
    kind={"type": "string", "enum": sorted(drafts.KINDS)},
    args={"type": "object", "description": "the action's arguments, by kind"},
)
def draft_human_action(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    try:
        n = drafts.prepare(store, p, args["kind"], args["args"], args["rationale"])
    except ValueError as e:
        field_, _, why = str(e).partition(": ")
        raise InvalidInput(field_ if why else "args", why or str(e)) from e
    return {"outcome": "drafted"} | _approval(store, s, drafts.get(store, n))


@tool(
    "get_approval",
    "Read",
    "A draft prepared by or for the caller: what it does, whether it is waiting, "
    "committed, declined or expired, and whether what it was prepared against has changed.",
    required=("draft",),
    draft={"type": "string", "description": "its drf_ identifier"},
)
def get_approval(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    return _approval(store, s, _draft(store, s, args["draft"]))


# -- platform agents (TOOLS 2.10) ---------------------------------------------------------

SUBJECT_CAP, BODY_CAP, CAUSE_CAP, REPORT_CAP = 200, 4000, 500, 4000


def _grp(g: int) -> str:
    return f"grp_{b32(g)}"


def _brf(b: int) -> str:
    return f"brf_{b32(b)}"


def _job_rows(store: Store, p: auth.Principal, s: Scope) -> list[dict]:
    fs = jobs.findings(store, p.job)
    rows = _finding_rows(store, "f.id = ANY(%s)", (fs,))
    return [
        r for r in rows if s.sees_finding(r["item"], r["norm"], authority.personal(r["deviations"]))
    ]


def _may_brief(store: Store, rows: list[dict]) -> dict[int, dict]:
    """{person: who they are and the job's findings on what they own}. An
    agent may tell an owner only about their own findings."""
    owners = route.recipients(store, {r["item"] for r in rows})
    out: dict[int, dict] = {}
    for r in rows:
        to = owners.get(r["item"])
        if to is None or to.basis != "owner" or to.class_ != "Person":
            continue
        out.setdefault(to.item, {"key": to.key, "findings": set()})["findings"].add(r["id"])
    return out


def _job_finding(store: Store, s: Scope, p: auth.Principal, ident: str) -> int:
    f = authority.finding(store, s, ident)
    if f not in jobs.findings(store, p.job):
        raise NotFound(f"no finding {ident} in this job")
    return f


@tool(
    "get_job",
    "Job",
    "Your assignment: your role, the question, the findings in your bounded context "
    "with the owner of each, whom you may brief about which, your deadline, and what "
    "became of your role's most recent proposals (earlier_decisions).",
    reads=True,
)
def get_job(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    job = jobs.get(store, p.job)
    rows = _job_rows(store, p, s)
    brief = _may_brief(store, rows)
    owner_of = {f: b["key"] for b in brief.values() for f in b["findings"]}
    shaped = _findings(store, rows)
    why = jobs.reasons(store, p.job)
    for out, r in zip(shaped, rows, strict=True):
        out["brief_to"] = owner_of.get(r["id"])
        out["why_in_job"] = why.get(r["id"])
    who = _summaries(store, brief)
    return {
        "job": jobs.ident(job["id"]),
        "role": job["role"],
        "question": job["question"],
        "deadline": _t(job["deadline"]),
        "findings": shaped,
        "items": [
            _summaries(store, [i])[i] | {"why_in_job": w}
            for i, w in jobs.items(store, p.job).items()
            if s.sees(i)
        ],
        "may_brief": [
            {"person": who[person], "about": sorted(_fnd(f) for f in b["findings"])}
            for person, b in sorted(brief.items(), key=lambda kv: kv[1]["key"])
        ],
        # What became of this role's recent proposals (AGENTS-CONVENTION 4).
        "earlier_decisions": agentwork.earlier_decisions(store, job["role"], p.job),
    }


@tool(
    "group_findings",
    "Job",
    "State that findings in your job share a cause, and name it. Changes no finding's state.",
    required=("findings", "cause"),
    findings={"type": "array", "items": {"type": "string"}, "description": "fnd_ identifiers"},
    cause={"type": "string", "description": "the shared cause, in a sentence"},
)
def group_findings(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    fs = sorted({_job_finding(store, s, p, f) for f in args["findings"]})
    if len(fs) < 2:
        raise InvalidInput("findings", "a group is two findings or more")
    (g,) = store.conn.execute(
        "INSERT INTO finding_group (job, cause, at) VALUES (%s, %s, %s) RETURNING id",
        (p.job, args["cause"][:CAUSE_CAP], store.clock()),
    ).fetchone()
    with store.conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO finding_group_member (grp, finding) VALUES (%s, %s)",
            [(g, f) for f in fs],
        )
    return {"group": _grp(g), "findings": [_fnd(f) for f in fs], "outcome": "applied"}


@tool(
    "post_briefing",
    "Job",
    "Explain findings to their owner, one of those get_job lists under may_brief, about "
    "the findings listed for them. Kept, and shown to them among their actions.",
    required=("to", "subject", "body", "findings"),
    to={"type": "string", "description": "the person's identifier, from may_brief"},
    subject={"type": "string", "description": "one line"},
    body={"type": "string", "description": "the explanation, in plain words"},
    findings={"type": "array", "items": {"type": "string"}, "description": "fnd_ identifiers"},
)
def post_briefing(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    rows = _job_rows(store, p, s)
    brief = _may_brief(store, rows)
    to = next((person for person, b in brief.items() if b["key"] == args["to"]), None)
    if to is None:
        raise InvalidInput("to", "not someone this job may brief")
    fs = sorted({_job_finding(store, s, p, f) for f in args["findings"]})
    if not set(fs) <= brief[to]["findings"]:
        raise InvalidInput("findings", "an owner is told only about findings on what they own")
    (b,) = store.conn.execute(
        "INSERT INTO briefing (job, to_person, subject, body, findings, at) "
        "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
        (p.job, to, args["subject"][:SUBJECT_CAP], args["body"][:BODY_CAP], fs, store.clock()),
    ).fetchone()
    return {"briefing": _brf(b), "to": args["to"], "outcome": "applied"}


@tool(
    "complete_job",
    "Job",
    "Close your job: what you examined, what you found, and how sure you are. Required "
    "even when you found nothing to do. Your identity ends with it.",
    required=("summary", "confidence"),
    summary={"type": "string", "description": "what you did and found, in a paragraph"},
    confidence={"type": "string", "enum": ["low", "medium", "high"]},
    examined={
        "type": "array",
        "items": {"type": "string"},
        "description": "the identifiers you looked at",
    },
)
def complete_job(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    report = {
        "summary": args["summary"][:REPORT_CAP],
        "confidence": args["confidence"],
        "examined": [str(x)[:100] for x in args.get("examined", [])[:500]],
    }
    jobs.complete(store, p.job, report)
    return {"job": jobs.ident(p.job), "status": "completed", "outcome": "applied"}


def _prp_out(store: Store, s: Scope, prop: dict) -> dict:
    from nomos import proposals

    about = [i for i in prop["subject"] if s.sees(i)]
    out = {
        "proposal": proposals.ident(prop["id"]),
        "kind": prop["kind"],
        "state": prop["state"],
        "about": [_summaries(store, [i])[i] for i in about],
        "decided_by": proposals.decider(store, prop),
        "effect": prop["effect"],
        "job": jobs.ident(prop["job"]) if prop["job"] else None,
        "proposed_by": prop["proposed_by"],
    }
    payload = dict(prop["payload"])
    if prop["kind"] in ("norm", "baseline"):
        # The module and tests are what would be adopted, shown whole; an
        # agent wrote them, so they are its words.
        seen = out.setdefault("observed", {})
        seen |= {f"untrusted_{k}": payload.pop(k) for k in ("rego", "tests")}
        seen["untrusted_title"] = _cap(payload.pop("title"))
        owner = payload.pop("owner", None)
        out["owner"] = _summaries(store, [owner]).popitem()[1] if owner else None
        if "value" in payload:  # a baseline's value is Nomos's count, not an agent's
            out["value"] = payload.pop("value")
    if "person" in payload:
        out["person"] = _summaries(store, [payload.pop("person")]).popitem()[1]
    if "value" in payload:
        # A value an agent concluded from estate text.
        out |= {"predicate": payload.pop("predicate")} | _observed(value=payload.pop("value"))
    if prop["kind"] == "mapping":
        # The type or relationship is named as a source named it.
        out |= _observed(name=payload.pop("name"))
    out |= payload
    # The agent's words, drawn from estate text.
    out.setdefault("observed", {}).update(
        _observed(evidence=prop["evidence"], rationale=prop["rationale"])["observed"]
    )
    return out


def _decide_prp(store, p, ident, accept, note, not_owner=False) -> dict:
    from nomos import proposals

    try:
        pid = proposals.number(ident)
        prop = proposals.get(store, pid)
    except proposals.ProposalError as e:
        raise NotFound(str(e)) from e
    if not proposals.may_decide(store, p.person, prop):
        raise NotFound(f"no proposal {ident} for you")
    if (prop["kind"] == "owner") == not_owner:
        other = "decide_proposal" if prop["kind"] != "owner" else "accept_ownership"
        raise InvalidInput("proposal", f"decide this one with {other}")
    state = proposals.decide_on(store, p, pid, accept, note)  # a ProposalError is a conflict
    return {"outcome": "applied", "proposal": ident, "state": state}


@tool(
    "propose_identity_link",
    "Write",
    "That two items are one thing (same: true) or two (same: false), with the evidence. "
    "Always a proposal to Nomos's owners, shown with the findings it would open or close.",
    required=("a", "b", "same", "evidence"),
    a={"type": "string", "description": "an itm_ identifier"},
    b={"type": "string", "description": "an itm_ identifier"},
    same={"type": "boolean"},
    evidence={"type": "string", "description": "the facts that show it, by name and value"},
)
def propose_identity_link(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    a, b = authority.item(store, s, args["a"]), authority.item(store, s, args["b"])
    try:
        pid = proposals.identity_link(
            store, p, a, b, args["same"], args["evidence"], args.get("rationale")
        )
    except proposals.ProposalError as e:
        raise InvalidInput("b", str(e)) from e
    return {"outcome": "proposed"} | _prp_out(store, s, proposals.get(store, pid))


@tool(
    "record_inferred_fact",
    "Write",
    "A fact concluded from other facts, with the evidence. Kept as inferred, ranked below "
    "every collector, and refused where a collector already states it. Applied at once if "
    "it changes no finding; otherwise a proposal to the item's owner.",
    required=("item", "predicate", "value", "evidence"),
    item={"type": "string", "description": "an itm_ identifier"},
    predicate={"type": "string", "description": "the attribute, as Nomos names it"},
    value={"type": "string", "description": 'a JSON value: true, 42 or "text"'},
    evidence={"type": "string", "description": "the facts it follows from, by name and value"},
)
def record_inferred_fact(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    view = authority.item(store, s, args["item"])
    try:
        pid, outcome = proposals.inferred_fact(
            store, p, view, args["predicate"], proposals.value(args["value"]),
            args["evidence"], args.get("rationale"),
        )  # fmt: skip
    except proposals.ProposalError as e:
        raise InvalidInput("predicate", str(e)) from e
    return {"outcome": outcome} | _prp_out(store, s, proposals.get(store, pid))


@tool(
    "propose_owner",
    "Write",
    "Propose the person who owns an item no one is known to own, with the evidence. A "
    "proposal to that person, who accepts or declines it.",
    required=("item", "person", "evidence"),
    item={"type": "string", "description": "an itm_ identifier"},
    person={"type": "string", "description": "a per_ identifier"},
    evidence={"type": "string", "description": "the facts that name them, by name and value"},
)
def propose_owner(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    view = authority.item(store, s, args["item"])
    person = authority.item(store, s, args["person"])
    try:
        pid = proposals.owner(store, p, view, person, args["evidence"], args.get("rationale"))
    except proposals.ProposalError as e:
        raise InvalidInput("person", str(e)) from e
    return {"outcome": "proposed"} | _prp_out(store, s, proposals.get(store, pid))


@tool(
    "accept_ownership",
    "Decide",
    "Accept or decline ownership of an item proposed to you. Accepted, you own it: its "
    "findings come to you.",
    required=("proposal", "accept"),
    proposal={"type": "string", "description": "a prp_ identifier"},
    accept={"type": "boolean"},
    note={"type": "string"},
)
def accept_ownership(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    return _decide_prp(store, p, args["proposal"], args["accept"], args.get("note"))


@tool(
    "list_jobs",
    "Read",
    "Platform agents' jobs: role, status, the agent's report, and what each left in the "
    "ledger. For Nomos's owners and audit.",
    limit={"type": "integer", "description": "how many, latest first (default 50)"},
)
def list_jobs(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    if not (s.everything or s.auditor):
        raise auth.Forbidden("for Nomos's owners and audit")
    out = []
    for j in jobs.listing(store, min(args.get("limit", PAGE), 200)):
        report = j["report"] or {}
        out.append(
            {
                "job": jobs.ident(j["id"]),
                "role": j["role"],
                "status": j["status"],
                "created_at": _t(j["created_at"]),
                "finished_at": _t(j["finished_at"]),
                "backend": j["backend"],
                "failure": j["failure"],
                "confidence": report.get("confidence"),
                "left": {
                    "findings_given": j["findings"],
                    "tool_calls": j["calls"],
                    "groups": j["groups"],
                    "briefings": j["briefings"],
                },
            }
            # The report is a model's words about the estate.
            | _observed(summary=report.get("summary"))
        )
    return {"jobs": out}


def _check(t: Tool, args: dict) -> None:
    schema = t.schema()["inputSchema"]
    for name in schema["required"]:
        if args.get(name) in (None, ""):
            raise InvalidInput(name, "required")
    for name, v in args.items():
        spec = schema["properties"].get(name)
        if spec is None:
            raise InvalidInput(name, "not an input of this tool")
        kinds = {"string": str, "integer": int, "boolean": bool, "array": list, "object": dict}
        types = spec["type"] if isinstance(spec["type"], list) else [spec["type"]]
        want = tuple(kinds[t] for t in types)
        if not isinstance(v, want) or (int in want and bool not in want and isinstance(v, bool)):
            raise InvalidInput(name, f"must be a {' or '.join(types)}")
        strings = spec.get("items", {"type": "string"}).get("type") == "string"
        if want == (list,) and strings and not all(isinstance(x, str) and x for x in v):
            raise InvalidInput(name, "must be a list of strings")
        if "enum" in spec and v not in spec["enum"]:
            raise InvalidInput(name, f"one of {', '.join(spec['enum'])}")


def offered(p: auth.Principal) -> list[Tool]:
    """The tools this caller holds, in a fixed order. A platform agent holds
    its role's, fixed by its definition before it reads anything (DESIGN
    10.4); anyone else holds every tool but the Job tools."""
    if p.job is not None:
        from nomos.agents import definitions

        held = definitions.tools_for(p.role)
        return [TOOLS[n] for n in sorted(held)]
    return [t for _, t in sorted(TOOLS.items()) if t.tier != "Job"]


def _admit(store: Store, p: auth.Principal, t: Tool) -> None:
    """The limits that matter, enforced here and not by the model."""
    if p.job is None:
        if t.tier == "Job":
            raise auth.Forbidden(f"{t.name} is for platform agents, under a job")
        return
    if t not in offered(p):
        raise auth.Forbidden(f"the {p.role} role does not hold {t.name}")
    if not jobs.running(store, p.job):
        raise auth.Forbidden(f"{jobs.ident(p.job)} is not running: its identity has lapsed")


def call(store: Store, p: auth.Principal, name: str, args: dict | None) -> dict:
    """Call a tool as the principal. Returns its result, or raises ToolError."""
    args = dict(args or {})
    t = TOOLS.get(name)
    if t is None:
        raise ToolError("not_found", f"no tool {name}")
    key = args.get("idempotency_key")
    # A dry run (STACK 99) runs the call in a transaction that is rolled back,
    # so it is checked and answers exactly as the real call would.
    dry = t.records and args.get("dry_run") is True
    tried = {"dry_run": True, "written": False} if dry else {}
    if key and t.records:
        row = store.conn.execute(
            "SELECT result FROM tool_call WHERE subject = %s AND tool = %s AND idem_key = %s "
            "AND outcome = 'ok'",
            (p.subject, name, key),
        ).fetchone()
        if row:
            return row[0] | tried if isinstance(row[0], dict) else row[0]
    outcome, result = "error", None
    try:
        _admit(store, p, t)  # before its inputs: a tool not held is simply refused
        _check(t, args)
        args.pop("dry_run", None)
        s = authority.scope(store, p)
        with store.conn.transaction():
            result = t.run(store, p, s, args)
            if dry:
                answer = result
                raise psycopg.Rollback()
        if dry:
            outcome, result = "dry_run", None
            return answer | tried if isinstance(answer, dict) else answer
        outcome = "ok"
        return result
    except tuple(ERRORS) as e:
        code = next(c for k, c in ERRORS.items() if isinstance(e, k))
        outcome = code
        raise ToolError(code, str(e), getattr(e, "field", None)) from e
    except ValueError as e:
        outcome = "conflict"
        raise ToolError("conflict", str(e)) from e
    finally:
        store.conn.execute(
            "INSERT INTO tool_call (at, tool, subject, person, via, idem_key, rationale, "
            "outcome, result) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (
                store.clock(),
                name,
                p.subject,
                p.person,
                Jsonb(p.record()),
                # Only a write that took effect holds its key; a failed one may be retried.
                key if t.records and outcome == "ok" else None,
                args.get("rationale"),
                outcome,
                Jsonb(result) if t.records and outcome == "ok" else None,
            ),
        )


# -- sources, coverage and leads (STACK 82) ------------------------------------------------


def _hours(d: timedelta | None) -> float | None:
    return round(d.total_seconds() / 3600, 1) if d is not None else None


def _person_out(store: Store, person: int | None) -> dict | None:
    return _summaries(store, [person])[person] if person else None


def _source_out(store: Store, d: dict) -> dict:
    last = d["last_complete_run"]
    return {
        "source": d["source"],
        "owner": _person_out(store, d["owner"]),
        "rank": d["rank"],
        "approved_patterns": d["approved"],
        "scopes": [
            {"scope": sc, "last_seen": _t(v["last_seen"]), "stale": v["stale"],
             "could_not_read": v["uncovered"]}
            for sc, v in d["scopes"].items()
        ],
        "last_complete_run": {"run": last[0], "finished_at": _t(last[1])} if last else None,
        "lag_hours": _hours(d["lag"]),
        "open_requests": [_req_out(r) for r in d["requests"] if r["state"] == "requested"],
    }  # fmt: skip


def _req_out(r: dict) -> dict:
    return {
        "request": r["id"],
        "source": r["source"],
        "scope": r["scope"],
        "state": r["state"],
        "at": _t(r["at"]),
        "requested_by": r["requested_by"],
        "job": jobs.ident(r["job"]) if r["job"] else None,
    } | _observed(why=r["why"])


@tool(
    "list_sources",
    "Read",
    "Each source the caller may see: where it is approved to look, each scope it has read "
    "and when, what it could not read, its last complete run, its lag, its owner, and runs "
    "asked of it. Nomos's owners and audit see every source; a source's owner their own.",
)
def list_sources(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    return {
        "sources": [
            _source_out(store, sources.describe(store, n))
            for n in sources.names(store)
            if sources.may_see(store, p, n)
        ]
    }


def _feed_out(health: dict) -> dict:
    return {"read_at": _t(health["read_at"]), "stale": health["stale"]}


@tool(
    "list_feeds",
    "Read",
    "Each feed Nomos reads from a sibling (Pallas's expected controls, acknowledgements, "
    "criticality tiers and third parties; each Horae instance's anomalies): the source and "
    "scope it is read into, when it was last read in full, and whether that is long enough "
    "ago to be stale (NOMOS_FEED_STALE_HOURS). What came from a stale feed is not changed, "
    "only shown so. Nomos's owners and audit see every feed; a source's owner its own.",
)
def list_feeds(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    return {
        "stale_after_hours": feedhealth.stale_after().total_seconds() / 3600,
        "feeds": [
            {k: f[k] for k in ("publisher", "feed", "source", "scope")} | _feed_out(f)
            for f in feedhealth.feeds(store)
            if sources.may_see(store, p, f["source"])
        ],
    }


@tool(
    "list_eval_standing",
    "Read",
    "For each platform agent role, whether its agents may apply at once what needs no person "
    "(an inferred fact or a mapping that moves no finding): only while its latest evaluation, "
    "on the model the agents run, meets the bar. Below it they propose instead. Says why.",
)
def list_eval_standing(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from importlib import resources

    from nomos import evalbar

    folder = resources.files("nomos.evals").joinpath("scenarios")
    roles = sorted(f.name for f in folder.iterdir() if f.is_dir())
    out = []
    for role in roles:
        st = evalbar.standing(store, role)
        latest = st["latest"]
        if latest:
            latest = latest | {"at": _t(latest["at"])}
        out.append(st | {"latest": latest})
    return {"bar": evalbar.bar(), "model": evalbar.current_model(), "roles": out}


@tool(
    "get_coverage",
    "Read",
    "For an item: which sources describe it, how freshly, what they could not read of it, "
    "and which norms cannot tell for want of a fact. For a source: its scopes, as "
    "list_sources gives them.",
    item={"type": "string", "description": "an itm_ identifier"},
    source={"type": "string", "description": "a source, e.g. observed/aws"},
)
def get_coverage(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    if bool(args.get("item")) == bool(args.get("source")):
        raise InvalidInput("item", "name an item or a source")
    if args.get("source"):
        src = sources.require_source(store, p, args["source"])
        return _source_out(store, sources.describe(store, src))
    view = authority.item(store, s, args["item"])
    c = sources.coverage_of(store, view)
    return {
        "item": _summaries(store, [view])[view],
        "sources": [
            {"source": x["source"], "scope": x["scope"], "last_seen": _t(x["last_seen"]),
             "stale": x["stale"], "could_not_read": x["could_not_read"]}
            for x in c["sources"]
        ],
        "unknown": [
            {"norm": u["norm"], "not_known": u["not_known"], "since": _t(u["since"])}
            for u in c["unknown"]
        ],
    }  # fmt: skip


def _with_suppliers(placed: dict, at_stake: dict[str, dict] | None = None) -> dict:
    recorded = placed["suppliers"]
    return {
        "system": placed["system"],
        "name": placed["name"],
        "suppliers": None
        if recorded is None
        else [
            {"third_party": x["third_party"], "ended": x["ended"]}
            # Written into Pallas's register by people, not by Nomos.
            | _observed(name=x["name"], service=x["service"])
            # What Aletheia says is at stake at the third party (STACK 116):
            # absent where it said nothing of it, which is unknown, not low.
            | (
                {"at_stake": _party_stake(at_stake[x["third_party"]])}
                if at_stake and x["third_party"] in at_stake
                else {}
            )
            for x in recorded
        ],
    }


@tool(
    "list_leads",
    "Read",
    "References to things no source describes yet: the reference as it was written, what "
    "named it and how, since when, and the systems it would connect to with the suppliers "
    "Pallas's register records for each (null: register not read; empty: none recorded, "
    "which is unknown), and the connection outside the company reported from each, if any. "
    "Once Aletheia's risk feed is read, a supplier Aletheia speaks of carries at_stake: the "
    "band of what is at stake there, how many active risks reach it (named, through_systems, "
    "through_subsidiaries) and whether a breach is open; absent is unknown, not low. "
    "A lead is resolved when a source describes it.",
)
def list_leads(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    out = []
    found = []
    for lead in sources.leads(store):
        namers = [n for n in lead["named_by"] if s.sees(n["item"])]
        if p.job is not None:
            if lead["item"] not in s.job_items:
                continue
        elif not (s.everything or namers):
            continue
        found.append((lead, namers))
    placed = sources.systems_of(store, {n["item"] for _, ns in found for n in ns})
    from nomos import external

    # The connection outside the company already reported from each system.
    reported = {(c["system"], c["lead"]): c["id"] for c in external.listing(store, True)}
    at_stake = stake.of_third_parties(store)
    for lead, namers in found:
        who = _summaries(store, {n["item"] for n in namers})
        held: dict[str, dict] = {}
        for n in namers:
            for sys_ in placed[n["item"]]:
                held.setdefault(sys_["system"], sys_)
        out.append(
            {
                "lead": _summaries(store, [lead["item"]])[lead["item"]]["id"],
                "since": _t(lead["since"]),
                "named_by": [who[n["item"]] | {"as": n["as"]} for n in namers],
                # The systems it would connect to, and the suppliers Pallas's
                # register records for each: null where the register is not
                # read, empty where it records none, which is unknown.
                "systems": [
                    _with_suppliers(x, at_stake)
                    | {"reported": reported.get((x["system"], lead["item"]))}
                    for x in held.values()
                ],
            }
            # The reference is what the estate wrote.
            | _observed(reference=lead["ref"])
        )
    return {"leads": out[:PAGE], "more": max(0, len(out) - PAGE)}


def _connection(c: dict) -> dict:
    return {
        "connection": c["id"],
        "system": c["system"],
        "state": c["state"],
        "reported_by": c["reported_by"],
        "at": _t(c["at"]),
        "ended_at": _t(c["ended_at"]),
    } | _observed(
        reference=c["reference"],
        provider=c["provider"],
        service=c["service"],
        why=c["why"],
        ended_why=c["ended_why"],
    )


@tool(
    "report_external_connection",
    "Write",
    "Make a connection outside the company known: a lead that names a vendor's service, a "
    "public package or another company's account, from a system, where no supplier Pallas "
    "records for that system accounts for it. Published to Pallas as "
    "dependency.external_added, for the governance function to record the third party. Say "
    "who the third party seems to be and what it seems to provide, if you can tell.",
    required=("lead", "system"),
    lead={"type": "string", "description": "the lead, as list_leads gives it"},
    system={"type": "string", "description": "the sys_ identifier that names it"},
    provider={
        "type": "string",
        "description": "who the third party seems to be: its name, or "
        "its ent_ identifier, as Pallas's register has it, if it is there",
    },
    service={"type": "string", "description": "what it seems to provide the system"},
)
def report_external_connection(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import external

    lead = store.conn.execute(
        "SELECT id FROM item WHERE key = %s AND g = %s AND class = 'Lead'",
        (args["lead"], store.graph(reconcile.VIEW)),
    ).fetchone()
    if lead is None:
        raise NotFound(f"no lead {args['lead']}")
    if p.job is not None:
        if lead[0] not in s.job_items:
            raise NotFound(f"no lead {args['lead']}")
    elif not s.everything:
        (held,) = sources.leads(store, only={lead[0]}) or [{"named_by": []}]
        if not any(s.sees(n["item"]) for n in held["named_by"]):
            raise NotFound(f"no lead {args['lead']}")
    try:
        c = external.report(
            store, p, lead[0], args["system"], provider=args.get("provider"),
            service=args.get("service"), why=args.get("rationale") or "",
        )  # fmt: skip
    except ValueError as e:
        raise InvalidInput("system" if "names" in str(e) else "lead", str(e)) from e
    return {"outcome": "already_reported" if c.get("already") else "reported"} | _connection(c)


@tool(
    "withdraw_external_connection",
    "Write",
    "As a person, say that a reported connection is not one outside the company; it is "
    "published as dependency.external_removed. The reporter, the system's owner or Nomos's "
    "owners.",
    required=("connection",),
    connection={"type": "string", "description": "an ext_ identifier"},
)
def withdraw_external_connection(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import external

    try:
        n = external.number(args["connection"])
        c = external.get(store, n)
    except ValueError as e:
        raise NotFound(f"no connection {args['connection']}") from e
    owner = next((x for x in systems.listing(store) if x["identifier"] == c["system"]), {}).get(
        "owner"
    )
    me = sources._by(store, p)
    mine = s.everything or me in (c["reported_by"], owner)
    if not mine:
        raise NotFound(f"no connection {args['connection']}")
    try:
        c = external.withdraw(store, p, n, args.get("rationale") or "")
    except ValueError as e:
        raise InvalidInput("connection", str(e)) from e
    return {"outcome": "withdrawn"} | _connection(c)


@tool(
    "get_run",
    "Read",
    "One collector run: its source, scopes, when it ran, whether it completed, and what it "
    "could not read.",
    required=("run",),
    run={"type": "string", "description": "a run_ identifier"},
)
def get_run(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    try:
        r = sources.run(store, sources.run_number(args["run"]))
    except ValueError as e:
        raise NotFound(f"no run {args['run']}") from e
    sources.require_source(store, p, r["source"])
    return r | {k: _t(r[k]) for k in ("observed_at", "started_at", "finished_at")}


@tool(
    "request_run",
    "Write",
    "Ask for a collector run of a source over a scope. Recorded if the source is approved to "
    "look there (a scope it has read, or one a pattern approves); otherwise outside_scope. "
    "Agents do not collect: this is how they look. Done once a complete run covers the scope.",
    required=("source", "scope"),
    source={"type": "string", "description": "e.g. observed/aws"},
    scope={"type": "string", "description": "the scope to read, as the source names it"},
)
def request_run(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    sources.require_source(store, p, args["source"])  # who may not see it, may not ask
    r = sources.request_run(store, p, args["source"], args["scope"], args.get("rationale"))
    return {"outcome": "already_requested" if r.get("already") else "requested"} | _req_out(r)


@tool(
    "propose_source_change",
    "Write",
    "Propose that a source be approved to look at a scope it may not read now, with the "
    "evidence that something there is unseen. A proposal to Nomos's owners. Adding a source, "
    "or setting up a tool that would see it, is theirs to draft.",
    required=("source", "scope", "evidence"),
    source={"type": "string", "description": "e.g. observed/aws"},
    scope={"type": "string", "description": "the scope, or a narrow pattern of them"},
    evidence={"type": "string", "description": "what shows it is needed: leads, unknowns"},
)
def propose_source_change(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    try:
        pid = proposals.source_scope(
            store, p, args["source"], args["scope"], args["evidence"], args.get("rationale")
        )
    except proposals.ProposalError as e:
        raise InvalidInput("scope", str(e)) from e
    return {"outcome": "proposed"} | _prp_out(store, s, proposals.get(store, pid))


# -- norms (DESIGN 7.3, STACK 83) --------------------------------------------------------


def _norm_out(store: Store, s: Scope, pid: int) -> dict:
    from nomos import proposals

    prop = proposals.get(store, pid)
    out = {"outcome": "proposed"} | _prp_out(store, s, prop)
    out["sent_to"] = out.pop("decided_by")
    return out


@tool(
    "propose_norm",
    "Write",
    "A new norm, or a new version of an adopted one: the Rego module with its nomos "
    "declaration, and tests of it. Refused unless it parses, its declaration is valid, it "
    "calls nothing a norm may not, and its tests pass. Always a proposal to the norm's owner "
    "(a new norm's: the owner proposed, else Nomos's owners), shown with what it would open "
    "and close. Adopting it is then Nomos's owners' act.",
    required=("rego", "tests"),
    rego={"type": "string", "description": "the module; its package is under nomos.norms."},
    tests={"type": "string", "description": "a Rego test module that imports it"},
    owner={"type": "string", "description": "for a new norm: a per_ identifier"},
    evidence={"type": "string", "description": "what shows it is needed: findings, disputes"},
)
def propose_norm(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    if len(args["rego"]) > NORM_CAP or len(args["tests"]) > NORM_CAP:
        raise InvalidInput("rego", f"a module of at most {NORM_CAP} characters")
    owner = authority.item(store, s, args["owner"]) if args.get("owner") else None
    try:
        pid = proposals.norm(store, p, args["rego"], args["tests"], owner, args["rationale"],
                             args.get("evidence"))  # fmt: skip
    except proposals.ProposalError as e:
        field_ = str(e).split(":", 1)[0] if str(e).startswith(("rego:", "tests:")) else "rego"
        raise InvalidInput(field_, str(e)) from e
    return _norm_out(store, s, pid)


NORM_CAP = 20_000


@tool(
    "propose_baseline",
    "Write",
    "A norm drawn from what is usual: that items of a class (and type) have a predicate "
    "set to a value. Nomos writes the norm and its tests, counts how many already conform "
    "and lists the exceptions. Refused unless enough items state it and most agree, or if a "
    "norm reads it already. Always a proposal, as propose_norm.",
    required=("class", "predicate", "value", "severity"),
    type={"type": "string"},
    predicate={"type": "string"},
    value={"type": "string", "description": 'a JSON value: true, 42 or "text"'},
    severity={"type": "string", "enum": ["critical", "high", "medium", "low"]},
    owner={"type": "string", "description": "a per_ identifier"},
    **{"class": {"type": "string", "description": "e.g. Datastore"}},
)
def propose_baseline(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    owner = authority.item(store, s, args["owner"]) if args.get("owner") else None
    try:
        pid = proposals.baseline(
            store, p, args["class"], args.get("type"), args["predicate"],
            proposals.value(args["value"]), args["severity"], owner, args["rationale"],
        )  # fmt: skip
    except proposals.ProposalError as e:
        raise InvalidInput("predicate", str(e)) from e
    return _norm_out(store, s, pid)


@tool(
    "propose_retirement",
    "Write",
    "That an adopted norm be retired, with what shows it is no longer needed: a benchmark "
    "recommendation removed, a norm another has replaced. Always a proposal to the norm's "
    "owner, shown with the findings it would close. Retiring it is then Nomos's owners' act.",
    required=("norm", "evidence"),
    norm={"type": "string", "description": "its package name"},
    evidence={"type": "string", "description": "what shows it is no longer needed"},
)
def propose_retirement(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    try:
        pid = proposals.retirement(store, p, args["norm"], args["evidence"], args["rationale"])
    except proposals.ProposalError as e:
        raise InvalidInput("norm", str(e)) from e
    return _norm_out(store, s, pid)


@tool(
    "get_norm",
    "Read",
    "One adopted norm: its module, declaration, owner, version, and how many items it "
    "selects conform, deviate or are unknown, counting only items the caller may see.",
    required=("norm",),
    norm={"type": "string", "description": "its package name"},
)
def get_norm(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    row = store.conn.execute(
        "SELECT name, version, title, severity, meta, module, adopted_at FROM norm "
        "WHERE name = %s AND retired_at IS NULL",
        (args["norm"],),
    ).fetchone()
    if not row:
        raise NotFound(f"no adopted norm {args['norm']}")
    name, version, title, severity, meta, module, at = row
    counts = {"conforms": 0, "deviates": 0, "unknown": 0}
    for item, result in store.conn.execute(
        "SELECT item, result FROM evaluation WHERE norm = %s", (name,)
    ):
        if s.sees(item):
            counts[result] += 1
    owner = answers.norm_owner(store, name)
    meta = {k: v for k, v in meta.items() if k != "description"}
    return {
        "norm": name,
        "version": version,
        "title": title,
        "severity": severity,
        "declaration": meta,
        # Adopted by a person: Nomos's own words, not the estate's.
        "module": module,
        "adopted_at": _t(at),
        "owner": _summaries(store, [owner]).popitem()[1] if owner else None,
        "owned_by_caller": name in s.norms,
        "results": counts,
    }


# -- looking closer: where a value came from, what changed, how things join -------------

DIFF_ITEMS = 500  # items compared by one diff
EVALUATED = 500  # items one evaluate runs a norm on
HISTORY = 200  # versions shown by one get_history


def _when(field_: str, text: str | None) -> datetime | None:
    """An instant from a date or timestamp; a date is its midnight UTC."""
    if text is None:
        return None
    try:
        at = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError) as e:
        raise InvalidInput(
            field_, "a date or timestamp, as 2026-12-01 or 2026-12-01T09:00:00Z"
        ) from e
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def _decoded(value: str, is_item: bool):
    if is_item:
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def _one(values: list | None):
    """A value as get_item shows it: itself if there is one, else them all."""
    return values[0] if values and len(values) == 1 else values


def _rec(record: int) -> str:
    """A source record's identifier, as explain_view names it."""
    return f"rec_{b32(record)}"


def _record_of(store: Store, s: Scope, ident: str) -> tuple[int, int]:
    """(source record, the view item it is part of) for a rec_ identifier, or
    for an item, its oldest record; only if the caller may see the item."""
    if ident.startswith("rec_"):
        from nomos.feeds import unb32

        try:
            record = unb32(ident[4:])
        except ValueError as e:
            raise NotFound(f"no record {ident}") from e
        view = reconcile.view_of_record(store, record)
        if view is None or not s.sees(view):
            raise NotFound(f"no record {ident}")
        return record, view
    view = authority.item(store, s, ident)
    row = store.conn.execute("SELECT anchor FROM view_anchor WHERE view = %s", (view,)).fetchone()
    if not row:
        raise NotFound(f"no item {ident}")
    return row[0], view


def _visible_keys(store: Store, s: Scope, keys) -> dict[str, str | None]:
    """Each view item key, or None where the caller may not see it."""
    found = _keys_to_items(store, {"": list(keys)})
    return {k: (k if k in found and s.sees(found[k]) else None) for k in keys}


@tool(
    "explain_view",
    "Read",
    "For one item, where each attribute's value came from: every source record behind it "
    "(rec_ identifiers), what each claims, which claim won and by which rule (a precedence "
    "set for that attribute of the class, the sources' rank, or the only source), where "
    "the best sources tie, and the identity links that joined its records or keep others "
    "apart.",
    required=("item",),
    item={"type": "string", "description": "the item's itm_, per_ or sys_ identifier"},
    attribute={"type": "string", "description": "only this attribute"},
)
def explain_view(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    i = authority.item(store, s, args["item"])
    who = _summaries(store, [i])[i]
    records = reconcile.records(store, [i]).get(i, [])
    ids = [r[0] for r in records]
    class_ = who["class"]
    preferred = dict(
        store.conn.execute("SELECT predicate, graphs FROM precedence WHERE class = %s", (class_,))
    )
    standing = {
        name: (rank, inferred)
        for name, rank, inferred in store.conn.execute(
            "SELECT dg.name, s.rank, s.inferred FROM source s JOIN dict_graph dg ON dg.id = s.g"
        )
    }
    want = args.get("attribute")
    rows = store.conn.execute(
        "SELECT f.s, dp.name, dv.v, f.valid_from, f.run FROM fact_current f "
        "JOIN dict_predicate dp ON dp.id = f.p JOIN dict_value dv ON dv.id = f.o "
        "WHERE f.s = ANY(%s) AND NOT f.o_is_item AND (%s::text IS NULL OR dp.name = %s) "
        "ORDER BY 2, 1, 3",
        (ids, want, want),
    ).fetchall()
    graph_of = {r[0]: r[1] for r in records}
    held = store.conn.execute(
        "SELECT dp.name, dv.v FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
        "JOIN dict_value dv ON dv.id = f.o WHERE f.s = %s AND f.g = %s AND NOT f.o_is_item",
        (i, store.graph(reconcile.VIEW)),
    ).fetchall()
    in_view: dict[str, list] = {}
    for pred, v in held:
        in_view.setdefault(pred, []).append(_decoded(v, False))

    def rank(pred: str, graph_name: str) -> int:
        order = preferred.get(pred) or []
        if graph_name in order:
            return order.index(graph_name) + 1
        return 1000 + standing.get(graph_name, (1000000, False))[0]

    claims: dict[str, list] = {}
    for rec, pred, v, since, run in rows:
        claims.setdefault(pred, []).append((rec, _decoded(v, False), since, run))
    attributes = {}
    for pred, said in sorted(claims.items()):
        best = min(rank(pred, graph_of[r]) for r, *_ in said)
        graphs = {graph_of[r] for r, *_ in said}
        winners = {graph_of[r] for r, *_ in said if rank(pred, graph_of[r]) == best}
        if winners & set(preferred.get(pred) or []):
            basis = "precedence"
        elif len(graphs) == 1:
            basis = "only_source"
        else:
            basis = "source_rank"
        best_values = {json.dumps(v, sort_keys=True) for r, v, *_ in said
                       if rank(pred, graph_of[r]) == best}  # fmt: skip
        attributes[pred] = {
            "decided_by": basis,
            "tied": len(best_values) > 1,
            "precedence": preferred.get(pred),
            "claims": [
                {
                    "record": _rec(r),
                    "source": graph_of[r],
                    "won": rank(pred, graph_of[r]) == best,
                    "source_rank": standing.get(graph_of[r], (None, False))[0],
                    "inferred": standing.get(graph_of[r], (None, False))[1],
                    "since": _t(since),
                    "run": run,
                }
                | _observed(value=v)
                for r, v, since, run in said
            ],
        } | _observed(value=_one(in_view.get(pred)))
    links = store.conn.execute(
        "SELECT l.a, l.b, l.same, r.name, l.made_by, l.made_at, l.blocked, l.evidence "
        "FROM identity_link l LEFT JOIN identity_rule r ON r.id = l.rule "
        "WHERE l.withdrawn_at IS NULL AND (l.a = ANY(%s) OR l.b = ANY(%s)) ORDER BY l.id",
        (ids, ids),
    ).fetchall()
    return {
        "item": who["id"],
        "class": class_,
        "records": [
            {"record": _rec(r), "source": g, "scope": scope} | _observed(key=key)
            for r, g, key, scope, _g in records
        ],
        "attributes": attributes,
        "links": [
            {
                "a": _rec(a),
                "b": _rec(b),
                "same": same,
                "by_rule": rule,
                "made_by": None if rule else made_by,
                "made_at": _t(at),
                # A link that a standing not-same keeps from joining anything.
                "blocked": blocked,
                "joins_this_item": a in ids and b in ids,
            }
            | _observed(evidence=json.dumps(evidence, sort_keys=True) if evidence else None)
            for a, b, same, rule, made_by, at, blocked, evidence in links
        ],
    }


@tool(
    "get_history",
    "Read",
    "The timeline of an item, or of one of its attributes or relationships: each value, "
    "when it held (an end is a range: last seen, first not seen), when Nomos learned it, "
    "and which run of which source saw it. Newest last; the newest versions if there are "
    "many.",
    required=("item",),
    item={"type": "string", "description": "the item's itm_, per_ or sys_ identifier"},
    predicate={"type": "string", "description": "only this attribute or relationship"},
)
def get_history(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    i = authority.item(store, s, args["item"])
    rows = store.history(i, args.get("predicate"))
    shown = rows[-HISTORY:]
    named = _visible_keys(store, s, {r[1] for r in shown if r[8]})
    versions = []
    for pred, v, start, low, high, learned, run, source, is_item in shown:
        out = {
            "predicate": pred,
            "held_from": _t(start),
            "held_until": None if low is None else {"after": _t(low), "by": _t(high)},
            "current": low is None,
            "learned_at": _t(learned),
            "run": {"id": run, "source": source},
        }
        if is_item:
            out["item"] = named[v] or "not_visible"
        else:
            out |= _observed(value=_decoded(v, False))
        versions.append(out)
    return {
        "item": args["item"],
        "versions": versions,
        "truncated": len(rows) > len(shown),
    }


def _system_row(store: Store, s: Scope, ident: str) -> tuple[dict, int | None]:
    """A system the caller may see, by its sys_ identifier, or a candidate
    proposed to them (or proposed to no one) by its number."""
    rows = systems.listing(store)
    if ident.isdigit():
        mine = {c["id"] for c in (_candidates_for(store, s.person) if s.person else [])}
        mine |= {c["id"] for c in _unclaimed(store)} if s.person else set()
        row = next((r for r in rows if r["id"] == int(ident) and r["state"] == "candidate"), None)
        if row is None or not (s.everything or row["id"] in mine):
            raise NotFound(f"no candidate system {ident}")
        return row, None
    view = authority.item(store, s, ident)
    row = next((r for r in rows if r["identifier"] == ident), None)
    if row is None:
        raise NotFound(f"no system {ident}")
    return row, view


@tool(
    "diff",
    "Read",
    "What changed between two times for an item, a system's members, or the items of a "
    "kind (`items`: {class, type?, where?}): attributes and relationships added, removed "
    "and changed. No source Nomos reads names who made a change, so no actor is given.",
    required=("since",),
    item={"type": "string", "description": "an itm_, per_ or sys_ identifier"},
    system={"type": "string", "description": "a sys_ identifier: every member it holds now"},
    items={"type": "object", "description": "{class, type?, where?}, as reach's far end"},
    since={"type": "string", "description": "a date or timestamp"},
    until={"type": "string", "description": "a date or timestamp; now without it"},
)
def diff(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import rules

    given = [k for k in ("item", "system", "items") if args.get(k) is not None]
    if len(given) != 1:
        raise InvalidInput("item", "one of item, system or items")
    since, until = _when("since", args["since"]), _when("until", args.get("until"))
    now = store.clock()
    if since > (until or now):
        raise InvalidInput("since", "before `until`")
    if args.get("item"):
        ids = [authority.item(store, s, args["item"])]
    elif args.get("system"):
        row, _view = _system_row(store, s, args["system"])
        ids = [
            r[0]
            for r in store.conn.execute(
                "SELECT view FROM system_member WHERE system = %s ORDER BY view", (row["id"],)
            )
        ]
    else:
        spec = args["items"]
        if not (isinstance(spec.get("class"), str) and spec["class"]):
            raise InvalidInput("items", "names a class")
        goals, _unsure = rules.far_end(store, graph.Sight(store, now), spec)
        ids = sorted(goals)
    seen = [x for x in ids if s.sees(x)]
    compared = seen[:DIFF_ITEMS]
    changes = []
    for x in compared:
        before: dict[str, set] = {}
        after: dict[str, set] = {}
        for into, facts in (
            (before, store.facts(x, valid_at=since)),
            (after, store.facts(x, valid_at=until) if until else store.facts(x)),
        ):
            for f in facts:
                into.setdefault(f.predicate, set()).add((f.o_is_item, f.o))
        if before == after:
            continue
        keys = {o for vs in (*before.values(), *after.values()) for is_item, o in vs if is_item}
        named = _visible_keys(store, s, keys)

        def show(vs, named=named):
            out = [
                (named[o] or "not_visible") if is_item else _decoded(o, False)
                for is_item, o in sorted(vs)
            ]
            return out[0] if len(out) == 1 else out

        added, removed, changed = {}, {}, {}
        for pred in sorted(set(before) | set(after)):
            b, a = before.get(pred, set()), after.get(pred, set())
            if b == a:
                continue
            if not b:
                added[pred] = show(a)
            elif not a:
                removed[pred] = show(b)
            else:
                changed[pred] = {"before": show(b), "after": show(a)}
        changes.append(
            {"item": _summaries(store, [x])[x]}
            | {"observed": {f"untrusted_{k}": {pred: _cap(v) for pred, v in d.items()}
                            for k, d in (("added", added), ("removed", removed),
                                         ("changed", changed))}}
        )  # fmt: skip
        if len(changes) >= PAGE:
            break
    return {
        "since": _t(since),
        "until": _t(until or now),
        "items_compared": len(compared),
        "changed": changes,
        "not_visible": len(ids) - len(seen),
        "truncated": len(seen) > len(compared) or len(changes) >= PAGE,
    }


_END = {
    "type": ["string", "object"],
    "description": "an item's identifier, or the items of a kind: {class, type?, where?}",
}


@tool(
    "find_path",
    "Read",
    "Paths between two items, or between an item and items of a kind, along any "
    "relationship either way or only those named (`^verb` walks one backwards). Each "
    "further path shares no item with those before it, but its ends. Each hop gives the "
    "relationship, the sources that state it and how well it is known. The search stops "
    "at what the caller may not see, and says that it stopped.",
    required=("from", "to"),
    **{"from": _END, "to": _END},
    along={"type": "array", "items": {"type": "string"}},
    max_depth={"type": "integer", "minimum": 1, "maximum": 12},
    paths={"type": "integer", "minimum": 1, "maximum": 5},
)
def find_path(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import rules
    from nomos.projection import Projection

    a, b = args["from"], args["to"]
    if not isinstance(a, str) and not isinstance(b, str):
        raise InvalidInput("from", "at least one end is an item")
    for side, end in (("from", a), ("to", b)):
        if isinstance(end, dict) and not (isinstance(end.get("class"), str) and end["class"]):
            raise InvalidInput(side, "names a class")
    # The search starts from an item; a kind at the start is searched for backwards.
    backwards = not isinstance(a, str)
    start_id, far = (b, a) if backwards else (a, b)
    start = authority.item(store, s, start_id)
    now = store.clock()
    sight = graph.Sight(store, now)
    proj = Projection.build(store.conn, store.graph(reconcile.VIEW))
    if args.get("along"):
        if not all(v.lstrip("^") for v in args["along"]):
            raise InvalidInput("along", "each names a relationship")
        steps = rules.path_steps(args["along"], backwards)
    else:
        steps = [(v, d) for v in sorted(proj.verbs) for d in ("out", "in")]
    if isinstance(far, str):
        goal = authority.item(store, s, far)
        if goal == start:
            raise InvalidInput("to", "a different item from `from`")
        goals, unsure = {goal}, set()
    else:
        goals, unsure = rules.far_end(store, sight, far)
    stop = _out_of_sight(s, proj, start)
    depth = int(args.get("max_depth") or 6)
    want = int(args.get("paths") or 1)
    mask = None
    found, stopped_any, visited_all = [], False, set()
    for _ in range(want):
        got, visited, stopped = proj.paths(start, steps, goals, mask, depth, stop)
        stopped_any |= stopped
        visited_all.update(visited.tolist())
        if not got:
            break
        path = min(got.values(), key=lambda x: (len(x), x[-1]))
        found.append(path)
        # The next path may not pass through this one.
        mask = np.zeros(proj.n, dtype=bool) if mask is None else mask
        if len(path) > 2:
            mask[np.asarray(path[1:-1], dtype=np.int64)] = True
        if len(path) == 2 and len(goals) == 1:
            break  # joined directly: no other path can avoid nothing
    coverage = store.coverage()
    who = _summaries(store, {n for path in found for n in path})
    shown = []
    for path in found:
        hops = _hops(store, proj, steps, path, coverage, now)
        items = [who[n]["id"] for n in path]
        for h, x, y in zip(hops, items[:-1], items[1:], strict=True):
            h["between"] = [x, y]
        if backwards:
            items, hops = items[::-1], hops[::-1]
        known = max((h["known"] for h in hops), key=_STATES.index, default="current")
        shown.append({"items": items, "hops": hops, "length": len(hops), "known": known})
    gaps = [] if found else rules.path_gaps(store, sight, steps, visited_all, unsure)
    return {
        "from": a if isinstance(a, str) else "kind",
        "to": b if isinstance(b, str) else "kind",
        "paths": shown,
        # No path is believed only where nothing searched was out of sight.
        "known": shown[0]["known"] if shown else ("current" if not gaps else "unknown"),
        "complete": bool(shown) or not gaps,
        "gaps": gaps[:PAGE],
        "stopped_at_authority": stopped_any,
    }


@tool(
    "evaluate",
    "Read",
    "Run an adopted norm on an item, or on the items of a kind ({class, type?, where?}), "
    "now or as the view held them at a date, and return each result with the facts the "
    "norm was shown and what it could not know. Records nothing and opens no finding. As "
    "of a date, only a norm that reads the item's own facts, and a fact not held then is "
    "not known.",
    required=("norm",),
    norm={"type": "string", "description": "its package name"},
    item={"type": "string", "description": "an itm_, per_ or sys_ identifier"},
    items={"type": "object", "description": "{class, type?, where?}"},
    as_of={"type": "string", "description": "a date or timestamp; now without it"},
)
def evaluate(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import rules

    norm = next((n for n in rules.adopted(store) if n.name == args["norm"]), None)
    if norm is None:
        raise NotFound(f"no adopted norm {args['norm']}")
    if (args.get("item") is None) == (args.get("items") is None):
        raise InvalidInput("item", "one of item or items")
    at = _when("as_of", args.get("as_of"))
    if at is not None and at > store.clock():
        raise InvalidInput("as_of", "not in the future")
    if args.get("item"):
        ids = [authority.item(store, s, args["item"])]
    else:
        spec = args["items"]
        if not (isinstance(spec.get("class"), str) and spec["class"]):
            raise InvalidInput("items", "names a class")
        goals, _unsure = rules.far_end(store, graph.Sight(store, store.clock()), spec)
        ids = sorted(x for x in goals if s.sees(x))
    try:
        got = rules.trial(store, rules.find_opa(), norm, ids[:EVALUATED], at)
    except ValueError as e:
        raise InvalidInput("as_of", str(e)) from e
    who = _summaries(store, [g["item"] for g in got[:PAGE]])
    counts = {"conforms": 0, "deviates": 0, "unknown": 0}
    for g in got:
        counts[g["result"]] += 1
    return {
        "norm": norm.name,
        "version": norm.version,
        "as_of": _t(at) if at else None,
        "results": [
            {
                "item": who[g["item"]],
                "result": g["result"],
                "unknown": g["unknown"],
                "cites": sorted({c for d in g["deviations"] for c in d.get("cites") or []}),
            }
            | _observed(
                reasons=[d.get("reason", "") for d in g["deviations"]],
                facts=json.dumps(g["input"]["item"]["attrs"], sort_keys=True),
            )
            for g in got[:PAGE]
        ],
        "counts": counts,
        "not_selected": min(len(ids), EVALUATED) - len(got),
        "truncated": len(ids) > EVALUATED or len(got) > PAGE,
    }


@tool(
    "get_system",
    "Read",
    "One system: its state, owner, membership rule, composition by class, each catalog "
    "attribute with its basis, the accounts and organisations its members sit in (who "
    "operates it), the evidence it was proposed on, and its result for each sub-control "
    "Pallas expects of it. A candidate proposed to the caller is named by its number. "
    "tier_evidence, where present, is Aletheia saying that the system's outages since its "
    "owner last asserted its criticality tier have cost what a system of another tier does "
    "(asserted, suggests, and the outages it rests on), with Pallas's wording of each tier; "
    "the owner asserting the tier again, the same or another, answers it.",
    required=("system",),
    system={"type": "string", "description": "a sys_ identifier, or a candidate's number"},
)
def get_system(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import feeds

    row, view = _system_row(store, s, args["system"])
    full = store.conn.execute(
        "SELECT owner, evidence, proposed_by, proposed_at, confirmed_by, confirmed_at, "
        "retired_at FROM system WHERE id = %s",
        (row["id"],),
    ).fetchone()
    record, evidence, proposed_by, proposed_at, confirmed_by, confirmed_at, retired_at = full
    # The owner is held as a source record; it is shown as the item it is part of.
    o = reconcile.view_of_record(store, record) if record else None
    owner = _summaries(store, [o])[o] if o else None
    out = {
        "system": row["identifier"] or str(row["id"]),
        "state": row["state"],
        "owner": owner,
        "owned_by_caller": view is not None and s.answers_for(view),
        "proposed_by": proposed_by,
        "proposed_at": _t(proposed_at),
        "confirmed_by": confirmed_by,
        "confirmed_at": _t(confirmed_at),
        "retired_at": _t(retired_at),
        "members": row["members"],
    } | {
        "observed": {
            "untrusted_name": _cap(row["name"]),
            "untrusted_rule": _cap(json.dumps(row["rule"], sort_keys=True)),
            "untrusted_evidence": _cap(json.dumps(evidence, sort_keys=True)),
        }
    }
    if view is None:
        out["criticality_tiers"] = _tiers(store)
        return out
    entry = feeds._catalog(store).get(row["identifier"], (None, {}))[1]
    out["composition"] = entry.get("composition", [])
    out["attributes"] = {
        a: {k: v for k, v in got.items() if k != "value"} | _observed(value=got.get("value"))
        for a, got in (entry.get("attributes") or {}).items()
    }
    # Beside the tier its owner asserted: what Aletheia says the record of
    # real outages since then suggests (STACK 116), with Pallas's wording of
    # each tier to read it against.
    ev = stake.tier_evidence(
        store, {row["identifier"]: (entry.get("attributes") or {}).get("criticality") or {}}
    ).get(row["identifier"])
    if ev:
        out["tier_evidence"] = _tier_evidence(ev)
        out["criticality_tiers"] = _tiers(store)
    out["operated_from"] = [
        {"kind": e["kind"], "members": e["items"]} | _observed(id=e["id"])
        for e in entry.get("operator_evidence", [])
    ]
    results = controls.results(store)
    out["controls"] = [
        {"sub_control": sub, "result": r["result"], "exception": bool(r["exception"]),
         "coverage": r["coverage"], "bindings": r["bindings"],
         "unbound_classes": r["unbound_classes"]}
        for (sys_, sub), r in sorted(results.items())
        if sys_ == row["identifier"]
    ]  # fmt: skip
    return out


@tool(
    "assert_not_same",
    "Decide",
    "A person states that two records are different things: two items, or two source "
    "records (rec_, from explain_view) that Nomos has joined into one item. No identity "
    "rule and no agent's proposal joins them while it stands. The caller must answer for "
    "one of them. A person, not an agent.",
    required=("a", "b", "evidence"),
    a={"type": "string", "description": "an itm_ or per_ identifier, or a rec_ record"},
    b={"type": "string", "description": "an itm_ or per_ identifier, or a rec_ record"},
    evidence={"type": "string", "description": "what shows they differ"},
)
def assert_not_same(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    me = auth.require_person(p, "assert_not_same")
    (ra, va), (rb, vb) = _record_of(store, s, args["a"]), _record_of(store, s, args["b"])
    if ra == rb:
        raise InvalidInput("b", "a different record from `a`")
    if not (s.answers_for(va) or s.answers_for(vb)):
        raise auth.Forbidden("only someone who answers for one of them can say what it is")
    lo, hi = sorted((ra, rb))
    if store.conn.execute(
        "SELECT 1 FROM identity_link WHERE a = %s AND b = %s AND NOT same AND withdrawn_at IS NULL",
        (lo, hi),
    ).fetchone():
        raise InvalidInput("b", "already stated to be different")
    by = store.conn.execute("SELECT key FROM item WHERE id = %s", (me,)).fetchone()[0]
    with store.conn.transaction():
        link = reconcile.separate(
            store, ra, rb, by, {"asserted": True, "evidence": args["evidence"]}
        )
        decide._record(store, "assert_not_same", f"{_rec(lo)}|{_rec(hi)}", me, p.record(),
                       link=link)  # fmt: skip
    reconcile.reconcile(store)
    views = _summaries(store, [x for x in {reconcile.view_of_record(store, ra),
                                           reconcile.view_of_record(store, rb)} if x])  # fmt: skip
    return {
        "outcome": "applied",
        "a": {"record": _rec(ra), "item": views[reconcile.view_of_record(store, ra)]["id"]},
        "b": {"record": _rec(rb), "item": views[reconcile.view_of_record(store, rb)]["id"]},
        "separate": reconcile.view_of_record(store, ra) != reconcile.view_of_record(store, rb),
    }


# -- systems: proposing one, and an owner's word on what it is ---------------------------


def _rule_from(store: Store, s: Scope, rule, depth: int = 0) -> dict:
    """A membership rule as the caller gives it, with `under` naming an item,
    as Nomos keeps it, with `under` naming that item's oldest source record."""
    if not isinstance(rule, dict) or depth > 4:
        raise InvalidInput(
            "rule", "an object: {under}, {class, type?, where?}, {any: [...]} or {all: [...]}"
        )
    if "except" in rule:
        rest = {k: v for k, v in rule.items() if k != "except"}
        if not rest:
            raise InvalidInput("rule", "`except` leaves something out of another rule")
        return _rule_from(store, s, rest, depth) | {
            "except": _rule_from(store, s, rule["except"], depth + 1)
        }
    for each in ("any", "all"):
        if each in rule:
            if set(rule) != {each} or not isinstance(rule[each], list) or not rule[each]:
                raise InvalidInput("rule", f"`{each}` is a list of rules, alone")
            return {each: [_rule_from(store, s, r, depth + 1) for r in rule[each]]}
    if "under" in rule:
        if set(rule) != {"under"} or not isinstance(rule["under"], str):
            raise InvalidInput("rule", "`under` names one item, alone")
        view = authority.item(store, s, rule["under"])
        g, key = store.conn.execute(
            "SELECT dg.name, i.key FROM view_anchor a JOIN item i ON i.id = a.anchor "
            "JOIN dict_graph dg ON dg.id = i.g WHERE a.view = %s",
            (view,),
        ).fetchone()
        return {"under": {"graph": g, "key": key}}
    if set(rule) - {"class", "type", "where"}:
        raise InvalidInput("rule", "by class, type and where, `under` an item, `any` or `all`")
    if "where" in rule and not isinstance(rule["where"], dict):
        raise InvalidInput("rule", "`where` is {predicate: value}")
    if not all(isinstance(rule.get(k, ""), str) for k in ("class", "type")):
        raise InvalidInput("rule", "a class and a type are each one name")
    return dict(rule)


@tool(
    "propose_system",
    "Write",
    "A candidate system: a name, a membership rule ({under: an item}, everything part of "
    "it; {class, type?, where?}; {any: [rules]}, the union; or {all: [rules]}, what each "
    "holds; any of them with except: a rule, what to leave out), the evidence that its items belong "
    "together, and the person likely to own it. Always a proposal to that person, who "
    "confirms or corrects it; with no likely owner, whoever confirms it takes it. Places "
    "nothing until then.",
    required=("name", "rule", "evidence"),
    name={"type": "string"},
    rule={"type": "object"},
    owner={"type": "string", "description": "a per_ identifier: the likely owner"},
    evidence={"type": "string", "description": "the facts that show the items belong together"},
)
def propose_system(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    rule = _rule_from(store, s, args["rule"])
    try:
        systems._check(rule)
    except ValueError as e:
        raise InvalidInput("rule", str(e)) from e
    record = None
    if args.get("owner"):
        person = authority.item(store, s, args["owner"])
        if graph.describe(store, [person])[person]["class"] != "Person":
            raise InvalidInput("owner", "a person")
        record = store.conn.execute(
            "SELECT anchor FROM view_anchor WHERE view = %s", (person,)
        ).fetchone()[0]
    same = store.conn.execute(
        "SELECT id, state FROM system WHERE state <> 'retired' AND rule = %s ORDER BY id LIMIT 1",
        (Jsonb(rule),),
    ).fetchone()
    if same:
        ident = systems.identifier(store, same[0]) if same[1] != "candidate" else None
        raise InvalidInput("rule", f"already the rule of {ident or f'candidate {same[0]}'}")
    members = systems._members(store, rule)
    if not members:
        raise InvalidInput("rule", "holds nothing Nomos has")
    placed = {
        r[0]
        for r in store.conn.execute(
            "SELECT DISTINCT view FROM system_member WHERE view = ANY(%s)", (list(members),)
        )
    }
    id_ = decide.propose_system(
        store, p, args["name"], rule, owner=record,
        evidence={"evidence": args["evidence"], "rationale": args.get("rationale")},
    )  # fmt: skip
    to = reconcile.view_of_record(store, record) if record else None
    return {
        "outcome": "proposed",
        "system": str(id_),
        "to": _summaries(store, [to])[to] if to else None,
        "unclaimed": record is None,
        "would_hold": len(members),
        "in_no_system_now": len(members - placed),
        "not_visible": len([m for m in members if not s.sees(m)]),
    }


@tool(
    "assert_attribute",
    "Decide",
    "The system's owner states one of its catalog attributes: data_kinds (a list of names, "
    'as ["personal", "cardholder"]), hosted_in or serves (lists of ISO 3166-1 alpha-2 '
    "codes), customer_facing or contains_ai (true or false), or criticality (tier_1, "
    "tier_2 or tier_3, as list_my_actions shows Pallas's wording of each). An assertion is "
    "a source: it replaces what was inferred or observed, and nothing but another "
    "assertion replaces it. Published in the system catalog. A person, not an agent.",
    required=("system", "attribute", "value"),
    system={"type": "string", "description": "its sys_ identifier"},
    attribute={"type": "string", "enum": list(systems.ATTRIBUTES)},
    value={"type": "string", "description": 'a JSON value: ["personal"], ["DE", "IE"], true, '
           '"tier_1"'},
)  # fmt: skip
def assert_attribute(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    row, _view = _system_row(store, s, args["system"])
    if row["state"] == "candidate":
        raise InvalidInput("system", "a candidate's attributes are given as it is confirmed")
    value = proposals.value(args["value"])
    try:
        systems.check_value(args["attribute"], value)
    except ValueError as e:
        raise InvalidInput("value", str(e)) from e
    got = decide.assert_attribute(store, p, row["id"], args["attribute"], value)
    after = got["after"]
    out = {
        "outcome": "applied",
        "system": row["identifier"],
        "attribute": args["attribute"],
        "basis": after["basis"],
        "value": after["value"],
        "since": after["since"],
        "before": (
            {"basis": got["before"].get("basis"), "by": got["before"].get("by")}
            | _observed(value=got["before"].get("value"))
            if got["before"]
            else None
        ),
    }
    if "tier_version" in after:
        out["tier_version"] = after["tier_version"]
    return out


@tool(
    "amend_system",
    "Decide",
    "The system's owner changes its name or membership rule, in the forms propose_system "
    "takes: to split a system, propose the new one for what leaves, then narrow this one's "
    "rule (an item may be in both meanwhile, never in neither). Its sys_ identifier never "
    "changes, so Pallas, Aletheia and Horae keep their links; findings stay with their "
    "items; members that leave or join are published as asset.removed and asset.added. "
    "A person, not an agent.",
    required=("system",),
    system={"type": "string", "description": "its sys_ identifier"},
    name={"type": "string", "description": "a new name"},
    rule={"type": "object", "description": "a new membership rule"},
)
def amend_system(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    row, _view = _system_row(store, s, args["system"])
    if row["state"] != "confirmed":
        raise InvalidInput("system", f"{row['state']}: only a confirmed system is amended")
    name, rule = args.get("name"), None
    if name is not None and not name.strip():
        raise InvalidInput("name", "a name, not blank")
    if args.get("rule") is not None:
        rule = _rule_from(store, s, args["rule"])
        try:
            systems._check(rule)
        except ValueError as e:
            raise InvalidInput("rule", str(e)) from e
        if not systems._members(store, rule):
            raise InvalidInput("rule", "holds nothing Nomos has")
    if name is None and rule is None:
        raise InvalidInput("name", "a new name or rule, or both")
    before = _members_of(store, row["id"])
    decide.amend_system(store, p, row["id"], name=name, rule=rule)
    after = _members_of(store, row["id"])
    return {
        "outcome": "applied",
        "system": row["identifier"],
        "name": name or row["name"],
        "members": len(after),
        "left": len(before - after),
        "joined": len(after - before),
    }


def _members_of(store: Store, id_: int) -> set[int]:
    return {
        r[0] for r in store.conn.execute("SELECT view FROM system_member WHERE system = %s", (id_,))
    }


DOCUMENT_CAP = 65536  # characters of a document's body returned at once


@tool(
    "get_document",
    "Read",
    "A document by its hash: a policy or manifest an item carries as a fact (as "
    "policy_document), kept whole. Shown to anyone who may see an item that carries it. "
    "The body is the source's text, returned as it was given.",
    required=("hash",),
    hash={"type": "string", "description": "sha256:<hex>, as an item's fact gives it"},
)
def get_document(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import documents

    h = args["hash"]
    held = documents.holders(store, h, store.graph(reconcile.VIEW))
    mine = [(i, pred) for i, pred in held if s.sees(i)]
    doc = documents.get(store, h)
    if doc is None or not (mine or (s.everything and not held)):
        raise NotFound(f"no document {h} on anything you can see")
    names = _summaries(store, [i for i, _ in mine])
    body = doc["body"]
    return {
        "hash": doc["hash"],
        "media_type": doc["media_type"],
        "size": doc["size"],
        "first_seen": _t(doc["first_seen"]),
        "held_by": [names[i] | {"predicate": pred} for i, pred in mine[:PAGE]],
        "held_by_not_visible": len(held) - len(mine),
        "observed": {"untrusted_body": body[:DOCUMENT_CAP]},
        "truncated": len(body) > DOCUMENT_CAP,
    }


@tool(
    "get_instances",
    "Read",
    "The instances a template has run as: a workload's pods, each with where it ran, the "
    "version it ran, when it started, and when Nomos first and last saw it and saw it "
    "stopped. Those that ran at any time between since and until; newest first.",
    required=("item",),
    item={"type": "string", "description": "the template's itm_ identifier"},
    since={"type": "string", "description": "a date or timestamp"},
    until={"type": "string", "description": "a date or timestamp"},
    limit={"type": "integer", "description": "how many (default 50, at most 200)"},
)
def get_instances(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import instances

    view = authority.item(store, s, args["item"])
    since, until = _when("since", args.get("since")), _when("until", args.get("until"))
    if since and until and since > until:
        raise InvalidInput("until", "until is before since")
    limit = args.get("limit", PAGE)
    if not 1 <= limit <= 200:
        raise InvalidInput("limit", "between 1 and 200")
    rows, total = instances.of(store, view, since, until, limit)
    return {
        "item": args["item"],
        "instances": [
            {
                "started": _t(r["started"]),
                "first_seen": _t(r["first_seen"]),
                "last_seen": _t(r["last_seen"]),
                "stopped": _t(r["stopped"]),
                "running": r["stopped"] is None,
                "source": r["source"],
            }
            | _observed(instance=r["instance"], place=r["place"], version=r["version"])
            for r in rows
        ],
        "total": total,
        "truncated": total > len(rows),
    }


@tool(
    "propose_mapping",
    "Write",
    "Map a type a source gives without a class onto a class (of: type), or a source's own "
    "relationship onto one of the general verbs (of: predicate), with the evidence. Made at "
    "once if it opens, closes or changes no finding and replaces no mapping; otherwise a "
    "proposal to Nomos's owners, shown with its effect.",
    required=("of", "name", "to", "evidence"),
    of={"type": "string", "enum": ["type", "predicate"]},
    name={"type": "string", "description": "the type or relationship as the source names it"},
    to={"type": "string", "description": "the class, or the general verb"},
    evidence={"type": "string", "description": "what shows it, by name and value"},
)
def propose_mapping(store: Store, p: auth.Principal, s: Scope, args: dict) -> dict:
    from nomos import proposals

    try:
        pid, outcome, replaces = proposals.mapping(
            store, p, args["of"], args["name"], args["to"], args["evidence"],
            args.get("rationale"),
        )  # fmt: skip
    except proposals.ProposalError as e:
        raise InvalidInput("to" if "not a" in str(e) else "name", str(e)) from e
    prop = proposals.get(store, pid)
    return {
        "outcome": outcome,
        "proposal": proposals.ident(pid),
        "state": prop["state"],
        "of": args["of"],
        "to": args["to"],
        "replaces": replaces,
        "effect": prop["effect"],
        "decided_by": None if outcome == "applied" else proposals.decider(store, prop),
    } | _observed(name=args["name"])
