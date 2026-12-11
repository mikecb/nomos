"""The decisions people make about Nomos itself, each checked against who
may make it and recorded with how they signed in (DESIGN 10.3, 12.1, 12.3).

    adopting and retiring norms        a Nomos owner, signed in recently
    naming a norm's owner              a Nomos owner, signed in recently
    naming a team's lead               a Nomos owner, or whoever answers for
                                       the team now, signed in recently
    setting the severity rule          a Nomos owner, signed in recently
    proposing a binding                anyone signed in, an agent included
    approving, refusing or retiring    the sub-control's owner, as Pallas
      a binding; saying why a            names them, or a Nomos owner: a
      sub-control stays unbound          person, not an agent
    granting and revoking roles        a Nomos owner, signed in recently;
      (Nomos owner, auditor)             each grant is in the ledger
    granting and revoking a service's  a Nomos owner, signed in recently;
      reading of a feed                  each grant is in the ledger
    proposing a system                 anyone signed in, an agent included
    confirming a system                the person who will own it; one
                                       with no likely owner, anyone signed
                                       in, who takes it as their own
    amending or retiring a system      its owner, or a Nomos owner
    enabling or withdrawing an action  a Nomos owner, signed in recently
      (nomos/actuate.py, with stopping
      actions and lifting a stop)

The first Nomos owner is named by whoever runs Nomos (`bootstrap`), once,
while there is none. After that only a Nomos owner names another, and the
last one cannot be revoked.

Nomos's own work (collecting, evaluating, routing, and the rule that
suggests candidate systems) is not a decision and is not checked here.
"""

from __future__ import annotations

from collections.abc import Mapping

from psycopg.types.json import Jsonb

from nomos import answers, auth, controls, graph, reconcile, rules, severity, systems, teams
from nomos.auth import Forbidden, Principal
from nomos.store import Store

# An auditor reads what a Nomos owner may not: a person's use (DESIGN 6.8).
ROLES = ("nomos_owner", "auditor")


# -- the ledger -------------------------------------------------------------------------


def _record(store: Store, action: str, subject: str, by: int | None, via: dict, **detail) -> None:
    store.conn.execute(
        "INSERT INTO decision (at, action, subject, by_item, via, detail) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (store.clock(), action, subject, by, Jsonb(via), Jsonb(detail)),
    )


def ledger(store: Store, limit: int = 100) -> list[dict]:
    rows = store.conn.execute(
        "SELECT d.seq, d.at, d.action, d.subject, i.key, d.via, d.detail FROM decision d "
        "LEFT JOIN item i ON i.id = d.by_item ORDER BY d.seq DESC LIMIT %s",
        (limit,),
    )
    cols = "seq at action subject by via detail".split()
    return [dict(zip(cols, r, strict=True)) for r in rows]


def _key(store: Store, item: int) -> str:
    return store.conn.execute("SELECT key FROM item WHERE id = %s", (item,)).fetchone()[0]


# -- roles ------------------------------------------------------------------------------


def holds(store: Store, person: int | None, role: str = "nomos_owner") -> bool:
    return person is not None and bool(
        store.conn.execute(
            "SELECT 1 FROM role WHERE person = %s AND role = %s", (person, role)
        ).fetchone()
    )


def holders(store: Store, role: str = "nomos_owner") -> list[int]:
    return [r[0] for r in store.conn.execute("SELECT person FROM role WHERE role = %s", (role,))]


def _nomos_owner(store: Store, p: Principal, action: str) -> int:
    me = auth.require_person(p, action)
    if not holds(store, me):
        raise Forbidden("only a Nomos owner can do this")
    return me


def bootstrap(store: Store, record: int, by: str) -> int:
    """Name the first Nomos owner, by a record that stands for them. Only
    while there is none: it is how whoever runs Nomos hands it over."""
    return claim(store, answers.person_of(store, record), by)


def claim(store: Store, person: int, by: str) -> int:
    """Make `person` (a view item) the first Nomos owner, while there is none:
    `bootstrap` from the shell, or the setup code in the web view (STACK 100)."""
    if holders(store):
        raise Forbidden("Nomos already has an owner; ask them")
    if store.conn.execute("SELECT class FROM item WHERE id = %s", (person,)).fetchone()[0] != (
        "Person"
    ):
        raise ValueError("a Nomos owner is a person")
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO role (person, role, granted_at) VALUES (%s, 'nomos_owner', %s)",
            (person, store.clock()),
        )
        _record(store, "bootstrap", _key(store, person), None, {"kind": "operator", "by": by})
    return person


def grant(store: Store, p: Principal, record: int, role: str = "nomos_owner") -> None:
    me = _nomos_owner(store, p, "grant_role")
    if role not in ROLES:
        raise ValueError(f"no role {role}")
    person = answers.person_of(store, record)
    with store.conn.transaction():
        store.conn.execute(
            "INSERT INTO role (person, role, granted_at) VALUES (%s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (person, role, store.clock()),
        )
        _record(store, "grant_role", _key(store, person), me, p.record(), role=role)


def revoke(store: Store, p: Principal, record: int, role: str = "nomos_owner") -> None:
    me = _nomos_owner(store, p, "revoke_role")
    person = answers.person_of(store, record)
    if not holds(store, person, role):
        raise ValueError("they do not hold that role")
    if role == "nomos_owner" and holders(store) == [person]:
        raise Forbidden("the last Nomos owner cannot be revoked; grant another first")
    with store.conn.transaction():
        store.conn.execute("DELETE FROM role WHERE person = %s AND role = %s", (person, role))
        _record(store, "revoke_role", _key(store, person), me, p.record(), role=role)


# -- feed grants ------------------------------------------------------------------------


class FeedGrants(Mapping):
    """The feeds each service client is granted, read from the ledger on
    every lookup, so a grant or revocation takes effect at once. Passed to
    `auth.feed_readers` as its `readers`."""

    def __init__(self, store: Store):
        self.store = store

    def __getitem__(self, client: str) -> set[str]:
        feeds = {
            r[0]
            for r in self.store.conn.execute(
                "SELECT feed FROM feed_grant WHERE client = %s", (client,)
            )
        }
        if not feeds:
            raise KeyError(client)
        return feeds

    def __iter__(self):
        rows = self.store.conn.execute("SELECT DISTINCT client FROM feed_grant ORDER BY client")
        return iter([r[0] for r in rows])

    def __len__(self) -> int:
        return self.store.conn.execute("SELECT count(DISTINCT client) FROM feed_grant").fetchone()[
            0
        ]


def _feed(feed: str) -> str:
    from nomos import feeds

    if feed not in feeds.FEEDS:
        raise ValueError(f"no feed {feed}; Nomos publishes {', '.join(feeds.FEEDS)}")
    return feed


def _client(client: str) -> str:
    client = client.strip()
    if not client or len(client) > 200 or any(c.isspace() for c in client):
        raise ValueError("a client is the identity provider's client id")
    return client


def grant_feed(store: Store, p: Principal, client: str, feed: str) -> bool:
    """Let a service client read a feed. False if it already could."""
    me = _nomos_owner(store, p, "grant_feed")
    client, feed = _client(client), _feed(feed)
    with store.conn.transaction():
        done = store.conn.execute(
            "INSERT INTO feed_grant (client, feed, granted_at) VALUES (%s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (client, feed, store.clock()),
        ).rowcount
        if done:
            _record(store, "grant_feed", f"client:{client}", me, p.record(), feed=feed)
    return bool(done)


def revoke_feed(store: Store, p: Principal, client: str, feed: str) -> None:
    me = _nomos_owner(store, p, "revoke_feed")
    client, feed = _client(client), _feed(feed)
    with store.conn.transaction():
        gone = store.conn.execute(
            "DELETE FROM feed_grant WHERE client = %s AND feed = %s", (client, feed)
        ).rowcount
        if not gone:
            raise ValueError(f"{client} is not granted {feed}")
        _record(store, "revoke_feed", f"client:{client}", me, p.record(), feed=feed)


def record_feed_readers(store: Store, readers: dict[str, set[str]], by: str) -> list[str]:
    """Record the grants named in NOMOS_FEED_READERS that the ledger does not
    hold yet, as made by whoever runs Nomos, as `bootstrap` records the
    first owner. Removing one from the setting revokes nothing: a Nomos
    owner revokes it (`nomos revoke-feed`). Returns what was recorded."""
    done = []
    with store.conn.transaction():
        for client in sorted(readers):
            for feed in sorted(readers[client]):
                _feed(feed)
                added = store.conn.execute(
                    "INSERT INTO feed_grant (client, feed, granted_at) VALUES (%s, %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (_client(client), feed, store.clock()),
                ).rowcount
                if added:
                    _record(
                        store,
                        "grant_feed",
                        f"client:{client}",
                        None,
                        {"kind": "operator", "by": by, "from": "NOMOS_FEED_READERS"},
                        feed=feed,
                    )
                    done.append(f"{client}={feed}")
    return done


def feed_grants(store: Store) -> list[dict]:
    rows = store.conn.execute(
        "SELECT client, feed, granted_at FROM feed_grant ORDER BY client, feed"
    )
    return [{"client": c, "feed": f, "granted_at": at} for c, f, at in rows]


# -- norms ------------------------------------------------------------------------------


def adopt_norms(store: Store, p: Principal, norms: list[rules.Norm]) -> dict[str, list[str]]:
    me = _nomos_owner(store, p, "adopt_norms")
    with store.conn.transaction():
        done = rules.adopt(store, norms, _key(store, me))
        for what in ("adopted", "changed"):
            for name in done[what]:
                version = next(n.version for n in norms if n.name == name)
                _record(store, "adopt_norm", name, me, p.record(), version=version, how=what)
    return done


def retire_norm(store: Store, p: Principal, name: str) -> bool:
    me = _nomos_owner(store, p, "retire_norm")
    with store.conn.transaction():
        done = rules.retire(store, name)
        if done:
            _record(store, "retire_norm", name, me, p.record())
    return done


def set_norm_owner(store: Store, p: Principal, name: str, record: int) -> None:
    me = _nomos_owner(store, p, "set_norm_owner")
    with store.conn.transaction():
        answers.set_norm_owner(store, name, record, _key(store, me))
        owner = answers.person_of(store, record)
        _record(store, "set_norm_owner", name, me, p.record(), owner=_key(store, owner))


# -- teams ------------------------------------------------------------------------------


def set_team_lead(store: Store, p: Principal, team_record: int, lead_record: int | None) -> None:
    """Name who answers for a team, or clear it. A Nomos owner may, and so
    may the team's lead, to hand it on."""
    me = auth.require_person(p, "set_team_lead")
    team = teams.team_of(store, team_record)
    current = teams.lead(store, team)
    # A lead who has left is stood in for, here as for their findings.
    answerable = current is not None and me in (current, graph.stand_in(store, current)[0])
    if not answerable and not holds(store, me):
        raise Forbidden("only the team's lead, or a Nomos owner, can name its lead")
    with store.conn.transaction():
        teams.set_lead(store, team_record, lead_record, _key(store, me))
        lead = teams.lead(store, team)
        _record(
            store,
            "set_team_lead",
            _key(store, team),
            me,
            p.record(),
            lead=_key(store, lead) if lead else None,
        )


def set_severity_rule(store: Store, p: Principal, reason: str, steps: int) -> None:
    """How many steps a reason raises a finding's severity (DESIGN 7.2)."""
    me = _nomos_owner(store, p, "set_severity_rule")
    with store.conn.transaction():
        severity.set_rule(store, reason, steps, _key(store, me))
        _record(store, "set_severity_rule", reason, me, p.record(), steps=steps)


# -- bindings ---------------------------------------------------------------------------


def propose_binding(
    store: Store, p: Principal, sub_control: str, class_: str, norms: list[str], why: str
) -> str:
    """Anyone signed in may propose, an agent included: proposing binds nothing."""
    if p.kind == "service" or (p.person is None and p.job is None):
        raise Forbidden("a binding is proposed by a person, their agent or a platform agent")
    by = p.actor or _key(store, p.person)
    with store.conn.transaction():
        b, v = controls.propose(store, sub_control, class_, norms, why, by)
        _record(
            store, "propose_binding", controls.bnd(b), p.person, p.record(),
            version=v, sub_control=sub_control, class_=class_, norms=sorted(norms),
        )  # fmt: skip
    return controls.bnd(b)


def _sub_control_owner(store: Store, p: Principal, sub_control: str, action: str) -> int:
    me = auth.require_person(p, action)
    if me not in controls.sub_control_owners(store, sub_control) and not holds(store, me):
        raise Forbidden("only the sub-control's owner in Pallas, or a Nomos owner, can do this")
    return me


def decide_binding(store: Store, p: Principal, b: int, approve: bool) -> int:
    sub = controls.binding(store, b)["sub_control"]
    me = _sub_control_owner(store, p, sub, "decide_binding")
    with store.conn.transaction():
        v = controls.decide(store, b, approve, me)
        action = "approve_binding" if approve else "refuse_binding"
        _record(store, action, controls.bnd(b), me, p.record(), version=v)
    return v


def retire_binding(store: Store, p: Principal, b: int) -> int:
    sub = controls.binding(store, b)["sub_control"]
    me = _sub_control_owner(store, p, sub, "retire_binding")
    with store.conn.transaction():
        v = controls.retire(store, b, me)
        _record(store, "retire_binding", controls.bnd(b), me, p.record(), version=v)
    return v


def mark_unbindable(store: Store, p: Principal, sub_control: str, reason: str | None) -> None:
    me = _sub_control_owner(store, p, sub_control, "mark_unbindable")
    with store.conn.transaction():
        controls.mark_unbindable(store, sub_control, reason, me)
        _record(store, "mark_unbindable", sub_control, me, p.record(), reason=reason)


# -- systems ----------------------------------------------------------------------------


def _system(store: Store, id_: int) -> tuple:
    row = store.conn.execute("SELECT state, owner FROM system WHERE id = %s", (id_,)).fetchone()
    if not row:
        raise ValueError(f"no system {id_}")
    return row


def propose_system(
    store: Store, p: Principal, name: str, rule: dict, owner: int | None = None, evidence=None
) -> int:
    """Anyone signed in may propose, an agent included: proposing places nothing."""
    by = p.actor or (_key(store, p.person) if p.person else p.subject)
    id_ = systems.propose(store, name, rule, by, owner=owner, evidence=evidence)
    _record(store, "propose_system", f"system:{id_}", p.person, p.record(), name=name)
    return id_


def confirm_system(
    store: Store,
    p: Principal,
    id_: int,
    owner: int | None = None,
    name: str | None = None,
    rule: dict | None = None,
    attributes: dict | None = None,
) -> str:
    """The owner confirms: whoever confirms is the person who will own it,
    whether they take the proposed owner or name themselves (DESIGN 6.5).
    A candidate with no likely owner (a UniFi site's: UniFi records none)
    is taken by whoever confirms it, unless they name another record of
    themselves."""
    me = auth.require_person(p, "confirm_system")
    state, proposed = _system(store, id_)
    record = owner or proposed
    if record is None:
        mine = reconcile.records(store, [me]).get(me)
        if not mine:
            raise ValueError(f"system {id_} has no owner to confirm it with")
        record = owner = mine[0][0]
    if answers.person_of(store, record) != me:
        raise Forbidden("a system is confirmed by the person who will own it")
    with store.conn.transaction():
        key = systems.confirm(
            store, id_, _key(store, me), owner=owner, name=name, rule=rule, attributes=attributes
        )
        _record(store, "confirm_system", key, me, p.record(), system=id_)
    return key


def _owner_or_nomos_owner(store: Store, p: Principal, id_: int, action: str) -> int:
    me = auth.require_person(p, action)
    _, owner = _system(store, id_)
    if (owner is None or answers.person_of(store, owner) != me) and not holds(store, me):
        raise Forbidden("only the system's owner, or a Nomos owner, can do this")
    return me


def amend_system(store: Store, p: Principal, id_: int, **changes) -> None:
    me = _owner_or_nomos_owner(store, p, id_, "amend_system")
    with store.conn.transaction():
        systems.amend(store, id_, _key(store, me), **changes)
        _record(
            store,
            "amend_system",
            systems.identifier(store, id_) or f"system:{id_}",
            me,
            p.record(),
            changed=sorted(k for k, v in changes.items() if v is not None),
        )


def assert_attribute(store: Store, p: Principal, id_: int, attribute: str, value) -> dict:
    """The system's owner, or a Nomos owner, states one catalog attribute.
    It replaces whatever was held, asserted or not. Returns what was held
    before and what is held now."""
    me = _owner_or_nomos_owner(store, p, id_, "assert_attribute")
    state, _ = _system(store, id_)
    if state != "confirmed":
        raise ValueError(
            f"system {id_} is {state}: only a confirmed system's attributes are stated"
        )
    systems.check_value(attribute, value)
    before = (
        store.conn.execute("SELECT attributes FROM system WHERE id = %s", (id_,)).fetchone()[0]
        or {}
    ).get(attribute)
    with store.conn.transaction():
        systems.amend(
            store, id_, _key(store, me),
            attributes={attribute: {"value": value, "basis": "asserted"}},
        )  # fmt: skip
        _record(
            store,
            "assert_attribute",
            systems.identifier(store, id_) or f"system:{id_}",
            me,
            p.record(),
            attribute=attribute,
            value=value,
            before=before,
        )
    after = store.conn.execute("SELECT attributes FROM system WHERE id = %s", (id_,)).fetchone()
    return {"before": before, "after": after[0][attribute]}


def retire_system(store: Store, p: Principal, id_: int) -> None:
    me = _owner_or_nomos_owner(store, p, id_, "retire_system")
    with store.conn.transaction():
        systems.retire(store, id_, _key(store, me))
        _record(
            store,
            "retire_system",
            systems.identifier(store, id_) or f"system:{id_}",
            me,
            p.record(),
        )
