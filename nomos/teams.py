"""Who answers for a team (STACK 24).

A team owns things: a directory group named as a repository's owner, a
team named as a system's owner. A team cannot read a finding or answer it,
so each team may have a lead, a person, who does both for it. A lead is
named by a decision (`decide.set_team_lead`), never read from a source:
directories that speak SCIM do not say who leads a group.

In the view, a team is owned by its lead. Routing, answering and
escalation already follow an owner that is not a person to the person who
owns it, so they reach the lead with nothing more. A lead who has left is
stood in for by their manager, as any owner is.
"""

from __future__ import annotations

from nomos import answers, graph, reconcile, systems
from nomos.store import Store


def _class(store: Store, view: int) -> str:
    return store.conn.execute("SELECT class FROM item WHERE id = %s", (view,)).fetchone()[0]


def team_of(store: Store, record: int) -> int:
    """The view item of a team, from a source record of it."""
    reconcile.reconcile(store)
    row = store.conn.execute("SELECT view FROM view_of WHERE source = %s", (record,)).fetchone()
    if not row or _class(store, row[0]) != "Team":
        raise ValueError("that record is not a team")
    return row[0]


def lead(store: Store, team: int) -> int | None:
    """The person who leads a team (a view item), or None."""
    row = store.conn.execute(
        "SELECT tl.lead FROM team_lead tl JOIN view_of v ON v.source = tl.team WHERE v.view = %s",
        (team,),
    ).fetchone()
    return answers.person_of(store, row[0]) if row else None


def set_lead(store: Store, team_record: int, lead_record: int | None, by: str) -> None:
    """Name a team's lead by a source record of a person, or clear it."""
    team = team_of(store, team_record)
    # One lead per team, however many records stand for it.
    store.conn.execute(
        "DELETE FROM team_lead WHERE team IN (SELECT source FROM view_of WHERE view = %s)",
        (team,),
    )
    if lead_record is not None:
        person = answers.person_of(store, lead_record)
        if _class(store, person) != "Person":
            raise ValueError("a team's lead is a person")
        store.conn.execute(
            "INSERT INTO team_lead (team, lead, named_by, named_at) VALUES (%s, %s, %s, %s)",
            (team_record, lead_record, by, store.clock()),
        )
    systems.place(store)


def leads(store: Store) -> list[dict]:
    rows = store.conn.execute(
        "SELECT t.key, l.key, tl.named_by, tl.named_at FROM team_lead tl "
        "JOIN item t ON t.id = tl.team JOIN item l ON l.id = tl.lead ORDER BY 1"
    ).fetchall()
    return [dict(zip(("team", "lead", "named_by", "named_at"), r, strict=True)) for r in rows]


def unled(store: Store) -> list[int]:
    """Teams that own something and have no lead: what they own reaches nobody."""
    sight = graph.Sight(store, store.clock())
    teams = [i[0] for i in store.select_items(reconcile.VIEW, "Team")]
    owning = graph.edges(store, teams, [graph.OWN_OUT], "in")
    for node, froms in graph.edges(store, teams, [graph.OWN_IN], "out").items():
        owning.setdefault(node, []).extend(froms)
    out = []
    for t in teams:
        if owning.get(t) and _class(store, graph.person_behind(store, sight, t)[0]) != "Person":
            out.append(t)
    return out
