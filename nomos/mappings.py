"""The schema as data (DESIGN 5.4, STACK 87): a type no class was given for
mapped onto a class, and a source's own relationship mapped onto one of the
general verbs.

A source that reports a type it has no class for asserts it as `Unmapped`,
with the type as given. Its facts are kept; the reconciler gives its item
the class the type is mapped to, once it is. A relationship mapped onto a
verb is written into the view under the verb as well as under its own name,
so norms and searches written against the verb see it.
"""

from __future__ import annotations

from nomos import reconcile
from nomos.store import Store

UNMAPPED = "Unmapped"
# DESIGN 5.4's classes and general verbs. `owned_by` is how Nomos writes
# *owns* from the owned thing's side, as every collector does.
CLASSES = (
    "Host", "Workload", "Datastore", "Network", "Account", "Identity", "Entitlement",
    "Repository", "Artifact", "Package", "Application", "Person", "Team", "System",
)  # fmt: skip
VERBS = (
    "runs_on", "part_of", "contains", "depends_on", "connects_to", "can_access",
    "member_of", "owns", "owned_by", "has_custody_of", "manages", "built_from",
    "deployed_as",
)  # fmt: skip


class MappingError(ValueError):
    pass


def classes(store: Store) -> list[str]:
    """What a type may be mapped to: DESIGN's classes and any in use."""
    used = {
        r[0]
        for r in store.conn.execute("SELECT DISTINCT class FROM item")
        if r[0] not in (UNMAPPED, "Lead")
    }
    return sorted(set(CLASSES) | used)


def check(store: Store, kind: str, name: str, to: str) -> str | None:
    """Whether a mapping can be made; the class or verb it replaces, if any."""
    if kind == "type":
        if to not in classes(store):
            raise MappingError(f"{to}: not a class; one of {', '.join(classes(store))}")
        if not store.conn.execute(
            "SELECT 1 FROM item WHERE type = %s AND class = %s LIMIT 1", (name, UNMAPPED)
        ).fetchone():
            raise MappingError(f"no source gives {name} without a class")
        row = store.conn.execute(
            "SELECT class FROM type_mapping WHERE type = %s", (name,)
        ).fetchone()
    elif kind == "predicate":
        if to not in VERBS:
            raise MappingError(f"{to}: not a general verb; one of {', '.join(VERBS)}")
        if name in VERBS:
            raise MappingError(f"{name} is a general verb itself")
        if not store.conn.execute(
            "SELECT 1 FROM predicate_source ps JOIN dict_predicate dp ON dp.id = ps.p "
            "WHERE dp.name = %s LIMIT 1",
            (name,),
        ).fetchone():
            raise MappingError(f"no source states {name}")
        row = store.conn.execute(
            "SELECT verb FROM verb_mapping WHERE predicate = %s", (name,)
        ).fetchone()
    else:
        raise MappingError("a mapping is of a type or of a predicate")
    if row and row[0] == to:
        raise MappingError(f"{name} is mapped to {to} already")
    return row[0] if row else None


def apply(store: Store, kind: str, name: str, to: str, by: str, proposal=None) -> None:
    """Make the mapping, and have what it touches rewritten. The caller
    reconciles."""
    table, col, key = (
        ("type_mapping", "class", "type")
        if kind == "type"
        else ("verb_mapping", "verb", "predicate")
    )
    with store.conn.transaction():
        store.conn.execute(
            f"INSERT INTO {table} ({key}, {col}, by, at, proposal) VALUES (%s, %s, %s, %s, %s) "
            f"ON CONFLICT ({key}) DO UPDATE SET {col} = EXCLUDED.{col}, by = EXCLUDED.by, "
            "at = EXCLUDED.at, proposal = EXCLUDED.proposal",
            (name, to, by, store.clock(), proposal),
        )
        if kind == "type":
            touched = store.conn.execute(
                "SELECT id FROM item WHERE type = %s AND class = %s AND g <> %s",
                (name, UNMAPPED, store.graph(reconcile.VIEW)),
            ).fetchall()
        else:
            store.conn.execute(
                "INSERT INTO dict_predicate (name) VALUES (%s) ON CONFLICT DO NOTHING", (to,)
            )
            touched = store.conn.execute(
                "SELECT DISTINCT f.s FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
                "WHERE dp.name = %s AND f.o_is_item AND f.g <> %s",
                (name, store.graph(reconcile.VIEW)),
            ).fetchall()
        reconcile._queue(store, [t[0] for t in touched])


def listing(store: Store) -> dict:
    """The mappings made, and the types still given without a class."""
    return {
        "types": [
            {"type": t, "class": c, "by": b, "at": a}
            for t, c, b, a in store.conn.execute(
                "SELECT type, class, by, at FROM type_mapping ORDER BY type"
            )
        ],
        "predicates": [
            {"predicate": p, "verb": v, "by": b, "at": a}
            for p, v, b, a in store.conn.execute(
                "SELECT predicate, verb, by, at FROM verb_mapping ORDER BY predicate"
            )
        ],
        "unmapped_types": [
            {"type": t, "records": n}
            for t, n in store.conn.execute(
                "SELECT i.type, count(*) FROM item i WHERE i.class = %s AND i.g <> %s "
                "AND NOT EXISTS (SELECT 1 FROM type_mapping m WHERE m.type = i.type) "
                "GROUP BY 1 ORDER BY 1",
                (UNMAPPED, store.graph(reconcile.VIEW)),
            )
        ],
    }
