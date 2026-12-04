"""The narrower grant (DESIGN 6.8, 9.1): what should replace a grant whose
use leaves some of it unused.

A usage norm's deviation says what to keep: what was used of the grant, and
what the log could not show was unused, which cannot be dropped on its word.
This turns that into a proposal for a person. Nomos does not write policies
or roles of its own (6.8): the narrower one is written by petrify, from the
same log, and this names the command. Nor does it apply anything: narrowing
is approved by the owner of what the grant is on, and someone may need next
month what they did not use this quarter (9.1).
"""

from __future__ import annotations

from collections.abc import Callable

USAGE_NORMS = {
    "nomos.norms.usage.unused_permissions": "gcp",
    "nomos.norms.usage.unused_actions": "aws",
}


def proposals(norm: str, deviations: list[dict], name: Callable[[str], str] = str) -> list[dict]:
    """The narrower grant each deviation of a usage norm proposes; none for
    any other norm. `name` says what a view's `itm_` identifier is."""
    provider = USAGE_NORMS.get(norm)
    if not provider:
        return []
    return [
        _proposal(provider, d["narrower"] | {"on": name(d["narrower"]["on"])})
        for d in deviations
        if d.get("narrower")
    ]


def namer(store) -> Callable[[str], str]:
    """What a view item is, as a person recognises it: the key of its oldest
    source record (graph.describe)."""
    from nomos import graph

    def name(key: str) -> str:
        row = store.conn.execute("SELECT id FROM item WHERE key = %s LIMIT 1", (key,)).fetchone()
        return graph.describe(store, [row[0]])[row[0]]["label"] if row else key

    return name


def _proposal(provider: str, n: dict) -> dict:
    keep, unseen = n["keep"], n["keep_unseen"]
    member = n["to"]
    if provider == "gcp":
        what = "role"
        subject = member.split(":", 1)[1] if member.startswith("serviceAccount:") else None
    else:
        what = "policy"
        subject = member
    if not keep and not unseen:
        change = "remove"
        summary = f"Remove {n['grant']} from {member} on {n['on']}: none of it was used."
    else:
        change = "replace"
        kept = f"{len(keep)} used" + (
            f" and {len(unseen)} the log could not show" if unseen else ""
        )
        summary = (
            f"Replace {n['grant']} held by {member} on {n['on']} with a {what} of the "
            f"{kept}, dropping {n['drop']}."
        )
    out = {
        "change": change,
        "summary": summary,
        "grant": n["grant"],
        "to": member,
        "on": n["on"],
        "keep": keep,
        "keep_unseen": unseen,
        "drop": n["drop"],
        "approved_by": f"the owner of {n['on']}",
    }
    if change == "replace":
        out["write_with"] = (
            f"petrify generate LOG --subject {subject}"
            if subject
            else "petrify generate LOG --subject ACCOUNT, once for each account in the group"
        )
        out["note"] = (
            "petrify writes all the subject used, under every grant it holds; "
            "keep only what is listed here."
        )
    return out
