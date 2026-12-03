"""Exports for tools outside the family (DESIGN 11.3, FEEDS 5 and 7).

Two representations of what the feeds already publish, built from the
feeds' own snapshots, so that they say no more than the feeds do (findings
about a person's own required items are left out there, and so here) and
can be taken as of any recorded time:

    oscal(store)   control results as one OSCAL assessment-results document
                   (OSCAL 1.1.3)
    ocsf(store)    findings as OCSF Compliance Finding events (OCSF 1.4.0)

Neither is a feed in the sense of FEEDS 2: no cursor, no change log. The
siblings read the feeds.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from nomos import feeds
from nomos.store import Store

OSCAL_VERSION = "1.1.3"
OCSF_VERSION = "1.4.0"
NS = "https://github.com/mikecb/nomos/ns/oscal"  # Nomos's namespace for OSCAL props
_ROOT = uuid.UUID("6f9e3a52-2c1d-4c8e-9b0a-6e6f6d6f7301")  # names every uuid made here


def _uuid(*parts: object) -> str:
    """The same uuid for the same thing in every export, so that one export
    can be compared with another."""
    return str(uuid.uuid5(_ROOT, "/".join(str(p) for p in parts)))


def _records(
    store: Store, feed: str, as_of: datetime | None, ended: bool = False
) -> tuple[list[dict], str, str]:
    """The feed's current records (and those that have ended, if asked),
    its cursor, and the time it was last written, which is the time an
    export of it speaks for."""
    lines = feeds.snapshot(store, feed, as_of)
    *body, trailer = lines
    at = max((x["recorded_at"] for x in body), default=None)
    at = at or feeds._t(as_of or store.clock())
    return [x for x in body if ended or x["op"] != "retire"], trailer["cursor"], at


# -- OSCAL ---------------------------------------------------------------------------


def oscal(store: Store, as_of: datetime | None = None) -> dict:
    """One OSCAL assessment-results document, with one result.

    - Each sub-control expected of a system is a reviewed control.
    - Each evidence entry (a norm behind a result) is an observation.
    - Each system and sub-control that conforms or deviates is a finding,
      targeting the sub-control, `satisfied` or `not-satisfied`.
    - One that is unknown, partial or unbound is not a finding: OSCAL's
      status has no third value, and none of the three is a pass or a
      failure. They are listed in the result's remarks, and each pair's
      result is a property of the result, so nothing is dropped.
    """
    records, cursor, at = _records(store, "control-results", as_of)
    observations, findings, props, undecided = [], [], [], []
    for line in records:
        system, sub = line["key"]["system"], line["key"]["sub_control"]
        r = line["record"]
        props.append(
            {"name": "control-result", "ns": NS, "value": r["result"],
             "remarks": f"{system} {sub}"}
        )  # fmt: skip
        related = []
        for ev in r["evidence"]:
            oid = _uuid("observation", system, sub, ev["norm"], ev["norm_version"], cursor)
            related.append({"observation-uuid": oid})
            obs = {
                "uuid": oid,
                "title": f"{ev['norm']} on {system}",
                "description": f"Norm {ev['norm']} (version {ev['norm_version']}) evaluated "
                f"on the items of {system} that {sub} is bound for.",
                "props": [
                    {"name": "system", "ns": NS, "value": system},
                    {"name": "norm", "ns": NS, "value": ev["norm"]},
                    *({"name": "source", "ns": NS, "value": s} for s in ev["sources"]),
                    *({"name": "finding", "ns": NS, "value": f} for f in ev["findings"]),
                ],
                "methods": ["TEST"],
                "types": ["control-objective"],
                "collected": ev.get("observed_at") or r["evaluated_at"] or at,
            }
            observations.append(obs)
        if r["result"] not in ("conforms", "deviates"):
            undecided.append(f"{system} {sub}: {r['result']}")
            continue
        state = "satisfied" if r["result"] == "conforms" else "not-satisfied"
        finding = {
            "uuid": _uuid("finding", system, sub, cursor),
            "title": f"{sub} on {system}",
            "description": f"{sub} {r['result']} on {system}, since {r['since']}.",
            "props": [
                {"name": "system", "ns": NS, "value": system},
                {"name": "in-scope", "ns": NS, "value": str(r["coverage"]["in_scope"])},
                {"name": "deviating", "ns": NS, "value": str(r["coverage"]["deviating"])},
                {"name": "unknown", "ns": NS, "value": str(r["coverage"]["unknown"])},
                *(
                    [{"name": "exception", "ns": NS, "value": r["exception"]}]
                    if r["exception"]
                    else []
                ),
            ],  # fmt: skip
            "target": {
                "type": "objective-id",
                "target-id": sub,
                "status": {"state": state},
            },
        }
        if related:
            finding["related-observations"] = related
        findings.append(finding)

    subs = sorted({line["key"]["sub_control"] for line in records})
    result = {
        "uuid": _uuid("result", cursor),
        "title": "Nomos control results",
        "description": "Every system and sub-control Pallas expects, as Nomos found it.",
        "start": at,
        "props": props or [{"name": "control-result", "ns": NS, "value": "none"}],
        "reviewed-controls": {
            "control-selections": [
                {"include-controls": [{"control-id": s} for s in subs]}
                if subs
                else {"include-all": {}}
            ]
        },
    }
    if observations:
        result["observations"] = observations
    if findings:
        result["findings"] = findings
    if undecided:
        result["remarks"] = (
            "Neither satisfied nor not satisfied, and so not findings: " + "; ".join(undecided)
        )
    return {
        "assessment-results": {
            "uuid": _uuid("assessment-results", cursor),
            "metadata": {
                "title": "Nomos control results",
                "last-modified": at,
                "version": cursor,
                "oscal-version": OSCAL_VERSION,
                "remarks": f"Consistent with Nomos's feeds at cursor {cursor}.",
            },
            # Nomos keeps no assessment plan: what is assessed is what Pallas expects.
            "import-ap": {"href": "#nomos-no-assessment-plan"},
            "results": [result],
        }
    }


# -- OCSF ----------------------------------------------------------------------------

SEVERITY_ID = {"low": 2, "medium": 3, "high": 4, "critical": 5}
# Finding state to OCSF's finding status, and to the activity a snapshot shows.
STATUS_ID = {"open": 1, "acknowledged": 2, "remediating": 2, "waived": 3, "resolved": 4}
ACTIVITY_ID = {"open": 1, "resolved": 3}  # anything else is an update
CLASS_UID, CATEGORY_UID = 2003, 2  # Compliance Finding, in Findings


def _ms(text: str | None) -> int | None:
    if not text:
        return None
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)


def ocsf(store: Store, as_of: datetime | None = None) -> list[dict]:
    """One OCSF Compliance Finding event per finding, in its current state.
    A resolved finding is a Close."""
    records, _cursor, _at = _records(store, "findings", as_of, ended=True)
    out = []
    for line in records:
        f, r = line["key"]["finding"], line["record"]
        activity = ACTIVITY_ID.get(r["state"], 2)
        event = {
            "activity_id": activity,
            "category_uid": CATEGORY_UID,
            "class_uid": CLASS_UID,
            "type_uid": CLASS_UID * 100 + activity,
            "time": _ms(line["recorded_at"]),
            "severity_id": SEVERITY_ID[r["severity"]["effective"]],
            "status_id": STATUS_ID[r["state"]],
            "metadata": {
                "version": OCSF_VERSION,
                "product": {"name": "Nomos", "vendor_name": "Nomos"},
                "uid": f"{f}@{line['cursor']}",
            },
            "finding_info": {
                "uid": f,
                "title": r["norm"]["title"],
                "created_time": _ms(r["opened_at"]),
                "modified_time": _ms(r["state_since"]),
                "types": [r["kind"]],
                **({"related_events_uid": r["group"]} if r["group"] else {}),
            },
            "compliance": {
                "standards": [f"nomos:{r['norm']['origin']}"],
                "control": r["norm"]["id"],
                "requirements": r["sub_controls"],
                "status_id": 1 if r["state"] == "resolved" else 3,
            },
            "resources": [
                {"uid": i["item"], "type": i["class"], "labels": [i["type"]]} for i in r["items"]
            ],
            "unmapped": {
                "severity": r["severity"],
                "system": r["system"],
                "resolved_by": r["resolved_by"],
            },
        }
        if r["system"]:
            event["resources"].append({"uid": r["system"], "type": "System"})
        out.append(event)
    return out
