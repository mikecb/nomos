# Nomos — Feeds

Status: draft v0.3 · 2026-12-02 · companion to [DESIGN.md](DESIGN.md) and
[STACK.md](STACK.md)

This file specifies what Nomos publishes, so that readers can be written
against it. It also states what Nomos expects of the feeds it reads; those
are specified by their publisher, and where the two disagree the publisher's
file wins.

The three siblings publish feeds in one shape, set out in Pallas's
[FEED-CONVENTION.md](https://github.com/mikecb/pallas/blob/main/FEED-CONVENTION.md).
Section 2 is that convention as Nomos implements it. What the records
contain (sections 3 to 7) is Nomos's to define.

Nothing here is built, and no reader exists yet. The format is version 1 in
draft: it can change freely until the first reader is written. The catalog,
in Nomos's second phase, is the first feed built.

## 1. Feeds

| Feed | One record per | Readers |
|---|---|---|
| `catalog` | system | Pallas |
| `control-results` | system and sub-control | Pallas, Aletheia |
| `control-tests` | system, sub-control and week | Aletheia |
| `findings` | finding | Aletheia |
| `inventory-changes` | event | Aletheia |

Nomos calls nobody. A reader pulls, on its own schedule.

`control-tests` is not in the convention's list of feeds. It is the same
results as `control-results`, counted at a fixed rate for a reader that
counts tests (section 5).

## 2. Conventions

### 2.1 The two endpoints

Every feed is two read-only HTTPS endpoints that return JSON Lines: one JSON
object per line, UTF-8.

```
GET /feeds/v1/{feed}/snapshot               every current record
GET /feeds/v1/{feed}/snapshot?as_of=DATE    the records as of that date
GET /feeds/v1/{feed}/changes?after=CURSOR   every change after that cursor, in order
```

There is nothing else: no manifest, no query parameters beyond these, no
other carrier. A feed endpoint accepts no writes. Anything a sibling needs
Nomos to change is asked of a person, in Nomos.

### 2.2 The line

Every line, in a snapshot or in changes:

```json
{"feed": "catalog", "v": 1, "cursor": "48211", "op": "upsert",
 "recorded_at": "2026-12-02T09:14:07Z", "effective_at": "2026-12-02T09:14:07Z",
 "key": {"system": "sys_01JE6Z3K8Q"}, "record": { }}
```

| Field | Meaning |
|---|---|
| `feed` | Feed name |
| `v` | Schema version. On every line |
| `cursor` | The position of this change in Nomos's record. Opaque and ordered: a reader stores it and hands it back, and does no arithmetic on it. In Nomos it is the ledger sequence number of the change that produced the line |
| `op` | `upsert`: the record replaces any earlier one with the same key. `retire`: the thing has ended; its last record is repeated, marked as ended |
| `recorded_at` | When Nomos held this as current |
| `effective_at` | When it became true, where that differs |
| `key` | What identifies the record within the feed |
| `record` | The feed's own fields (sections 3 to 7) |

### 2.3 The rules

The nine rules of the convention, as they hold here.

1. **Cursor.** A reader keeps the last cursor it processed and asks for what
   came after.
2. **Repeatable.** Asking again from an old cursor returns the same lines.
   Changes are never rewritten: a correction is a later line with the same
   key.
3. **No gap.** A snapshot ends with a trailer line,
   `{"feed": "catalog", "v": 1, "trailer": true, "cursor": "48211", "count": 1873}`,
   naming the cursor the snapshot is consistent with. A reader takes a
   snapshot and follows changes from that cursor. An as-of snapshot names
   the last cursor at or before its date.
4. **As of a date.** A snapshot can be asked for as of any past date. The
   date is in recorded time: what Nomos would have published then.
   Corrections made later do not appear in it.
5. **Schema version.** Within a version, fields are added and never
   repurposed or removed, and readers ignore fields they do not know. A
   change of meaning, a removal, or a new value in a closed set is a new
   version, served beside the old for a stated period.
6. **Absent is said.** Every field of a record is present on every line. A
   value Nomos does not have is `null`; it is never left out and never
   defaulted. Where "none" and "not known" differ and the difference
   matters, the record says which: catalog attributes carry a `basis`
   (section 3), and a result that could not be reached is `unknown` or
   `unbound`, not a missing line.
7. **Retired, not deleted.** A record that ends stays in snapshots, marked
   as ended, so a reader that was offline still learns of it.
8. **Authentication.** A reader is a service identity from the company's
   identity provider, presenting a bearer token, granted one feed at a time.
9. **No writes.**

Three things follow from Nomos's own design and add to these.

- **Complete.** The changes after a cursor, applied to the snapshot at that
  cursor, give the later snapshot. This is tested (STACK 12).
- **Idempotent.** Applying a line twice changes nothing.
- **Retention.** Feed history is kept in full. The thinning of high-churn
  facts (DESIGN 5.6) does not reach it.

### 2.4 Identifiers

| Thing | Form | Assigned by | Stable |
|---|---|---|---|
| System | `sys_` and an opaque suffix | Nomos, at confirmation | For ever, through renames, changes of owner and membership, and retirement |
| Sub-control, common control, exception | opaque strings | Pallas | As Pallas says |
| Finding | `fnd_…` | Nomos | For the life of the finding; a recurrence after closing is a new finding that names the old |
| Norm, binding | `nrm_…`, `bnd_…`, each with a version number | Nomos | The id for ever; the version rises on each change |
| Item | `itm_…` | Nomos | Until an identity link is undone, which is published as a change |
| Person | the subject identifier and verified email from the company directory | the directory | As the directory says |

The key the three platforms share is the pair of system and sub-control.

### 2.5 People

No feed carries a fact about a person. People appear only as owners and
approvers. A control about people ("everyone with production access has
completed the training") is published as a result for a system and a
sub-control, with counts, never names.

## 3. `catalog`

One record per confirmed system. Candidate systems an owner has not
confirmed are not published.

```json
{"feed": "catalog", "v": 1, "cursor": "48211", "op": "upsert",
 "recorded_at": "2026-12-02T09:14:07Z", "effective_at": "2026-12-02T09:14:07Z",
 "key": {"system": "sys_01JE6Z3K8Q"},
 "record": {
   "name": "Payments platform",
   "status": "active",
   "confirmed_at": "2026-11-20T15:02:11Z",
   "retired_at": null,
   "owner": {"subject": "00u1a2b3c4", "email": "owner@example.com",
             "basis": "asserted", "since": "2026-11-20T15:02:11Z"},
   "attributes": {
     "data_kinds": {"value": ["personal", "cardholder"], "basis": "asserted",
                    "by": "owner@example.com", "since": "2026-11-20T15:02:11Z"},
     "hosted_in": {"value": ["DE", "IE"], "basis": "observed",
                   "sources": ["aws", "gcp"], "since": "2026-11-03T00:00:00Z"},
     "serves": {"value": null, "basis": "absent"},
     "customer_facing": {"value": true, "basis": "inferred",
                         "sources": ["aws"], "since": "2026-11-28T06:40:00Z"},
     "criticality": {"value": "tier_1", "basis": "asserted",
                     "by": "owner@example.com", "since": "2026-11-20T15:02:11Z"},
     "contains_ai": {"value": false, "basis": "asserted",
                     "by": "owner@example.com", "since": "2026-11-20T15:02:11Z"}
   },
   "composition": [{"class": "Workload", "count": 212},
                   {"class": "Datastore", "count": 9},
                   {"class": "Repository", "count": 31}],
   "operator_evidence": [
     {"kind": "aws_organization", "id": "o-abc123", "items": 187},
     {"kind": "gcp_billing_account", "id": "0X0X0X-0X0X0X-0X0X0X", "items": 34},
     {"kind": "entra_tenant", "id": "…", "items": 12}]
 }}
```

| Field | Meaning |
|---|---|
| `name` | For display. Not a key; it can change |
| `status` | `active` or `retired`. `retired_at` is null until it is retired |
| `owner` | The accountable person, with how Nomos knows |
| `attributes` | Each attribute as a value with its basis (below). Every attribute in the table is always present |
| `composition` | The classes of item in the system, with counts. Tells a reader what kinds of thing a sub-control could be relevant to |
| `operator_evidence` | The cloud organisations, billing accounts and tenants the system's items sit in, with how many items in each. Evidence for the legal entity that operates the system, which Pallas decides |

Attributes:

| Attribute | Value |
|---|---|
| `data_kinds` | Set of: `personal`, `cardholder`, `health`, `financial_reporting`. Open to more |
| `hosted_in` | Set of ISO 3166-1 alpha-2 codes |
| `serves` | Set of ISO 3166-1 alpha-2 codes |
| `customer_facing` | Boolean |
| `criticality` | One of `tier_1`, `tier_2`, `tier_3`; `tier_1` is the most critical |
| `contains_ai` | Boolean. Whether the system contains or is an AI system, and nothing more: its role and class under the EU AI Act are legal judgements, held in Pallas |

Basis:

| `basis` | Meaning | A reader should |
|---|---|---|
| `asserted` | The owner said so in Nomos. `by` and `since` say who and when | treat as settled |
| `observed` | Read directly from a source that is authoritative for it. `sources` names them | treat as settled |
| `inferred` | Concluded by a rule or an agent from other facts | treat as provisional until asserted |
| `absent` | Nomos does not know. `value` is null | not read as "no" or as an empty set |

An empty set with basis `asserted` means the owner says there is none. That
is different from `absent`.

Criticality is only ever `asserted` or `absent`.

## 4. `control-results`

One record per system and sub-control that Pallas's feed says is expected.
It is the current answer; the history is the change log.

```json
{"feed": "control-results", "v": 1, "cursor": "910442", "op": "upsert",
 "recorded_at": "2026-12-02T10:05:00Z", "effective_at": "2026-12-02T09:58:31Z",
 "key": {"system": "sys_01JE6Z3K8Q", "sub_control": "CC-ENC-01.2"},
 "record": {
   "result": "deviates",
   "since": "2026-12-02T09:58:31Z",
   "evaluated_at": "2026-12-02T10:05:00Z",
   "exception": "EXC-2026-0141",
   "bindings": [{"binding": "bnd_7Q2", "version": 3, "class": "Datastore",
                 "result": "deviates"},
                {"binding": "bnd_7Q4", "version": 1, "class": "Workload",
                 "result": "conforms"}],
   "coverage": {"in_scope": 221, "evaluated": 219, "deviating": 2, "unknown": 2},
   "evidence": [{"norm": "nrm_4KD", "norm_version": 5, "sources": ["aws"],
                 "observed_at": "2026-12-02T09:58:31Z",
                 "findings": ["fnd_9M1X", "fnd_9M1Y"]}],
   "unbound_reason": null,
   "unbound_classes": []
 }}
```

| Field | Meaning |
|---|---|
| `result` | See below |
| `since` | When the result last changed |
| `evaluated_at` | When it was last confirmed |
| `exception` | Pallas's exception identifier, where its feed names one for this pair; otherwise null. The result is still sent as it is; showing it as excepted is the reader's |
| `bindings` | The bindings that apply, one per class of item in the system that the sub-control is bound for, each with its own result |
| `coverage` | Of the items in scope, how many were evaluated, deviate, and could not be evaluated |
| `evidence` | The norms behind the result, the sources that observed the facts, when, and the findings open against them |
| `unbound_reason` | Null unless `result` is `unbound` or `partial`: `no_binding` (none written yet), `too_vague` (returned to its owner in Pallas), `no_source` (needs a source Nomos does not read) |

| `result` | Meaning |
|---|---|
| `conforms` | Every norm in every applicable binding conforms on current, covered facts |
| `deviates` | At least one does not |
| `unknown` | None deviates, and at least one could not be evaluated. Never a pass |
| `partial` | Every binding that exists conforms, and the system contains a class the sub-control is relevant to for which no binding exists. Never a pass |
| `unbound` | No binding exists for any class in the system |

They are tested in that order of precedence: a deviation anywhere is
`deviates` whatever else is missing; then `unknown`; then `partial`.
`partial` is separate from `unbound` so that a control checked on a
system's databases and not yet on its disks can be told from one nobody
checks at all, and separate from `unknown` so that "no check written" is
not confused with "could not see". The `bindings` list shows which classes
are covered, and `unbound_classes` names the ones that are not.

A sub-control about people publishes counts in `coverage` and no finding
that names a person.

## 5. `control-tests`

`control-results` changes whenever the answer changes, which may be many
times a day or not for a year. Neither is a count of tests. Aletheia updates
a control's reliability from tests passed and failed, and needs a rate that
does not depend on how often Nomos happens to evaluate.

So Nomos publishes one verdict per system, sub-control and week. A week is
an ISO 8601 week in UTC, Monday to Sunday.

A week and not a day because consecutive days are barely independent: a
control that held on Tuesday will nearly always hold on Wednesday, and
counting both as evidence would make Aletheia surer of a control than
anything observed justifies. A week is still an approximation of an
independent test, and a deliberately slow one.

```json
{"feed": "control-tests", "v": 1, "cursor": "77120", "op": "upsert",
 "recorded_at": "2026-12-07T00:10:00Z", "effective_at": "2026-11-30T00:00:00Z",
 "key": {"system": "sys_01JE6Z3K8Q", "sub_control": "CC-ENC-01.2",
         "week": "2026-W49"},
 "record": {"verdict": "fail", "deviating_seconds": 50489,
            "unknown_seconds": 0, "partial_seconds": 0, "excepted": true}}
```

| `verdict` | Condition | As a test |
|---|---|---|
| `pass` | conformed for the whole week | a test passed |
| `fail` | deviated at any time in the week | a test failed |
| `partial` | never deviated; `partial` for some of the week | not a test of the whole control; the reader decides whether to count it at all |
| `unknown` | never deviated; unknown or unbound for some of the week | not a test; updates nothing |

The seconds let a reader that wants a finer measure have one. `excepted`
says a Pallas exception covered the week or part of it; it is still a fail.

A week is published once it has ended. A sub-control that became expected
part-way through a week gets its first verdict for the first full week. If
a later correction changes a week (an identity link undone, a source's late
data), the record is published again with the same key, and a reader
replays as it would any correction.

A weekly verdict is slow to show that a control has broken. That is what
`control-results` and `findings` are for: they change at once, and Aletheia
reads them as signals. The verdict is only the unit for counting.

## 6. `findings`

One record per finding, at every change of state.

```json
{"feed": "findings", "v": 1, "cursor": "3304518", "op": "upsert",
 "recorded_at": "2026-12-02T10:05:00Z", "effective_at": "2026-12-02T09:58:31Z",
 "key": {"finding": "fnd_9M1X"},
 "record": {
   "kind": "deviating",
   "state": "open",
   "state_since": "2026-12-02T10:05:00Z",
   "opened_at": "2026-12-02T10:05:00Z",
   "norm": {"id": "nrm_4KD", "version": 5,
            "title": "Datastores are encrypted with a company-managed key",
            "origin": "cis"},
   "severity": {"base": "high", "effective": "critical",
                "raised_for": ["outside_obligation", "tier_1_system"]},
   "system": "sys_01JE6Z3K8Q",
   "items": [{"item": "itm_5TQ0", "class": "Datastore", "type": "aws_rds_instance"}],
   "sub_controls": ["CC-ENC-01.2"],
   "cause": {"kind": "fact_change", "at": "2026-12-02T09:58:31Z",
             "actor_kind": "pipeline"},
   "group": "fgr_22A",
   "waiver": null,
   "remediation": null,
   "resolved_at": null,
   "resolved_by": null
 }}
```

| Field | Values |
|---|---|
| `kind` | `missing`, `unexpected`, `deviating`, `unowned`, `unplaced`, `inventory` |
| `state` | `open`, `acknowledged`, `remediating`, `waived`, `resolved` |
| `norm.origin` | `person`, `pallas`, `declaration`, `cis`, `baseline` |
| `severity` | `base` from the norm's owner; `effective` after the raising rule; `raised_for` says why |
| `system` | The system the items belong to; null for unplaced items |
| `items` | Identifier, class and type. No names, no configuration |
| `sub_controls` | The sub-controls this norm is bound to for this system, if any |
| `cause.kind` | `fact_change`, `norm_change`, `coverage_arrived` |
| `cause.actor_kind` | `person`, `pipeline`, `nomos`, `unknown`. Never who |
| `group` | Findings with one cause share a group |
| `waiver` | Nomos's own waiver and its end date, for norms no expected control stands behind |
| `remediation` | The action, its state, and the change record's reference |

`resolved_at` and `resolved_by` are null until the finding is resolved; then
`resolved_by` is one of `world_changed`,
`norm_changed`, `remediated` or `identity_changed`.

Findings about a person's own required items are not published.

**OCSF.** The same findings are exported as OCSF Compliance Finding events
for tools outside the family. The export is a separate representation and
is not a feed in the sense of section 2. The field
mapping is written with the exporter, against the OCSF version current then.

## 7. `inventory-changes`

Events of the kind a risk engine's discovery looks for. An event does not
change once published, so this feed is mostly its changes endpoint. Its
snapshot, to keep the one shape, is the events of the last 90 days, or of
the 90 days before the date asked for.

Pallas does not read this feed. Its catalog adapter raises its own events
from the differences it sees in `catalog`.

```json
{"feed": "inventory-changes", "v": 1, "cursor": "58813", "op": "upsert",
 "recorded_at": "2026-12-02T11:30:12Z", "effective_at": "2026-12-02T11:02:00Z",
 "key": {"event": "evt_83HC"},
 "record": {"type": "dependency.external_added",
            "system": "sys_01JE6Z3K8Q",
            "subject": {"item": "itm_77PA", "class": "Application",
                        "type": "external_service", "label": "api.example-vendor.com"},
            "sources": ["github", "aws"]}}
```

| `type` | Raised when |
|---|---|
| `system.confirmed`, `system.retired` | an owner confirms a candidate; a system is retired |
| `system.owner_changed` | the accountable owner changes |
| `system.attribute_changed` | any catalog attribute changes value or basis |
| `system.composition_changed` | a class of item appears in, or leaves, a system |
| `system.operator_evidence_changed` | the system's items move between organisations, billing accounts or tenants |
| `dependency.external_added`, `dependency.external_removed` | a system starts or stops depending on something outside the company |
| `tenant.added` | a new SaaS tenant, cloud account or organisation is discovered |
| `exposure.changed` | a system becomes, or stops being, reachable from outside |
| `coverage.lost`, `coverage.restored` | a source stops or resumes covering a system |

The set is open; readers ignore types they do not know.

## 8. OSCAL

Control results are also exported as OSCAL assessment results, as of any
date: one result per export, with an
observation per evidence entry and a finding per deviating pair, the
sub-control's identifier as the target. This is for tools outside the
family and for audit packages; the siblings read the feeds above. Like the
OCSF export it is a separate representation, outside the convention.

## 9. What Nomos reads

Nomos reads two feeds from Pallas, in the same shape: expected controls and
acknowledgements. Pallas specifies them in its own FEEDS.md, to be written
with its first endpoint; until then this is what Nomos's readers assume,
taken from Pallas's design.

**How Nomos reads.** As the convention asks of any reader. One adapter per
feed, the only code that knows Pallas's record format. It pulls by cursor on
its own schedule and keeps what it read as a cache of someone else's record,
marked with the cursor it came from: never edited, and dropped and re-read
from a snapshot if in doubt. For each difference it raises an event inside
Nomos, which is what re-evaluates a binding or opens a proposal. In Nomos's
terms the adapter is a collector and Pallas is a source: what it reads lands
in Pallas's own graph, with a run and coverage like any other (STACK 5).

**Expected controls.** One record per system and sub-control:

| Needed | For |
|---|---|
| system | Nomos's own `sys_` identifier, as read from the catalog |
| sub-control identifier, statement, type | binding; display |
| common control identifier and name | display; grouping |
| the kinds of system the sub-control is relevant to, if it names any | deciding where a binding is owed |
| binding: outside obligation, company policy, or both | the severity rule |
| effective from | not evaluating before it applies |
| exception identifier and end date, or null | marking the result and the finding |
| the sub-control's owner | routing the approval of a binding |

**Acknowledgements.** Pallas describes this feed as who is required to have
accepted what, and whether they have. That is already the narrow shape
DESIGN 6.7 allows, and Nomos keeps no more of it: per person and required
document, whether the current version is accepted and since when. The
person is identified as in 2.4.

## 10. Open

1. **Matching people.** Directory subject and verified email are published
   for owners. With three directories, which one is the subject of record.
   Until that is decided, verified email is the only identifier a reader
   should match on.
2. **What each tier means.** Three tiers are fixed; the definition of each
   (what makes a system tier 1) is for Pallas's governance function, since
   scoping rules test it.
3. **Pallas's results table.** `partial` is a sixth result for Pallas to
   show, and its roll-up to a common control needs a place for it.
4. **`control-tests` in the convention.** The convention's table of feeds
   does not list it. Either it is added there, or Aletheia derives its own
   count from `control-results` and this feed is dropped.
5. **Cursor per feed or one for all.** Here each line's cursor is the ledger
   sequence number, so cursors are comparable across Nomos's feeds. Whether
   readers may rely on that, for instance to read `catalog` and
   `control-results` at one consistent point, or must treat each feed's
   cursors as its own.
