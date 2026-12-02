# Nomos — Feeds

Status: draft v0.2 · 2026-12-02 · companion to [DESIGN.md](DESIGN.md) and
[STACK.md](STACK.md)

This file specifies what Nomos publishes, so that readers can be written
against it. It also states what Nomos expects of the feeds it reads; those
are specified by their publisher, and where the two disagree the publisher's
file wins.

Nothing here is built, and no reader exists yet. The format is version 1 in
draft: it can change freely until the first reader is written.

## 1. Feeds

| Feed | One record per | Readers |
|---|---|---|
| `catalog` | system | Pallas, Aletheia |
| `control-results` | system and sub-control | Pallas, Aletheia |
| `control-tests` | system, sub-control and week | Aletheia |
| `findings` | finding | Aletheia; other tools through the OCSF export |
| `inventory-changes` | event | Aletheia, Pallas |

Nomos calls nobody. A reader fetches.

## 2. Conventions

### 2.1 Transport

HTTPS, under `/feeds/v1/`. Each response body is JSON Lines, one record per
line, UTF-8. Readers authenticate as a service identity with an OAuth bearer
token and are allowed named feeds.

```
GET /feeds/v1/                              the manifest: feeds, schema versions, latest seq
GET /feeds/v1/{feed}/snapshot               every current record
GET /feeds/v1/{feed}/snapshot?as_of=T       every record as it stood at T
GET /feeds/v1/{feed}/changes?after=SEQ      records changed since SEQ, in order
```

The same files can be written to an object store on a schedule for a reader
that cannot reach the endpoint: `{feed}/snapshot/{date}.jsonl` and
`{feed}/changes/{from_seq}-{to_seq}.jsonl`.

### 2.2 Envelope

Every line, in a snapshot or a change log:

```json
{"feed": "catalog", "v": 1, "seq": 48211, "op": "upsert",
 "recorded_at": "2026-12-02T09:14:07Z", "effective_at": "2026-12-02T09:14:07Z",
 "key": {"system": "sys_01JE6Z3K8Q"}, "record": { }}
```

| Field | Meaning |
|---|---|
| `feed`, `v` | Feed name and schema version |
| `seq` | Position in this feed's log. Strictly increasing, with gaps allowed |
| `op` | `upsert`: the record replaces any earlier one with the same key. `retire`: the thing is gone; the last record is repeated with its end marked |
| `recorded_at` | When Nomos held this as current |
| `effective_at` | When it became true, where that differs |
| `key` | What identifies the record within the feed |
| `record` | The feed's own fields (sections 3 to 7) |

### 2.3 Reading

- **Start** with a snapshot. Its last line is a trailer,
  `{"feed": ..., "trailer": true, "seq": N, "count": M}`. Continue with
  `changes?after=N`.
- **Idempotent.** Applying a record twice changes nothing. A reader that has
  lost its place takes a new snapshot.
- **Complete.** The change log applied to an earlier snapshot gives the
  later snapshot. This is tested (STACK 12).
- **Nothing is deleted.** A retired record stays in snapshots, marked.
- **As of.** `as_of` is in recorded time: what Nomos would have published at
  T. Corrections made later do not appear in it.
- **Retention.** Feed logs are kept in full. The thinning of high-churn
  facts (DESIGN 5.6) does not reach them.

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

### 2.6 Versions

Adding an optional field does not change `v`. Readers ignore fields they do
not know. Removing a field, changing a meaning, or adding a value to a
closed set does change `v`, and both versions are served side by side for a
stated period.

## 3. `catalog`

One record per confirmed system. Candidate systems an owner has not
confirmed are not published.

```json
{"feed": "catalog", "v": 1, "seq": 48211, "op": "upsert",
 "recorded_at": "2026-12-02T09:14:07Z", "effective_at": "2026-12-02T09:14:07Z",
 "key": {"system": "sys_01JE6Z3K8Q"},
 "record": {
   "name": "Payments platform",
   "status": "active",
   "confirmed_at": "2026-11-20T15:02:11Z",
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
| `status` | `active` or `retired`. A retired system carries `retired_at` |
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
{"feed": "control-results", "v": 1, "seq": 910442, "op": "upsert",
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
                 "findings": ["fnd_9M1X", "fnd_9M1Y"]}]
 }}
```

| Field | Meaning |
|---|---|
| `result` | See below |
| `since` | When the result last changed |
| `evaluated_at` | When it was last confirmed |
| `exception` | Pallas's exception identifier, where its feed names one for this pair. The result is still sent as it is; showing it as excepted is the reader's |
| `bindings` | The bindings that apply, one per class of item in the system that the sub-control is bound for, each with its own result |
| `coverage` | Of the items in scope, how many were evaluated, deviate, and could not be evaluated |
| `evidence` | The norms behind the result, the sources that observed the facts, when, and the findings open against them |
| `unbound_reason` | Only when `result` is `unbound`: `no_binding` (none written yet), `too_vague` (returned to its owner in Pallas), `no_source` (needs a source Nomos does not read) |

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
{"feed": "control-tests", "v": 1, "seq": 77120, "op": "upsert",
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
{"feed": "findings", "v": 1, "seq": 3304518, "op": "upsert",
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
   "remediation": null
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

A resolved finding carries `resolved_at` and `resolved_by`: `world_changed`,
`norm_changed`, `remediated` or `identity_changed`.

Findings about a person's own required items are not published.

**OCSF.** The same findings are exported as OCSF Compliance Finding events
for tools outside the family, at `/feeds/v1/findings/ocsf`. The field
mapping is written with the exporter, against the OCSF version current then.

## 7. `inventory-changes`

Events of the kind a risk engine's discovery looks for, and a governance
platform's catalog agent. This is a log; it has no snapshot beyond "the
events of the last 90 days".

```json
{"feed": "inventory-changes", "v": 1, "seq": 58813, "op": "upsert",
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

Control results are also exported as OSCAL assessment results, at
`/feeds/v1/control-results/oscal?as_of=T`: one result per export, with an
observation per evidence entry and a finding per deviating pair, the
sub-control's identifier as the target. This is for tools outside the
family and for audit packages; the siblings read the feeds above.

## 9. What Nomos reads

Pallas has not yet published its FEEDS.md. Until it does, this is what
Nomos's readers assume, taken from Pallas's design (its 8.1 and 6.1).

**Expected controls.** One record per system and sub-control:

| Needed | For |
|---|---|
| system | Nomos's own `sys_` identifier, as read from the catalog |
| sub-control identifier, statement, type | binding; display |
| common control identifier and name | display; grouping |
| the kinds of system the sub-control is relevant to, if it names any | deciding where a binding is owed |
| binding: outside obligation, company policy, or both | the severity rule |
| effective from | not evaluating before it applies |
| exception identifier and end date, if any | marking the result and the finding |
| the sub-control's owner | routing the approval of a binding |

**Acknowledgements.** One record per person, document and version: the
person's directory subject, the document and version identifiers, and when.
Nomos keeps of it only what DESIGN 6.7 allows: per person and required
document, whether the current version is acknowledged and since when.

Both as a snapshot and a change log, readable as of a past date, in the
same manner as section 2 if Pallas chooses it.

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
4. **Push.** Readers poll. Whether a reader should be told that a feed has
   moved, without Nomos calling anyone, for instance by a notification the
   reader subscribes to.
