# Nomos — Feeds

Status: draft v0.10 · 2026-12-30 · companion to [DESIGN.md](DESIGN.md) and
[STACK.md](STACK.md)

This file specifies what Nomos publishes, so that readers can be written
against it. It also states what Nomos expects of the feeds it reads; those
are specified by their publisher, and where the two disagree the publisher's
file wins.

The three siblings publish feeds in one shape, set out in Pallas's
[FEED-CONVENTION.md](https://github.com/mikecb/pallas/blob/main/FEED-CONVENTION.md).
Section 2 is that convention as Nomos implements it. What the records
contain (sections 3 to 6) is Nomos's to define.

No reader exists yet. The format is version 1 in draft: it can change
freely until the first reader is written.

Built, in `nomos/feeds.py` ([STACK.md](STACK.md) sections 18 and 26):
`catalog`, `control-results`, `findings`, the system and asset events
of `inventory-changes`, and `readings`. Not built: its dependency, tenant, exposure and
coverage events. Built since ([STACK.md](STACK.md) section 115): `structure`
(section 6b); and (section 118) `agent-work` (section 6c).
`control-results` is computed from Pallas's expected controls as section 8
assumes them, since Pallas has not yet specified that feed. Readers are service identities from the identity provider, granted
feeds by client (STACK 21). Where what is built falls short of a
section below, STACK 18 says so.

## 1. Feeds

| Feed | One record per | Readers |
|---|---|---|
| `catalog` | system | Pallas |
| `control-results` | system and sub-control | Pallas, Aletheia |
| `findings` | finding | Aletheia |
| `inventory-changes` | event | Aletheia, Horae (through its Nomos connector) |
| `readings` | indicator: one count, for the estate, a tier, a system or a third party | Aletheia |
| `structure` (6b) | relationship between two items | Horae (through its Nomos connector) |
| `agent-work` (6c) | job, and change a job made or proposed | none yet: each service's operator role, when built |

Nomos calls nobody. A reader pulls, on its own schedule.

The first five are the feeds the convention lists for Nomos. `structure`
is proposed to the convention (open question 7). It is served, and as with
every feed nobody reads it until a Nomos owner grants it to a client.

## 2. Conventions

### 2.1 The two endpoints

Every feed is two read-only HTTPS endpoints that return JSON Lines: one JSON
object per line, UTF-8.

```
GET /feeds/v1/{feed}/snapshot               every current record
GET /feeds/v1/{feed}/snapshot?as_of=DATE    the records as of that date
GET /feeds/v1/{feed}/changes?after=CURSOR[&limit=N]
                                            the changes after that cursor, in order,
                                            a page of at most N (default and most 10,000)
```

There is nothing else: no manifest, no query parameters beyond these, no
other carrier. An unknown parameter, a missing `after`, or a `limit` outside
1 to 10,000 is refused with 400. A feed endpoint accepts no writes. Anything a sibling needs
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
| `cursor` | The position of this change in Nomos's record. Opaque and ordered: a reader stores it and hands it back, and does no arithmetic on it. One order runs through all of Nomos's feeds (2.3) |
| `op` | `upsert`: the record replaces any earlier one with the same key. `retire`: the thing has ended; its last record is repeated, marked as ended |
| `recorded_at` | When Nomos held this as current |
| `effective_at` | When it became true, where that differs |
| `key` | What identifies the record within the feed |
| `record` | The feed's own fields (sections 3 to 6) |

### 2.3 The rules

The nine rules of the convention, as they hold here.

1. **Cursor.** A reader keeps the last cursor it processed and asks for what
   came after.
2. **Repeatable.** Asking again from an old cursor returns the same lines.
   Changes are never rewritten: a correction is a later line with the same
   key.
3. **No gap.** A snapshot ends with a trailer line,
   `{"feed": "catalog", "v": 1, "trailer": true, "cursor": "48211", "count": 1873, "more": false}`,
   naming the cursor the snapshot is consistent with. A reader takes a
   snapshot and follows changes from that cursor. An as-of snapshot names
   the last cursor at or before its date.
   A page of changes ends with a trailer too (FEED-CONVENTION v0.3): its
   `cursor` is the last line's, or `after` when there are none, and
   `more: true` means ask again from that cursor. A response without its
   trailer was cut short. Each cursor is one line, so a page never splits a
   change.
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
   Its token is either made out to Nomos, or, as Pocket ID issues a
   client-credentials token, made out to the reader's own client; the
   latter is accepted on the feeds alone, and only for a client granted
   feeds by name (STACK 81).
9. **No writes.**

Four things follow from Nomos's own design and add to these.

- **One cursor for all feeds.** Every line in every feed takes its cursor
  from one sequence, Nomos's ledger. Readers may rely on this. The
  convention leaves it to each publisher whether to guarantee one order
  across its feeds and asks that its FEEDS.md say so; Nomos does. A cursor from
  one feed can be compared with a cursor from another to tell which change
  came first, and can be given to another feed's changes endpoint. The
  trailer of a snapshot of one feed names a point at which a snapshot of
  any other feed can be lined up with it. This is a commitment about how
  Nomos is built: however its storage is divided later, one order across
  feeds is kept.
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
| Person | `per_` and an opaque suffix, with the person's verified email beside it | Nomos | For ever, through a change of name, email or directory |

The key the three platforms share is the pair of system and sub-control.

**People.** No one directory identifies a person. Google Workspace, Okta
and Entra each hold an account for the same person, and Nomos links the
three to one person by its identity rules (DESIGN 6.3), as it links any
records of one thing. The `per_` identifier is that person's, and is
published wherever a feed names an owner or approver, with their verified
primary email. A sibling that keeps its own organisation model matches on
the email the first time and may keep the `per_` identifier after that; the
identifier is what survives a change of email. Where Pallas's feeds name a
person, Nomos matches the other way, by email, to its own person.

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
   "owner": {"person": "per_01JD4T9W2M", "email": "owner@example.com",
             "basis": "asserted", "since": "2026-11-20T15:02:11Z"},
   "attributes": {
     "data_kinds": {"value": ["personal", "cardholder"], "basis": "asserted",
                    "by": "owner@example.com", "since": "2026-11-20T15:02:11Z"},
     "hosted_in": {"value": ["DE", "IE"], "basis": "observed",
                   "sources": ["aws", "gcp"], "since": "2026-11-03T00:00:00Z"},
     "serves": {"value": null, "basis": "absent"},
     "customer_facing": {"value": true, "basis": "inferred",
                         "sources": ["aws"], "since": "2026-11-28T06:40:00Z"},
     "criticality": {"value": "tier_1", "basis": "asserted", "tier_version": 1,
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
| `criticality` | One of `tier_1`, `tier_2`, `tier_3`; `tier_1` is the most critical. What each tier means is defined by Pallas's governance function, not here: Nomos publishes the tier an owner chose against those definitions, and `tier_version`, the version of Pallas's wording they chose against, where Nomos had read it |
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

For one system and sub-control they are tested in this order: a deviation
anywhere is `deviates` whatever else is missing; then `unknown`; then
`partial`.
`partial` is separate from `unbound` so that a control checked on a
system's databases and not yet on its disks can be told from one nobody
checks at all, and separate from `unknown` so that "no check written" is
not confused with "could not see". The `bindings` list shows which classes
are covered, and `unbound_classes` names the ones that are not.

**Rolling up.** Nomos publishes per sub-control and rolls nothing up. A
reader that combines results, as Pallas does for a common control, takes
the worst, in this order:

```
deviates  <  unbound  <  unknown  <  partial  <  conforms
 worst                                             best
```

Partial ranks above unknown because what is checked does pass, and below
conforms because it is not a pass. Unbound ranks below unknown because
nothing is checked at all.

**Counting tests.** A reader that counts tests passed and failed, as
Aletheia does for a control's reliability, derives its own count from the
changes of this feed; Nomos publishes no count. Each line gives a result
and the instant it began (`since`), so the time spent in each result over
any period follows exactly. Three cautions for whoever writes that reader:

- How often this feed changes says nothing about how often a control was
  tested. Nomos evaluates continuously; a control that never changes
  produces no lines and has still been checked throughout.
- Successive days are not independent observations. A week is the unit
  suggested: one test per system, sub-control and week, passed if the
  result was `conforms` throughout and failed if it was `deviates` at any
  point.
- A period that was `unknown`, `partial` or `unbound` for any part, and
  never `deviates`, is not a pass and is best counted as no test.

A sub-control about people publishes counts in `coverage` and no finding
that names a person.

## 5. `findings`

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
| `severity` | `base` from the norm's owner; `effective` after the raising rule; `raised_for` says why: `outside_obligation`, `tier_1_system` (STACK 27) |
| `system` | The system the items belong to; null for unplaced items |
| `items` | Identifier, class and type. No names, no configuration |
| `sub_controls` | The sub-controls this norm is bound to for this system, if any |
| `cause.kind` | `fact_change`, `norm_change`, `coverage_arrived`, `first_evaluation` (the norm was evaluated against the item for the first time, so when the deviation began is not known) |
| `cause.actor_kind` | `person`, `pipeline`, `nomos`, `unknown`. Never who |
| `group` | Findings with one cause share a group |
| `waiver` | Nomos's own waiver, for norms no expected control stands behind: `{"approved_at", "until"}`. Never who asked or approved |
| `remediation` | The action, its state, and the change record's reference |

`resolved_at` and `resolved_by` are null until the finding is resolved; then
`resolved_by` is one of `world_changed`,
`norm_changed`, `remediated` or `identity_changed`.

Findings about a person's own required items are not published, nor are
findings that rest on a person's use of a grant (DESIGN 6.8): those are
read only by the owner of what the grant is on, the person and audit.

**OCSF.** The same findings are exported as OCSF 1.4.0 Compliance Finding
events (class 2003), one per finding in its current state, at
`GET /exports/v1/ocsf[?as_of=]` for whoever may read this feed, or with
`nomos export ocsf`. The export is built from this feed's snapshot, so it
leaves out what the feed leaves out, and is not itself a feed in the sense
of section 2: no cursor and no change log.

| OCSF | From |
|---|---|
| `activity_id` | 1 Create while `open`, 3 Close once `resolved`, 2 Update otherwise |
| `status_id` | `open` 1 New; `acknowledged`, `remediating` 2 In Progress; `waived` 3 Suppressed; `resolved` 4 Resolved |
| `severity_id` | effective severity: low 2, medium 3, high 4, critical 5 |
| `finding_info` | `uid` the finding, `title` the norm's, `types` its kind, created and modified times |
| `compliance` | `standards` `nomos:<origin>`, `control` the norm, `requirements` the sub-controls, `status_id` 3 Fail, or 1 Pass once resolved |
| `resources` | the items, and the system as a resource of type `System` |
| `unmapped` | the severity with its reasons, the system, `resolved_by` |

## 6. `inventory-changes`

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
| `asset.added`, `asset.removed` | an item joins or leaves an active system |
| `dependency.external_added`, `dependency.external_removed` | a system starts or stops depending on something outside the company |
| `tenant.added` | a new SaaS tenant, cloud account or organisation is discovered |
| `exposure.changed` | a system becomes, or stops being, reachable from outside |
| `coverage.lost`, `coverage.restored` | a source stops or resumes covering a system |

The set is open; readers ignore types they do not know.

**Dependency events.** One when a connection outside the company is
reported (STACK 112): the discovery agent, or a person, found a lead that
names something outside the company from a system, and no supplier Pallas's
register records for the system accounts for it.

```json
{"type": "dependency.external_added", "system": "sys_01JE6Z3K8Q",
 "subject": {"item": "itm_00D3", "class": "Lead", "type": "lead",
             "label": "https://api.stripe.com", "connection": "ext_0001"},
 "sources": [], "provider_hint": "Stripe", "service_hint": "card payments",
 "why": "charge-card calls it; no supplier is recorded for the system",
 "reported_by": "platform:discovery"}
```

`subject.connection` is the report's permanent id; `label` is the reference
as the estate wrote it. `provider_hint` and `service_hint` are the
reporter's reading of it, not a fact: who the third party is, is the
governance function's to record in Pallas. `dependency.external_removed`
repeats the subject when the system no longer names the reference, or a
person withdraws the report as not a connection outside the company, with
`why` saying which.

**One event, one id.** `key.event` (`evt_…`) is the event's permanent
identifier. The same change can reach a reader by other ways: Horae's
`horae-nomos` connector carries the id on the change event it sends Horae
(`nomos_event`), and Horae lists it in `nomos_events` on an anomaly that
may follow that change, which `collect horae` keeps on the Anomaly item.
A reader that sees the same id on an inventory change and an anomaly is
seeing one event, and should weigh it once. An Anomaly is never a member
of a system, so it is never published back as `asset.added`.

**Asset events.** One per item that joins or leaves an active system:

```json
{"type": "asset.added", "system": "sys_01JE6Z3K8Q",
 "subject": {"item": "unifi:client:default/aa:bb:cc:00:11:22", "class": "Host",
             "type": "unifi_client", "label": "unifi:client:default/aa:bb:cc:00:11:22",
             "mac": "aa:bb:cc:00:11:22"},
 "sources": [], "initial": false}
```

`subject.mac` is the item's MAC address where Nomos holds one, so a reader
watching a network can match the device; otherwise null. A removed asset
repeats the subject it was added with. `initial` is true for the members a
system already had when it was confirmed, or when asset events were first
published: they were there already, and a reader looking for what is new
skips them. A retired system's members are not published as removed one by
one; `system.retired` says it. An item whose own facts change while it stays
in the system raises no event; its findings say what matters about it.

## 6a. `readings`

Counts about the estate that a risk register can read as key risk
indicators (Aletheia DESIGN 10.9). One record per indicator, in the same
line Horae's `readings` has, so one reader serves both. Nomos counts and
says what it counted; it says nothing about bands, conditions or risk.

```json
{"feed": "readings", "v": 1, "cursor": "3304602", "op": "upsert",
 "recorded_at": "2026-12-12T10:05:00Z", "effective_at": "2026-12-12T10:05:00Z",
 "key": {"indicator": "nomos:sys_01JE6Z3K8Q:findings.open_high"},
 "record": {
   "indicator": "nomos:sys_01JE6Z3K8Q:findings.open_high",
   "name": "Open high or critical findings, Payments platform",
   "value": 3, "unit": "count", "at": "2026-12-12T10:05:00Z", "ref": null,
   "where": "sys_01JE6Z3K8Q",
   "counts": {"feed": "findings", "state": ["open", "acknowledged", "remediating"],
              "severity": ["high", "critical"], "older_than_days": null,
              "system": "sys_01JE6Z3K8Q", "tier": null}
 }}
```

The identifier is `nomos:<where>:<measure>`. `<where>` is `all` for the
whole estate, a criticality tier (`tier_1`) for the active systems the
catalog gives that tier, or a system identifier. Every measure is published
for each.

| Measure | Value |
|---|---|
| `findings.open` | Findings `open`, `acknowledged` or `remediating`, as section 5 publishes them |
| `findings.open_high` | Of those, effective severity `high` or `critical` |
| `findings.open_high_over_30d` | Of those, opened more than 30 days ago |
| `findings.waived` | Findings `waived` |
| `coverage.unknown_share` | The share of expected (system, sub-control) results that are `unknown`, `partial` or `unbound` (section 4); null where nothing is expected |
| `inventory.changes_7d` | `inventory-changes` events in the last seven days, leaving out `initial` asset events |

`counts` says which records a value counts, by the fields of their own
feed: a reader that also reads those records sees which of them a reading
already covers, and can weigh them once. A finding without a system counts
only for `all`. The share of results that deviate is not published: each
is already a result a reader counts as a test (section 4).

A line is written when a value, or what it counts, changes; not when only
the time does. A reading holds until the feed says otherwise, so a reader
takes its age from when it last read the feed, not from `at`. When a
system retires, or no active system has a tier any more, the readings for
it are retired.

**Third-party posture.** `<where>` is also a third party, by Pallas's own
identifier (`ent_…`), which is the key Aletheia's per-third-party record
uses (Aletheia DESIGN 10.11), so both join on it with no mapping:
`nomos:ent_acme:thirdparty.systems`. These readings are published for each
third party in Pallas's register that has not ended, once the register has
been read (section 8). The estate's six measures are not published for a
third party, and these are not published for the estate, a tier or a
system.

| Measure | Value |
|---|---|
| `thirdparty.systems` | Active systems of the catalog that Pallas's register records as depending on it (a SupplierLink). Zero means none is recorded, which is not "none depends on it" |
| `thirdparty.connections_unrecorded` | Open reported connections outside the company (`dependency.external_added` not since removed, section 6) whose `provider_hint` names it, from systems the register does not record as depending on it |

A hint names a third party when it is its identifier or its name, compared
without case, punctuation or the legal form at the end ("Acme Deploy" names
"Acme Deploy Ltd."). A hint that names two third parties names neither, and
one that names none counts for none: the hint is the reporter's reading, and
who the third party is stays the governance function's to decide in Pallas.

Their `counts` carries `third_party` beside `system` and `tier` (both null),
and names the records by their own feed: for `thirdparty.systems`
`{"feed": "third-parties", "ended": false}`, Pallas's feed; for
`thirdparty.connections_unrecorded` `{"feed": "inventory-changes", "type":
["dependency.external_added"], "open": true}`.

Each third party is counted alone: a parent's readings do not include its
subsidiaries', and a reader that wants them together adds them. A third
party that ends, or leaves the register, has its readings retired. A measure
Nomos cannot take for a third party is not published for it: absent is
unknown, never zero. Not yet published, because nothing in Nomos collects
them: `thirdparty.findings_open` (nothing Nomos holds says which items a
third party operates for us: operator evidence names accounts and
organisations, and the register does not), `thirdparty.web_grade` and
`thirdparty.csp_grade` (DESIGN idea 16), `thirdparty.crypto_weak` (idea 15),
`thirdparty.intake_age_days` (idea 14) and `thirdparty.outage_hours_90d`
(idea 18).

## 6b. `structure`

Status: built 2026-12-30 (STACK 115). Not yet in the convention's list of
Nomos's feeds (open question 7), and no reader exists yet.

What rests on what. Nomos holds the relationships between the things in the
estate (DESIGN 5.4): what runs on what, what connects through what, what
depends on what. A reader that watches behaviour needs them to tell one
fault from many: twenty signals turning odd at once are one event when the
things they are read from share a host, a switch or a supplier. Horae has
asked for this (Horae design 4.10, step 4). On its first deployment the only
structure it holds is what the home automation hub declares (device, room,
integration), with no host, network path or supplier in it.

One record per relationship between two items, as Nomos's reconciled view
holds it now.

```json
{"feed": "structure", "v": 1, "cursor": "3391207", "op": "upsert",
 "recorded_at": "2026-12-30T16:40:00Z", "effective_at": "2026-12-29T08:12:00Z",
 "key": {"subject": "itm_4KQ2", "verb": "connects_to", "object": "itm_09XD"},
 "record": {
   "verb": "connects_to",
   "rests_on": "object",
   "subject": {"item": "itm_4KQ2", "class": "Host", "type": "unifi_client",
               "label": "Basement hub", "mac": "aa:bb:cc:00:11:22",
               "systems": ["sys_07FR"]},
   "object": {"item": "itm_09XD", "class": "Host", "type": "unifi_device",
              "label": "USW Pro Max 24", "mac": "aa:bb:cc:00:99:01",
              "systems": ["sys_1PJ9"]},
   "sources": ["unifi"],
   "since": "2026-12-29T08:12:00Z",
   "ended": null
 }}
```

| Field | Meaning |
|---|---|
| `verb` | One of the general verbs of DESIGN 5.4, as below. The source's own predicate is not published |
| `rests_on` | Which end the other needs in order to work: `object`, `subject`, or `null` where the verb says nothing of it. Nomos states it so that no reader guesses it from the verb's name |
| `subject`, `object` | The item at each end: its identifier, class, type and label as `inventory-changes` gives them (section 6), its MAC address or null, and the active systems it is a member of (empty where none) |
| `sources` | The sources behind the subject that state this verb, or a predicate mapped to it |
| `since` | When Nomos first held it |
| `ended` | Null while it holds; when it ended, on a retiring line |

**Verbs.** The line carries a general verb, never a source's own
predicate. A predicate reaches the feed only once it is mapped to one of
these verbs (`nomos/mappings.py`), which a person in Nomos decides. As
built, the UniFi collector says a client `connects_to` its network (a
Network item) and is `attached_to` its switch or access point; the second
is the one in the example above, and it is published once `attached_to`
is mapped to `connects_to` (open question 6, settled), which a person does
in each deployment. A `connects_to`
is published once it has held for an hour and retired once it has been gone
for an hour, so a phone moving between access points does not fill the feed.

A closed set in version 1:

| `verb` | `rests_on` | Example |
|---|---|---|
| `runs_on` | `object` | a workload on a cluster, a container on a host |
| `part_of` | `object` | a disk of a host, a port of a switch |
| `contains` | `subject` | the same, where the source states it from the other end |
| `connects_to` | `object` | a client to its access point or switch port, a switch to its uplink |
| `depends_on` | `object` | an application on a database, a system on an outside service |

Where sources state one relationship from both ends (`part_of` and
`contains`), Nomos publishes it once, as `part_of`. `connects_to` is
published from the thing that is connected to the thing it connects
through; between two peers neither rests on the other, and `rests_on` is
`null`.

**What is left out.**

- People. No line has a Person, a Team, an Identity or an Entitlement at
  either end, and *can access*, *member of*, *owns*, *manages* and *has
  custody of* are not published (2.5). An Account is published: a cloud
  account is what much of an estate is part of.
- Membership of a system. It is on each end as `systems`, and its changes
  are `asset.added` and `asset.removed` (section 6). A system is never an
  end of a line.
- *Built from* and *deployed as*. They say where a thing came from, not
  what it needs while it runs.
- Anything not reconciled: observations Nomos has not linked to an item,
  findings, norms, Anomaly items read from Horae.
- Relationships neither of whose ends is a member of an active system.
  One end outside is enough to publish: the switch a member connects
  through is what a reader is looking for.

**Outside the company.** A `depends_on` whose object is a reported
connection outside (section 6, dependency events) has `class: "Lead"` and
the report's `connection` id on the object. Who the third party is stays
Pallas's to say.

**Changes.** A line when a relationship begins, when either end's
published fields change, and a retiring line when it ends. When an identity
link is undone (2.4) the item's relationships are retired and published
again under the identifiers that result. A retired line stays in the
snapshot for 90 days, as events do in `inventory-changes`, and then leaves
it; the changes endpoint keeps it for ever. A `connects_to` whose system is
retired, or which is no longer seen, is retired an hour later like any
other that has gone.

**Matching a reader's own things.** Nomos does not know a reader's
identifiers and publishes none. The joins are the two `inventory-changes`
already gives: the MAC address, and the system. A reader that watches
signals it reads from a hub matches the hub's devices to items by `mac`,
and hangs its own signals under them from what the hub told it. An item
with no MAC and no system cannot be matched, and a reader should expect
most signals to reach an item only through their device.

**What it does not say.**

- That a relationship is the only one. A source that could not see a
  predicate leaves nothing here, and an absent line is not a known
  absence. Nomos knows which absences are known (`nomos/graph.py`); this
  version does not publish that (open question 4).
- Why anything failed. It is what the estate is, never a cause.

**What a reader may do with it.** Read it as structure and nothing more:
group what it watches under the items it rests on, and weigh a cause on
the path above an effect before one elsewhere. Nomos's rule holds for it as
for every feed: it informs and the reader decides.

## 6c. `agent-work`

What Nomos's platform agents did, and what became of it, in the shape the
family's
[AGENTS-CONVENTION.md](https://github.com/mikecb/pallas/blob/main/AGENTS-CONVENTION.md)
(section 3) gives every service. One record per job, and one per change a
job made or proposed. The key is `{"kind", "id"}`.

```json
{"feed": "agent-work", "v": 1, "cursor": "3391410", "op": "upsert",
 "recorded_at": "2027-01-01T10:02:11Z", "effective_at": "2027-01-01T10:02:10Z",
 "key": {"kind": "job", "id": "job_00A3"},
 "record": {"kind": "job", "id": "job_00A3", "role": "identity",
   "state": "completed", "backend": "claude-api", "model": "claude-opus-5-5",
   "prompt": "sha256:5f0c…", "queued_at": "2027-01-01T10:00:00Z",
   "started_at": "2027-01-01T10:00:04Z", "ended_at": "2027-01-01T10:02:10Z",
   "usage": {"requests": 7, "input_tokens": 18230, "output_tokens": 2110,
     "cache_read_input_tokens": 90412, "cache_creation_input_tokens": 15102},
   "cost_usd": null}}
{"feed": "agent-work", "v": 1, "cursor": "3391455", "op": "upsert",
 "recorded_at": "2027-01-01T11:40:00Z", "effective_at": "2027-01-01T11:39:12Z",
 "key": {"kind": "change", "id": "prp_0042"},
 "record": {"kind": "change", "id": "prp_0042", "role": "identity",
   "job": "job_00A3", "change": "identity_link", "tier": "proposal",
   "state": "rejected", "opened_at": "2027-01-01T10:01:30Z",
   "decided_at": "2027-01-01T11:39:12Z", "decided_by": "person", "undone": null}}
```

**A job.** `state` is Nomos's own: `queued`, `running`, `completed`,
`failed`. `backend` is the runner. `model` is the model that answered,
`prompt` a digest of the role's words and tool names as the run was given
them, `usage` the tokens, and `cost_usd` the list price where the backend
says it. Each is null where Nomos does not hold it, and a count the backend
did not report is null inside `usage`: Managed Agents does not count
requests or name the model, and the Messages API gives no cost.

**A change.** Three things a job does are changes.

| What | `id` | `change` | `tier` | `state` |
|---|---|---|---|---|
| A proposal (identity link, inferred fact, owner, source scope, norm, baseline, retirement, mapping) | `prp_` | the proposal's kind | `auto` where Nomos applied it at once, else `proposal` | `applied`; or `open`, `accepted`, `rejected` (Nomos's `declined`) |
| A remediation it asked for | `rem_` and its number | `remediation` | `auto` where the automatic tier approved it, else `proposal` | `applied`; or `open`, `accepted`, `rejected` (refused), `expired` (the finding was resolved first) |
| Anything else it wrote that took effect: a group of findings, a briefing, a request for a run | `call_` | the tool's name | `auto` | `applied` |

`decided_by` is `person` where a person decided and `service` where Nomos's
own rule did. `undone` is said only for a remediation: false once applied or
verified, true once undone or reverted, null before. Nomos cannot say it of
anything else, so it is null there. Drafts (what only a person may commit)
are not in the feed yet.

**No free text, and no one named.** The record holds identifiers, fixed
words, times, counts and digests. A job's question and report, a proposal's
evidence and rationale, the decider's note, and who decided are not in it.
The family's check (`tests/agentcheck.py`) fails a record that carries a
sentence.

**When it is written.** With every publication, and when a job ends. A line
is added when a record differs from the last line for its key; nothing is
retired.

## 7. OSCAL

Control results are also exported as one OSCAL 1.1.3 assessment-results
document, as of any recorded time, at `GET /exports/v1/oscal[?as_of=]` for
whoever may read `control-results`, or with `nomos export oscal`. It is
built from that feed's snapshot and is for tools outside the family and for
audit packages; the siblings read the feeds. Like the OCSF export it is a
separate representation, outside the convention.

- One result per export. Every sub-control expected of a system is a
  reviewed control.
- An observation per evidence entry: the norm, the sources, the findings
  open under it.
- A finding per system and sub-control that conforms (`satisfied`) or
  deviates (`not-satisfied`), its target the sub-control, with the system,
  coverage and any exception as properties.
- One that is unknown, partial or unbound is not a finding, because OSCAL's
  status has only two values and none of the three is a pass or a failure.
  The result's remarks list them, and every pair's result is a property of
  the result.

Properties are in Nomos's namespace. Identifiers are derived from the feed's
cursor, so the same position always gives the same document. Nomos keeps no
assessment plan; `import-ap` points at none.

## 8. What Nomos reads

Nomos also reads Horae's `anomalies` feed (Horae's `docs/feeds.md`), by the
same pattern: `nomos/collect/horae.py` reads the snapshot whole, refuses one
whose trailer is missing or counts other than what it holds, and keeps each
open anomaly as an Anomaly item in `observed/horae` (STACK 103). Closed
anomalies are read as nothing, so their facts close.

Nomos reads Aletheia's `risk` feed (Aletheia DESIGN 10.8) the same way:
`nomos/collect/aletheia.py` reads the snapshot whole into
`observed/aletheia`, scope `aletheia:risk`, one Exposure item per system and
per obligation, keeping the bands and never money figures. A finding shows
what is at stake on its system beside its severity, which it never changes
(STACK 111).

Two more things are read from the same feed (STACK 116):

- `tier_evidence` on the per-system record (Aletheia DESIGN 10.10): null, or
  the tier the owner asserted, the tier the system's confirmed outages
  suggest, how many outages that rests on, and the assertion it counts from
  (`since`, which is the catalog's `criticality.since`). It is kept on the
  system's Exposure item and shown to the owner where they assert the tier.
  The catalog publishes `criticality.since` at every assertion, one that
  keeps the same tier included, which is what clears it.
- the `kind: "third_party"` record (Aletheia DESIGN 10.11), keyed by
  `third_party`, Pallas's own `ent_` identifier: one Exposure item per third
  party, matched to the ThirdParty item of Pallas's register by that
  identifier, with `band`, `active_risks`, `named`, `through_systems`,
  `through_subsidiaries`, each `subsidiary`, each `scope` and `breach_open`.
  Its `name` is Pallas's to give and is not kept, nor are its figures. It is
  shown beside the supplier wherever the register is shown.

A kind Nomos does not know is skipped, and a field left out is unknown,
never zero.

Nomos reads four feeds from Pallas, which Pallas specifies in its own
[FEEDS.md](https://github.com/mikecb/pallas/blob/main/FEEDS.md) (draft v0.4,
the common line, schema 2, under `/feeds/v1`). That file is what the reader is written against; this section
says only what Nomos does with each. STACK 28 has the detail.

**How Nomos reads.** One adapter, `nomos/collect/pallas.py`, the only code
that knows Pallas's record format. It reads each feed's snapshot whole and
keeps it as a cache of Pallas's record, in Pallas's own graph, with a run
and coverage like any other source (STACK 5). A snapshot without its
trailer, of another feed, in another schema, or with fewer records than its
trailer counts is refused, and nothing is read from it, because reading it
would close everything it lost. A retired line is not current and is not
read. A schema-1 snapshot saved to a file (`pallas feed`) is still read. The
change logs are not read yet.

| Feed | Read as | Used for |
|---|---|---|
| `expected-controls` | one ExpectedControl item per system and sub-control | bindings and control results (4); the severity rule (5) |
| `acknowledgements` | one Acknowledgement item per person and document, owned by that person | the norm `people.acknowledged`, and through it any sub-control bound to it |
| `criticality-tiers` | one CriticalityTier item per tier | the wording shown to an owner choosing a tier, and the `tier_version` the catalog publishes |
| `third-parties` | one ThirdParty item per third party in the register (ended ones included, marked `ended`), and one SupplierLink item per system decided to depend on it | the third-party inventory keyed to Pallas's register (DESIGN idea 14); a system with no SupplierLink has no supplier *recorded*, which is unknown, not none |

**Expected controls.** Of each record Nomos keeps the system, the
sub-control's identifier, statement, type, owner and relevant kinds, the
common control, `basis`, `effective_from`, `provisional`, and the exception's
identifier and end date. Provenance and the exception's wording are not
kept. `relevant_kinds` of `null` names no kind, and Nomos then owes a
binding on none: partial is judged only on kinds Pallas names. Dates are
whole days in UTC; an exception holds through the day it runs until.

**Acknowledgements.** Of each record, only what DESIGN 6.7 allows: the
document, the required version and since when, whether it is met and since
when. The person is matched to Nomos's own by verified email, through the
identity rule on it. Pallas reminds people and tells their managers; Nomos's
norm deviates only once a requirement has gone unmet for fourteen days, and
conforms as soon as it is met.

## 9. Open

1. **Where tier definitions are read from.** Settled: Pallas's
   criticality-tiers feed (8). Nomos records the version an owner asserted
   against, and does not yet ask owners to assert again when it rises.
2. **Email as the join.** Matching people between siblings rests on verified
   primary email the first time. A person with different primary addresses
   in different directories needs the identity rules to have linked them
   first.
3. **Whether `structure` is published at all** (6b). Settled, 2026-12-30:
   yes, granted by client like any feed, and that grant is the control. It
   is the first feed that carries the estate's shape, not a judgement about
   it: the catalog says a system has 212 workloads, this says which runs on
   which.
4. **Known absences in `structure`.** Settled: left out of version 1. An
   absent line says nothing either way. A reader that groups by what is
   there can miss a group and is not led to a wrong one. If it is added, it
   is added as new fields.
5. **Churn in `connects_to`.** Settled: a `connects_to` is published once
   it has held for an hour, and retired once it has been gone for an hour.
   A thing that moved within the hour is shown where it was.
6. **`attached_to`.** Settled: UniFi's `attached_to` (a client to its
   switch or access point) is mapped to `connects_to`, so the link is
   published. Norms and searches written against `connects_to` match it
   from then on.
7. **The convention.** Pallas's FEED-CONVENTION.md lists Nomos's feeds,
   and does not yet list this one; proposed there in a pull request of its
   own. Until it is listed, the feed is Nomos's alone to change.
8. **Cost.** Publishing reads every item-to-item fact of the reconciled
   view under the five verbs on each evaluation. It has not been measured
   on a real estate, and the snapshot's size is not known.
