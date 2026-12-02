# Nomos — Stack

Status: draft v0.1 · 2026-12-02 · companion to [DESIGN.md](DESIGN.md) and
[FEEDS.md](FEEDS.md)

Nothing here is built. Every figure is an estimate to be replaced by the load
test in section 13, and the choices marked *provisional* are the ones that
test can overturn.

## 1. Decisions

| Area | Choice |
|---|---|
| Language | Python, as the siblings |
| System of record | PostgreSQL: facts, history, ledger, findings, jobs. *Provisional at this size* |
| Fact encoding | Dictionary-encoded quads; current and history in separate partitioned tables |
| Bulk host configuration | Content-addressed profiles shared between hosts |
| Documents | Content-addressed blobs in an object store; the hash is the fact |
| Graph projection | Nomos's own in-memory adjacency, rebuilt from the facts. No graph database. *Provisional* |
| Rule engine | Stock Open Policy Agent, Rego v1, run beside the worker. Path questions are declared by the rule and answered before it runs |
| Ingest | Collectors post assertions to an ingest endpoint; they never touch the database |
| Actuator | A separate deployment with its own credentials and database role |
| Tool interface | MCP server, task-level tools |
| Agent runtime | Pluggable, as Aletheia's: Claude Code for testing; Claude API and Claude Managed Agents for production |
| Authentication | Company SSO through OpenID Connect |
| Human UI | Small server-rendered web view |
| Feeds | Read-only HTTPS, JSON Lines, a snapshot and changes by cursor, as the siblings' shared convention has it; see FEEDS.md |

## 2. Shape of the system

One Python codebase, deployed as five kinds of process. The split follows
who holds which credential, which is the thing that must not be blurred.

| Process | Does | Holds |
|---|---|---|
| **server** | the MCP endpoint, the web view, the feeds, the authority check in front of all three | read and write to the store as the calling principal |
| **worker** | reconciler, evaluator, finding lifecycle, thinning, job dispatch, platform agents' tool calls | the store |
| **ingest** | accepts assertions from collectors, validates, stages, hands to the reconciler | write to staging only |
| **collector** (one per source) | reads one source, posts assertions | that source's read-only credential, and nothing of Nomos's but an ingest token |
| **actuator** | runs enabled actions, raises and closes change records | write identities in the estate, one per action; a database role that can read enabled actions and append remediation entries, and nothing else |

```
nomos/
  store/         quads, dictionary, current and history, as-of reads, thinning
  schema/        kinds, predicates, mappings, churn marks
  ingest/        assertion format, validation, staging, runs and coverage
  reconcile/     identification rules, identity links, precedence, the view
  profiles/      content-addressed sets and their members
  projection/    adjacency build and upkeep, reach and path queries
  norms/         norm records, Rego bundles, declared inputs, what-if
  evaluate/      input assembly, OPA calls, the third value, incremental plan
  findings/      lifecycle, grouping, routing, waivers, severity rule
  systems/       candidate systems, confirmation, membership rules, attributes
  bindings/      sub-control bindings, control results
  actions/       action definitions (shared with the actuator; no credentials)
  actuator/      the runner, limits, verification, change adapter
  feeds/         snapshot and change log publishing, OCSF and OSCAL exports
  ledger/        append-only record, replay
  authority/     principals, ownership paths, tiers
  tools/         MCP tool definitions (thin)
  agents/        runner interface, backends, agent definitions, evals
  web/           read views and approval pages
  collectors/    one package per source, each runnable alone
```

`tools/` and `web/` contain no business rules, as in Aletheia: everything
they can do is a call into a module that checks authority and writes to the
ledger.

## 3. Language and libraries

Defaults, changeable without touching the design.

| Need | Library |
|---|---|
| Schemas for assertions, tools, ledger entries, feeds, agent results | Pydantic |
| Postgres access | psycopg 3, `COPY` for bulk, plain SQL migrations |
| Background jobs | a Postgres-backed queue (`FOR UPDATE SKIP LOCKED`) |
| MCP server | the official MCP Python SDK; stdio first, Streamable HTTP with OAuth after |
| Rego | the `opa` binary, called over its local HTTP API |
| Adjacency and traversal | NumPy and SciPy sparse matrices to begin with (section 6) |
| Cloud | each provider's own SDK |
| Object store | any S3-compatible API |
| Claude access | the official `anthropic` SDK |
| Web view | a small ASGI app with server-rendered templates; no client framework |
| Tests | pytest; Hypothesis for the properties in section 12 |

## 4. Storage

### 4.1 Facts

Strings are stored once. Items, predicates, graphs and repeated values each
have a dictionary table and are referred to by integer.

```
item        (id bigint, class, type, first_seen, ...)         one row per source record and per reconciled item
fact_current(s bigint, p int, o_item bigint | o_value, g int,
             valid_from, last_seen, recorded_at, run bigint, evidence)
fact_history(s, p, o_item | o_value, g,
             valid_from, valid_to_low, valid_to_high,
             recorded_at, superseded_at, run, evidence)
```

- `fact_current` holds what is held as true now, in every graph, the
  reconciled `view` included. It is hash-partitioned by subject and indexed
  for the three reads that matter: by subject, by predicate and object (the
  reverse edge), and by graph.
- `fact_history` receives a row when a current fact is closed or superseded.
  It is range-partitioned by month of `superseded_at`, so thinning and
  archiving work a partition at a time and never touch a hot one.
- A closed fact keeps both bounds of when it ended (DESIGN 5.2):
  `valid_to_low` is the last sighting, `valid_to_high` the first covering
  run that did not see it.
- Objects are either another item or a value. Values are a small tagged
  union (text, number, boolean, time, a hash); nested configuration is
  flattened to predicates by the collector to the depth the schema gives.
- The application role cannot `UPDATE` or `DELETE` history, and a trigger
  rejects both. Thinning runs under its own role and writes what it removed
  to the ledger.

As-of reads take the current table for "now", and for a past instant the
current rows opened before it together with the history rows whose ranges
contain it. Both clocks are plain timestamp columns with B-tree indexes;
range types are used in constraints, not in the hot path.

### 4.2 Profiles

```
profile       (hash, kind, member_count, first_seen)
profile_member(hash, p, o)
```

A host carries `has_profile → hash` per profile kind (installed software;
hardening settings; listening services). The collector computes the hash, so
a host whose set has not changed costs one comparison. Members are stored
once per distinct set.

How much this saves depends on how alike the hosts are, which is not known.
If the 200,000 servers come from a few thousand images it removes two orders
of magnitude from the largest table; if every host is different it removes
nothing. The load test is run both ways.

### 4.3 Everything else

| Table | Notes |
|---|---|
| `run`, `coverage` | Coverage is stored as scope selectors (this source, this account, these kinds), not per item |
| `instance_log` | Append-only, partitioned by day: template, instance, started, stopped, where. For immutable short-lived things (DESIGN 6.6) |
| `ledger` | One append-only table, as in Aletheia: type, versioned JSON payload, principal, agent, `recorded_at`, `effective_at` |
| `finding`, `control_result`, `system` | Projections of the ledger and the facts, rebuildable by replay |
| `job` | The queue |
| `feed_log` | Each published line with its cursor, which is the ledger sequence number of the change behind it: one order across every feed, and an old cursor always returns the same lines (FEEDS.md) |
| `sibling_cache` | What was read from Pallas's feeds, as read, marked with the cursor it came from. Never edited; dropped and re-read if in doubt |
| documents | Object store, keyed by hash. Postgres holds the hash and metadata only |

### 4.4 Whether one database is enough

A rough sizing, to say what is being tested and not to answer it. A
dictionary-encoded current fact is of the order of 60 to 100 bytes; with
three indexes, three to four times that. At 10^9 current facts that is a few
hundred gigabytes, which one large PostgreSQL holds. What is not known:

- the write rate, which is churn and not size, and decides everything about
  history;
- thirteen months of full history at that churn;
- as-of reads over history at that volume.

If the test fails on history, the fallback is already shaped by the
partitioning: closed monthly partitions are written out as Parquet to the
object store and read through an analytical engine, behind the same as-of
interface. If it fails on current facts, the store is split by graph family,
since observed graphs are written by collectors and read by the reconciler
and almost nothing else. Neither changes the design.

## 5. Ingest and collectors

A collector is a small program with one job. It is not given a database
connection.

- **Assertion format.** JSON Lines: a run header (source, scope, coverage,
  started), then assertions (subject key, predicate, object, valid time if
  the source gives one, evidence pointer), then a footer (finished,
  complete or not). A run without a complete footer closes nothing.
- **Subject keys, not ids.** A collector names things by the source's own
  identifier. Assigning items and making identity links is the reconciler's
  job.
- **Secrets are dropped in the collector.** The ingest process also rejects
  any assertion whose predicate the schema marks as secret-bearing, so a
  collector that forgets is caught.
- **Bulk path.** Ingest writes to a staging table with `COPY`; the
  reconciler diffs staging against current per run and applies the
  difference in one transaction per batch.

Sources, and how each is read:

| Source | Bulk read | Change feed |
|---|---|---|
| AWS | Config aggregator where enabled, Resource Explorer, per-service calls for what those lack | CloudTrail, Config stream |
| GCP | Cloud Asset Inventory export, with IAM policies and relationships | Asset feeds, audit logs |
| Azure | Resource Graph | Resource Graph changes, activity log |
| Kubernetes | the cluster API, read from inside each cluster | watches |
| Google Workspace | Admin SDK directory | Reports API |
| Okta | users, groups, apps, assignments | System Log |
| Entra | Microsoft Graph | audit and sign-in-free directory logs |
| GitHub | REST and GraphQL through a GitHub App; attestations; CODEOWNERS | webhooks, audit log |
| osquery | scheduled snapshot results | differential results, from wherever the manager ships them |
| Pallas | the snapshot endpoint of each of its two feeds | the changes endpoint, by cursor |
| HR, training | the narrow interface of DESIGN 6.7 | the same, polled |

The providers' own inventory services are used first because they are one
call for most kinds, and their gaps are known and documented. osquery
results at this fleet size arrive through a log pipeline, not a request: the
adapter reads from the bucket or stream the manager writes to.

## 6. The graph projection

The projection holds the current view's relationships and the few
attributes rules select on (class, type, system, a handful of flags). It
does not hold configuration. Installed software is excluded: it lives in
profiles. That leaves an estimated 10^7 to 10^8 edges.

It is Nomos's own structure and not a graph database, for three reasons.
The questions asked of it are few and fixed (reach, a path avoiding certain
kinds, the path itself, neighbourhood to a depth), so a query language is
not needed. It must be disposable, and nothing is more disposable than
arrays rebuilt from a table. And the survey behind DESIGN 5.5 found the
embeddable engines to be unstable dependencies.

- **Form.** One compressed sparse adjacency per general verb, in both
  directions, over a dense renumbering of items, with bitmasks for class and
  flags. Reach is a masked breadth-first search over a union of verbs.
- **Size.** 10^8 edges is of the order of a gigabyte or two per direction.
  It fits in one process's memory.
- **Upkeep.** Built by a scan of `fact_current`. Changes arrive from the
  reconciler as a delta overlay consulted alongside the base; the base is
  rebuilt when the overlay grows. A rebuild from nothing is the recovery
  path and is tested as such.
- **As of a past date.** The projection is current only. Path questions as
  of a past instant are answered by building a projection for that instant
  from history, which is slow and acceptable for audit and investigation.
- **First version.** NumPy and SciPy. If traversal time fails the load test
  the inner loop moves to a compiled extension with the same interface.

If people's agents turn out to need open-ended graph queries that the fixed
set cannot serve, the alternative is to load the same edges into a graph
database as a second projection. It would still not be the record.

## 7. Rules

### 7.1 Engine

Norms are Rego v1 modules, evaluated by an unmodified `opa` process beside
each worker. Stock OPA is used so that nothing in Nomos depends on a private
build of it, and so a rule can be tested with `opa test` by anyone.

That choice settles how path questions reach a rule. DESIGN 7.1.1 says
Nomos answers them. A custom built-in would need a rebuilt OPA; instead a
rule **declares** the questions it needs, and Nomos answers them before the
rule runs and supplies the answers in its input.

### 7.2 What a norm module declares

In OPA's metadata annotations, under `custom`:

```rego
# METADATA
# title: Personal data is reachable only through the gateway
# custom:
#   nomos:
#     select: {class: Datastore, where: {data_kinds: {contains: personal}}}
#     needs:
#       owner: {follow: [owns], direction: in, depth: 3}
#     paths:
#       exposed:
#         from: {class: Network, where: {internet_facing: true}}
#         to: item
#         along: [connects_to, can_access]
#         avoiding: {system: gateway}
#     persist: 15m
package nomos.norms.personal_data_gateway

deviation contains d if {
    some p in input.paths.exposed
    d := {"reason": "reachable from the internet without passing the gateway",
          "path": p.items}
}
```

- `select` chooses the items the norm applies to.
- `needs` names the neighbourhood assembled into `input` beside the item.
- `paths` names path questions, answered from the projection.
- A module yields a set `deviation`. Empty means no deviation on what it was
  shown.

The declaration is what the evaluator plans from: a changed fact touches
only the norms whose `select`, `needs` or `paths` can see it.

### 7.3 The third value

Every element of `input` carries, beside its value, whether it was current
and covered; each path answer carries whether the traversal crossed anything
stale or uncovered. These live under `input.known`, which a rule may read
but need not. After the rule returns:

- any deviation whose cited facts are all known stands: **deviates**;
- otherwise, if anything the rule was shown was not known: **unknown**;
- otherwise: **conforms**.

A rule therefore cannot turn a gap into a pass by not looking at it.

### 7.4 Volume

Evaluation is batched: one call to OPA carries many items for one norm.
Norms over a profile are evaluated once per profile hash and the result
fanned out to its hosts by a join. Results are cached on a hash of the norm
version and the assembled input, so an unchanged item is never re-evaluated.
An in-process Rego engine would remove the call overhead; whether that is
needed is a load-test question.

### 7.5 Bundles and tests

Adopted norms are compiled into a bundle per norm set, versioned with the
normative graph. A proposed norm must come with `opa test` cases, including
one that deviates, one that conforms and one where a needed fact is unknown,
and its what-if runs through the same evaluator against current facts
without writing results.

### 7.6 Rule content and licences

What may go in this repository, which is public, and what is worth adapting.
Surveyed 2026-12-02 by reading each repository's licence and rules.

**CIS Benchmarks: not read at first hand.** CIS's terms pages could not be
reached from where this was written, so nothing here quotes them. As
reported second-hand, the benchmarks are under CC BY-NC-SA 4.0, and CIS's
terms of use restrict posting its products publicly and making derivative
works from them. Until someone has read the terms, the repository follows
the pattern that is safe whatever they say, which is also what the two most
careful projects surveyed do (MITRE's cis-bench and Aqua's trivy-checks):

| In this repository | Not in this repository |
|---|---|
| Nomos's own Rego for a recommendation | CIS's description, rationale, audit or remediation text, copied or paraphrased |
| The benchmark's name, version and recommendation number, as a reference | The benchmark PDFs, or notes derived from them |
| A title in Nomos's own words | CIS's recommendation titles |
| A link to CIS | Any claim of CIS certification or endorsement |

Two consequences. A deployment that wants CIS's own wording beside a
finding fetches it under its own agreement with CIS and keeps it out of the
repository. And the norm agent is not given CIS prose to draft from when its
output is headed for the public rule set: a model's paraphrase of CIS text
is still a derivative of it.

**Published Rego worth adapting**, for a tool that evaluates live state:

| Set | Licence | Covers | Input it expects | Cost to adapt |
|---|---|---|---|---|
| CISA ScubaGear | CC0 | Entra, Exchange, Defender, SharePoint, Teams | a live tenant export | reproduce its export shape; split its large rules; ids are CISA's, not CIS's |
| CISA ScubaGoggles | CC0 | Google Workspace | a live export | the same |
| Kubescape regolibrary | Apache-2.0 | Kubernetes, with CIS for upstream, EKS, AKS, GKE | live cluster objects | small; its control descriptions carry CIS-derived prose, which is left behind |
| Aqua trivy-checks | MIT | AWS, Azure, GCP (366 checks), Kubernetes | Trivy's own normalised state | largest: an adapter from Nomos's facts to Trivy's schema; its CIS mappings are to old versions |

The two CISA sets come first: public domain, already about live state, and
they cover Google Workspace and Entra, two of the three directories. Not
used: Elastic cloudbeat (the closest in architecture, one document per
resource, but its policies are under the Elastic License and are a design
reference only); Fugue Regula (archived); KICS and Gatekeeper's library
(written for infrastructure-as-code files and admission requests). No
published Rego was found for osquery or Okta; Fleet's CIS policies are SQL
and under its enterprise licence. Those are Nomos's to write.

**Engine facts.** OPA is at 1.23.0 and Rego v1 syntax has been the default
since 1.0. Metadata annotations carry a `custom` mapping of arbitrary
values, which is where a norm's declarations go (7.2). Microsoft's regorus
(MIT) is the in-process alternative: still 0.x, it describes itself as
mostly compliant with OPA 1.2.0 and without every built-in, and its Python
bindings are not on PyPI. It stays an option for later, with OPA as the
reference for what a rule means.

## 8. Agent runtime

As Aletheia's STACK section 7, and deliberately the same code shape so the
three platforms can share a runner.

- **Definitions** are version-controlled files: role, instructions, the
  tools it may call, its autonomy tier. They name no backend.
- **Runners.** Claude Code headless with a developer login for testing only;
  the Claude API tool loop in the worker; Claude Managed Agents with Nomos's
  tools as custom tools answered by the worker. In all three the agent's
  effects happen only through Nomos's tools under an identity tied to the
  job.
- **Model.** `claude-opus-5-5` by default, as Aletheia. Triage and
  interpretation run at far higher volume than anything in the siblings, so
  moving them to a smaller model is a cost decision to take early, with
  evaluation results.
- **Discovered text.** Tool results return estate-derived strings in fields
  typed as data, length-capped, and never concatenated into instructions.
  Discovery, interpretation, identity, triage and remediation roles have no
  web access. The tools a role holds are fixed in its definition.
- **Hosted sessions.** With Managed Agents everything a tool returns passes
  through a hosted session. For Nomos that is pieces of the map of the
  estate. Whether that is acceptable is a question for Nomos's owners before
  that backend is used; the Claude API backend keeps the loop in the worker.
- **Evaluations.** Scenarios are a small synthetic estate with a known right
  answer, run through the real runner and scored on what the agent leaves in
  the store: which systems it proposed, which links, which norm, whether it
  acted on an instruction planted in a banner or a tag. Several scenarios
  exist only to plant such instructions.

## 9. The actuator

- A separate container image and deployment, on a network path the server,
  worker and collectors do not share.
- Its queue is a table it can read; its only writes are ledger entries of
  remediation types. It cannot enable an action: that table is read-only to
  it and written only through the human-only approval path.
- An action is a Python module: a parameter schema, `preconditions`,
  `dry_run`, `apply`, `undo`, `verify_query`. Parameters are filled by the
  worker from typed facts and validated against the schema on both sides.
- Write identities come from the platform's workload identity, one per
  action, scoped to that action's calls. Nothing long-lived is stored.
- **Change adapter.** A three-call interface: raise, read windows and
  freezes, close. The first adapter is GitHub, issues for live changes and
  the pull request itself for source changes, since Pallas's design names
  GitHub issues and pull requests as the company's change and review
  records. GitHub has no native change windows; until another system is
  named they are a configuration file in a repository, read by the adapter.
- Verification is a job for a collector, queued by the actuator and read
  back from the store.

## 10. Authentication and authority

- The MCP server, web view and feeds are OAuth resource servers behind the
  company identity provider, validated as in Aletheia: discovery from the
  issuer, asymmetric signatures, audience, expiry.
- A principal is matched to a person item through whichever directory
  account signed them in, all of which are linked to the one person. What they
  may read follows ownership and custody paths in the graph, plus what those
  items depend on, and is decided in the authority module, never in a tool.
- Facts about a person (DESIGN 6.7) are readable by that person, their
  manager, and the owner of the control concerned. They are never in a feed.
- Human-only actions are committed in the web view after a fresh sign-in,
  and cannot be completed with an agent's token.
- Collectors authenticate to ingest with a token bound to one source; the
  ingest process rejects assertions into any other graph.
- Feed readers are service identities, one per reader, each allowed named
  feeds.

## 11. Deployment and operations

- Images: `nomos` (run as server, worker, ingest), one per collector, and
  `nomos-actuator`. A managed PostgreSQL, an object store, and `opa` beside
  each worker.
- Backups are database backups plus the object store's versioning. The
  projection and every projection table are rebuilt, not restored.
- Every tool call, job, run, evaluation batch and action is logged with its
  principal, job id and ledger references.
- Nomos inventories itself: its deployment is a system in its own catalog,
  with norms on its own configuration.

## 12. Testing

Properties the design rests on, tested as properties over generated estates:

- replaying the ledger and the facts reproduces every projection exactly;
- a read as of a past instant equals what a read at that instant returned;
- removing an identity link and re-deriving gives the state that would have
  existed had it never been made;
- a result is never *conforms* when any fact the norm was shown is unknown;
- evaluating a norm per profile and fanning out equals evaluating it per
  host;
- incremental evaluation equals evaluating everything from nothing;
- thinning never removes a fact that a finding or control result cites, and
  never changes a daily state;
- a failed or partial run closes no fact;
- the projection, after any sequence of changes, equals one rebuilt from
  nothing;
- no principal reads or changes anything outside its authority, for every
  tool;
- asking a feed again from any old cursor returns the same lines;
- cursors are strictly ordered across all feeds together, not only within one;
- the actuator refuses any request that names an action not enabled, an item
  excluded by its owner, or parameters not drawn from facts;
- every feed's change log, applied to an earlier snapshot, gives the later
  snapshot.

## 13. The load test

Run in phase 1, before anything is built on the store. A generator produces
a synthetic estate at the size in DESIGN 5.6 with stated host similarity and
churn, in two variants (hosts mostly alike; hosts mostly different).

| Measured | Why |
|---|---|
| Ingest rate, bulk and differential | Whether a full read of one cloud finishes inside its interval |
| Reconciler lag | How stale the view runs behind the sources |
| Current and history size, per month of churn | Section 4.4 |
| Read of one item now; as of a year ago | The two reads people and agents make most |
| Reach and path queries on the projection | Whether NumPy is enough |
| Projection build from nothing | The recovery time |
| Evaluations per second, per item and per profile | Whether stock OPA over HTTP is enough |
| Time from a changed fact to a changed finding | The number users feel |

Targets are set before the run and written here. The outcome decides the
provisional choices in section 1 and is recorded in this file.

## 14. Open

1. **Churn.** No estimate of write rate is worth anything until a real
   source has been read for a month.
2. **Host similarity.** Decides what profiles save (4.2).
3. **In-process Rego.** Whether to replace the `opa` process with an
   embedded engine, if call overhead dominates.
4. **A second projection.** Whether open-ended graph queries are wanted
   enough to justify a graph database beside the adjacency (6).
5. **Change windows.** Where they live while the change system is GitHub.
6. **Managed Agents for Nomos.** Whether the estate map may pass through a
   hosted session (8).
7. **Kubernetes at scale.** One reader per cluster is simple; the number of
   clusters is not known.
