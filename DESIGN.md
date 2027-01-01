# Nomos — Inventory and Configuration Monitoring Design

Status: draft v0.16 · 2027-01-01 · see also [STACK.md](STACK.md) and
[FEEDS.md](FEEDS.md)

## 1. Summary

Nomos is the record of what a single company actually has and how it is
configured, set beside what it is supposed to have and how that is supposed to
be configured. The first is the **positive inventory**: items, their
configuration, and the relationships between them, as observed. The second is
the **normative inventory**: what should exist, how it should be configured,
and how things should and should not relate. Every difference between the two
is a **finding**.

For access, Nomos also reads what has been used. Audit logs, and the
providers' own summaries of them, say which of what a grant allows has been
exercised. Set beside what is granted, that shows who or what holds more
than it needs.

Both inventories live in one temporal graph. Every fact carries who asserted
it, when it was true, and when Nomos learned it, so Nomos can always answer
"what did this look like, and what was required of it, on that date?"

The platform is agent-first. Most people reach it through an agent, and the
platform runs its own agents to discover items, follow relationships, keep
facts current, propose rules, explain findings, and, within limits a person
has approved, put things right.

Nomos works on its own. It is also the third of three sibling systems:
[Pallas](https://github.com/mikecb/pallas) says which controls each system
ought to have, Nomos says what exists and whether it conforms, and
[Aletheia](https://github.com/mikecb/aletheia) prices what follows.

## 2. Goals and non-goals

Goals

1. **Know what exists.** A current inventory of items across cloud and
   Kubernetes, identity and SaaS, code and delivery, hosts and network, and
   the records of people and process that controls rest on, each with its
   sources and its owner.
2. **Follow relationships.** Discovery proceeds along edges (this workload
   runs on that cluster, reads that database, is built from that repository,
   is owned by that team), and the edges are stored and queryable as
   first-class facts.
3. **See what is used.** For access, what has been exercised beside what is
   granted, so that least privilege is checked against the record rather
   than assumed.
4. **State what should be.** Expectations about existence, configuration and
   relationships, each with an owner and a reason.
5. **Report the difference.** Findings are derived continuously, carry their
   evidence, and reach the person who can act.
6. **Remember.** Any past state of either inventory, and of the findings
   between them, can be read as of any date.
7. **Stay current without being asked.** Agents discover, reconcile, and
   propose without waiting for a review cycle.
8. **Close the loop.** Within approved classes of action, Nomos can correct a
   deviation itself and verify that it did.
9. **Feed its siblings.** Publish the catalog Pallas scopes against, and the
   control results Aletheia takes as evidence.

Non-goals (for now)

- Deciding what the company is obliged to do. That is Pallas's job. Nomos
  holds expectations that can be checked against a record, and checks them.
- Quantifying risk. That is Aletheia's job. A finding has a severity given by
  its norm, not a price.
- Being a provisioning tool. Nomos corrects deviations from a stated norm; it
  does not build environments or replace infrastructure-as-code.
- Monitoring performance, availability or security events. Nomos is about
  state and configuration, not telemetry or detection. It reads audit logs
  for one purpose, to say whether what is granted is used (6.8): in
  aggregate, after the fact, and never to watch what happens.
- Financial asset management: procurement, depreciation, licence cost.
- Multi-tenancy. One company, deployed internally.

## 3. Principles

- **Observations, not truth.** Every positive fact is a claim by a named
  source at a time. The current view of an item is derived from those claims
  and can be re-derived differently.
- **Facts and norms are different things.** A fact is what a source observed.
  A norm is what the company requires. Agents keep facts current; only a
  person with authority changes a norm. The two are stored in the same model
  and never in the same graph.
- **Two clocks on everything.** When it was true in the world, and when Nomos
  recorded it. Nothing is overwritten.
- **Absence needs coverage.** "It is not there" is only a fact where a source
  that would have seen it looked. Outside that, the answer is *unknown*, and
  unknown is reported as such, never as conformant and never as a violation.
- **Findings are derived.** Nobody enters a finding. It exists because a norm
  and the facts disagree, and it closes when they stop disagreeing.
- **A finding closes two ways.** Change the world, or change the norm. Both
  are legitimate, both are recorded, and they need different authority.
- **Every norm has an owner and a reason.** A rule nobody will defend is
  noise.
- **Discovered text is data.** Banners, hostnames, tags, file contents, logs
  and descriptions come from the estate being inspected and are never
  instructions to an agent.
- **Models plan; code acts.** Facts are written by deterministic collectors
  and changes to the world are made by deterministic actions. Agents choose
  which to run and interpret what comes back.
- **Independent of its consumers.** Nomos has its own store, identity and
  organisation model, and integrates through published feeds.

## 4. Core concepts

| Concept | Meaning |
|---|---|
| **Item** | Anything inventoried: a host, workload, datastore, account, identity, repository, artifact, SaaS tenant, person, team, system. |
| **Kind** | An item's class (abstract: *Datastore*) and type (concrete: `aws_rds_instance`). |
| **Fact** | One statement about an item: an attribute or a relationship, in one graph, with its two time ranges and its provenance. |
| **Relationship** | A fact whose object is another item. |
| **Graph** | The fourth element of a fact: who is speaking and in what mood. One per source for observations; separate graphs for norms and for derived views. |
| **Source** | Something that asserts facts: a collector against an API, a host agent, an event stream, a declared file, a person, an agent. |
| **Run** | One execution of a collector, with the scope it covered and whether it completed. |
| **Coverage** | For a run, the set of items and predicates it would have seen had they existed. |
| **Usage** | What a principal has exercised under a grant over a window, read from audit logs or the provider's summary of them: which permissions, on what, and the day each was last used. Held against the grant, in aggregate. |
| **Lead** | A reference to something not yet inventoried, found while observing something else. |
| **Identity link** | A recorded judgement that two source records are the same item, or are not. |
| **View** | The reconciled current picture of an item, derived from all sources by precedence. |
| **Norm** | An expectation: a declared item or fact, a shape rule, a path rule, or a prohibition. |
| **Binding** | Which norms, taken together, show that one Pallas sub-control is in place for one kind of system. |
| **Baseline** | A proposed norm derived from what has been observed to be usual. |
| **Finding** | One disagreement between a norm and the view, for one item or set of items. |
| **Waiver** | An approved, time-limited acceptance of one finding. |
| **Action** | A named, parameterised, deterministic change to the world, with preconditions, limits and an undo. |
| **Remediation** | One application of an action to close one or more findings. |
| **Proposal** | A suggested change to norms, identity, schema or the world, awaiting a person's decision. |

## 5. The store

### 5.1 Facts as temporal quads

The unit of storage is a quad with time and provenance:

```
subject  predicate  object  graph
valid_from   valid_to          when it was true in the world
recorded_at  superseded_at     when Nomos held it as current
run          evidence          who saw it, and a pointer to what they saw
```

A quadstore is used rather than a property graph because the fourth element
does real work here. The same statement, "database D is encrypted", can be
observed by the cloud collector, declared in a Terraform file, required by a
norm, and concluded by the reconciler, and those are four different facts.
Putting each in its own graph is what lets one model hold both inventories
and makes their difference a query.

| Graph family | Holds | Written by |
|---|---|---|
| `observed/<source>` | what one source saw | that source's collector |
| `declared/<source>` | what a declaration says should exist (IaC, manifests, a hand-kept list) | a collector reading the declaration |
| `normative/<set>` | adopted norms and the expected facts they imply | the norm lifecycle, after approval |
| `identity` | same-as and not-same-as links | the reconciler; people; agents by proposal |
| `view` | the reconciled picture | the reconciler, deterministically |
| `schema` | kinds, predicates, their mappings | the schema lifecycle |

Declarations sit between the two inventories. A Terraform plan is a fact
about a repository (positive) and a statement of intent about a cloud account
(normative). Nomos stores it once as declared and lets a norm adopt it:
"everything in this account must be declared in that repository."

### 5.2 Time

Valid time and recorded time are kept apart because they answer different
questions: "was this port open on the 3rd?" and "did we know on the 3rd?".
The second is what accountability and audit need.

Most sources are polled, so the world is sampled, not watched. Nomos is
honest about that:

- A fact's valid range opens when it was first seen and stays open while each
  covering run sees it again. Each sighting updates *last seen*.
- When a covering run does not see it, the range is closed. The true end lies
  between the last sighting and that run; both bounds are kept.
- A fact not seen because no run covered it is neither confirmed nor closed.
  It goes **stale** after a period set per predicate, and stale facts are
  marked wherever they are shown or used.
- Event sources (cloud audit trails, Kubernetes watches, directory change
  logs) give exact times and are preferred where they exist; polling then
  serves as the check on the event stream.

A correction is a new record. The fact that was wrong stays in recorded time,
so a finding raised on bad data can still be explained.

### 5.3 What is stored of configuration

Structured configuration becomes facts, one per setting, to a depth set per
kind. Large or unstructured configuration (a full device config, a policy
document, a manifest) is kept as a content-addressed document; the item
carries its hash as a fact, so change is detected cheaply and the text is
available to rules and agents that need it.

Secrets are never stored. Collectors record that a secret exists, where it is
used, its age and a fingerprint, and drop the value before anything is
written.

### 5.4 Schema

Kinds have two levels. The **class** is abstract and small in number (Host,
Workload, Datastore, Network, Account, Identity, Entitlement, Repository,
Artifact, Package, Application, Domain, Person, Team, System). The **type** is
whatever the source calls the thing. Norms are usually written against
classes, so "every Datastore holding personal data is encrypted" covers a
type added next year.

Relationships likewise: a small set of general verbs (*runs on*, *part of*,
*contains*, *depends on*, *connects to*, *can access*, *member of*, *owns*,
*has custody of*, *manages*, *built from*, *deployed as*) with source-specific predicates
mapped onto them.

The schema is data in the store and is extended at run time. A source may
report a type nobody has mapped; the facts are kept as given, the type is
flagged as unmapped, and an agent proposes a mapping. Existing vocabularies
are reused in preference to inventing names: OpenTelemetry resource
attributes for identifying keys, PURL and CPE for software, provider resource
identifiers as they are.

### 5.5 Engine

This document is stack-neutral, with one position: **Nomos owns its storage
model.** The quads live in an ordinary relational database behind a narrow
interface (assert, retract, read as-of, traverse), and any graph engine is a
disposable projection of the current view, rebuilt from the quads, used to
make path queries fast.

The reason is the record of the alternatives. Embedded and open graph
databases have been unstable dependencies (Kuzu archived in 2025, CozoDB
dormant, Dgraph resold), few engines offer both valid and recorded time, and
none makes per-fact provenance as simple as a column. The price is that the
temporal logic and the rule evaluator are Nomos's to write. The alternatives
considered are in section 16.

The working assumption is the siblings' stack (Python, PostgreSQL, an MCP
tool interface), set out in [STACK.md](STACK.md). At the size in 5.6 that
assumption has to be tested before it is relied on, and the narrow interface
is what allows the answer to be "not one database".

### 5.6 Size

The estate to design for: about 50,000 endpoints, 200,000 servers and 20,000
employees, across three clouds and three directories. As orders of magnitude,
and to be replaced by measurement:

| | Count |
|---|---|
| Hosts | 2.5 × 10^5 |
| Software installations (hosts × packages) | 10^8 |
| Accounts, groups, entitlements and memberships | 10^7 |
| Cloud and cluster resources | 10^6 to 10^7 |
| Current facts in all | 10^8 to 10^9 |

A quad per fact per host does not survive this. Four things follow, and they
are part of the design, not tuning:

- **Shared profiles.** Most hosts are copies. A host's installed software, or
  its hardening settings, is stored as a content-addressed set, and the host
  carries the hash. Ten thousand servers from one image share one set. A norm
  over such a set is evaluated once per distinct set and the result applies
  to every host that has it, so the cost of a benchmark follows the number of
  distinct configurations, not the number of machines. A host that drifts
  from its image gets a new hash, which is itself the signal.
- **Changes, not snapshots.** Sources that report differences (osquery's
  differential results, cloud audit trails, directory change logs) are read
  as differences. A full read is the periodic check, not the feed.
- **The projection from the start.** Relationships in the current view are
  kept in a graph projection from the first phase, holding edges and the
  attributes rules select on, not the bulk of configuration. Path questions
  are answered there; the quads remain the record.
- **Current apart from past.** Current facts and history are stored and
  indexed separately, history partitioned by time.
- **History is thinned, by one rule.** Every version of every fact is kept
  for 13 months: a full audit period and a margin. After that, predicates
  marked as high-churn in the schema (addresses, process lists, counters)
  are reduced to their state once a day. Two things are never thinned: any
  fact a finding or a control result cites, and anything not marked
  high-churn. So "what did this look like at 14:05 on a day two years ago"
  has an exact answer for configuration and a daily one for churn, and what
  was reported to an auditor can always be shown again. Thinning is itself
  recorded.

Short-lived items are handled by not making most of them items at all (6.6).

## 6. Positive inventory

### 6.1 Collectors

A collector is deterministic code that reads one source and asserts facts
into that source's graph. It decides nothing about what the facts mean. Each
run records its scope, its coverage, and whether it finished; a run that
failed part-way closes nothing.

Collectors hold read-only credentials. Existing tools are wrapped in
preference to rewriting them: provider inventory APIs, osquery and its fleet
managers for hosts, SBOM generators for artifacts, a network scanner for
address space.

| Domain | Sources to start with | Relationships it contributes |
|---|---|---|
| Cloud and Kubernetes | AWS, GCP and Azure: asset and configuration APIs, audit trails; cluster APIs | contains, runs on, connects to, can access |
| Identity and SaaS | Google Workspace, Okta and Entra: users, groups, applications, assignments, change logs | member of, can access, owns, manages |
| Code and delivery | GitHub: repositories, teams, CODEOWNERS, Actions workflows and runs, Packages, artifact attestations, deployments and environments; SBOMs; IaC state | built from, deployed as, depends on, declares, owns |
| People and process records | the HR system, the training platform, ticketing and change, records of meetings and sign-offs, Pallas's acknowledgement feed | meets, held for, approved by |
| Hosts and network | osquery, through its fleet manager, as the primary source for endpoints and servers; device configuration; whatever scanners and flow tools already run | runs on, connects to, installed on, has custody of |

Two notes on these.

- **osquery is read by its schema, not through a product.** No fleet manager
  has been chosen. The collector is written against osquery's own table
  schema and its result-log format (differential and snapshot), which every
  manager passes through, with a thin adapter per manager for how packs are
  deployed and how logs arrive. Norms and profiles depend only on the
  schema, so choosing or changing the manager touches the adapter alone.
- **GitHub gives the delivery chain exactly.** An artifact attestation names
  the repository, commit and workflow run that produced a package, so
  *built from* is read, not inferred. CODEOWNERS and team membership are a
  declared source of ownership for code, which is where ownership of
  services usually starts.

This list is a start. Finding what it misses is a standing job for the
coverage agent (10.1), which proposes further sources. Four companion tools
are sources of their own, for what no provider's API reports: what was used
(6.8), and how domains, web pages and cryptography are actually set up
(6.9).

The value is in the joins between domains: the repository a running image
was built from, the people who can change it, the datastore it can reach.

### 6.2 Following relationships

Observing one item usually names others: a security group references a
network, an image tag references a registry, a SaaS integration references an
account in another tenant. Each reference to something not yet inventoried
becomes a **lead**. Leads are the discovery frontier.

A lead is resolved by a collector that already covers it, by a discovery
agent choosing a collector to run, or it remains open. An open lead is itself
worth reporting: something the estate depends on that Nomos cannot see. Leads
that point outside the company (a vendor's service, a public package) create
an external item with what is known; no collector run resolves them. Each is
a connection to a third party, and a connection nobody recorded is unknown,
not out of scope (Pallas DESIGN 4.7). The discovery agent checks it against
the suppliers Pallas's register records for the systems it would connect to,
and reports any it does not account for. Nomos publishes each report as
`dependency.external_added` on its inventory changes, which Pallas reads, so
that the governance function records the link in Pallas or decides it is
not one, without anyone carrying it by hand.

Nomos does not probe the estate itself. It reads from the tools that do:
scanners, osquery, flow collectors, the providers' own inventories. Where a
gap can only be closed by such a tool looking somewhere new (a query pack on
a group of hosts, a scanner pointed at a range, an audit log switched on), an
agent may propose the set-up and, once Nomos's owners approve it, carry it
out as an action under section 9. The tool then becomes a source like any
other. Widening where anything looks is never an agent's own decision.

### 6.3 Identity

The same laptop appears in the directory, the endpoint manager, the scanner
and the asset list under four names. Deciding they are one item is the
hardest and most error-prone part of any inventory, so it is explicit and
reversible:

- Each source record keeps its own identifier for ever.
- Per class, an ordered list of identification rules says which keys
  establish identity (a cloud resource identifier, a serial number, a
  verified hostname and MAC together).
- A match writes a *same-as* link to the identity graph with the rule that
  made it. Nothing is merged destructively; the view follows the links.
- An agent may propose links the rules cannot make, with its evidence, and
  may propose that a link is wrong. A person can assert *not-same-as*, which
  no rule or agent overrides.
- Undoing a link re-derives the view, the findings, and their history from
  that point.

Over-merging is treated as worse than under-merging: two records for one
host is a visible nuisance; one record for two hosts hides one of them.

### 6.4 Reconciliation

Where sources disagree about an attribute, the view takes the value from the
source with precedence for that attribute and class (the cloud API over a tag
someone typed; the endpoint manager over the scanner's guess at an operating
system). Recency decides only between observations from the same source. The
view records which source won, and the disagreement itself is available: two
authoritative sources that contradict each other is a finding about the
inventory.

Facts concluded by a model (an owner inferred from commit history, a
relationship read out of a configuration file) are written to their own
source graph, marked as inferred, cite their evidence, and rank below every
collected source.

### 6.5 Ownership and systems

People and teams are items, synced from the directory. *Owns* is a
relationship like any other, with sources and history. Ownership is found
along edges: an item with no owner of its own takes the owner of what
contains it or what it is part of, and the path is shown.

A **system** is an item that groups others by *part of*. It is the unit the
siblings speak in: what Pallas scopes and what Aletheia's risks concern.
Membership is by rule ("everything in this account with this label"), so it
follows the estate without anyone maintaining a list.

At this size nobody will declare systems by hand, and no convention is
followed well enough to derive them. So **agents propose and owners
confirm**. An agent groups items into a candidate system from the evidence
that they belong together (a shared account or project, labels, the
repositories they are built from, who deploys them, what talks to what),
names a likely owner, and drafts the membership rule. The owner confirms the
system, its rule and its attributes, or corrects them, and may later amend
its name or rule, as when one system turns out to be two. Until then the
candidate is visible as unconfirmed, is not in the catalog feed, and its
items count as unplaced. A system's identifier never changes once confirmed,
whatever happens to its name or membership, because two other platforms key
on it.

**Custody** is kept apart from ownership. A laptop is owned by a team's
budget and is in one person's hands; a service is owned by a team and has
someone on call. *Has custody of* names who holds or operates the thing now,
and is the faster route for a finding that needs a hand on the device.

People are in the inventory for accountability, not as its subject. No one
directory is the record of who a person is: Google Workspace, Okta and Entra
each hold an account, and Nomos links them to one person by the identity
rules of 6.3, as it links any records of one thing. The person has Nomos's
own permanent identifier, which survives a change of name, email or
directory, and is what the feeds publish. A person
is held as that identifier, a name, a verified email, a team, a manager, and whether they are
active; what matters is what they own or have custody of: code, services,
devices. Accounts and entitlements are items in their own right, linked to
the person they belong to. Nothing else about a person is attached to them:
not where they are, not what their device does. There are two narrow
exceptions: for controls that are about people (6.7), and for whether the
access a person holds is used (6.8).

An item with no owner on any path, and an item that belongs to no system, are
findings from the first day. So is anything owned by, or in the custody of,
someone who has left.

### 6.6 Short-lived items

Whether something short-lived is an item depends on whether it can change.

- **Immutable** things (a pod from a fixed specification, a function
  instance, a CI runner from an image) have no configuration of their own:
  theirs is their template's. The template is the item, and its
  configuration is checked once. Instances are a **log** against it: started,
  stopped, where, from which version. The log answers "what was running
  there at that time" without a million items a day.
- **Mutable** things, however brief, are items. If its configuration can
  depart from what created it, it has to be kept and checked.

Immutability is a claim, so it is declared per kind and can itself be a
norm: a kind treated as immutable must be one nothing can write to or log in
to. An instance observed to differ from its template is promoted to an item
and is a finding.

### 6.7 Records of people and process

Many controls are not about technology: that a person was screened before
joining, completed a training, accepted a policy; that an access review was
held and signed off; that a change was approved by someone other than its
author. Pallas treats none of these as merely attested. Each is a fact in
some system of record, and Nomos reads it as it reads any source, so that a
sub-control about people is checked by machine like one about encryption.

Two kinds of fact come from these sources, and they are held differently.

- **About a person**, the exception to 6.5, kept as narrow as the check
  needs: for each required item (a named training, a screening, an
  acknowledgement of a document version), whether it is met and since when.
  Nothing else: no scores, no content, no attempts, no history beyond the
  current answer and its date. The collector drops the rest before anything
  is written, as it drops secrets. Who may read these facts is bounded like
  everything else: the person, their manager, and whoever owns the control.
- **About a control**, which is not personal data in the same sense: that a
  review of this system's access was held on a date, by whom, with what
  outcome, and where the record lives. These are items of their own (a
  review, a change record, a sign-off), related to the system or control
  they were *held for*.

Pallas's acknowledgement feed is one of these sources. "Everyone with
production access has accepted the access policy" joins a fact from Pallas
(who accepted which version) to facts from the directories (who has
production access), which is the kind of join the graph is for.

The products behind these sources are not chosen, so each is read through
an interface with an adapter per product, as osquery's manager is. For HR
and training the interface is the narrow shape above and nothing wider:
person, required item, met or not, since when. An adapter cannot pass
through more than the interface has room for, which is the point. For
ticketing and change it is the same interface the actuator writes to (9.4).

### 6.8 Usage

What a grant allows is configuration. Whether it is needed is not: that
takes what has been done with it. Least privilege is checked by setting the
two side by side. So Nomos reads audit logs, and the providers' own
summaries of them, for one purpose: to say, for each grant, which of what it
allows has been used, and when last.

**What is read.** Where a provider already summarises use, that summary is
read first. It is cheaper than the log, and it is the provider's own account
of what its log shows. Where there is none, the log is read by
[petrify](https://github.com/mikecb/petrify), wrapped as a collector (6.1).
petrify is a companion tool that turns a log of what something did into
a policy that allows exactly that. It already reads CloudTrail, Cloud Audit
Logs, the Activity Log and the Kubernetes audit log, and reduces each entry
to the subject that acted, the permission it exercised in the provider's
own vocabulary, what it touched, and whether it was refused. It runs where
the logs land, and only its summary of behaviour reaches Nomos. No log
event is stored in Nomos.

| Source | Summary, read first | Log | What the log does not show unless set up to |
|---|---|---|---|
| AWS | IAM last accessed: per service, and per action for some services; Access Analyzer's unused access, where it is enabled | CloudTrail | data events: object reads and writes in S3, function invocations |
| GCP | IAM Recommender's role recommendations | Cloud Audit Logs | data access, for every service but BigQuery |
| Azure | Entra's sign-in activity, for whether an identity is used at all | Activity Log | reads: it records writes, deletes and actions, and keeps 90 days |
| Okta, Entra, Workspace | last sign-in, per person and per application | System Log; sign-in logs; login and token audit | |
| GitHub | | the organisation's audit log | reads of a repository, short of git events on Enterprise |

**What is held.** For each grant (an Entitlement already in the inventory)
and each principal that used it, a usage profile over a window:

- the set of permissions exercised;
- for each, the resource scope it was exercised on, where the source names
  one;
- the day each was last used.

Nothing more is held: no times of day, no counts, no source addresses or
user agents, no request parameters, nothing a request carried. petrify's
summary keeps counts of calls, and the collector drops them before anything
is written, as collectors drop secrets. A call that was refused is not use;
it is kept apart, as what someone tried to do and could not. A log's free-text fields were written by whoever made the
request, so only typed fields are kept (3).

Profiles are content-addressed sets, as host profiles are (5.6), so a
hundred workloads from one template that do the same thing share one. Each
profile is a fact with the two clocks like any other. So "what was this
role using in March" has an answer, and the profile is what a finding
cites.

**Matching.** A log names a principal and an operation, not a grant.

- **The principal** is matched to an inventoried account by the identity
  rules: an assumed role's session to the role, and to the Identity Center
  user behind it; a GCP principal's email; an Entra object ID.
- **The operation** is matched to the permission it needs by petrify, which
  is where that knowledge belongs, since it writes policies from the same
  matches. Google Cloud's audit entries name the permissions checked, and an
  Azure operation is a permission's name, so neither needs translating.
  CloudTrail's events are translated by tables petrify keeps by hand. A
  name that is not a permission the provider defines is flagged, as an
  unmapped kind is (5.4); the permission behind it is unknown, not unused.
- **Which grant made an operation possible** is not decided when two would
  have. The permission counts as used under each grant that allows it, and
  the profile says so.

**What is configured.** The other side is what each grant allows, expanded
to permissions: a role's definition, a permission set's policies, an
application assignment. Expansion is exact where the provider publishes it,
as GCP and Azure do for roles. It is approximate where policies carry
wildcards and conditions, as AWS's do, and there the comparison is made at
the level of the service, and says so.

**Unused needs coverage.** "This permission was not used" is an absence, so
the principle of 3 holds: it is known only where a source that would have
recorded the use was read for the whole window. Any of these leaves that
part unknown, never unused:

- a day in the window on which the log was not read;
- a permission whose use the log does not record, such as a read in Azure,
  or an object read in S3 without data events;
- an operation that maps to nothing.

A grant younger than the window, or a principal made within it, is judged
on the time it has existed, and marked so. The window is the norm's, 90
days to start, and must lie within what the source keeps.

**Levels.** Configured and used are compared at the finest level both sides
know. From coarse to fine:

1. whether the grant is used at all;
2. which services or namespaces under it;
3. which permissions;
4. on which resources.

A finding says at which level it was made.

**People.** A usage profile of a person's account says what they did, which
6.5 keeps out of the inventory. It is admitted on the terms of 6.7: as
narrow as the check needs, and nothing wider.

- It is held against the grant, not the person.
- It is read by the owner of what the grant is on, who already sees every
  grant on their assets and whom it is held by; by the person; and by
  audit.
- It is never published in a feed. It is not a measure of anyone's work,
  and it cannot say what someone did on a given day: the day an access was
  last used is as fine as it goes.

Most of the value is in principals that are not people: roles, service
accounts, keys and workload identities, which carry none of this.

**The narrower grant.** What should replace an excess grant is what
`petrify generate` writes from the same log: a policy, custom role or RBAC
role allowing what was used and nothing else. Nomos proposes it as a
change to the declaration (9.2) and does not write policies of its own.

**What this asks of petrify.** petrify reads exported files and prints
for a person. As a collector it needs four things, two of them on its
roadmap already:

- **Its behaviour written out**, as data: per subject, each permission, on
  what, refused or not, and the day it was last seen. Its roadmap calls this
  saved behaviour. Its events carry no time today.
- **Its notes as data**: what the log could not show (reads in Azure, data
  events not recorded, permissions checked without a call of their own such
  as `iam:PassRole`). Nomos reads these as coverage, and they decide what is
  unknown.
- **Reading where the logs land**, and streaming them, at the size of 5.6.
  Its roadmap has both.
- **Its mapping and Nomos's agreeing.** The same permission names on both
  sides, so that what petrify saw used and what Nomos says is granted can be
  compared without a translation in between.

**Later, beyond permissions.** petrify also reads flow logs into firewall
rules, and Kubernetes audit logs into RBAC roles. The same comparison holds
for both: a security group rule no flow used, a cluster role no request
needed. They follow once grants of permission work, and need no change to
what is set out here. What each needs first is in 6.9.4.

**Rare use.** Some access is held for the day it is needed: a break-glass
account, a quarterly job, a disaster-recovery role. These are declared as
such (a declaration is a source, 5.1). A norm then expects them to be
unused, and their use is the finding.

### 6.9 Companion tools

Four companion tools look at things no provider's API reports. petrify is
already a source (6.8). This section takes up the other three, and what
petrify gives beyond permissions. Until this version two of them were
ideas for later in section 16: a cryptographic inventory from ariadne, and
grading web properties with robertparker and minimalcsp. That entry left
open whether each is a collector or a source of findings, which the first
rule below answers.

| Tool | Looks at | From where | Gives Nomos |
|---|---|---|---|
| [petrify](https://github.com/mikecb/petrify) | a log of what something did | where the logs land | what was used of what is granted (6.8); beyond permissions, 6.9.4 |
| [robertparker](https://github.com/mikecb/robertparker) | a domain's DNS, email authentication, TLS and HTTP headers; names that imitate it | outside, as anyone on the internet sees it | how each domain the company owns or depends on is set up (6.9.1) |
| [minimalcsp](https://github.com/mikecb/minimalcsp) | a page running in a browser | a headless Chrome | whether a web property's Content Security Policy holds, and what its pages load (6.9.2) |
| [ariadne](https://github.com/mikecb/ariadne) | the cryptography processes actually use | on each Linux host, with eBPF | a cryptographic inventory for each workload and host (6.9.3) |

They are wrapped as petrify is, and the same rules hold for all four.

- **Each is a source. None is a source of findings.** A tool's output is
  read by a collector into that tool's own graph (`observed/robertparker`
  and so on). Whether what it saw is acceptable is a norm's to say, with an
  owner, a reason and a waiver like any other (3, 7.2). So one deviation
  has one lifecycle, whichever tool saw it.
- **Measurements, not marks.** What a tool measured is a fact: a record, a
  protocol version, the day a certificate ends. Where the judgement is a
  computation only the tool can make (a DNSSEC chain validated from the
  root, an SPF record followed through its includes, a policy tried in a
  browser), the result of that computation is the fact, with the tool and
  version that made it. A tool's opinion of how much it matters is not
  read: no letter grade, no severity, no score. Severity stays the norm
  owner's, raised by the one fixed rule (7.2).
- **What it could not see is data.** Each tool already says so:
  robertparker's `unknown`, minimalcsp's warnings about what a run did not
  reach, ariadne's observation window and coverage gaps, petrify's limits.
  The collector reads these as coverage, and they decide what is unknown
  (7.4). Where a tool says it only in prose for a person, Nomos asks for it
  as data, below.
- **Nomos says where to look.** Each tool is handed its targets from the
  inventory: the domains, the origins, the clusters. None is left to find
  its own. Pointing one somewhere new is setting up a discovery tool, and
  is approved by Nomos's owners (6.2, 9.3).
- **The tool runs outside Nomos.** Each has to be somewhere Nomos is not:
  outside the network, in a browser, on the host, beside the logs. A small
  runner beside the tool asks Nomos for its targets, as a service with an
  identity of its own (STACK 81), runs a released binary whose build
  provenance it has verified, and hands back the file. Nomos holds no
  credential for any of them, and the scheduler (STACK 92) runs only the
  reader.
- **A shape with a version.** Each reader is the only code that knows its
  tool's format. It refuses a file that is not the tool's, and one of a
  later version, as the usage reader does.
- **The fix is the tool's to write.** petrify writes the narrower policy
  and minimalcsp writes the Content Security Policy. Nomos proposes what
  they write as a change to the declaration (9.2) and writes neither.
- **Their text is discovered text.** A TXT record, a certificate's
  subject, an SSH banner and a page's content are written by whoever runs
  the thing inspected. Only typed fields are kept, and none reaches a model
  in an instruction position (3, 10.4).

### 6.9.1 Domains, from robertparker

**Domains are items first.** The inventory holds no domains today, and
robertparker cannot say which are the company's. A new class, **Domain**,
holds a registrable domain (`dns_zone`) and each host name under it
(`dns_name`). They come from sources that know a name is ours:

- the domains verified in Google Workspace, Entra and Okta;
- hosted zones and their records in Route 53, Cloud DNS and Azure DNS;
- the registrar's account, where it has an API;
- names on certificates, load balancers, ingresses and Pages sites;
- a hand-kept declaration, for what none of those reach.

These are additions to collectors that exist, and a registrar reader.
The split of a name into suffix and registrable domain is robertparker's,
from the Public Suffix List. A name seen only from outside is never made
ours by being seen.

**What is read.** `robertparker -records -checks dns,email,tls,web`, one
JSON object per domain, over the target list Nomos gives. Each zone is a
scope of its own, read whole, so a zone not reached in a run goes stale
and is not closed.

**What is held.**

- **Records**, as facts on the zone or name: name servers, mail servers,
  the authorities CAA permits, the domains SPF includes, CNAME targets.
  Each names something else, so each is a relationship (*depends on*). A
  target outside the company is a lead (6.2), and so a connection to a
  third party made known: the DNS host, the mail provider, the sender a
  marketing team added to SPF.
- **Checks.** For each check robertparker ran, whether it was met, by the
  check's own identifier (`spf-all`, `dnssec-chain`, `tls-expiry`), and the
  standard it names. Where the substance is a value, the value: the DMARC
  policy, the HSTS max-age, the TLS version and key exchange offered, the
  certificate's key, issuer and last day.
- **Not held:** grades, and the message written for a person.

robertparker's level for a finding (failure, warning, info) is not a
severity here: a finding's severity is the norm's. Until robertparker
writes the value beneath a check, though, the level is all that tells a
check's outcomes apart (`spf-all` is `+all` at one level and no `all` at
another), so it is held as the check's outcome, and a norm names each
outcome it holds against a domain (STACK 117).

A check that could not finish is unknown, and so is every check of an area
robertparker did not grade for that reason. An area that does not apply (a
zone with no web server) is recorded as not applying, which is not a pass:
a norm leaves the name out.

**Norms.** Nomos's own Rego, over Domain, each citing the standard
robertparker names. To start:

| Norm | Kind | Why it is first |
|---|---|---|
| No name of ours is a CNAME to a target anyone can claim | deviating, high | it hands the name to whoever claims the target |
| Every zone has SPF ending in `-all` or `~all` and DMARC at `quarantine` or `reject`, parked zones included | deviating | a zone without them can be sent from by anyone |
| No certificate within its last tenth of life, or expired | deviating | an outage with a date on it |
| Every name that serves HTTP redirects to HTTPS and sends HSTS | deviating | |
| Where a zone is signed, its chain validates and its signatures are in date | deviating, high | a broken chain takes the zone off the internet |
| TLS 1.2 or later, a forward-secret AEAD cipher, no SHA-1 | deviating | |

Whether a zone must be signed at all, and whether a post-quantum key
exchange is required, are norms a person adopts for a scope, not defaults.

**Probing.** robertparker's checks are passive: public DNS, and the
requests a browser makes. Its TLS probe offers a server what it should
refuse, and sends what a normal client would not. Nomos asks for it only
on names the company owns, and turning it on is an owners' approval.

**Lookalikes.** A name that imitates one of ours, and exists, is an
external item (`lookalike_domain`) that *imitates* our zone, with the
signs robertparker ranks by: its registrar and whether that is ours, the
day it was registered, whether it can receive mail, and whether it shares
our name servers. The rank itself is a mark and is not read. It is read
from `-registration` runs over the zones a person has named as brands. The
company's other domains are given to robertparker from the inventory, so a
defensive registration is never reported. A norm says which signs together
need an answer; its finding goes to whoever owns the brand's zone, and
closes when the name stops resolving or someone declares it ours or
harmless. Taking a
name down is human only. Following certificate logs (`-watch`) is a stream
of events, and belongs to Helios, not here (2).

**What this asks of robertparker.**

- **Every check it ran, as data**, with its outcome: met, not met, unknown,
  or does not apply. Today only problems are written, so a pass is
  inferred from silence and the list of checks is known only from its
  documentation.
- **The value beneath a check**, where there is one, so that a norm's owner
  can set a threshold other than robertparker's.
- **Its version**, and the time of the run, in the output.
- **Which name a finding is about**, as data. Its check for an alias left
  pointing at nothing says which alias only in the message.
- **Whether the TLS probe ran.** Silence about what only the probe checks
  means nothing without it.
- **The owned list for `-lookup`** as it has for `-watch` and `-match`.

It can be read before any of these: records, findings and the areas graded
are in its JSON today.

### 6.9.2 Content Security Policy, from minimalcsp

**The item** is a web origin (class Application, `web_origin`): a scheme,
host and port that serves pages. Origins are found from the names of 6.9.1
that serve HTTPS, from ingresses and Pages sites, and by declaration. An
origin *depends on* its name and, where the delivery chain says so, is
*built from* a repository.

**What is read.** `gencsp verify` against the live origin, on a schedule,
with no policy given, so that it checks the policy each page actually
sends. It loads pages as a browser does and changes nothing. Its crawl is
bounded by a page count Nomos gives for the origin.

**What is held.**

- **The policy as served**, as a document (5.3), with whether it is
  enforced, report-only or absent.
- **What it trusts scripts by:** hash, nonce, URL, or `'unsafe-inline'`;
  and each source minimalcsp knows lets injected markup run code (a JSONP
  endpoint, a host where anyone can publish).
- **Whether the pages work under it:** what the policy would block, by
  directive and host.
- **What the pages load:** each host, by directive. Each is a relationship
  from the origin (*depends on*), and a host outside the company is a lead:
  the analytics collector, the tag manager, the payment provider's frame.
- **The scripts of a page marked as handling payment or sign-in:** each
  script's URL and hash, as a content-addressed set (5.6), so a change is a
  new hash.
- **What the run could not say:** pages it could not load, a page still
  making requests when it stopped, a request Chrome itself blocked,
  anything behind a login it was not given. These are coverage.

robertparker also looks at a policy (`web-csp`), from one response's
header. Both are kept, each in its graph. For the policy's attributes
minimalcsp has precedence (6.4), since it ran the page.

**Norms.**

- Every customer-facing origin enforces a policy, without
  `'unsafe-inline'` or `'unsafe-eval'` for scripts. (Shape.)
- No policy trusts scripts from a host that lets injected markup run code.
  (Prohibition.)
- On a page that takes card numbers, every script is one somebody
  approved. The approved set is a declaration (5.1), and the norm is
  completeness: a script observed and not declared is an *unexpected*
  finding, and says why now. This is what PCI DSS 6.4.3 and 11.6.1 ask
  for, so the norm is one a Pallas sub-control can be bound to, and the
  scheduled run is its evidence.

Which pages take payment or sign people in is the origin owner's
assertion, as criticality is.

**The fix.** What `gencsp` generates for the origin is the prepared fix: a
policy, and the page changes it needs. Nomos proposes it as a pull request
against the repository the origin is built from (9.2). It is never
applied to a live site. A policy that is too strict breaks the page for
visitors, and the way in is report-only first, which is the owner's to
run.

**Not read.** The violation reports visitors' browsers send. They are
telemetry, they can be forged, and they stay with the site that collects
them.

**What this asks of minimalcsp.**

- **Its output as data.** `gencsp` and `gencsp verify` print lines for a
  person on stderr. Nomos needs one JSON document: the policy, the pages
  covered, and each change, warning, blocker and violation with a stable
  identifier, its directive and its host.
- **The analysis of a policy it did not write**, as data: what
  `ParsePolicy` and its warnings say of the policy a page serves.
- **The script inventory of a page**, with hashes, without generating a
  policy.
- **Its version** in the output.

Nothing can be read until the first of these exists.

### 6.9.3 Cryptography in use, from ariadne

**What is read.** ariadne's agents run on hosts and nodes and send what
they capture to its aggregator. Nomos reads the aggregator's account, not
the agents': the CycloneDX CBOM that `ariadne report --format cbom
--since` writes over the fleet store, one per cluster or group of hosts.
CycloneDX is already a vocabulary here (17), so the reader is a CBOM
reader that also knows ariadne's `ariadne:` properties, and another tool's
CBOM can follow. Putting the agent on hosts is setting up a discovery tool
(6.2): it holds capabilities on every node, and the proposal says so.

**What is held.** For each workload, a **cryptographic profile** over a
window:

- for each protocol it spoke as client or as server: the version, the key
  exchange and whether that is classical, hybrid or post-quantum, the
  cipher, and the authentication key's type and size where it was seen;
- the crypto libraries it has loaded, and the public-key operations seen
  in them, by algorithm;
- the day each was last seen.

And for each host: the kernel's WireGuard interfaces, LUKS volumes with
their cipher and key derivation, and whether FIPS mode is on.

Nothing more: no counts, no latency, no peer addresses even hashed, no
server names, no banners. Profiles are content-addressed sets (5.6), so a
thousand replicas of one image share one, and a workload that starts
speaking something new gets a new hash.

**Matching.** ariadne names a workload by what runs it.

- On Kubernetes, by namespace, controller and container. The controller
  is the item Nomos already holds (6.6): the Deployment, not its pods. The
  cluster is the reader's argument, one aggregator to a cluster, until
  ariadne names it.
- On a plain host, by systemd unit or executable. Until hosts are
  inventoried (phase 8) the host is a record of ariadne's own, holding
  only its name, joined later by the identity rules as Horae's is.

An algorithm name ariadne does not recognise is kept as given and flagged
as unmapped (5.4).

**Absence needs a window.** ariadne says it plainly: an algorithm that
does not appear was not observed, which is not proof it is unused. So:

- a sighting of something prohibited is a deviation on known facts;
- "none was seen" is conformance only where the agent ran on every node
  the workload ran on for the whole window, and otherwise unknown;
- what a source cannot show stays unknown: TLS 1.3 authentication without
  the library probes, a stripped binary's operations, a connection opened
  before the capture began.

**Norms.** Two families.

- **Prohibitions**, over any workload: no TLS before 1.2, no suite without
  forward secrecy, no SHA-1 signature, no RSA key under 2048 bits, no IKEv1
  aggressive mode with a pre-shared key, no LUKS1.
- **Migration**, over a scope and with a date: by the day the norm takes
  effect, servers in tier 1 systems negotiate a hybrid or post-quantum key
  exchange. The date and the scope are the norm owner's, or Pallas's where
  an obligation sets them.

ariadne ships profiles of its own (`pqc-readiness`, `baseline-hygiene`,
`cnsa-2.0`). They are a published rule set like any other (7.3): Nomos
holds its own Rego, refers to a profile's rule by identifier, and a person
adopts it. `ariadne verify` is not run for Nomos, so there is one
evaluator and one third value.

**Outside and inside.** robertparker sees what a server offers a stranger;
ariadne sees what was negotiated with each real client. They are different
facts in different graphs, and are not reconciled into one. Where an
origin is known to be served by a workload, a norm may read both.

**What this asks of ariadne.**

- **The cluster or fleet's name** in what it writes.
- **Workloads kept by host in a fleet's CBOM.** Today handshakes and
  library operations are fleet totals, so which node a workload was seen
  on, which the coverage above turns on, is lost.
- **Coverage as data:** for each host, when the agent ran within the
  window, and for each workload whether the library probes were on.
- **Its `ariadne:` properties as a contract**, with a version.
- **One registry of algorithm names**, which its design plans and has not
  built, so that a name means the same from every source.

A single host's or cluster's CBOM can be read before any of these, with
conformance left unknown.

### 6.9.4 Behaviour beyond permissions, from petrify

6.8 compares grants of permission with their use. petrify reads three
other kinds of behaviour, and each meets Nomos differently.

- **Kubernetes RBAC: next, and needs nothing new of petrify.** It already
  writes a cluster's API behaviour as data, and Nomos already holds each
  role's verbs and resources and each binding as a grant. The usage reader
  takes a third provider, and a use norm covers a role binding no request
  needed. What the log could not show is the audit policy's doing (a rule
  that drops reads, say). A cluster's API does not give its audit policy,
  so that is the word of the person reading, as it first was for AWS
  (STACK 42).
- **Azure: the same reader, a fourth provider.** The Activity Log records
  no reads, so most of a role stays unknown and the comparison is of writes.
- **Flows: a firewall rule no connection used.** This needs two things
  first. Nomos must hold the rules: security groups, VPC firewall rules and
  NSGs as NetworkRule items, which the cloud readers do not read yet. And
  petrify must write flows as data. Unused is known only where flow logs
  covered the interface for the whole window, and not at all where the
  provider samples them.
- **Confinement: not use at all.** A workload with no seccomp profile, a
  namespace with no NetworkPolicy or admission policy, is an ordinary
  shape norm over what the cluster reader reads. petrify's part is the
  fix: the profile or policy it writes from the workload's own audit log
  or trace, handed to a person as a prepared fix (9.1).

**What this asks of petrify,** beyond 6.8: flows and syscalls as saved
behaviour, which its roadmap has; and subjects named by what Nomos keys
(the interface's identifier, the namespace with its cluster).

### 6.9.5 Outside the company

robertparker and minimalcsp can look at anyone's domain, and third
parties' posture is wanted as well as ours.

- **Which names.** The references the estate itself names: the leads of
  6.2, and the targets 6.9.1 and 6.9.2 add to them. Pallas's register holds
  legal facts and no domains, so Nomos does not guess a supplier's domain
  from its name.
- **How.** Passive checks only, at robertparker's default rate. No TLS
  probe, no crawl beyond the one page the estate references.
- **What is held.** The same facts, on the external item.
- **Norms are separate.** A norm over our domains does not cover a
  supplier's. A norm over external items is its own, adopted on its own,
  and usually at a lower severity, since nobody here can fix what it finds.
- **Who answers.** The owner of the system that depends on the name. Their
  answers are to raise it with the supplier, to ask for a waiver, or to
  stop depending on it.
- **Where it goes.** Into the findings feed like any finding, which is how
  Aletheia learns of it. Nothing is written into Pallas's register.
- **Counts about a third party.** Third-party posture also has a place on
  the `readings` feed, keyed by Pallas's identifier (FEEDS 6a), with two
  counts from what Nomos already holds. The grades these tools would give
  are not among them yet.

### 6.9.6 Order, and what is left out

1. Domains as items, and robertparker over the ones we own. No agent, no
   credential, and the first findings are ones that cause outages.
2. Kubernetes RBAC use through petrify. Both sides exist already.
3. minimalcsp, once it writes data. Origins, policies, what pages load.
4. ariadne on Kubernetes, where workloads are already items.
5. Names outside the company, then lookalikes.
6. Flows, and ariadne on plain hosts, with hosts and network (phase 8).

Left out, on purpose:

- **EnclaveMe.** An experiment. When it is not, an attestation that a
  workload runs in a hardware enclave, and which measurement, is a fact a
  verifier could assert.
- **Helios** is a sibling, not a tool to wrap. It publishes a `usage` feed
  for Nomos in the family's shape, which is read as a feed (11), not here.
- **Each tool's own verdicts:** robertparker's grades, ariadne's `verify`,
  minimalcsp's exit status.

## 7. Normative inventory

### 7.1 Forms of norm

| Form | Says | Example |
|---|---|---|
| **Declared** | this item or fact should exist | the resources in a Terraform state; the list of approved SaaS tenants |
| **Shape** | every item of this kind in this scope has these properties | every production Datastore is encrypted, has backups, and has an owner |
| **Path** | a relationship pattern must, or must not, hold across several items | no path from an internet-facing Network to a Datastore holding personal data except through a Workload in the gateway system |
| **Prohibition** | nothing matching this may exist | no access key older than 90 days; no item outside an approved region |
| **Completeness** | everything observed in this scope must be declared | every resource in the production accounts appears in an IaC declaration |
| **Use** | what is granted is used (6.8) | no role grant unused for 90 days; no permission held by a service account that it has not exercised in 90 days, where its use is recorded |

### 7.1.1 Rego

Norms are written in **Rego**. It is declarative, widely known, has real
tooling for testing rules, and several open rule sets for the benchmarks
Nomos starts with are already written in it. The same rule can also run
where Rego already runs, in admission control and CI, so a norm Nomos
detects against can be one that delivery refuses beforehand.

Rego has three limits that matter here, and the design is arranged around
them so that rule authors do not meet them:

- **It evaluates a document, not a graph.** No rule is given the estate. Each
  norm declares its selector and the neighbourhood it needs (the item, its
  owner, what it runs on, what can reach it), and Nomos assembles a bounded
  input for each item. That declaration is also what makes evaluation
  incremental: Nomos knows which facts a norm can see.
- **It forbids recursion.** A path rule cannot be written as a recursive
  rule. Path questions are answered by Nomos, against the projection: what
  can reach this item along these verbs, whether a path exists that avoids
  those kinds, what that path is. A rule declares the questions it needs,
  and the answers are in its input when it runs. The rule states the
  expectation; the traversal is not the author's problem.
- **Undefined is not unknown.** Rego does not know which of its inputs were
  stale or outside coverage. Nomos does, and decides the third value itself
  (7.4).

The cost is that rules lean on Nomos's declarations and input shape, so a rule
written for Nomos is Rego but is not portable as it stands, and published
Rego written for another tool's input needs adapting.

### 7.2 What a norm carries

A scope (a selector over the graph, not a list), an owner, a base severity, a
rationale, where it came from, the date it is effective from, and optionally
the action that corrects a deviation. A norm may name a grace period, so a
new item is not a finding in its first minutes.

**Severity** starts with the norm's owner, who sets a base. For display and
routing Nomos then raises it, by a fixed and visible rule, when the norm is
bound to a sub-control that rests on an outside obligation (which Pallas's
feed says) and when the system is in the first criticality tier (which the catalog
says). The
same open port ranks higher on the payments platform than on a test box,
and the finding shows why. It is an ordering, not a price: what a deviation
costs is Aletheia's to say, and Nomos does not read Aletheia to rank any one
finding. How far each reason raises a severity is a Nomos owner's decision.
In time Aletheia may inform that decision, by saying what an outside
obligation or a first-tier system tends to add to what a deviation costs;
the rule stays fixed and visible, and the owner still sets it.

What Aletheia says is at stake is shown beside a finding, never folded into
it. Nomos reads Aletheia's `risk` feed (Aletheia DESIGN 10.8): the band of
each system's exposure, and the band it would be in if the controls meeting
an obligation failed. A finding shows its system's band and, where its norm
is bound to a sub-control expected of that system, the band if that failed;
a person or agent may list findings in that order. Severity, routing and
deadlines do not read it: they stay this fixed rule, so the same deviation
is not counted twice, once by Nomos and once by Aletheia.

Norms are versioned in the normative graphs with the same two clocks as
facts. A change to a norm never rewrites history: findings under the old
version closed because the norm changed, and are recorded as closed for that
reason.

### 7.3 Where norms come from

- **People**, writing them or asking their agent to.
- **Pallas.** Pallas keeps controls at two levels: a broad *common control*
  that frameworks map to, and under it *sub-controls*, each one specific
  thing that can be checked. What it expects of a system is a set of
  sub-controls. A **binding** says which norms, taken together, show that one
  sub-control is in place for one kind of system: "datastores are encrypted
  with a company-managed key" binds to different norms for a managed
  database, a bucket and a disk. Bindings are norms and are approved once per
  sub-control and kind, by the owner of the control in Pallas, who answers
  for whether those checks really show it is in place. Nomos's part is to
  refuse a binding whose norms cannot be evaluated. The owner is named in
  the feed and matched to a person in Nomos by verified email. After
  that every expected control in the feed is
  checked automatically wherever a binding exists, and reported as *unbound*
  where none does.
- **Declarations**: infrastructure-as-code, cluster manifests, a device's
  intended configuration.
- **Published benchmarks**, imported as rule sets and adopted, in whole or
  part, by a person. The CIS Benchmarks are the first: the foundations
  benchmarks for AWS, GCP and Azure, Kubernetes, Google Workspace and
  Microsoft 365, and the operating-system benchmarks checked through
  osquery. A companion tool's own checks and profiles are rule sets of
  this kind (6.9): referred to by identifier, written in Nomos's Rego,
  adopted by a person.
- **Baselines.** An agent notices that 96 of 100 items of a kind share a
  setting and proposes it as a norm, with the four exceptions listed.

Whatever the origin, adoption is a person's act. Before a norm is adopted or
changed Nomos shows its effect: the findings that would open and close, on
whose items. The same what-if is open to anyone, read-only.

### 7.4 Evaluation

Evaluation is deterministic, incremental (a changed fact re-evaluates only
the norms that can see it), and three-valued:

| Result | Meaning |
|---|---|
| **Conforms** | the facts needed are present, current, and satisfy the norm |
| **Deviates** | the facts are present, current, and do not |
| **Unknown** | a fact the norm needs is missing, stale, or outside coverage |

The third value is decided by Nomos, not by the rule. Each input fact and
each path answer carries whether it was current and covered. A deviation
that rests only on known facts stands. A pass that consulted anything
unknown is unknown.

Unknown is the answer that most inventories do not give, and it is where
they mislead: a rule that finds no public buckets because the collector
lacked permission to list them reports a clean estate. Nomos reports how much
of each norm's scope was actually evaluated, and an unknown that persists is
escalated as a coverage gap to whoever owns the source.

Any evaluation can be run as of a past date, against the facts and the norms
of that date, or against the facts of that date and the norms of today.

## 8. Findings

### 8.1 Kinds

| Kind | Positive | Normative |
|---|---|---|
| **Missing** | absent, with coverage | should exist |
| **Unexpected** | exists | nothing declares it, where completeness is required; or prohibited |
| **Deviating** | exists, configured or related one way | should be another |
| **Excess** | granted, and not used within the window, with coverage of that use (6.8) | what is granted is used, or is declared as held for rare use |
| **Unowned / unplaced** | exists | has no owner, or belongs to no system |
| **Inventory** | sources contradict; identity is in doubt; a kind is unmapped; a lead will not resolve | the inventory itself should be sound |

Coverage gaps and stale facts are reported beside findings and are not
findings: they are things Nomos does not know.

### 8.2 Identity and lifecycle

A finding is identified by its norm and the items it concerns, so it is the
same finding on every evaluation until it closes, and it has a history.

```
open ──► acknowledged ──► remediating ──► resolved
  │            │                              ▲
  └────────────┴──► waived (until a date) ────┘ lapses back to open
```

- A deviation must persist for a period set by the norm before a finding
  opens, and conformance must persist before it closes, so a rolling deploy
  does not raise and clear a hundred findings.
- A finding carries the facts that produced it, their sources, and the path
  through the graph where the norm is a path rule.
- When a finding opens, Nomos says why now: a fact changed (and which change
  record or actor, where the event stream names one), the norm changed, or
  coverage arrived and showed what was already there.
- Findings with one cause are grouped: one misconfigured module that produced
  forty deviating buckets is one thing to fix.

### 8.3 Routing

A finding goes to the owner of the item, found as in 6.5. The owner
acknowledges, fixes, asks for a waiver, or disputes the norm, which goes to
the norm's owner. Unanswered findings are reported upward along the
ownership path after a deadline set by severity.

### 8.4 Waivers

A waiver is requested by the item's owner against one finding, states why and
what is done instead, and always ends. It is approved by the norm's owner,
never by the requester. A waived finding stays a finding: it remains in
every count and feed, marked as waived, and lapses back to open on its own.

Where the norm is bound to a Pallas expected control, the waiver is Pallas's
exception to grant, and Nomos reads it from the feed.

## 9. Remediation

Nomos may change the world. This is the one place it departs from its
siblings, which inform and never act, and it is the part of the design with
the most to get wrong. The position: **acting is a capability granted in
narrow, named pieces by people, exercised by code, and checked by
re-observation.**

### 9.1 Actions

An action is a named, versioned, deterministic procedure: *enable bucket
encryption*, *remove a stale access key*, *revoke a group membership*, *open
a pull request changing this setting*. It declares:

- the kind of item and finding it applies to;
- its parameters, each of which must be filled from facts in the store, never
  from free text;
- its preconditions, checked against a fresh observation immediately before
  it runs;
- whether and how it can be undone, and for how long;
- its blast radius: what else is related to the item and could be affected,
  read from the graph;
- how success is verified.

The first actions are the remediations the CIS Benchmarks themselves
prescribe, for the recommendations whose fix is a single reversible setting:
a logging switch, a public-access block, a password policy value, a host
hardening setting. Each benchmark recommendation Nomos adopts as a norm names
its action where one exists. Recommendations whose fix needs judgement
(network redesign, removing access someone may be using) get a prepared fix
for a person.

Narrowing access to what is used (6.8) is an action too. It removes an
unused grant, or replaces a role with the one petrify writes from the log,
holding only what was used, and is preferably made as a change to the
declaration (9.2). Someone may need,
next month, what they did not use this quarter, so it is never automatic in
this version: each is approved by the owner of the item it is on.
Removing a person's last access stays human only.

Setting up a discovery tool (6.2) is also an action, with its own tier (9.3).
Switching on an audit log that use cannot be judged without (data access in
GCP, data events in AWS) is such a set-up, and it costs money, which the
proposal states.

There is no general "run this command" action. An agent that wants to do
something no action covers drafts a proposal for a person, or drafts a new
action for review.

### 9.2 Fix at the source

Where an item is produced by a declaration, changing the live item creates a
new deviation between the declaration and the world. So the order of
preference is:

1. change the declaration (a pull request against the repository the graph
   says the item is built from), and let delivery apply it;
2. change the live item, where it is not declared anywhere or the matter is
   urgent, and raise the declaration change alongside;
3. hand a person a prepared fix.

The *built from* and *declares* relationships are what make the first
possible, which is one reason code and delivery are in the first version.

### 9.3 Authority

| Tier | Applies when | Handling |
|---|---|---|
| **Auto-apply** | the norm names the action; the action is reversible; Nomos's owners have made that action automatic; the item's owner has not excluded it; preconditions hold; the run is within its limits | applied, verified, logged, shown in the owner's digest |
| **Per-finding approval** | an enabled action that is not automatic, or is outside those conditions; anything with a blast radius above the action's stated limit | the item's owner sees the exact change and its blast radius, and approves that one |
| **Owners' approval** | setting up or reconfiguring a discovery tool: a query pack, a scan range, an audit log | Nomos's owners approve each; then applied and verified like any action |
| **Human only** | irreversible actions: deleting data or items, removing a person's last access, anything touching Nomos's own credentials or the estate's identity provider configuration | Nomos prepares; a person carries it out |

**Enabling is by action, and by Nomos's owners.** An action is enabled for
the whole estate or not at all; there is no enabling it for one scope. That
is a large step, so it is taken in two: an action is first *enabled*, which
means it may be applied to a finding when that item's owner approves it, and
later made *automatic*, as a separate decision by Nomos's owners, once its
record of approved runs supports it. Either decision can be withdrawn at
once. An item's owner cannot enable anything, but can exclude their items
from automatic application at any time.

Later, enabling may be delegated: an agent proposes an action for a scope
and that scope's owner permits it there. Enabling by scope waits for that
change and is not in this version.

### 9.4 Safeguards

- **The actuator is separate.** Write credentials are held by one component
  that accepts only structured requests naming an enabled action, an item and
  a finding. No agent, collector or model process holds them. Each action has
  its own least-privilege identity in the target system.
- **Limits.** Per action and per scope: a rate and a ceiling per run. An action that would touch more than a set share of a scope at once
  stops and asks.
- **Every action is a change.** Before the actuator acts it raises a record
  in the company's change process, through a small interface (raise a
  record, read windows and freezes, close with a result) with an adapter per
  product, since none is chosen. The record names the finding, the action, the item,
  its blast radius and the undo, and is closed with the verified result. An automatic action is a pre-authorised standard change, which is
  what making it automatic means on the change side. Change windows and
  freezes are read from the change process and obeyed where it has them;
  at present there are none. If the record cannot
  be raised, the action does not run.
- **Dry run first**, where the target supports it, with the result recorded.
- **Verify by observation.** A remediation is not done because the call
  returned. It is done when a collector, not the actuator, sees the item
  conform. If it does not within the action's stated time, the action is
  undone where it can be and the finding is flagged.
- **Attribution.** The change Nomos made appears in the event stream like
  anyone else's and is matched to the remediation, so Nomos never reports its
  own work as unexplained drift.
- **Fighting is detected.** If something reverts a remediation, Nomos does
  not re-apply. Two reversals of the same fix suspend the action for that
  item and go to the owner: something else holds a different opinion, and
  that is a disagreement about the norm.
- **A stop switch** suspends all actions at once, and any owner can suspend
  them for their own scope.

## 10. Agents

### 10.1 Two directions

**Agents call the platform.** Every capability is a typed tool (Model Context
Protocol is the intended carrier), and nothing a human UI can do is out of an
agent's reach. A person's agent can ask "what do I own, and what is wrong
with it?", "what can reach this database?", "what changed in this system
since Tuesday?", "what would this rule flag?", or draft a waiver.

**The platform calls agents.** Nomos runs agents as jobs, on a schedule or in
response to events:

| Role | Triggered by | Produces |
|---|---|---|
| **Discovery** | open leads; schedules; a new account or tenant | collector runs to make, in what scope |
| **Coverage** | persistent unknowns; sub-controls that cannot be bound for want of a source; leads that will not resolve; items one source sees and another should; use that no log records; a schedule | what Nomos is not seeing and why; proposed new sources; proposed set-up of the tools that would see it (6.2), audit logs included, with their cost |
| **Interpretation** | unmapped kinds; unmapped operations in audit logs; unstructured configuration; items with no owner or system | schema mappings, operations to permissions among them; inferred facts with evidence; proposed owners; candidate systems with their membership rules |
| **Identity** | records that nearly match; views that look like two things | proposed same-as and not-same-as links |
| **Norm** | a Pallas sub-control with no binding for a kind of system it is expected of; a benchmark release; a stable pattern in the facts; a disputed finding | draft norms, bindings and baselines, each with its what-if |
| **Triage** | new findings | grouping by cause; the likely change behind it; the owner; a plain explanation |
| **Remediation** | a finding with no action taken | the action to apply and its parameters, or a prepared fix for a person; for excess, the narrower grant |
| **Collector author** | a source with no collector; a collector that has started failing | a collector, as code for review |
| **Briefing** | state changes; deadlines; a person's question | explanations and notifications |

### 10.2 Contract

A platform-invoked agent receives a bounded context and returns a structured
result: proposals, the evidence for each, a stated confidence. It does not
write to the store directly. It uses the same tools as any other agent, under
an identity tied to its job, and the platform validates and routes each
result.

Agents do not collect. An agent asks for a collector run and reads what the
collector wrote. This keeps the provenance of every fact either "a named
piece of code saw this" or "a model concluded this from those", and never
"a model says it saw this".

### 10.3 Autonomy

The line is the siblings': facts and norms. It is tested by effect.

| Tier | Applies to | Handling |
|---|---|---|
| **Auto-apply** | requesting collector runs within approved scope; identity links made by rule; inferred facts and schema mappings that change no finding; grouping and explaining findings; remediation under 9.3's first tier | applied at once, logged, in the owner's digest, reversible |
| **Proposal** | any new or changed norm, binding or baseline; an identity link no rule makes, or any link that would open or close a finding; an inferred fact that would; a new collector or action; remediation under 9.3's second tier | waits for the owner to accept, amend or reject |
| **Human only** | adopting a norm set; enabling an action or making it automatic; granting a waiver; adding a source; setting up a discovery tool or widening where one looks; granting Nomos a credential; changing roles | agents may draft; only a person with authority commits |

An agent cannot make a finding go away by adjusting what Nomos believes: any
change to facts, identity or schema that would close a finding is a proposal.

Proposals that sit unanswered are reported, and anything derived from a stale
input is marked.

### 10.4 Identity and safety

- Every agent has its own identity and acts for a principal: a person, or the
  platform in a named role. It can never do more than its principal.
- **Discovered content is hostile until shown otherwise.** An inventory
  agent's whole input is text chosen by whoever configured the thing being
  inspected: a service banner, a hostname, a resource tag, a commit message.
  Injection through exactly these channels has been demonstrated against
  scanning and operations agents. So: such text reaches a model marked as
  data and never in an instruction position; the tools an agent holds are
  fixed by its role before it reads anything; parameters to actions come from
  typed facts; and every limit that matters (scope, credentials, action
  enablement, rate) is enforced by the platform, outside the model.
- Every agent action records the agent, its principal, its inputs and its
  output, so any fact, link, norm or change can be traced to how it came
  about.
- Agents are evaluated as Aletheia's are: scenarios with a known estate and a
  known right answer, scored on what the agent leaves in the store.

## 11. The ecosystem

Nomos calls neither sibling and neither calls it. Each publishes a feed; an
adapter on the reading side consumes it. Nomos is complete without them: its
own norms, its own findings, its own owners.

```
            expected controls (per system and sub-control)
            acknowledgements
   Pallas ────────────────────────────────► Nomos
     ▲  │                                     │
     │  │  catalog: systems, attributes,      │
     ├──┼──────────── owners ─────────────────┤
     │  │                                     │
     │  │  control results                    │ control results, findings,
     └──┼─────────────────────────────────────┤ inventory changes
        │ expected controls                   ▼
        └───────────────────────────────► Aletheia
```

The key the three share is the pair *system* and *sub-control*. The system
identifier is Nomos's, from the catalog; control identifiers are Pallas's.

All three publish in one shape, set out in Pallas's
[FEED-CONVENTION.md](https://github.com/mikecb/pallas/blob/main/FEED-CONVENTION.md):
two read-only HTTP endpoints per feed returning JSON Lines, a snapshot and
the changes after a cursor. A reader keeps what it read as a cache of
someone else's record and never edits it. Each platform specifies its own
records in a FEEDS.md in its own repository, and readers are written against
those. Nomos's is
[FEEDS.md](FEEDS.md): the catalog, control results, findings and inventory
changes. One cursor orders all four, so a reader can line them up. Every feed is a
full snapshot plus a log of changes since any earlier point, both readable
as of a past date.

### 11.1 To Pallas: the catalog

Pallas keeps no inventory and reads its list of systems from a catalog. Nomos
publishes it: systems, their owners, and the attributes that decide
applicability:

- the kinds of data handled (personal, cardholder, health, financial
  reporting);
- the jurisdictions it serves and is hosted in;
- whether it is customer-facing;
- its criticality, as one of three tiers. What each tier means is defined
  by Pallas's governance function, since laws turn on it; Nomos shows those
  definitions to an owner asserting a tier and stores only the tier;
- whether it contains or is an AI system (its role under the EU AI Act is a
  legal judgement and stays in Pallas);
- the accountable owner.

Three things about how they are published matter to the reader.

- **Each attribute carries its provenance**, and in particular whether the
  system's owner has asserted it or Nomos inferred it from facts. Pallas
  marks a scoping result that rests on an inferred attribute as provisional.
  Some attributes can be observed (where it is hosted, whether it is
  reachable from outside). Criticality cannot: it is the owner's assertion
  or it is absent.
- **Absent is not "no".** An attribute Nomos does not have is published as
  absent, and Pallas leaves the system unscoped for the rules that need it.
- **Corrections happen here.** A wrong attribute is fixed by the owner
  asserting the right value in Nomos, which is a source like any other and
  outranks inference. Pallas holds no competing copy.

A system that is retired stays in the feed, marked as retired.

Pallas's scoping and derivation wait for this feed, and it is the only thing
in Nomos they wait for. It needs systems, owners and asserted attributes and
none of the rest, so the catalog is published in phase 2, as soon as
confirmed systems exist. It starts thin: mostly owner-asserted attributes,
many absent, and it fills in as discovery widens.

**Legal entities.** Pallas holds the company's legal entities and decides
which one operates each system. Nomos does not hold that link. It publishes
the evidence for it with each system: the cloud organisation, billing
account and tenants the system's items sit in. Pallas's governance function
sets the link from that.

### 11.2 From Pallas: expected controls and acknowledgements

Nomos reads the expected-controls feed as a source of norms (7.3). Each
record is one sub-control expected of one system, with the exception that
covers it if there is one. For each, Nomos arrives at:

| Result | Meaning |
|---|---|
| **Conforms** | every norm in the binding conforms on current facts |
| **Deviates** | at least one does not |
| **Unknown** | none deviates, and at least one could not be evaluated |
| **Partial** | every binding that exists conforms, and the system contains a kind of item the sub-control is relevant to with no binding yet |
| **Unbound** | no binding exists for this sub-control on any kind of item in the system |

Partial is its own result so that a control checked on a system's databases
and not yet on its disks is neither reported as met nor lumped with one
nobody checks. Like unknown, it is never a pass. Where results are
combined, the worst is taken, in the order deviates, unbound, unknown,
partial, conforms.

A deviation covered by a Pallas exception is published as a deviation with
the exception named. Rolling sub-controls up to a common control is Pallas's
to do.

Unbound is worth as much to Pallas as the rest: it is the list of
expectations nobody is checking by machine. A sub-control stays unbound for
one of two reasons, and Nomos says which. Either it is too vague to bind,
which goes back to its owner in Pallas to be rewritten, or it needs a source
Nomos does not read, which is a coverage gap here and the coverage agent's
to pursue.

The acknowledgement feed is read as a source of facts about people (6.7).

### 11.3 To Pallas and Aletheia: results

Nomos publishes:

- **control results**, per system and sub-control, with what was observed,
  when, and by which source. Pallas reads them to show whether what it
  expects is met, to find its own gaps, and to cite in audit packages as
  evidence that a control operated; they never change what Pallas expects.
  Aletheia reads them as tests of a control's reliability. Nomos publishes
  each result and when it began, and no count: how many tests that makes is
  the reader's to derive. FEEDS.md suggests a week as the unit, since
  successive days are not independent, and says that unknown and partial
  periods are not passes.
- **findings**, as signals for Aletheia's discovery and update agents;
- **inventory changes** of the kind risk discovery looks for: a new external
  dependency, a new vendor tenant, a system that has started holding a new
  kind of data.

Findings are also exported in OCSF, and control results as OSCAL assessment
results, for tools outside the family.

### 11.4 What Pallas asked for

Pallas's design (its 8.5) asks four things of this one. All four are taken:

| Asked | Where |
|---|---|
| Bind and report per sub-control, not per common control | 7.3, 11.2, 11.3 |
| Publish a system's criticality, asserted by its owner | 11.1 |
| Read HR, training, ticketing and change, and records of meetings and sign-offs; per person, only whether a required item is met and since when | 6.7 |
| Read the acknowledgement feed as a source | 6.7, 11.2 |

### 11.5 What this asks of the siblings

- Pallas: the catalog adapter and the reader for control results, both
  already in its design.
- Aletheia: a concept of an expected control, readers for Pallas's feed and
  Nomos's, and a way to match systems and sub-controls to its scopes, risks
  and controls.

Nomos's organisation model is its own: people and teams as inventoried
items. Neither sibling reads it. A system's owner travels with the catalog,
and any further matching is configuration on the reader's adapter.

## 12. Record and architecture

### 12.1 The ledger

The quads are the record of the two inventories. Everything else that
happens (runs, proposals, decisions, waivers, findings' state changes,
remediations, agent jobs, notifications) is appended to a ledger with the
same two clocks. Current state is derived from both and any past state can
be rebuilt.

### 12.2 Components

```
          people's agents            platform-invoked agents
                 │                          ▲   │
                 ▼                          │   ▼
          ┌───────────────────────────────────────────┐
          │      Tool interface  ·  authority check    │
          └───────────────────────────────────────────┘
                 │                          │
  ┌─────────┬────┴────┬──────────┬──────────┼──────────┬───────────┐
  ▼         ▼         ▼          ▼          ▼          ▼           ▼
Schema   Reconciler  Norms    Evaluator   Findings   Agent      Actuator
(kinds,  (identity,  (rules,  (three-     (lifecycle, orchestr. (enabled
 verbs,   precedence, bindings, valued,    routing,   (jobs,     actions,
 maps)    view)       what-if)  as-of)     waivers)   autonomy)  limits,
  │         │          │          │          │          │        verify)
  └─────────┴──────────┴────┬─────┴──────────┴──────────┘           │
                            │                                       │
              Temporal quad store  ·  ledger ──► feeds              │
                            ▲            (catalog, results, OCSF)   │
                            │                                       ▼
        collectors (read-only): cloud, cluster,          write identities,
        directory, SaaS, source hosting, CI,             one per action
        registries, host agents, scanners
```

The actuator shares no credentials and no process with the collectors or the
agents.

### 12.3 Roles

| Role | Does |
|---|---|
| **Item owner** | Answers findings on what they own; requests waivers; opts in or out of auto-apply |
| **Norm owner** | Owns a norm and its rationale; approves waivers against it; answers disputes |
| **Source owner** | Keeps a collector's access and coverage working; answers coverage gaps |
| **Nomos's owners** (the inventory function) | Own method: the schema, identification and precedence rules, sources and discovery scope, which actions exist and where they are enabled; approve the set-up of discovery tools |
| **Audit** | Read access to the whole record |
| **Everyone** | Reads what they are entitled to see |

### 12.4 Nomos as a target

A complete map of the estate, with who can reach what, is what an attacker
wants first; and a component that can change the estate is what they want
second. So: reading is bounded by authority like everything else (a person
sees what they own, who has access to it, and what it depends on, not the
whole graph); collector
credentials are read-only and per source; secrets are never stored; the
actuator is isolated; and Nomos inventories itself, with norms on its own
configuration.

## 13. Human interface

A web view for people: what is waiting on them, the actions only a person may
take, and a way to find and read anything in the graph they may see. It is a
sibling of Aletheia's and Pallas's views and is built as they are, with the
differences below. Agents still do most of the work through the tools; the web
view is where a person looks, answers and commits.

### 13.1 Who, and how they sign in

Only people in the inventory use it: a Person Nomos knows, matched by the
verified email in their token (STACK 10). There are no guests; an auditor
works through Pallas, which reads Nomos. People sign in through the company's
identity provider with the authorization-code flow, as in Aletheia. A session
lasts eight hours. A human-only commit (10.3, `auth.HUMAN_ONLY`) needs a
sign-in made in the last ten minutes; with an older one the page sends the
person to sign in again and brings them back to the same card. Every form
carries a CSRF token. What a person sees and may do is exactly what their own
token would see and do through the tools: the pages call the same functions,
with the same scope.

### 13.2 Pages

- **Waiting on you** (the home page): `list_my_actions` and the drafts
  waiting for the person's commit, grouped by what is asked: findings to
  answer, with their due dates; waivers and disputes to decide; systems to
  confirm; bindings to decide; approvals to commit.
- **Approvals**: one card for each human-only action prepared for this
  person. Each card says, before anything is pressed, exactly what
  committing does, in words and as the change itself: the waiver and until
  when; the remediation's change, its preconditions as a fresh read finds
  them, and the what-if result; what the actuator may do once an action is
  enabled or a stop lifted; which items' results change when norms are
  adopted or retired; who gains or loses a role. A card whose subject has
  changed since it was prepared says so and cannot be committed, as in
  Pallas. Commit and decline are both recorded, with who and when.
- **Owners' answers**: on a finding's page, its item's owner may
  acknowledge it, ask for a waiver or dispute the norm; on a candidate
  system's page its owner may confirm it, choosing a tier against the tier's
  wording. These are a person's own acts (`auth.PERSON_ONLY` and the answers
  of 8), so they need a person but not a fresh sign-in. The same answers
  stay open to agents through the tools.
- **Search**: by text in the label or key, class and type; by attributes,
  with the `where` a norm's `select` uses; by open findings (norm, severity,
  state) and by owner; and by reachability, as `reach` does, listing each
  path with how well each hop is known. Results are what the person may see,
  marked where they are its owner.
- **Item**: its attributes in the reconciled view, each current or unknown;
  its owner and the path that makes them so; its systems; its open
  findings; and its neighbourhood (13.3).
- **Finding**: the norm, each deviation and what it cites, the facts the
  norm read, the answers given and the finding's history.
- **Lists**: findings (by norm, severity, owner and state), systems (tier,
  owner, state, counts of findings), norms (owner, severity, origin and
  references, and how many items conform, deviate or are unknown), and
  remediations and actions (state, and any stop in force).

### 13.3 The neighbourhood graph

The item page draws the item and its direct neighbours as an interactive
graph. Clicking a node expands its neighbours; opening it goes to its page.
Nodes are marked by their open findings, and an edge is drawn dashed where
the hop is stale or uncovered. Below the graph the same neighbourhood is
listed, grouped by relationship, for reading and for a browser without
scripts. The graph is the one place the view runs a script: a graph library
pinned and vendored into Nomos and served by Nomos itself, under a policy
that allows scripts from Nomos's own origin and nothing else (no CDN, no
inline script). Its data comes from a JSON endpoint behind the same session
and scope, and a neighbour the person may not see is not drawn.

### 13.4 Drafts

An agent may prepare any human-only action as a draft: what it would do,
why, and what it would change, computed when the draft is made. A person
with the authority commits or declines it on the Approvals page. The draft
records the state it was prepared against, so a commit can tell when that
state has moved on. Waivers and remediations already work this way (a
request, then a decision); the draft extends it to adopting and retiring
norms, a norm's owner, a team's lead, severity rules, enabling actions,
lifting a stop, and granting and revoking roles. The CLI stays for
operators.

### 13.5 Appearance

The siblings' palette and type, light and dark, with Nomos's name in the
header; but wider and denser than theirs, since items and findings are many
and mostly tables: a full-width layout with compact rows, and cards kept for
approvals.

### 13.6 Serving

The web view is served by the same process as the tools, MCP, answers and
feeds (`nomos serve`), at its own paths. That process is WSGI today; the
siblings' views are Starlette, which is ASGI, so `nomos serve` moves to an
ASGI server with the existing application mounted within it.

### 13.7 Order

Each its own change: sign-in, layout and the home page; the item and
finding pages, then search; the graph; owners' answers; drafts; the
Approvals page; the lists.

## 14. Phasing

All four domains are in the first version. This is the order they are built.

1. **Core.** Quad store with both clocks, schema, runs and coverage, the
   reconciler with rule-based identity, the graph projection, the ledger,
   the tool interface. AWS, GCP and Azure collectors, and cluster APIs,
   which have the best interfaces and exact identifiers. A load test at the
   size in 5.6 before anything is built on top.
2. **Norms, findings and the catalog.** Rego evaluation over bounded inputs,
   three-valued results, finding lifecycle, ownership and routing, waivers,
   what-if. The CIS foundations benchmarks for the three clouds as the first
   norm set. Candidate systems proposed and confirmed; FEEDS.md and the
   catalog feed, so that Pallas can begin scoping.
3. **Identity and SaaS; code and delivery; people and process records.**
   Google Workspace, Okta and Entra; source hosting and delivery; the HR,
   training and ticketing sources of 6.7, which are small and unlock every
   sub-control that is not about technology. The cross-domain relationships: who
   owns and can change what, what is built from what. Declarations as a
   source; completeness norms.
4. **Path rules.** Declared path questions answered from the projection.
5. **Usage.** The providers' summaries of use first (IAM last accessed, IAM
   Recommender, last sign-in), then logs, read through petrify. Profiles held
   against grants, use norms and excess findings, with coverage of each
   permission's use reported beside them. After path rules because the
   grants it is compared with come from phases 1 to 3.
6. **Agents.** Discovery, Coverage, Interpretation, Identity and Triage;
   then Norm.
7. **Feeds.** Bindings from sub-controls to norms;
   control results per system and sub-control; the acknowledgement reader;
   OCSF and OSCAL exports.
8. **Hosts and network.** osquery for endpoints and servers, shared
   profiles, the operating-system benchmarks, custody. After the clouds
   because identity is hardest here and this is where the volume is.
9. **Remediation.** The actuator; pull-request actions first, then the CIS
   single-setting fixes per finding, then auto-apply, then tool set-up, then
   narrowing access to what is used, which is never automatic. Last
   on purpose: nothing acts until the findings it would act on have been
   trusted for a while.

The companion tools of 6.9 are not a phase. Each follows the phase that
gives it something to join to, in the order of 6.9.6: domains need only
the core, Kubernetes use needs phase 5, and ariadne on plain hosts waits
for phase 8.

## 15. Decisions taken

| Question | Decision |
|---|---|
| Scope of inventory | Cloud and Kubernetes; identity and SaaS; code and delivery; hosts and network. Domain-agnostic model |
| Relationship to siblings | Nomos is the catalog Pallas reads, takes Pallas's expected controls as a source of norms, and publishes control results and findings that Pallas cites and Aletheia takes as evidence. Published feeds only; works alone |
| Shared key | System and sub-control: Nomos's system identifier, Pallas's control identifiers |
| Unit of control checking | Pallas's sub-control, bound to norms once per sub-control and kind of system; roll-up to common controls is Pallas's |
| What an owner sees | Everything they own, every grant of access on it and the person each grant is held by: an owner is responsible and accountable, and always has visibility over their assets |
| Catalog attributes | Data kinds, jurisdictions, customer-facing, criticality, AI, owner; each with whether it is asserted or inferred; absent is published as absent |
| Non-technical controls | Checked from records like the rest: HR, training, ticketing and change, meetings and sign-offs, Pallas's acknowledgements |
| Feed formats | The siblings' shared convention for the carrier; Nomos's records specified in [FEEDS.md](FEEDS.md) |
| Counting control tests | Aletheia derives its own count from control results; Nomos publishes none, and suggests a week as the unit |
| Cursors | One order across all of Nomos's feeds, which readers may rely on |
| Criticality | Three tiers, owner-asserted, against definitions set by Pallas's governance function |
| Identifying a person | Nomos's own permanent person identifier, with the three directories' accounts linked to it; siblings match on verified email |
| Partly bound sub-controls | A distinct result, partial; never a pass; ranked between unknown and conforms |
| AI attributes | Nomos publishes only whether a system contains an AI system; its EU AI Act role is Pallas's |
| Catalog timing | Published in phase 2, thin, so that Pallas need not wait |
| Defining systems | Agents propose a system, its owner and its membership rule; the owner confirms. Identifiers are permanent |
| Legal entities | Pallas holds them and the link to each system; Nomos publishes the evidence (cloud organisation, billing account, tenant) |
| Approving a binding | The control's owner in Pallas; Nomos refuses only what it cannot evaluate |
| History | Everything for 13 months; then high-churn predicates daily; anything a finding or control result cites, and all else, for ever |
| Severity | A base from the norm's owner, raised by a fixed rule for outside obligations and critical systems, whose amounts a Nomos owner sets; never a price. Aletheia may in time inform the amounts, never a single finding |
| Change, HR and training products | Not chosen; each behind an interface with an adapter per product |
| Who changes norms | People decide; agents propose, including baselines drawn from observation |
| Response to findings | Inform and route, and Nomos may remediate within approved classes of action |
| Data model | Temporal quads: subject, predicate, object, graph, with valid and recorded time and per-fact provenance |
| Positive and normative | Same model, separate graphs; findings are their derived difference |
| Truth | Observations per source; a reconciled view by per-attribute precedence |
| Identity | Rule-based, recorded as links, reversible; never a destructive merge |
| Absence | Asserted only with coverage; otherwise unknown |
| Evaluation | Deterministic, three-valued, readable as of any date |
| Who writes facts | Deterministic collectors; model-inferred facts are marked and rank last |
| Who changes the world | A separate actuator running named actions; no agent holds write credentials |
| Storage | Nomos owns the model in a relational store; graph engines are projections |
| Rule language | Rego, on stock OPA, over bounded inputs Nomos assembles; path questions declared by the rule and answered by Nomos beforehand; the third value decided by Nomos |
| Graph projection | Nomos's own in-memory adjacency, not a graph database; provisional on the load test |
| Change records | Through an interface; the first adapter is GitHub issues and pull requests, as Pallas's design names them |
| Size to design for | 50,000 endpoints, 200,000 servers, 20,000 employees; shared profiles, change feeds, and the graph projection from the first phase |
| First sources | AWS, GCP, Azure; Google Workspace, Okta, Entra; osquery as primary for hosts. The coverage agent proposes more |
| Probing | Nomos reads from tools that scan and does not scan. Agents may set such tools up with the approval of Nomos's owners |
| First norms and actions | The CIS Benchmarks, and the reversible single-setting fixes they prescribe |
| CIS content in the repository | Nomos's own Rego and a reference by name, version and number. None of CIS's text or titles, no rule set named with a CIS mark, and no compliance percentage against a benchmark, per CIS's terms as read (STACK 7.6) |
| Rule sets to adapt first | CISA's ScubaGear and ScubaGoggles (public domain), then Kubescape's library, then trivy-checks |
| Short-lived items | Immutable: a log against the template, which is the item checked. Mutable: an item |
| People | Held for ownership and custody of code, services and devices; accounts and entitlements are separate items. Two additions: per person and required item, whether it is met and since when; and, held against each grant, what of it has been used |
| Usage | Read from the providers' summaries first, then from audit logs through petrify, wrapped as a collector; only its summary of behaviour reaches Nomos. Per grant and principal over a window: permissions used, on what, and the day each was last used. No times of day, counts, addresses or request content |
| Unused | Known only where the log records that use and was read for the whole window; otherwise unknown. Compared at the finest level both sides know, which the finding states |
| Who sees usage | The owner of what the grant is on, the person, and audit. Never in a feed |
| Narrowing access | An action approved per finding by the item's owner, preferably as a change to the declaration; the narrower policy is petrify's; never automatic in this version |
| Companion tools | petrify, robertparker, minimalcsp and ariadne are each wrapped as a collector and run outside Nomos, on targets Nomos gives. What a tool measured is a fact; its grades, severities and verdicts are not read. Findings come only from norms |
| Domains | Items of their own class, found from sources that know a name is ours. robertparker measures them and never decides whose they are |
| Content Security Policy | Read from minimalcsp run against the live origin. The policy it generates is a prepared fix, proposed as a pull request and never applied |
| Cryptographic inventory | ariadne's CBOM, read from its aggregator: a content-addressed profile per workload. Not observed is unknown without coverage of the window |
| Third parties' posture | Passive checks on the names the estate itself references; norms of their own; answered by the owner of the system that depends on the name |
| Deployment | One company, internal |

| Enabling actions | By Nomos's owners, per action for the whole estate, in two steps: enabled, then automatic. Enabling by scope, on an agent's proposal and the scope owner's permission, is for later |
| Change management | Every applied action raises and closes a record in the company's change process and obeys its windows; no record, no action |
| Code and delivery sources | GitHub, GitHub Actions, GitHub Packages |
| Host tooling | Written to the osquery schema and result format; the fleet manager is an adapter and is not yet chosen |

Assumed, not yet confirmed: the stack matches the siblings' (Python,
PostgreSQL, MCP) and holds at this size; the human UI is a small web view; the order of building in
14; fixing at the source is preferred to changing live items; findings are
never priced inside Nomos.

Decided 2026-12-02: the map of the estate may pass through hosted agent
sessions, so Managed Agents is a permitted backend; there are no change
windows or freezes at present; and no legal reading of CIS's terms is
sought while Nomos is open source and non-commercial.

## 16. Open questions

1. **Storage at this size.** A first load test (STACK 13.4) held 7 × 10^7
   facts in one PostgreSQL on a small machine, with a flat ingest rate and
   reads under two milliseconds. A second (STACK 13.5) replayed a simulated
   year of change: 8 GB of history, reads of the past in milliseconds and
   none wrong. Still open: 10^9, real churn, and history of relationships.
2. **The reconciler at this size.** Built and measured to a tenth of full
   size (STACK 16): a pass costs what changed. Open: the first pass over
   everything, and identity rules that match at volume.
3. **The projection.** Nomos's own in-memory arrays were enough in the same
   test by a wide margin, on a synthetic graph shallower than a real one.
4. **CIS's terms.** Read at first hand (STACK 7.6). The repository holds
   nothing of CIS's, so it does not turn on them. Not being pursued while
   Nomos is open source and non-commercial; two points would want a
   lawyer's reading before any commercial use: how the
   benchmarks' Creative Commons licence sits with the terms' bar on
   derivative works, and how far the bar on claiming "a particular level of
   compliance" reaches inside a company. The product-vendor terms could not
   be read.
5. **Rules to write.** No published Rego exists for osquery or Okta, and
   the cloud sets that exist need an adapter. STACK 7.6 ranks what is worth
   adapting.
6. **Products behind the interfaces.** The osquery manager (Fleet is the
   suggestion), HR and training, and whether change records stay in GitHub. None
   blocks the design; each decides one adapter.
7. **Enabling by scope.** When to let agents propose an action for a scope
   and that scope's owner permit it, and what record of runs should come
   first.
8. **The severity rule's amounts.** Who sets them is decided: a Nomos
   owner (STACK 27). How far each reason raises a base is not; one step each
   stands in until it is. Aletheia is expected to inform the amounts in
   time (7.2).
9. **Unconfirmed systems.** How long a candidate system may wait for an owner
   before it is escalated, and to whom when no likely owner can be found.
10. **Aletheia's intake.** Its readers and its concept of an expected control
   are still to be designed there.
11. **The usage window.** 90 days stands in. Too short, and quarterly work
   reads as excess; too long, and a role keeps what it stopped needing.
   Whether it should differ by kind of grant, and how rare use is declared
   without becoming a way round the norm, are open.
12. **Logging that costs.** Judging data-plane permissions needs data
   access logs in GCP and data events in AWS, which are off by default and
   charged by volume. Where it is not worth switching them on, those
   permissions stay unknown. Who decides that, per account or for all, is
   open.
13. **Mapping operations to permissions.** petrify's, and for Google Cloud
   and Azure the log already names the permission. For AWS its tables are
   kept by hand and are incomplete; its roadmap is to generate them from
   AWS's Service Authorization Reference. Until then, how much of AWS's use
   is unknown for want of a mapping is to be measured.
14. **Where the companion tools run.** Each runs outside Nomos (6.9), and
   where matters: robertparker must see what a stranger sees, minimalcsp
   needs a browser, and a page behind a login needs a credential its
   runner would hold and Nomos never would. Who keeps each runner, as
   source owner, and whether pages behind a login are read at all, are
   open.
15. **The cryptographic window.** How long it is, and what "the agent ran
   for all of it" means where nodes come and go within it.
16. **Post-quantum dates.** Whether the day a migration norm takes effect
   is a norm owner's to choose or an obligation Pallas states, and whether
   it differs by tier.
17. **Findings about third parties.** 6.9.5 sends them to the owner of the
   system that depends on the name. Whether that is the right person, or
   whoever manages the supplier, and whether they should be findings at
   all or only readings for Aletheia, is open.
18. **Lookalikes.** Which zones count as brands, who answers for a name
   that imitates one, and whether this belongs in Nomos or with trust and
   safety's own tools.

### Ideas for later

Not decided; recorded so they are not lost.

19. **Third-party inventory.** Hold third parties in the inventory, keyed to
    Pallas's register, as the input to ariadne's third-party risk intake.
    The register itself is now read (`collect pallas third-parties`: a
    ThirdParty item per supplier and a SupplierLink per system that depends
    on it; STACK 106), and what Aletheia says is at stake at each third party
    is read and shown beside it (STACK 116). The intake itself is not built.
20. **Operational checks.** Norms for operational risk: deployment
    checklists, scaling factors, multi-region and the like, feeding
    Aletheia's operational risk by criticality tier.
21. **Outages from Horae?** Should Horae watch for outages, of our own
    systems and of third parties' services, with Nomos attaching them to
    systems as it does anomalies today?

## 17. Prior art and what was taken from it

| From | Taken | Avoided |
|---|---|---|
| ServiceNow CMDB (identification and reconciliation engine) | ordered identification rules; per-attribute source precedence; recency only within one source | a reconciliation path that integrations can bypass; the stale, hand-kept CMDB |
| Cartography, Fix Inventory, JupiterOne | the estate as one graph across providers; the class and type split; findings as graph queries | stamping each sync and deleting what was not seen, which loses history and lets a failed sync delete good data |
| AWS Config, Azure Resource Graph, GCP Asset Inventory | configuration items with relationships and a timeline | short retention; one provider each |
| Kubernetes | desired and observed state side by side; reconciliation as a loop; conditions | no history |
| NetBox Assurance, Nautobot Golden Config | intended against operational state as a queue of deviations a person resolves either way | intent only for networks |
| Infrahub | a temporal graph with validity on values and relationships; proposed changes checked before they merge | a graph database as system of record |
| Steampipe, CloudQuery, osquery | collectors as thin readers over APIs and hosts; policies as queries | no relationships, or no stored history |
| Wiz, Axonius, runZero | cross-domain paths as the valuable findings; correlation across many sources | heuristic merges that cannot be inspected or undone |
| BloodHound OpenGraph | arbitrary kinds added at run time; reachability as the question | little schema discipline |
| OPA, Cedar, CEL, Kyverno, Checkov | policy as reviewed, versioned data | languages that see one resource at a time and cannot say "no path exists" |
| SHACL; Datalog (Soufflé, Datomic, CodeQL) | shape constraints with a validation report that is already a finding; recursive rules with negation | assuming a closed world without knowing coverage |
| OCSF, OSCAL, CycloneDX/SPDX, OpenTelemetry, PURL/CPE | export formats and identifier vocabularies | inventing names; a large ontology designed up front |
| XTDB, Datomic, TerminusDB, Oxigraph | two time axes as a requirement; Datalog over facts; quads | depending on one engine; see 5.5 |
| Graphiti and other agent memory graphs | time on every edge; contradiction invalidates and does not overwrite | facts extracted by a model as the record |
| Netflix Repokid and Aardvark | permissions narrowed to what Access Advisor shows was used, continuously | removal without the owner's approval |
| AWS IAM Access Analyzer (unused access), GCP IAM Recommender | the provider's summary of use, read before the log; a narrower policy proposed from it | one provider each; use that the provider does not record read as unused |
| Research on injection through scan output and logs | 10.4 | an agent that both reads the estate and holds the means to change it |

## 18. References

- Pallas, *Governance Platform Design*.
  <https://github.com/mikecb/pallas/blob/main/DESIGN.md>
- Aletheia, *Risk Engine Design*.
  <https://github.com/mikecb/aletheia/blob/main/DESIGN.md>
- ServiceNow, identification and reconciliation rules.
  <https://www.servicenow.com/community/cmdb-articles/understanding-ire-reconciliation-rules/ta-p/3289239>
- Cartography (CNCF). <https://cncf.io/projects/cartography>
- NetBox Assurance. <https://netboxlabs.com/docs/assurance/>
- Infrahub, immutable history.
  <https://docs.infrahub.app/immutable-history/overview>
- BloodHound OpenGraph. <https://bloodhound.specterops.io/opengraph/overview>
- OCSF schema. <https://github.com/ocsf/ocsf-schema>
- NIST OSCAL, assessment results model. <https://pages.nist.gov/OSCAL/>
- W3C, *Shapes Constraint Language (SHACL)*.
  <https://www.w3.org/TR/shacl/>
- XTDB. <https://github.com/xtdb/xtdb> · Oxigraph.
  <https://github.com/oxigraph/oxigraph> · Apache AGE.
  <https://age.apache.org/>
- "Kuzu abandoned", *The Register*, 2025-10-14.
  <https://www.theregister.com/2025/10/14/kuzudb_abandoned/>
- P. Rasmussen et al., "Zep: A Temporal Knowledge Graph Architecture for
  Agent Memory". <https://arxiv.org/abs/2501.13956>
- AWS, IAM Access Analyzer findings, unused access.
  <https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html>
- Google Cloud, Cloud Audit Logs overview (Data Access logs off by default).
  <https://docs.cloud.google.com/logging/docs/audit>
- Microsoft, Activity Log in Azure Monitor.
  <https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log>
- Netflix, Repokid. <https://github.com/Netflix/repokid>
- petrify. <https://github.com/mikecb/petrify>
- robertparker. <https://github.com/mikecb/robertparker>
- minimalcsp. <https://github.com/mikecb/minimalcsp>
- ariadne. <https://github.com/mikecb/ariadne>
- CycloneDX, cryptography bill of materials.
  <https://cyclonedx.org/capabilities/cbom/>
- Prompt injection through service banners against a scanning agent.
  <https://arxiv.org/abs/2508.21669>
- PortSwigger, vulnerabilities in AI-powered scanners.
  <https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities>
