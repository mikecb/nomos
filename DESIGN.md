# Nomos — Inventory and Configuration Monitoring Design

Status: draft v0.1 · 2026-12-01

## 1. Summary

Nomos is the record of what a single company actually has and how it is
configured, set beside what it is supposed to have and how that is supposed to
be configured. The first is the **positive inventory**: items, their
configuration, and the relationships between them, as observed. The second is
the **normative inventory**: what should exist, how it should be configured,
and how things should and should not relate. Every difference between the two
is a **finding**.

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
   Kubernetes, identity and SaaS, code and delivery, and hosts and network,
   each with its sources and its owner.
2. **Follow relationships.** Discovery proceeds along edges (this workload
   runs on that cluster, reads that database, is built from that repository,
   is owned by that team), and the edges are stored and queryable as
   first-class facts.
3. **State what should be.** Expectations about existence, configuration and
   relationships, each with an owner and a reason.
4. **Report the difference.** Findings are derived continuously, carry their
   evidence, and reach the person who can act.
5. **Remember.** Any past state of either inventory, and of the findings
   between them, can be read as of any date.
6. **Stay current without being asked.** Agents discover, reconcile, and
   propose without waiting for a review cycle.
7. **Close the loop.** Within approved classes of action, Nomos can correct a
   deviation itself and verify that it did.
8. **Feed its siblings.** Publish the catalog Pallas scopes against, and the
   control results Aletheia takes as evidence.

Non-goals (for now)

- Deciding what the company is obliged to do. That is Pallas's job. Nomos
  holds technical expectations and checks them.
- Quantifying risk. That is Aletheia's job. A finding has a severity given by
  its norm, not a price.
- Being a provisioning tool. Nomos corrects deviations from a stated norm; it
  does not build environments or replace infrastructure-as-code.
- Monitoring performance, availability or security events. Nomos is about
  state and configuration, not telemetry or detection.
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
| **Lead** | A reference to something not yet inventoried, found while observing something else. |
| **Identity link** | A recorded judgement that two source records are the same item, or are not. |
| **View** | The reconciled current picture of an item, derived from all sources by precedence. |
| **Norm** | An expectation: a declared item or fact, a shape rule, a path rule, or a prohibition. |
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
Artifact, Package, Application, Person, Team, System). The **type** is
whatever the source calls the thing. Norms are usually written against
classes, so "every Datastore holding personal data is encrypted" covers a
type added next year.

Relationships likewise: a small set of general verbs (*runs on*, *part of*,
*contains*, *depends on*, *connects to*, *can access*, *member of*, *owns*,
*manages*, *built from*, *deployed as*) with source-specific predicates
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
tool interface), to be set out in a STACK.md.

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
| Cloud and Kubernetes | provider asset and config APIs, audit trails, cluster API | contains, runs on, connects to, can access |
| Identity and SaaS | directory, SSO, SaaS admin APIs | member of, can access, owns, manages |
| Code and delivery | source hosting, CI, registries, SBOMs, IaC state | built from, deployed as, depends on, declares |
| Hosts and network | host agents, device configs, flow and scan data | runs on, connects to, installed on |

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
an external item with what is known, and stop there.

Active probing (scanning address space, enumerating a host) changes nothing
but is not invisible, so the ranges and accounts Nomos may probe are a norm,
approved by a person, and agents cannot widen them.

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
Membership is by declaration or by rule ("everything in this account with
this label").

An item with no owner on any path, and an item that belongs to no system, are
findings from the first day.

## 7. Normative inventory

### 7.1 Forms of norm

| Form | Says | Example |
|---|---|---|
| **Declared** | this item or fact should exist | the resources in a Terraform state; the list of approved SaaS tenants |
| **Shape** | every item of this kind in this scope has these properties | every production Datastore is encrypted, has backups, and has an owner |
| **Path** | a relationship pattern must, or must not, hold across several items | no path from an internet-facing Network to a Datastore holding personal data except through a Workload in the gateway system |
| **Prohibition** | nothing matching this may exist | no access key older than 90 days; no item outside an approved region |
| **Completeness** | everything observed in this scope must be declared | every resource in the production accounts appears in an IaC declaration |

Per-resource policy languages cover the shape rules and nothing else. The
path rules are why the inventory is a graph, and they need recursion with
negation: "there is no path such that". The evaluator is therefore
Datalog-shaped. Shape rules are a restricted, friendlier subset of the same
thing. The concrete syntax is an open question (14).

### 7.2 What a norm carries

A scope (a selector over the graph, not a list), an owner, a severity, a
rationale, where it came from, the date it is effective from, and optionally
the action that corrects a deviation. A norm may name a grace period, so a
new item is not a finding in its first minutes.

Norms are versioned in the normative graphs with the same two clocks as
facts. A change to a norm never rewrites history: findings under the old
version closed because the norm changed, and are recorded as closed for that
reason.

### 7.3 Where norms come from

- **People**, writing them or asking their agent to.
- **Pallas.** An expected control for a system is not checkable as it stands.
  A **binding** says which norms, taken together, show that a common control
  is in place for a kind of system. Bindings are norms and are approved once;
  after that each new expected control from the feed is checked automatically
  wherever a binding exists, and reported as *unbound* where none does.
- **Declarations**: infrastructure-as-code, cluster manifests, a device's
  intended configuration.
- **Published benchmarks** (CIS and the like), imported as rule sets and
  adopted, in whole or part, by a person.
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
| **Auto-apply** | the norm names the action; the action is reversible; a person has enabled that action for that scope; preconditions hold; the run is within its limits | applied, verified, logged, shown in the owner's digest |
| **Per-finding approval** | an enabled action outside those conditions; anything on an item whose owner has not opted in; anything with a blast radius above the action's stated limit | the owner sees the exact change and its blast radius, and approves that one |
| **Human only** | irreversible actions: deleting data or items, removing a person's last access, anything touching Nomos's own credentials or the estate's identity provider configuration | Nomos prepares; a person carries it out |

Enabling an action for a scope is a norm and follows the norm lifecycle. An
item's owner can exclude their items from auto-apply at any time.

### 9.4 Safeguards

- **The actuator is separate.** Write credentials are held by one component
  that accepts only structured requests naming an enabled action, an item and
  a finding. No agent, collector or model process holds them. Each action has
  its own least-privilege identity in the target system.
- **Limits.** Per action and per scope: a rate, a ceiling per run, a change
  window. An action that would touch more than a set share of a scope at once
  stops and asks.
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
| **Discovery** | open leads; coverage gaps; schedules; a new account or tenant | collector runs to make, in what scope; proposals for sources Nomos lacks |
| **Interpretation** | unmapped kinds; unstructured configuration; items with no owner | schema mappings; inferred facts with evidence; proposed owners and system membership |
| **Identity** | records that nearly match; views that look like two things | proposed same-as and not-same-as links |
| **Norm** | a Pallas expected control with no binding; a benchmark release; a stable pattern in the facts; a disputed finding | draft norms, bindings and baselines, each with its what-if |
| **Triage** | new findings | grouping by cause; the likely change behind it; the owner; a plain explanation |
| **Remediation** | a finding with no action taken | the action to apply and its parameters, or a prepared fix for a person |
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
| **Human only** | adopting a norm set; enabling an action for a scope; granting a waiver; widening discovery scope; granting Nomos a credential; changing roles | agents may draft; only a person with authority commits |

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
            expected controls (per system)
   Pallas ────────────────────────────────► Nomos
     ▲                                        │
     │   catalog: systems, attributes, owners │
     └────────────────────────────────────────┤
                                              │ control results, findings,
                                              ▼ inventory changes
                                          Aletheia
```

### 11.1 To Pallas: the catalog

Pallas assumes an outside catalog as its master list of systems and leaves
"which catalog" open. Nomos publishes one: systems, their owners, and the
attributes that decide applicability (kinds of data handled, hosting and
serving jurisdictions, customer-facing, contains an AI system), each derived
from facts with their provenance. Pallas wants an attribute confirmed by the
system's owner the first time; in Nomos that is an owner's assertion, which
is a source like any other and outranks inference.

### 11.2 From Pallas: expected controls

Nomos reads the expected-controls feed as a source of norms (7.3). Per system
and common control it then knows one of: *conforms*, *deviates*, *unknown*,
*excepted* (by Pallas), or *unbound* (no norm checks this control). Unbound
is worth as much to Pallas as the rest: it is the list of expectations nobody
is checking by machine.

### 11.3 To Aletheia and back to Pallas: results

Nomos publishes, as a snapshot and a change log readable as of any date:

- **control results**, per system and common control: each evaluation is a
  test with a pass or a fail and its date. Aletheia holds a control's
  reliability as a belief updated by test results; these are observed
  evidence in its terms, applied without judgement. Unknown is sent as
  unknown and is not a pass.
- **findings**, as signals for Aletheia's discovery and update agents;
- **inventory changes** of the kind risk discovery looks for: a new external
  dependency, a new vendor tenant, a system that has started holding a new
  kind of data.

The same results answer Pallas's open question about evidence of operation:
an audit package can cite Nomos for what was observed, when, by what.

Findings are also exported in OCSF, and control results as OSCAL assessment
results, for tools outside the family.

### 11.4 What this asks of the siblings

- Pallas: a catalog adapter that reads Nomos's feed; optionally a reader for
  control results.
- Aletheia: a way to match Nomos's systems and controls to its scopes, risks
  and controls, alongside the adapter Pallas's design already calls for.

Both are designed there. Nomos's organisation model is its own: people and
teams as inventoried items. Matching it to Aletheia's scope tree is
configuration on Aletheia's adapter.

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
| **Inventory function** | Owns method: the schema, identification and precedence rules, discovery scope, which actions exist and where they are enabled |
| **Audit** | Read access to the whole record |
| **Everyone** | Reads what they are entitled to see |

### 12.4 Nomos as a target

A complete map of the estate, with who can reach what, is what an attacker
wants first; and a component that can change the estate is what they want
second. So: reading is bounded by authority like everything else (a person
sees what they own and what it depends on, not the whole graph); collector
credentials are read-only and per source; secrets are never stored; the
actuator is isolated; and Nomos inventories itself, with norms on its own
configuration.

## 13. Human interface

A small web view for what should be done in person: reading an item and its
neighbourhood, seeing a finding with its evidence, and committing human-only
actions with exactly what is being approved on the page. Everything else is
reached through an agent.

## 14. Phasing

All four domains are in the first version. This is the order they are built.

1. **Core.** Quad store with both clocks, schema, runs and coverage, the
   reconciler with rule-based identity, the ledger, the tool interface.
   Cloud and Kubernetes collectors, which have the best APIs and exact
   identifiers.
2. **Norms and findings.** Shape and prohibition rules, three-valued
   evaluation, finding lifecycle, ownership and routing, waivers, what-if.
3. **Identity and SaaS; code and delivery.** The cross-domain relationships:
   who can change what, what is built from what. Declarations as a source;
   completeness norms.
4. **Path rules.** The recursive evaluator and the graph projection.
5. **Agents.** Discovery, Interpretation, Identity and Triage; then Norm.
6. **Feeds.** Catalog to Pallas, bindings from its expected controls, control
   results to Aletheia, OCSF and OSCAL exports.
7. **Hosts and network.** Host agents by way of an existing fleet tool,
   device configuration, scanning within approved ranges. Last because
   identity is hardest here and it needs something installed.
8. **Remediation.** The actuator, pull-request actions first, then live
   actions per-finding, then auto-apply. Last on purpose: nothing acts until
   the findings it would act on have been trusted for a while.

## 15. Decisions taken

| Question | Decision |
|---|---|
| Scope of inventory | Cloud and Kubernetes; identity and SaaS; code and delivery; hosts and network. Domain-agnostic model |
| Relationship to siblings | Nomos is the catalog Pallas reads, takes Pallas's expected controls as a source of norms, and publishes control results and findings Aletheia takes as evidence. Published feeds only; works alone |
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
| Deployment | One company, internal |

Assumed, not yet confirmed: the stack matches the siblings' (Python,
PostgreSQL, MCP); the human UI is a small web view; the order of building in
14; fixing at the source is preferred to changing live items; findings are
never priced inside Nomos.

## 16. Open questions

1. **Rule language.** Whether to adopt an existing syntax for path rules
   (a Datalog dialect; SHACL for shapes with SPARQL for paths) or define a
   small one. The semantics are fixed by 7.4; the surface is not. Existing
   benchmark content is mostly written per resource and will need
   translating whatever is chosen.
2. **Scale.** The number of items and the rate of change decide whether
   recursive queries in the relational store are enough or the projection is
   needed from the start. A working guess is 10^5 to 10^6 items and 10^8
   fact versions a year; to be replaced with a real figure.
3. **How much history.** Keeping every version of every fact for ever is the
   simple rule. Whether high-churn predicates (pod addresses, process lists)
   are thinned after a period, and what audit needs kept.
4. **Which sources first.** The actual cloud providers, directory, source
   host and endpoint tooling in use.
5. **Active scanning.** Whether Nomos scans at all, or only reads from tools
   that already do.
6. **Initial actions.** Which few actions are worth building first, and who
   in the company may enable one.
7. **Remediation and change management.** Whether an applied action must also
   raise a change record in the company's own process, and whether change
   windows are read from it.
8. **Ephemeral items.** Whether short-lived things (pods, CI runners,
   function instances) are items, or are counted and described at the level
   of what creates them.
9. **Severity.** Whether a norm's severity is set by its owner alone or can
   be informed by Aletheia: a deviation on a control that carries a large
   risk reduction matters more.
10. **People as items.** Holding who can access what is necessary; how much
    about a person is inventoried, and who may read it, needs a privacy
    decision.
11. **Pallas's catalog adapter and Aletheia's intake.** Both feeds need a
    reader on the other side (11.4).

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
- Prompt injection through service banners against a scanning agent.
  <https://arxiv.org/abs/2508.21669>
- PortSwigger, vulnerabilities in AI-powered scanners.
  <https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities>
