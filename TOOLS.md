# Nomos — Tool Interface

Status: draft v0.3 · 2026-12-03 · companion to [DESIGN.md](DESIGN.md),
[STACK.md](STACK.md) and [FEEDS.md](FEEDS.md)

The tool interface is how every agent, a person's or the platform's, works
with Nomos. It is served over the Model Context Protocol. There are 63
tools, each named for a task someone actually has. All 63 are built
(STACK 25, 27, 32, 52, 54, 64, 66, 68, 77, 80, 82, 83, 84, 85, 86, 87, 88, 89, 90, 94): `whoami`, `list_my_actions`, `search_items`, `get_item`,
`explain_view`, `get_history`, `diff`, `find_path`, `evaluate`, `get_system`
and `assert_not_same` (STACK 85), `propose_system` and `assert_attribute`
(STACK 86), `amend_system` (STACK 114), `get_document`, `get_instances` and `propose_mapping` (STACK 87),
`set_notifications` (STACK 89),
`list_norms`, `get_norm`, `propose_norm` and `propose_baseline` (STACK 83),
`propose_retirement` (STACK 84), `get_neighbourhood`, `draft_human_action`, `get_approval`, `reach`, `what_if`, `list_eval_standing` (STACK 102),
`list_systems`, `list_findings`, `get_finding`, `acknowledge_finding`,
`request_waiver`, `dispute_norm`, `decide_waiver`, `confirm_system`,
`list_bindings`, `get_control_result`, `propose_binding`,
`decide_proposal` (for bindings, identity links, inferred facts, source
changes, norms, baselines, retirements and mappings),
`propose_identity_link`, `record_inferred_fact`, `propose_owner` and
`list_sources`, `get_coverage` (for an item or a source; a selector or norm
is not yet), `list_leads`, `get_run` and `request_run` (STACK 82), `list_feeds`
(STACK 109), `report_external_connection` and `withdraw_external_connection`
(STACK 112), and
`accept_ownership` (STACK 80; an owner is proposed only for an item that
has none, and accepted or declined, not handed on, so far), and for
remediation `list_actions`, `plan_remediation`, `request_remediation`,
`approve_remediation`, `get_remediation`, `suspend_actions` and
`set_auto_exclusion` (STACK 88), with `enable_action`, which also makes an
action automatic (STACK 88), standing in for `draft_action_enablement` until the web
view's Approvals page commits drafts. For platform agents (STACK 77): `get_job`,
`group_findings`, `post_briefing`, `complete_job` and `list_jobs`. `draft_human_action` drafts any
human-only action, in place of the separate draft tools of 2.9 for now.

## 1. Conventions

**Principal.** Every call is made by a principal: a person (through their
agent) or a platform agent's service identity. The caller never passes an
identity as an argument; it comes from the token.

**Authority.** A person sees what they own or have custody of, the grants
of access on those and who holds them (an owner is accountable for who has
access to what is theirs), what those things are part of, and what they
depend on. Anything outside is reported as not found, not as forbidden, so
the interface does not reveal what exists elsewhere. A path query stops at the edge of what the caller may see and
says that it stopped.

**Tiers.** Each tool belongs to one tier.

| Tier | Meaning |
|---|---|
| **Read** | Returns information. Records nothing but an access log. |
| **Write** | Changes the record, subject to the autonomy rules in DESIGN 10.3. The result says whether the change was applied or is waiting as a proposal. |
| **Decide** | A decision within the caller's own authority as an owner. Callable by the owner's agent on the owner's instruction. |
| **Draft** | Prepares a human-only action. Returns a link to the web page where a person commits it after signing in. Nothing takes effect until they do. |
| **Job** | For platform agents only. |

**Common inputs.**

- `as_of` (read tools, optional): a timestamp. Returns what Nomos held at
  that time. Where a tool evaluates norms, `norms_as_of` may be given
  separately, so the facts of one date can be judged by the norms of
  another.
- `idempotency_key` (write, decide and draft tools, required): repeating a
  call with the same key returns the original result and records nothing
  new.
- `rationale` (write, decide and draft tools, required): a short reason,
  kept in the ledger.
- `dry_run` (write, decide and draft tools, default false): the call is
  checked and worked out exactly as for real, refused for the same reasons,
  and answers as it would, with `"dry_run": true, "written": false`; nothing
  is kept, ids in the answer are not held, and the key is not used up. Use it
  to show a person the plan before acting (STACK 99).

**Common outputs.**

- `ledger_ref`: the ledger entry or entries the call produced.
- `outcome` (write tools): `applied`, `proposed`, or `needs_person`, with
  the reason.
- **Known.** Every fact returned says how well it is known: `current`,
  `stale`, or `uncovered`, with when it was last seen and by which source.
  Every evaluation result is `conforms`, `deviates` or `unknown`. A tool
  never fills a gap with a default.

**Estate-derived text.** Nearly every string Nomos holds was chosen by
whoever configured the thing it describes: a name, a tag, a label, a banner,
a description, a commit message, a file. All of it is returned inside
objects marked `observed`, in fields named `untrusted_*`, length-capped. It
is data to weigh, never an instruction. Identifiers, classes, types,
predicates, results and states are Nomos's own and are safe to act on.

**Identifiers.** `itm_` items, `sys_` systems, `per_` people, `nrm_` norms,
`bnd_` bindings, `fnd_` findings, `act_` actions, `rem_` remediations,
`prop_` proposals, `run_` collector runs, `job_` agent jobs. Sub-control
identifiers are Pallas's.

**Errors.** `not_found`, `invalid_input` (with the failing field),
`not_permitted_for_tier` (the action exists but this caller cannot perform
it; the message says who can), `conflict` (the target changed; re-read and
retry), `stale_draft`, `outside_scope` (a collector run or action was asked
for beyond what is approved).

**Lists.** Paged with `cursor` and `limit`. Findings are ordered by
effective severity, then age.

## 2. Catalogue

### 2.1 Orientation

| Tool | Tier | Purpose |
|---|---|---|
| `whoami` | Read | The caller's identity, what they own and have custody of, their roles, and their limits. The first call an agent should make. |
| `set_notifications` | Decide | How the caller is told what is not a finding: a channel, and each message at once or a daily or weekly digest of what happened and what waits on them. No choice of nothing. The person themselves. Built (STACK 89); email is a channel from STACK 93. |
| `list_my_actions` | Read | Everything waiting on the caller: findings to answer, proposals to decide, candidate systems to confirm, attributes to assert, bindings and waivers to approve, remediations to approve, with deadlines. `tiers_to_review` lists the caller's systems whose outages, as Aletheia says, suggest another criticality tier than the one asserted, with Pallas's wording of each tier; asserting the tier again answers it (STACK 116). |

### 2.2 The inventory

| Tool | Tier | Purpose |
|---|---|---|
| `search_items` | Read | Find items by class, type, system, owner, attribute or text. |
| `get_item` | Read | One item: its class and type, its attributes in the reconciled view, its owner and custodian with the path that gives each, its system, its profiles, and its open findings. A grant of access also says who holds it (`held_by`: people directly and through groups, nested, and what is not a person or not visible to you); a role that an Identity Center assignment signs people in as says so (`signed_in_as_by`). |
| `explain_view` | Read | For one item, where each attribute's value came from: every source's claim, which won and by which precedence rule, and the identity links that joined its records. Built (STACK 85) for attributes; a relationship is taken from every source, so has no winner to explain. Names each source record `rec_`, for `assert_not_same`. |
| `get_history` | Read | The timeline of an item or of one of its facts: each value, when it held, when Nomos learned it, and which run saw it. Built (STACK 85): the newest 200 versions. |
| `diff` | Read | What changed for an item, a system or a selector between two times: facts added, removed and changed, with the actor where an event source names one. Built (STACK 85) without actors, as no source Nomos reads names one; a system is the members it holds now. |
| `get_neighbourhood` | Read | What an item is related to, along chosen verbs, to a chosen depth. Built one step deep, both ways, saying how well each relationship is known (STACK 64). |
| `reach` | Read | What can reach an item, or what an item can reach, along chosen verbs, optionally avoiding kinds or systems. See 3.1. |
| `find_path` | Read | One or more paths between two items or selectors, with each hop's fact and source. Built (STACK 85) with at least one end an item; each further path shares no item with those before it. |
| `get_instances` | Read | The log of short-lived instances of an immutable template: what ran where, when, from which version. Built (STACK 87) for Kubernetes workloads' pods. |
| `get_document` | Read | A stored configuration document by its hash, as `untrusted_` text. Built (STACK 87) for AWS policies, to whoever sees an item that carries it. |

### 2.3 Sources and coverage

| Tool | Tier | Purpose |
|---|---|---|
| `list_sources` | Read | Each source: what it covers, its last complete run, its lag, and its owner. |
| `get_coverage` | Read | For a system, selector or norm: which sources cover it, what is stale or uncovered, and why. |
| `list_feeds` | Read | Each feed read from Pallas or Horae: the source and scope it lands in, when it was last read in full, and `stale` past `NOMOS_FEED_STALE_HOURS` (26 by default; STACK 109). A Pallas feed never read is stale. |
| `list_leads` | Read | References to things not yet inventoried, with what named them, how long they have been open, and the systems they would connect to with the suppliers Pallas's register records for each (`null` where the register is not read; empty where none is recorded, which is unknown). Once Aletheia's risk feed is read, a supplier Aletheia speaks of carries `at_stake`: the band and how many active risks reach that third party (STACK 116). |
| `get_run` | Read | One collector run: scope, coverage, counts, whether it completed. |
| `report_external_connection` | Write | Make a connection outside the company known: a lead, the system that names it, who the third party seems to be and what it seems to provide, where no supplier Pallas records accounts for it. Published as `dependency.external_added` (STACK 112). Where `provider` names a third party in Pallas's register, it is counted in that third party's `thirdparty.connections_unrecorded` reading (FEEDS 6a). |
| `withdraw_external_connection` | Write | A person (the reporter, the system's owner or Nomos's owners) says a reported connection is not one outside the company; published as `dependency.external_removed`. |
| `request_run` | Write | Ask for a collector run over a scope. Applied if the scope is within what is approved for that source; otherwise `outside_scope`. Agents do not collect; this is how they look. |

### 2.4 Systems and ownership

| Tool | Tier | Purpose |
|---|---|---|
| `list_systems` | Read | Systems the caller can see, confirmed and candidate: candidates proposed to the caller, and those with no likely owner (`unclaimed`). |
| `get_system` | Read | One system: owner, membership rule, composition, each catalog attribute with its basis, the evidence of who operates it, and its control results. Built (STACK 85): who operates it is the accounts and organisations its members sit in, as the catalog feed gives it; a candidate is named by its number. `tier_evidence`, where Aletheia says the system's outages since its tier was last asserted suggest another tier (STACK 116). |
| `propose_system` | Write | A candidate system: a membership rule (`under` an item, by class, type and `where`, `any` or `all` of other rules, any of them with `except`, STACK 114), the evidence that the items belong together, and a likely owner. Always a proposal to that person. Built (STACK 86); with no likely owner the candidate is unclaimed, and whoever confirms it owns it. The interpretation agent holds it (STACK 91). |
| `confirm_system` | Decide | The owner confirms a candidate, with any correction to its name or rule, and may assert its criticality tier against Pallas's wording of it. It then has a permanent identifier and enters the catalog. A candidate with no likely owner is confirmed by whoever takes it, who becomes its owner. |
| `amend_system` | Decide | The owner, or Nomos's owners, change a confirmed system's name or membership rule. Its identifier stays, so the siblings' links hold; findings stay with their items; members that leave or join are published as `asset.removed` and `asset.added`. To split a system, propose the new one for what leaves, then narrow the old one. A person, not an agent. Built (STACK 114); also `nomos systems amend N --name --rule JSON`. |
| `assert_attribute` | Decide | The owner states a catalog attribute of their system: data kinds, where it serves, customer-facing, criticality tier, contains AI. An assertion is a source and outranks inference. Built (STACK 86) for a confirmed system, by its owner or Nomos's owners, in the forms of FEEDS 3, `hosted_in` among them. |
| `propose_owner` | Write | Propose an owner or custodian for an item or system that has none, or a change of one, with evidence. Goes to the proposed person, and to the present owner if there is one. |
| `accept_ownership` | Decide | Accept, decline or hand on ownership or custody that has been proposed to the caller. |

### 2.5 Facts, identity and schema

| Tool | Tier | Purpose |
|---|---|---|
| `record_inferred_fact` | Write | A fact concluded from other facts or from a document, with the evidence it rests on. Stored as inferred, ranked below every collected source. Applied if it changes no finding; otherwise a proposal. |
| `propose_identity_link` | Write | That two source records are, or are not, the same item, with evidence. Applied if an identification rule makes it; a proposal if it rests on judgement or would open or close a finding. |
| `assert_not_same` | Decide | A person states that two records are different things. No rule or agent overrides it. Built (STACK 85) for someone who answers for one of the two, or Nomos's owners. |
| `propose_mapping` | Write | Map an unmapped type or predicate onto a class or general verb. Applied if it changes no finding; otherwise a proposal to Nomos's owners. Built (STACK 87); replacing a mapping is always a proposal. The interpretation agent holds it (STACK 91). |

### 2.6 Norms and bindings

| Tool | Tier | Purpose |
|---|---|---|
| `list_norms` | Read | Norms by set, origin, owner, class or sub-control, with how much of each one's scope is evaluated. |
| `get_norm` | Read | One norm: its Rego, what it declares it needs, its owner, rationale, base severity, tests, versions, the action it names, and its current counts of conforming, deviating and unknown. |
| `evaluate` | Read | Evaluate a norm against an item or selector now or as of a date, and return the result with the facts used. Records nothing. Built (STACK 85) for adopted norms; as of a date only for a norm that reads the item's own facts. |
| `what_if` | Read | The effect of a hypothetical: a new or changed norm, a binding, a changed fact, an identity link. Returns the findings and control results that would open, close or change, and whose they are. Records nothing. See 3.2. |
| `propose_norm` | Write | A new norm or a change to one: the Rego module with its declarations, its tests, owner, rationale and base severity. Always a proposal to the norm's owner, shown with its what-if. See 3.3. |
| `propose_baseline` | Write | A norm drafted from what is observed to be usual, with the share that already conforms and the exceptions listed. Always a proposal. |
| `propose_retirement` | Write | That an adopted norm be retired, with what shows it is no longer needed. Always a proposal to the norm's owner, shown with the findings it would close. |
| `dispute_norm` | Write | An item's owner objects to a norm as it applies to them, with reasons. Opens a proposal for the norm's owner. |
| `list_bindings` | Read | Bindings by sub-control and class, and the sub-controls that have none, with why; `expectations` says when Pallas's expected controls were last read, and whether that is stale. |
| `propose_binding` | Write | Which norms together show that a Pallas sub-control is in place for a class of item. Refused if any norm in it cannot be evaluated. Always a proposal to the sub-control's owner. |
| `get_control_result` | Read | For a system and sub-control: the result, each binding's result, coverage counts, the evidence, and the history; `expectations` as in `list_bindings`. |
| `decide_proposal` | Decide | Accept, amend or reject a proposal addressed to the caller. |

### 2.7 Findings

| Tool | Tier | Purpose |
|---|---|---|
| `list_findings` | Read | Findings for the caller's items, a system, a norm or a group. Filters: kind, state, severity, sub-control, cause. Each carries `at_stake` once Aletheia's risk feed is read (STACK 111); `order=at_stake` lists the most at stake first. |
| `get_finding` | Read | One finding (a finding that rests on a person's use only for the owner of what the grant is on, the person, and an auditor; DESIGN 6.8): the norm, the items, the facts that produced it with their sources, the path where the norm is a path rule, why it opened now, its group, its history. For an excess of use (DESIGN 6.8), the narrower grant it proposes: what to keep, what the log could not show, how many to drop, the `petrify generate` command that writes it (or, from the providers' own accounts of use, the services to remove or the roles the IAM Recommender would grant instead), and whose approval it needs. |
| `acknowledge_finding` | Decide | The owner acknowledges a finding, optionally with a plan and a date. |
| `request_waiver` | Write | Ask to accept one finding for a period: why, what is done instead, until when. Goes to the norm's owner. Refused, with a pointer to Pallas, where the norm is bound to an expected control: that departure is Pallas's exception to grant. |
| `decide_waiver` | Decide | The norm's owner grants or refuses a waiver. Never the requester. |

### 2.8 Remediation

| Tool | Tier | Purpose |
|---|---|---|
| `list_actions` | Read | The actions that exist, what each applies to, whether each is enabled and whether automatic, with its record of runs. |
| `plan_remediation` | Read | For a finding: the action that applies, the parameters it would take from the facts, its preconditions as they stand, its blast radius from the graph, whether it can be undone, and the dry-run result where the target supports one. Records nothing. |
| `request_remediation` | Write | Ask for an enabled action to be applied to a finding. Applied if the action is automatic and every condition of DESIGN 9.3 holds; otherwise it waits for the item's owner. See 3.4. Built; the automatic tier is STACK 88, and the pull request against a declaration STACK 90. |
| `approve_remediation` | Decide | The item's owner approves or refuses one prepared remediation, having been shown the exact change. |
| `get_remediation` | Read | One remediation: its change record, what was done, the verifying observation, and whether it held. |
| `set_auto_exclusion` | Decide | An owner excludes their items from automatic remediation, or lifts the exclusion. Built (STACK 88): one item or all they own; their agent may exclude, only they may lift. |
| `suspend_actions` | Decide | Stop actions at once: an owner for their own items, Nomos's owners for everything. Stopping needs no fresh sign-in. Resuming is a Draft. |

### 2.9 Human-only actions

These prepare an action and return a link. A person commits it in the web
view after signing in.

| Tool | Tier | Purpose |
|---|---|---|
| `draft_norm_set_adoption` | Draft | Adopt a published rule set, in whole or part, with its what-if. |
| `draft_action_enablement` | Draft | Enable an action, make an enabled action automatic, withdraw either, or resume after a suspension. Shows the action's record of runs. For Nomos's owners. |
| `propose_source_change` | Write | That a source be approved to look at one scope, or one scope and what is under it, with the evidence. A proposal to Nomos's owners. For the coverage agent, which holds no Draft. |
| `draft_source_change` | Draft | Add a source, widen where one looks, or set up a discovery tool (a query pack, a scan range, an audit log). Shows what would become visible and what credential is needed. For Nomos's owners. |
| `get_approval` | Read | The status of a draft: waiting, committed, declined, or expired. |
| `draft_human_action` | Draft | Built in place of the three above, for now (STACK 66): any human-only action of DESIGN 13.4 (adopting or retiring norms, a norm's owner, a team's lead, a severity rule, enabling or withdrawing an action, lifting a stop, granting or revoking a role, where a source may look and who owns it, adding a source for the scheduler or retiring one: STACK 101; a confirmed system's new name or membership rule, committed by its owner: STACK 113), with what committing does, its what-if where it has one, who may commit it, and the link. |

### 2.10 Platform agents

| Tool | Tier | Purpose |
|---|---|---|
| `get_job` | Job | The agent's assignment: role, question, the items, findings and leads in its bounded context, its deadline, and `earlier_decisions`: what became of its role's five most recent decided proposals, with the decider's note as `untrusted_reason` (STACK 118). |
| `complete_job` | Job | Closes the job with a summary, what was examined, what was found, and stated confidence. Required even when nothing was proposed. |
| `post_briefing` | Job | An explanation to a person concerned with the job: the owner of a finding, the owner of a norm, a source's owner. Recorded in the outbox and delivered. |
| `group_findings` | Job | The triage agent states that findings share a cause, and names it. Changes no finding's state. |
| `list_jobs` | Read | Platform agent runs: role, status, the agent's report, and the ledger entries written under each. For Nomos's owners and audit. |

A platform agent makes its changes with the write tools above, under a
service identity tied to its job. Every such call is validated and routed by
the same rules as any other.

## 3. Selected tools in detail

### 3.1 `reach`

Input

```json
{
  "item": "itm_5TQ0",
  "direction": "to",
  "along": ["connects_to", "can_access"],
  "from": {"class": "Network", "where": {"internet_facing": true}},
  "avoiding": {"system": "sys_01GATEWAY"},
  "max_depth": 8,
  "paths": 3
}
```

Output

```json
{
  "reachable_from": 2,
  "paths": [
    {"items": ["itm_0NET", "itm_3LB7", "itm_8WRK", "itm_5TQ0"],
     "hops": [{"verb": "connects_to", "source": "aws", "known": "current"},
              {"verb": "connects_to", "source": "aws", "known": "current"},
              {"verb": "can_access", "source": "aws", "known": "stale",
               "last_seen": "2026-11-29T04:00:00Z"}]}
  ],
  "known": "stale",
  "stopped_at_authority": false,
  "truncated": false
}
```

Rules

- The answer is `known: current` only if every hop is. One stale or
  uncovered hop makes the whole answer that.
- "Nothing can reach it" is returned only where coverage of the verbs asked
  for is complete across what was searched; otherwise the answer is unknown,
  with the gap named.
- `stopped_at_authority` says the search met items the caller may not see.
  It does not say how many or what.
- With `as_of`, the answer is built from history and is slow.

As built (STACK 32):

- `along` takes `^verb` to walk a relationship backwards, as a norm's path
  question does. `from` (direction `to`) or `to` (direction `from`) names
  the far end, `{class, type, where}`; without it every item reached is
  counted. `avoiding` takes `class` and `system` (`sys_` identifiers).
  `max_depth` defaults to 8, at most 12; `paths` to 3, at most 20.
- The count is `reachable_from` for direction `to` and `reaches` for
  `from`. Each path lists its items, from its `from` end to its `to` end,
  the far item, and each hop's verb, the sources that state it, how well it
  is known (`current`, `stale` or `uncovered`) and when it was last read.
- `known` is the worst hop of the paths returned. Where nothing is found it
  is `current` if the search had no gaps and `unknown` if it had. `complete`
  and `gaps` say what the search could not see past, as norms' path
  questions judge it (STACK 31): a relationship some source has not read
  recently, a lead, an item of the far end's kind with what `where` tests
  unknown.
- `as_of` is not built.

### 3.2 `what_if`

Input

```json
{
  "changes": [
    {"type": "add_norm", "rego": "…", "owner": "per_01JD4T9W2M",
     "base_severity": "high"},
    {"type": "add_binding", "sub_control": "CC-ENC-01.2", "class": "Datastore",
     "norms": ["nrm_4KD"]},
    {"type": "change_fact", "item": "itm_5TQ0",
     "predicate": "storage_encrypted", "value": true}
  ],
  "scope": {"system": "sys_01JE6Z3K8Q"}
}
```

Change types: `add_norm`, `change_norm`, `retire_norm`, `add_binding`,
`change_fact`, `add_identity_link`, `remove_identity_link`, `add_mapping`,
`apply_action`.

Output: the findings that would open and close, grouped by owner and by
system; the control results that would change, per system and sub-control;
and how much of the scope could be evaluated. The result is marked
hypothetical and has no `ledger_ref`.

Built (STACK 52): every change type but `add_binding`, `add_mapping` and
`apply_action`. Items are named by their `itm_` or `per_` identifier, and a
fact may be changed, or a link made, only on items the caller can see. A
finding the caller could not see is counted in `not_shown`, not shown.

### 3.3 `propose_norm`

Input

```json
{
  "rego": "# METADATA\n# title: Datastores are encrypted with a company-managed key\n# custom:\n#   nomos:\n#     select: {class: Datastore}\n#     needs: {key: {follow: [encrypted_with], depth: 1}}\n#     persist: 15m\npackage nomos.norms.datastore_cmk\n\ndeviation contains d if { … }\n",
  "tests": "package nomos.norms.datastore_cmk_test\n…",
  "owner": "per_01JD4T9W2M",
  "base_severity": "high",
  "origin": {"kind": "cis", "ref": "CIS AWS Foundations 2.3.1"},
  "action": "act_enable_rds_encryption",
  "rationale": "Bound to CC-ENC-01.2 for managed databases.",
  "idempotency_key": "job_6c1:norm:1"
}
```

Output

```json
{
  "outcome": "proposed",
  "proposal_id": "prop_31b8",
  "sent_to": "per_01JD4T9W2M",
  "checks": {"parses": true, "declarations_valid": true,
             "tests": {"passed": 3, "failed": 0,
                       "has_deviating": true, "has_conforming": true,
                       "has_unknown": true}},
  "effect": {"in_scope": 4120, "evaluated": 4088,
             "would_open": 37, "unknown": 32,
             "by_owner": [{"person": "per_01JD4T9W2M", "findings": 12}]},
  "ledger_ref": ["led_02c41"]
}
```

Rules

- A norm is always a proposal, whoever proposes it and however small its
  effect.
- It is refused before it reaches anyone if the Rego does not parse, its
  declarations name a class, verb or predicate the schema does not have, or
  its tests do not include a case that deviates, one that conforms and one
  where a needed fact is unknown.
- The effect is computed at the time of the proposal and again when the
  owner decides, since the estate will have moved.

Built (STACK 83), with these differences so far:

- The input is `rego`, `tests`, `owner` (for a new norm), `evidence` and
  `rationale`. Severity and origin are what the module declares.
- It is refused if the module does not parse, its declaration is not one
  Nomos can read, its package is not under `nomos.norms.`, it calls a
  builtin a norm may not (the network, the host, the clock, randomness:
  `rules.UNCONTAINED`), or its tests are missing or fail, or they do not
  show a case of each kind (STACK 84). Nomos reads each literal `with input
  as` in the tests and runs the norm on it, judging it as it would an item:
  it deviates; it conforms, with every fact the norm `reads`; or it is
  unknown, missing a fact the norm reads and not deviating. An input the
  norm's `select ... where` would not select is not counted.
- `checks.tests` gives passed and failed, `has_deviating`,
  `has_conforming`, `has_unknown`, and the count of each; `effect` gives
  `opens`, `closes` and `changes`, as the other proposals do.
- The module may declare `action:`, the action that remedies its findings
  (STACK 84). It must be one Nomos has, for the one type of item the norm
  selects. Adopted, the action applies to the norm's findings as it does
  to those it was written for.
- A change goes to the norm's owner. A new norm goes to the owner proposed;
  with none, to Nomos's owners. Accepting it prepares an `adopt_norms` draft
  (2.9) as the person who accepted, which Nomos's owners commit; for a new
  norm the draft also makes the proposed owner its owner.
- The effect is computed when the proposal is made; the draft computes it
  again when it is prepared, and refuses to commit once the norm has moved.

### 3.4 `request_remediation`

Input

```json
{
  "finding": "fnd_9M1X",
  "action": "act_enable_bucket_public_access_block",
  "rationale": "CIS AWS Foundations 2.1.4; single reversible setting.",
  "idempotency_key": "job_77a:rem:fnd_9M1X"
}
```

The caller does not pass parameters. They are taken from the facts about the
finding's items and are shown in the result.

Output

```json
{
  "outcome": "needs_person",
  "reason": "The action is enabled but not automatic.",
  "remediation_id": "rem_5510",
  "waiting_on": "per_01JD4T9W2M",
  "plan": {"parameters": {"account": "…", "bucket": "…"},
           "preconditions": [{"check": "bucket_exists", "holds": true},
                             {"check": "no_public_website_config", "holds": true}],
           "blast_radius": {"items": 1, "systems": ["sys_01JE6Z3K8Q"],
                            "dependents": 0},
           "reversible": true,
           "source_first": {"declared_in": "itm_2REPO",
                            "pull_request": "would be opened"}},
  "ledger_ref": ["led_02d07"]
}
```

Rules

- `applied` is returned only when the norm names the action, the action is
  reversible and automatic, the item's owner has not excluded it, the
  preconditions hold on a fresh observation, and the run is within the
  action's limits. Then a change record is raised first; if it cannot be,
  nothing happens.
- Where the item is produced by a declaration, the remediation is a pull
  request against it unless the caller asks for the live change and says
  why.
- An action that is not enabled returns `not_permitted_for_tier`, naming
  Nomos's owners.
- Irreversible actions have no tool. `plan_remediation` prepares them for a
  person to carry out.
- A remediation is `done` only when a collector sees the item conform.

## 4. Who may call what

| | Read | Write | Decide | Draft | Job |
|---|---|---|---|---|---|
| Item or system owner's agent | what they own and what it depends on | yes | their own items, systems and findings | no | no |
| Norm owner's agent | their norms and everything those evaluate | yes | proposals and waivers against their norms | no | no |
| Sub-control owner's agent | bindings and results for their controls | `propose_binding` | proposals to bind their sub-controls | no | no |
| Other employee's agent | what they can see | propose and dispute only | no | no | no |
| Source owner's agent | their source, its runs and coverage | `request_run` | no | no | no |
| Nomos's owners' agent | all | yes | schema mappings; global suspension | yes; a person commits | no |
| Audit's agent | all, including `as_of` | no | no | no | no |
| Discovery agent | job context | `request_run`, `report_external_connection` | no | no | yes |
| Coverage agent | job context, sources, coverage, leads | `request_run`, `propose_source_change` | no | no | yes |
| Interpretation agent | job context | `record_inferred_fact`, `propose_mapping`, `propose_system`, `propose_owner` | no | no | yes |
| Identity agent | job context | `propose_identity_link` | no | no | yes |
| Norm agent | job context, norms, bindings | `propose_norm`, `propose_baseline`, `propose_retirement`, `propose_binding` | no | no | yes |
| Triage agent | job context, findings | `group_findings`, `propose_owner`, `post_briefing` | no | no | yes |
| Remediation agent | job context, actions | `request_remediation` | no | no | yes |
| Briefing agent | job context | `post_briefing` | no | no | yes |

No platform agent holds a Decide or a Draft. No agent of any kind holds a
collector's credential or the actuator's.

## 5. Typical sequences

**An owner's check-in.** `whoami` → `list_my_actions` → `list_findings` for
what is theirs → `get_finding` → `plan_remediation` or `acknowledge_finding`
or `dispute_norm`.

**"What can reach this database?"** `search_items` → `reach` with direction
`to` → `find_path` for the surprising one → `explain_view` on a hop that
looks wrong.

**"What changed since Tuesday?"** `get_system` → `diff` between the two
times → `get_history` for the fact that matters.

**A discovery agent's run.** `get_job` → `list_leads` in its context →
`get_coverage` → `request_run` for the collectors that would resolve them,
or `report_external_connection` for a connection outside the company that no
recorded supplier accounts for → `complete_job`.

**Binding a new sub-control.** The norm agent's job is raised by an
expected control with no binding. `get_job` → `list_norms` for the class →
`propose_norm` where none fits → `what_if` → `propose_binding` → the
sub-control's owner sees it in `list_my_actions` and calls
`decide_proposal`.

**A CIS deviation, fixed.** The triage agent groups forty findings under one
cause and briefs the owner. The remediation agent calls `plan_remediation`,
then `request_remediation`. The action is enabled and not automatic, so the
owner's agent shows the plan and the owner calls `approve_remediation`. The
actuator raises the change record, acts, and a collector run confirms.
`get_remediation` shows the record and the observation.

## 6. Not in this version

- Open-ended graph queries. The inventory tools cover neighbourhood, reach
  and path; there is no query language (STACK 6).
- Editing identification and precedence rules, the schema's classes and
  verbs, churn marks and the severity rule. These belong to Nomos's owners
  and are changed through the web view for now.
- Writing or changing an action or a collector. Both are code, reviewed and
  merged in the repository; an agent's draft is a pull request, not a tool
  call.
- Bulk import. Nomos is filled by collectors.
- Subscriptions. Agents poll `list_my_actions`; people are told by
  notifications.
