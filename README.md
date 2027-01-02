# Nomos

The record of what a company actually has and how it is configured, set
beside what it is supposed to have, with every difference reported as a
finding. One of three siblings with
[Pallas](https://github.com/mikecb/pallas) (what is expected) and
[Aletheia](https://github.com/mikecb/aletheia) (what it costs).

- [DESIGN.md](DESIGN.md): what it is and why.
- [STACK.md](STACK.md): how it is built, and the load test behind the choices.
- [FEEDS.md](FEEDS.md): what it publishes to its siblings.
- [TOOLS.md](TOOLS.md): the tool interface agents use.

## State

Building has started. What exists:

- `nomos/store`: the fact store. Temporal quads in PostgreSQL with two
  clocks, collector runs (full and differential), leads, shared profiles,
  and reads as of a past instant.
- `nomos/projection.py`: current relationships as arrays, with reach and
  shortest-path queries, which answer the path questions norms ask.
- `nomos/loadtest`: a synthetic estate at the design size and the
  measurements in STACK 13.

- `nomos/collect/github.py`: the first collector. One repository per run.
- `nomos/collect/aws.py`: one AWS account at a time, or every account of
  an organisation through a read-only role in each (`--organization
  --role`), through boto3 (`uv sync --extra aws`) or from recorded responses: the root user, the
  password policy, IAM users and their access keys, S3 buckets, and who
  owns each user and bucket by its `owner` tag.
- `nomos/collect/aws_sso.py`: AWS IAM Identity Center: its people and
  groups, and which permission set each is assigned on which account, so
  that someone who has left is found on AWS as on the other clouds.
- `nomos/collect/gcp.py`: one GCP project at a time, through Google's REST
  APIs (`uv sync --extra gcp`) or from recorded responses: the project's IAM
  policy and those of the folders and organisation above it as grants to
  people, service accounts and their keys, Cloud Storage buckets, and
  owners by label.
- `nomos/collect/azure.py`: one Azure subscription at a time, through
  Resource Manager (`uv sync --extra azure`) or from recorded responses:
  role assignments, inherited ones included, custom roles, storage
  accounts, and owners by tag.
- `nomos/collect/entra.py`: people and groups from an Entra ID tenant,
  through Microsoft Graph, which Azure's role assignments are joined to.
- `nomos/collect/okta.py`: people, groups and application assignments
  from an Okta org, so that someone Okta has suspended or deactivated is
  found wherever they still have access, Okta's applications included.
- `nomos/collect/workspace.py`: people and groups from Google Workspace,
  through the Admin SDK; whether someone has left, their manager, and who
  is in each group, which GCP's group grants are joined to by email.
- `nomos/collect/usage.py`: what service accounts used of their grants on
  a GCP project, folder or organisation, and what workload roles (those
  only AWS services assume) used of their policies in an AWS account, from
  what
  [petrify](https://github.com/mikecb/petrify) wrote of the audit log: the permissions, the day each was last
  used, and what the log cannot show. No counts and no times of day. A
  person's use only on GCP and when asked (`--people`), and then read only
  by the owner of what the grant is on, the person and an auditor.
- `nomos/collect/domains.py`: how each of the company's domains is set up,
  as [robertparker](https://github.com/mikecb/robertparker) saw it from
  outside: for DNS, email, TLS and the web, whether it could look, and
  each check that found something. No grade and none of its prose. Which
  names are the company's, and whose, comes from a hand-kept list;
  `nomos targets domains` prints them for robertparker to be pointed at.
- `nomos/collect/last_accessed.py`: IAM's own account of what each AWS role
  used (service last accessed): the services it called and the day each
  last was, with no trail needed.
- `nomos/collect/recommender.py`: Google's own account of what each GCP
  role binding used (IAM's policy insights), and the roles the IAM
  Recommender would grant instead.
- `nomos/collect/sign_in.py`: the day each person last signed in to Entra,
  Okta or Workspace, read only when asked (`--people`).
- `nomos/collect/kubernetes.py`: one Kubernetes cluster at a time, through
  `kubectl get --raw`: namespaces and their owners by label, service
  accounts, roles and bindings as grants, and workloads with their images,
  service accounts and privileges.
- `nomos/collect/unifi.py`: one site of a UniFi OS console at a time,
  through the Network application's API with a read-only key: the site's
  security settings, its gateways, switches and access points with their
  firmware, the clients connected now, networks, WLANs and their security,
  firewall zones and policies, and port forwards. No secret is read.
- `nomos/collect/directory.py`: people and groups from any SCIM 2.0
  directory, or a SCIM export; linked to GitHub users by login.
- `norms/`: fifty-seven norms in Rego, with tests: eight for AWS (one of
  them Nomos's own: a trail that logs and does not deliver), six each for
  GCP and Azure, the others referring to recommendations of the CIS AWS Foundations
  Benchmark v3.0.0, the CIS Google Cloud Platform Foundation Benchmark
  v3.0.0 and the CIS Microsoft Azure Foundations Benchmark v3.0.0 by
  number, five for Kubernetes, referring to the CIS Kubernetes Benchmark
  v1.9.0, five of Nomos's own for UniFi networks (WLAN encryption, WPA3,
  port forwards with an owner, device firmware, guest and other networks
  kept out of the main one), nine for GitHub, three
  about the inventory itself (unowned, unplaced, answered by nobody current),
  and three for people (required documents accepted, by each person and by
  whoever holds access to a system; nobody who has left still holding
  access, the first norm that asks a path question), and five about use: a
  service account, group or person that has not used what its role on a GCP
  project, folder or organisation grants, a workload's AWS role that
  has not used what a policy attached to it allows, and an AWS role that
  has not called the services a policy allows, and a GCP role binding
  whose permissions were not used, each by the provider's own account,
  and access held by a person who has not signed in for 90 days, and seven
  for domains: no alias left pointing at a name that is gone, a signed zone
  that validates, SPF and DMARC that stop others sending, a certificate
  that is valid and not near its end, HTTPS enforced, and an owner.
- `nomos/reconcile.py`: the reconciler. Identity rules and links between
  source records, one reconciled item per thing, precedence between
  sources, and where they disagree.
- `nomos/graph.py`, `nomos/systems.py`: ownership found along
  relationships, and systems that are proposed, confirmed and filled by
  rule.
- `nomos/rules.py`: adoption, three-valued evaluation, and findings that
  open and resolve with a reason.
- `nomos/route.py`: findings sent to the person who owns the item, through
  its system and account where need be, and closed when they resolve.
- `nomos/answers.py`: owners acknowledge, dispute or ask for a waiver; norm
  owners decide; waivers lapse; unanswered findings go up the ownership path.
- `nomos/auth.py`, `nomos/api.py`: sign-in by the identity provider's
  tokens; answers and feeds over HTTP, each limited to who may.
- `nomos/decide.py`: adopting norms, naming norm owners and team leads,
  roles, and confirming systems, each checked against who may and kept in
  a ledger.
- `nomos/teams.py`: who answers for a team, so that what a team owns
  reaches a person.
- `nomos/authority.py`, `nomos/tools.py`, `nomos/mcp.py`: what each person
  may see, and twenty-five of the tools of TOOLS.md over MCP, limited by it,
  `reach` and `what_if` among them.
- `nomos/actuate.py`: the actuator. Actions enabled by Nomos's owners,
  each remediation approved by the item's owner, a change record before
  acting, a fresh read before changing anything, verification only by a
  collector, undo when that does not come, and a stop switch. One action
  so far: blocking public access to an S3 bucket.
- `nomos/jobs.py`, `nomos/agents/`: platform agents run as jobs. Each job
  acts under its own identity, which reads only the job's findings and holds
  only its role's tools. Three runners: Claude Code (testing), the Claude API
  loop in the worker, and Claude Managed Agents. Eight roles: triage
  (group findings by cause and brief each owner), remediation (ask for an
  enabled action where it is safe), briefing (tell owners what changed
  and what is due), identity (propose that two records are one thing),
  interpretation (propose owners, systems, classes for unclassed types,
  and facts that follow), discovery (ask
  for the runs that would describe a lead), coverage (find why Nomos cannot
  see something) and norm (propose norms, baselines and bindings).
  Everything an agent proposes goes to a person who decides it.
  `nomos/evals/`: scenarios
  with known right answers, run through a real runner and scored on what the
  agent leaves in the store (`nomos eval`; results in
  `docs/agent-evals.md`). With `NOMOS_EVAL_BAR` set, an agent applies an
  inferred fact or mapping at once only while its role's result, recorded
  by a Nomos owner with `nomos eval --record --model M` (or `--record-from
  results.json` for a run made elsewhere), meets the bar on
  the model the agents run; otherwise it proposes (STACK 102).
  A new scenario can be drafted from a proposal a person declined
  (`nomos eval-draft`, one call to a model that a person starts) and counts
  once a person has read and confirmed it (`nomos eval-confirm`; STACK 119).
- `nomos/collect/pallas.py`, `nomos/controls.py`: Pallas's three feeds, as
  Pallas specifies them (expected controls, acknowledgements, criticality
  tiers); the controls Pallas expects of each system, bindings from sub-controls to norms, and a result
  for each system and sub-control. `nomos/severity.py`: a finding's
  severity raised for outside obligations and tier 1 systems.
- `nomos/feeds.py`: the feeds of FEEDS.md (`catalog`, `control-results`,
  `findings`, inventory changes, `readings`, `structure`, `agent-work`), as an append-only log read by snapshot and by
  cursor. `nomos/exports.py`: control results as OSCAL assessment results,
  and findings as OCSF Compliance Finding events.

Runs at full design size are written up in STACK 13, with the raw results
in `docs/loadtest/`. The slice from GitHub to findings is STACK 15, with
what it leaves out; the reconciler is STACK 16, ownership and systems STACK 17,
the feeds STACK 18, routing STACK 19,
answers STACK 20, sign-in STACK 21, decisions STACK 22, the directory STACK 23, team leads STACK 24, reads and tools STACK 25, control results STACK 26, severity STACK 27, Pallas's feeds STACK 28, access against acknowledgements STACK 29, OSCAL and OCSF exports STACK 30, IAM's account of use STACK 49, Google's STACK 50, last sign-in STACK 51, what-if STACK 52, Kubernetes STACK 53, the actuator STACK 54, UniFi STACK 69, a UniFi site's system STACK 70, the agent runtime STACK 77, agent evaluations STACK 78, the remediation and briefing agents STACK 79, proposals and the identity and interpretation agents STACK 80, service tokens for the feeds STACK 81, sources, leads and the discovery and coverage agents STACK 82, norms proposed and the norm agent STACK 83, norm actions, retirement and benchmark releases STACK 84, the tools that look closer (where a value came from, what changed, paths, evaluating a norm, a system, not the same) STACK 85, proposing a system and asserting its attributes STACK 86, documents, instances and mappings STACK 87, the automatic tier and owners' exclusions from it STACK 88, notifications and the digest STACK 89, pull requests against declarations STACK 90, the interpretation agent's systems and mappings STACK 91, the scheduler STACK 92, email and answering on the issue STACK 93, access through groups and Identity Center STACK 94.

Not yet: the other collectors, most of the tools; automatic remediation.

## Running it

```bash
sudo scripts/dev-db.sh        # a local PostgreSQL with the three databases
uv sync
export NOMOS_TEST_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_test
uv run pytest -q
```

Norms are evaluated by OPA, tested with release 1.23.0 (as CI is); older
releases may fail to adopt norms. Put `opa` on the path, at
`.nomos/bin/opa`, or name it in `NOMOS_OPA`.

From a repository to findings. It needs `opa` and a `gh` that is signed in. Decisions (adopting norms, confirming
systems, answering findings) take a token from the identity provider in
`NOMOS_TOKEN`; without a provider, a development issuer on disk stands in.
The person a token names is found by their verified email, so they must be
in the inventory with one.

```bash
export NOMOS_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos
export NOMOS_ISSUER=file:.nomos/dev-issuer.pem NOMOS_AUDIENCE=nomos
uv run nomos init-db
uv run nomos collect github OWNER/REPOSITORY
uv run nomos collect directory corp --scim https://SCIM-BASE --github-attribute githubLogin
uv run nomos bootstrap GRAPH YOUR-PERSON-KEY   # the first Nomos owner, once
export NOMOS_TOKEN=$(uv run nomos dev-token --email YOU@EXAMPLE.ORG)
uv run nomos adopt norms
uv run nomos evaluate
uv run nomos results
uv run nomos findings
uv run nomos systems suggest
uv run nomos systems confirm 1 --owner GRAPH KEY
uv run nomos decisions
```

### A first run against one AWS account

The AWS reader needs only reads (STACK 55 lists the hosts it calls). Give
it a read-only key: `sts:GetCallerIdentity`, the `iam:Get*` and `iam:List*`
it uses, `iam:GenerateServiceLastAccessedDetails`,
`s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock`,
`s3:GetAccountPublicAccessBlock`, `s3:GetBucketPolicy`,
`s3:GetBucketTagging`, and `cloudtrail:DescribeTrails`, `GetTrailStatus`
and `GetEventSelectors`. A call refused leaves what it reads unknown, not
wrong.

Adopting norms is a decision, so it needs a Nomos owner who is a person
in the inventory, and an AWS account names nobody. A one-person SCIM
export stands in until a directory is read:

```bash
uv sync --extra aws
export AWS_DEFAULT_REGION=us-east-1        # and the key, as boto3 reads it
export NOMOS_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos
export NOMOS_ISSUER=file:.nomos/dev-issuer.pem NOMOS_AUDIENCE=nomos
uv run nomos init-db
uv run nomos collect aws
uv run nomos collect aws-last-accessed      # --people to read roles people assume
cat > me.json <<'JSON'
{"Users": [{"id": "me", "userName": "you@example.org", "active": true,
            "emails": [{"value": "you@example.org", "primary": true}]}]}
JSON
uv run nomos collect directory local --file me.json
uv run nomos reconcile                      # before bootstrap: it names a person in the view
uv run nomos bootstrap observed/directory/local directory:local:user:me
export NOMOS_TOKEN=$(uv run nomos dev-token --email you@example.org)
uv run nomos adopt norms/aws
uv run nomos adopt norms/usage
uv run nomos adopt norms/inventory
uv run nomos reconcile
uv run nomos evaluate
uv run nomos findings
```

A directory's graph is `observed/directory/<name>`; `bootstrap` names the
graph a key is in when it is given the wrong one. With the web view running,
there is no need for `bootstrap`: until Nomos has an owner the server prints a
one-time setup code to its log (or takes `NOMOS_SETUP_CODE`, at least 16
characters), and the first person the directory knows who signs in at
`/claim` with it, within 15 minutes of signing in, becomes the first owner
(STACK 100). Do not run
`nomos actuate` with a read-only key: it has nothing to do, and the
actuator is never given the reader's key.

### Every account of an AWS organisation

For more than one account, Nomos reads with the credentials of the
organisation's management account (or a delegated administrator), lists
the active accounts (`organizations:ListAccounts`), and reads each through a
read-only role there: `SecurityAudit` and `ViewOnlyAccess`, trusting the
account Nomos runs as, put in every account by a StackSet. A new account is
read on the next run without anyone adding it. The management account
itself, where a StackSet puts no role, is read with Nomos's own credentials.
Several organisations are several sources, one root each.

```bash
uv run nomos collect aws --organization --role NomosReadOnly
uv run nomos collect aws --role NomosReadOnly --account 444455556666   # one, through its role
```

In compose, the scheduler reads with `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` from `.env` (and `AWS_SESSION_TOKEN`,
`AWS_DEFAULT_REGION`); no other service is given them. Without credentials
the command says so and stops.

An account whose role cannot be assumed is reported and the rest are read;
the command then fails, so the scheduler counts it. Its scopes are not
emptied: they go stale.

Given the graph it writes and a command for one scope, the scheduler also
reads what an agent asks for (`request_run`) as soon as it is asked, not at
the next cadence:

```toml
[[source]]
name = "aws"
every = "1d"
graph = "observed/aws"
run = ["collect", "aws", "--organization", "--role", "NomosReadOnly"]
on_request = ["collect", "aws", "--role", "NomosReadOnly", "--account", "{scope}"]
```

### Every project of a GCP organisation, every subscription of an Azure tenant

GCP and Azure are read the same way. One set of read-only credentials
granted at the top (the organisation or folder in GCP; the management group,
whose root has the tenant's ID, in Azure) lists every active project or
subscription beneath it, in every folder or group, and Nomos reads each. A
new one is read on the next run.

```bash
uv run nomos collect gcp --under organizations/123456789012
uv run nomos collect gcp --under folders/77 shop-prod      # only these, if under it
uv run nomos collect azure --management-group TENANT-ID
```

As for AWS, one that cannot be read is reported, the rest are read, and the
command then fails; its scopes go stale rather than empty.

### A UniFi network

The UniFi reader needs an API key from the console (Settings, Control
Plane, Integrations); a read-only one is enough. The console's certificate
is its own, self-signed, so it is trusted by its SHA-256 fingerprint, which
is checked before the key is sent. Read the fingerprint from the console,
or once with `openssl`, and check it against the console's own settings:

```bash
echo | openssl s_client -connect 192.168.1.1:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256
export NOMOS_UNIFI_KEY=...
uv run nomos collect unifi home --url https://192.168.1.1 --pin FINGERPRINT   # --site default
uv run nomos adopt norms/unifi
uv run nomos systems suggest                     # a candidate for the site, named home
uv run nomos systems confirm N --owner GRAPH KEY # or confirm it on the web, at /systems
# The site holds the clients it has seen. To give them a system of their own,
# propose one (propose_system, rule {"all": [{"under": SITE}, {"type": "unifi_client"}]}),
# confirm it, then leave them out of the site's system:
uv run nomos systems amend N --rule '{"under": {"graph": G, "key": K}, "except": {"type": "unifi_client"}}'
uv run nomos evaluate
```

A console with a certificate the system trusts needs no `--pin`
(`SSL_CERT_FILE` names another bundle). There is no switch that turns
checking off. `--file` reads responses recorded to a file instead.

A site's findings reach a person only through a system with an owner.
UniFi records no owner, so the site's candidate names none: whoever
confirms it, on the web or with `--owner` naming their own record, owns
it, and with it the site's devices, clients, networks, WLANs, zones,
policies and port forwards (STACK 70).

Who each finding goes to, first without sending anything:

```bash
uv run nomos route --dry-run
uv run nomos route --channel github-issues --repo OWNER/REPOSITORY
uv run nomos routing
```

By email, with a link to the finding's page in the web view (STACK 93).
The password has its own variable, so the URL names no secret:

```bash
export NOMOS_SMTP_URL=smtps://nomos%40example.org@mail.example.org NOMOS_SMTP_PASSWORD=...
export NOMOS_EMAIL_FROM="Nomos <nomos@example.org>" NOMOS_PUBLIC_URL=https://nomos.example
uv run nomos route --channel email
```

An owner can answer on the issue a finding was sent as, with a comment
whose first line is `/nomos acknowledge`, `/nomos dispute WHY`, or
`/nomos waive YYYY-MM-DD WHY` and a line `instead: ...`. Nomos records it
as theirs if their GitHub login is one it knows, and replies on the issue:

```bash
uv run nomos replies --dry-run
uv run nomos replies
```

Controls Pallas expects, bound to norms by their owner, and their results:

```bash
uv run nomos collect pallas --url https://pallas.example.com   # all three feeds
uv run nomos collect pallas --file acknowledgements.ndjson     # one, as `pallas feed` prints it
uv run nomos tiers
uv run nomos export oscal > control-results.oscal.json   # for audit tools
uv run nomos export ocsf                                  # findings, one event a line
uv run nomos bind CC-ENC-01.2 Repository nomos.norms.github.secret_scanning --why "..."
uv run nomos binding approve bnd_0001
uv run nomos controls
```

Answering a finding, with the token as above:

```bash
uv run nomos norm-owner nomos.norms.github.actions_pinned GRAPH KEY
uv run nomos team-lead GRAPH TEAM-KEY --lead GRAPH PERSON-KEY
uv run nomos answer 38 acknowledge
```

What Nomos publishes, printed and served:

```bash
uv run nomos feed catalog
uv run nomos feed findings --after 0
NOMOS_FEED_READERS='pallas=catalog' uv run nomos serve
```

A reader of the feeds is a service: a confidential client at the identity
provider, granted the feeds it may read by a Nomos owner. Each grant is in
the ledger (`nomos decisions`) and takes effect at once. For Pallas reading
Nomos, create a confidential client (in Pocket ID, an OIDC client with a
secret), give its id and secret to Pallas, and grant it:

```bash
uv run nomos grant-feed <pallas-client-id> catalog
uv run nomos grant-feed <pallas-client-id> control-results
uv run nomos feed-grants                      # who may read what
uv run nomos revoke-feed <pallas-client-id> catalog
```

`NOMOS_FEED_READERS` (`client=feed,feed;client=feed`) still works as a way to
set up grants: `serve` records any it lists that the ledger does not hold,
as granted by whoever runs Nomos. Taking one out of the setting revokes
nothing; `revoke-feed` does.

Pallas asks the identity provider for a token by client credentials. Pocket
ID makes such a token out to the client that asked for it, not to Nomos, so
on the feeds (and only there) Nomos accepts a service token whose audience
is its own client, if that client is listed; the tools, answers and the web
view still require `NOMOS_AUDIENCE` (STACK 81). `NOMOS_FEED_TOKENS`
(`token=feed,feed`) replaces all of this with static tokens, for development
only: it is ignored unless `NOMOS_ALLOW_STATIC_TOKENS=1`.

Nomos reads Pallas the same way. Create a second confidential client for
Nomos, and give its id and secret to `collect pallas`; it gets a token from
`NOMOS_ISSUER`'s token endpoint and keeps it until a minute before it ends.
Pallas knows this reader as `client:<client-id>` and grants it a
`reader:<feed>` role for each of its three feeds. Without a client,
`NOMOS_PALLAS_TOKEN` is sent as it is, but only with
`NOMOS_ALLOW_STATIC_TOKENS=1` (development; the same holds for
`NOMOS_HORAE_TOKEN`).

```bash
export NOMOS_PALLAS_CLIENT_ID=... NOMOS_PALLAS_CLIENT_SECRET=...
uv run nomos collect pallas --url https://pallas.example.com
```

Horae, the eventing and anomaly engine, is read the same way (STACK 103):
a third client, granted Horae's `anomalies` feed in Horae's
`HORAE_FEED_READERS`, and a name for the Horae instance. Each open anomaly
becomes an Anomaly item naming the system Horae was told it belongs to, and
the device Horae saw it on, by MAC address, as a `horae_host` record. UniFi
devices and settings stay Nomos's own collector's; Horae only says what
behaved unusually.

```bash
export NOMOS_HORAE_CLIENT_ID=... NOMOS_HORAE_CLIENT_SECRET=...
uv run nomos collect horae home --url https://horae.example.internal
```

Aletheia, the risk engine, is read the same way (STACK 111), with the
client Nomos reads Pallas with unless `NOMOS_ALETHEIA_CLIENT_ID` names
another, once Aletheia's risk function has granted it the `risk` feed
(`aletheia grant-feed`). Each finding then shows what is at stake on its
system, as Aletheia's bands, and `list_findings` can order by it. A
finding's severity is unchanged by it. A supplier in `list_leads` shows what
is at stake at that third party, and a system's owner sees where Aletheia
says its outages suggest another criticality tier than the one they asserted
(STACK 116).

```bash
uv run nomos collect aletheia --url https://risk.example.internal
```

A feed from Pallas, Horae or Aletheia not read in full for 26 hours
(`NOMOS_FEED_STALE_HOURS`) is shown stale, and so is whatever rests on it,
such as control results resting on Pallas's expected controls (STACK 109):

```bash
uv run nomos feeds
```

The same server answers the tools over MCP at `/mcp`, for an agent
holding a person's token from the identity provider (STACK 25).

A Claude on your own machine gets such a token without the database or a
shell on the server (STACK 96). Register a client for agents at the
provider with the device code grant (in Pocket ID, a public OIDC client with
device code allowed), list it in `NOMOS_AGENT_CLIENTS` on the server, and
sign in once. Pocket ID leaves the email out of such tokens; Nomos then asks
the provider's userinfo endpoint who the token is for (STACK 97):

```bash
uv run nomos agent-login --issuer https://ISSUER --client claude-laptop
```

Open the link it prints, sign in and approve. The token is kept in
`~/.config/nomos/agent-token.json`, readable only by you, and renewed near
its end. Claude Code reaches the server with `"headersHelper": "nomos
agent-token --headers"` on an `http` MCP server at `https://NOMOS/mcp`, and
the decision commands use it when `NOMOS_TOKEN` is not set. It acts for you
as an agent: never as your own sign-in, so what is yours alone to approve
still is.

Platform agents run as jobs (STACK 77). `nomos agents queue` gives each batch
of new findings to a triage job. `nomos agents run` runs the queued jobs.
`nomos agents jobs` lists them, and what each left. The agents need the
`agents` extra (`uv sync --extra agents`), and either a Claude login for
Claude Code or an API key:

```bash
uv run nomos agents queue
uv run nomos agents run --backend claude-code --limit 1   # testing: your own Claude login
uv run nomos agents run --backend claude-api              # production: the loop in this process
uv run nomos agents sync && uv run nomos agents run --backend managed-agents
uv run nomos agents jobs
```

An owner reads what an agent wrote to them in the web view's actions, or
through `list_my_actions`.

It also serves the web view (DESIGN 13) at `/`, where a person signs in and
sees what is waiting on them, searches the inventory, and reads an item and
the graph around it (the one page that runs a script: a graph library
vendored in `nomos/static`, served by Nomos itself). It needs a secret of at least 32 random
characters to sign its cookies and, with a real identity provider, the web
view's own registration there, whose redirect URI is
`$NOMOS_PUBLIC_URL/callback`:

```bash
export NOMOS_SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
export NOMOS_WEB_CLIENT_ID=... NOMOS_WEB_CLIENT_SECRET=... NOMOS_PUBLIC_URL=https://nomos.example
uv run nomos serve
```

With the development issuer no registration is needed: the sign-in page asks
only for an email, and every page says it is the development issuer. Sign in
as a person in the inventory, such as the one in `me.json` above, at
http://localhost:8480/. Without the secret, `nomos serve` serves everything
but the web view and says why.

Running on its own (STACK 92). Everything above is a command, and the
scheduler runs them from a file: each source on its own cadence, and the
cycle (reconcile, evaluate, route, notify, the agents, the actuator) when
it is due or as soon as a source has been read:

```toml
[[source]]
name = "github"
every = "6h"
run = ["collect", "github", "OWNER/REPOSITORY"]

[[source]]
name = "aws"
every = "1d"
run = ["collect", "aws", "--profile", "nomos-read"]
timeout = "30m"

[cycle]
every = "15m"
steps = [
  ["reconcile"],
  ["evaluate"],
  ["route", "--channel", "github-issues", "--repo", "OWNER/REPOSITORY"],
  ["notify", "--channel", "github-issues", "--repo", "OWNER/REPOSITORY"],
  ["agents", "queue"],
  ["agents", "run", "--backend", "claude-api", "--limit", "10"],
  ["actuate", "--aws-profile", "nomos-write"],
]
```

```bash
uv run nomos schedule check schedule.toml    # what it would run
uv run nomos schedule run schedule.toml      # keep running what is due
uv run nomos schedule once schedule.toml     # or: what is due now, from cron or a timer
uv run nomos schedule status
```

Each step runs as its own process with a timeout (an hour unless the task
says otherwise), with the scheduler's environment, so a step that fails or
hangs stops nothing else. Every run is kept. A step that fails three times
in a row is a message to Nomos's owners. One scheduler runs at a time.

A source can also be kept in Nomos instead of the file: an agent drafts
`add_source` (the same fields as a `[[source]]`, running only `collect`),
and a Nomos owner commits it in the web view. The scheduler reads those
with the file's; where both name a source, the file's runs. The credential
a source reads with is still put in the scheduler's environment by a person.
Where a source may look (`approve_source_scope`) and who owns it
(`set_source_owner`) are drafted and committed the same way, or set with
`nomos sources approve` and `nomos sources owner` with a fresh sign-in.

### Running with Docker

`compose.yaml` runs PostgreSQL, the schema (`init-db`, on every start),
the server on port 8480 and a scheduler, from `ghcr.io/mikecb/nomos` (see
[Which image runs](#which-image-runs)). The image has OPA 1.23.0, the norms, `gh`
(signed in by `GH_TOKEN`) and `kubectl` (with a kubeconfig mounted at
`/home/nomos/.kube/config`), so every collector and GitHub-issue routing
work inside it.

```bash
export POSTGRES_PASSWORD=... NOMOS_ISSUER=https://ISSUER NOMOS_AUDIENCE=nomos
docker compose up -d
docker compose run --rm server counts
docker compose run --rm server evaluate       # any command, as above
docker compose run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
  -e AWS_DEFAULT_REGION server collect aws    # a source's credential, for that run only
```

The scheduler runs `nomos schedule run` on the file `NOMOS_SCHEDULE_FILE`
(by default `schedule.example.toml`, which reconciles, evaluates, routes
and notifies hourly and reads no source). Add your sources to a copy, as
above. The actuator is not in the example; it is given its own write
identity, and added to the cycle once it has one.

The load test, at one hundredth of full size:

```bash
export NOMOS_LOAD_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_load
uv run python -m nomos.loadtest.run --scale 0.01 --variant alike
```

`--variant different` gives every host its own configuration; `--opa PATH`
adds the rule-engine benchmark.

The history test replays simulated change and checks reads of the past:

```bash
uv run python -m nomos.loadtest.history --scale 0.01 --days 60
```

### Which image runs

Every image is built from `main` by `.github/workflows/image.yml`, and carries
signed build provenance and a signed bill of materials.

| Tag | What it is |
| --- | --- |
| `edge` | The newest build of `main` |
| `sha-<commit>` | The build of one commit |
| `latest`, `0.2.0` | A release: the image already built for the tagged commit, not a rebuild |

`compose.yaml` runs `latest` unless `NOMOS_IMAGE` is set in `.env`.
`scripts/verified-pull.sh` sets it. It pulls a tag, checks that the image's
provenance says it was built in this repository, by that workflow, from
`main`, and only then pins the image's digest in `.env`:

```sh
scripts/verified-pull.sh --up        # the latest release
scripts/verified-pull.sh edge --up   # follow main
```

It needs `docker` and [`gh`](https://cli.github.com). To check an image by
hand:

```sh
gh attestation verify oci://ghcr.io/mikecb/nomos@sha256:<digest> \
  --repo mikecb/nomos \
  --signer-workflow mikecb/nomos/.github/workflows/image.yml \
  --source-ref refs/heads/main
```

To release, raise `version` in `pyproject.toml` in a pull request, then tag
the merged commit `v<version>` and push the tag. The tag must match the
version and be on `main`, and the image for that commit must verify.

## Notice

Nomos's rules may refer to recommendations in the CIS Benchmarks™ by
benchmark name, version and number. CIS Benchmarks is a trademark of the
Center for Internet Security, Inc. This repository contains no CIS content.
Nomos is an independent project and has not been authorized, sponsored or
otherwise approved by CIS.
