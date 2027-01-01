-- Nomos fact store. See STACK.md section 4.
--
-- A fact is a quad (subject, predicate, object, graph) with two clocks:
-- valid time (when it was true) and recorded time (when Nomos held it).
-- Strings are stored once and referred to by integer.

CREATE TABLE IF NOT EXISTS dict_graph (
    id   serial PRIMARY KEY,
    name text NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS dict_predicate (
    id    serial PRIMARY KEY,
    name  text NOT NULL UNIQUE,
    churn boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS dict_value (
    id bigserial PRIMARY KEY,
    v  text NOT NULL UNIQUE
);

-- One row per source record. Reconciled items come with the reconciler.
-- A record named only as the object of a relationship has class 'Lead'
-- until its own source describes it.
CREATE TABLE IF NOT EXISTS item (
    id         bigserial PRIMARY KEY,
    g          int NOT NULL REFERENCES dict_graph,
    key        text NOT NULL,
    class      text NOT NULL,
    type       text NOT NULL,
    scope      text NOT NULL,
    first_seen timestamptz NOT NULL,
    -- The selective column leads in both indexes. With the graph first, a
    -- graph the planner has no statistics for yet looks as if it holds one
    -- row, and a lookup by key degrades into a scan of the whole graph.
    UNIQUE (key, g)
);
CREATE INDEX IF NOT EXISTS item_scope ON item (scope, g);
CREATE INDEX IF NOT EXISTS item_kind ON item (class, type);

CREATE TABLE IF NOT EXISTS run (
    id          bigserial PRIMARY KEY,
    g           int NOT NULL REFERENCES dict_graph,
    kind        text NOT NULL CHECK (kind IN ('full', 'diff')),
    scopes      text[] NOT NULL,
    observed_at timestamptz NOT NULL,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz,
    complete    boolean,
    -- Predicates the run could not read (refused, or not attempted). A full
    -- run closes nothing under them, and a rule that needs one is unknown.
    uncovered   text[] NOT NULL DEFAULT '{}'
);
ALTER TABLE run ADD COLUMN IF NOT EXISTS uncovered text[] NOT NULL DEFAULT '{}';

-- When each scope was last covered by a complete full run. A fact's "last
-- seen" is derived from this and is not stored per fact, so a run that
-- finds nothing changed writes nothing to the fact tables.
CREATE TABLE IF NOT EXISTS scope_seen (
    g         int NOT NULL REFERENCES dict_graph,
    scope     text NOT NULL,
    last_seen timestamptz NOT NULL,
    run       bigint NOT NULL REFERENCES run,
    uncovered text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (g, scope)
);
ALTER TABLE scope_seen ADD COLUMN IF NOT EXISTS uncovered text[] NOT NULL DEFAULT '{}';

-- What a run could not read of one item alone (a bucket whose settings could
-- not be fetched), keyed by the item's key: {key: [predicate, ...]}. A full
-- run closes nothing of that item under them.
ALTER TABLE run ADD COLUMN IF NOT EXISTS uncovered_items jsonb NOT NULL DEFAULT '{}';

-- Which predicates the last complete full run of an item's scope could not
-- read of that item alone, beyond what it could not read of the whole scope.
-- Replaced, for every item in the scope, each time the scope is read whole.
CREATE TABLE IF NOT EXISTS item_unseen (
    item      bigint PRIMARY KEY,
    g         int NOT NULL REFERENCES dict_graph,
    scope     text NOT NULL,
    uncovered text[] NOT NULL
);
CREATE INDEX IF NOT EXISTS item_unseen_scope ON item_unseen (g, scope);

-- What is held as true now.
CREATE TABLE IF NOT EXISTS fact_current (
    s           bigint NOT NULL,
    p           int NOT NULL,
    g           int NOT NULL,
    o_is_item   boolean NOT NULL,
    o           bigint NOT NULL,       -- an item id, or a dict_value id
    valid_from  timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL,
    run         bigint NOT NULL,
    PRIMARY KEY (s, p, g, o_is_item, o)
) PARTITION BY HASH (s);

DO $$
BEGIN
    FOR i IN 0..15 LOOP
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS fact_current_%s PARTITION OF fact_current
             FOR VALUES WITH (MODULUS 16, REMAINDER %s)', i, i);
        -- A change deletes one row and inserts its neighbour. Unless the dead
        -- entry is cleared first the insert splits a full index page, and the
        -- default threshold (a fifth of the table dead) is months of change
        -- away (STACK 13.6).
        EXECUTE format(
            'ALTER TABLE fact_current_%s SET (autovacuum_vacuum_scale_factor = 0.01)', i);
    END LOOP;
END $$;

-- The reverse edge: who points at this item.
CREATE INDEX IF NOT EXISTS fact_current_rev ON fact_current (o, p) WHERE o_is_item;

-- What was held as true and no longer is. valid_to_low is the last sighting,
-- valid_to_high the first covering observation that did not see it: the true
-- end lies between them.
CREATE TABLE IF NOT EXISTS fact_history (
    s             bigint NOT NULL,
    p             int NOT NULL,
    g             int NOT NULL,
    o_is_item     boolean NOT NULL,
    o             bigint NOT NULL,
    valid_from    timestamptz NOT NULL,
    valid_to_low  timestamptz NOT NULL,
    valid_to_high timestamptz NOT NULL,
    recorded_at   timestamptz NOT NULL,
    superseded_at timestamptz NOT NULL,
    run           bigint NOT NULL,
    closed_by     bigint NOT NULL
) PARTITION BY RANGE (superseded_at);
CREATE INDEX IF NOT EXISTS fact_history_s ON fact_history (s, valid_from);

-- History is append-only.
CREATE OR REPLACE FUNCTION fact_history_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'fact_history is append-only';
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS fact_history_no_update ON fact_history;
CREATE TRIGGER fact_history_no_update BEFORE UPDATE OR DELETE ON fact_history
    FOR EACH ROW EXECUTE FUNCTION fact_history_append_only();

-- Content-addressed sets shared between hosts (STACK 4.2).
CREATE TABLE IF NOT EXISTS profile (
    hash         text PRIMARY KEY,
    kind         text NOT NULL,
    member_count int NOT NULL,
    first_seen   timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS profile_member (
    hash text NOT NULL REFERENCES profile,
    p    int NOT NULL,
    o    bigint NOT NULL,
    PRIMARY KEY (hash, p, o)
);

-- Assertions as collectors send them, before they are resolved to integers.
-- This table is the template: each run stages into a copy of its own.
CREATE UNLOGGED TABLE IF NOT EXISTS stage (
    run       bigint NOT NULL,
    op        "char" NOT NULL,          -- '+' seen or added, '-' removed (diff runs)
    s_key     text NOT NULL,
    s_class   text NOT NULL,
    s_type    text NOT NULL,
    s_scope   text NOT NULL,
    p         text NOT NULL,
    o_is_item boolean NOT NULL,
    o         text NOT NULL
);

-- Norms as adopted (DESIGN 7). A changed module is a new version; the old
-- row is retired, never rewritten.
CREATE TABLE IF NOT EXISTS norm (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL,          -- the Rego package
    version    text NOT NULL,          -- hash of the module text
    title      text NOT NULL,
    severity   text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    persist    interval NOT NULL,
    meta       jsonb NOT NULL,         -- the module's nomos declaration
    module     text NOT NULL,
    adopted_by text NOT NULL,
    adopted_at timestamptz NOT NULL,
    retired_at timestamptz,
    UNIQUE (name, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS norm_adopted ON norm (name) WHERE retired_at IS NULL;

-- The latest result of each norm for each item it selects. `since` is when
-- the result last changed, which is what persistence is measured from.
CREATE TABLE IF NOT EXISTS evaluation (
    norm         text NOT NULL,
    item         bigint NOT NULL REFERENCES item,
    version      text NOT NULL,
    result       text NOT NULL CHECK (result IN ('conforms', 'deviates', 'unknown')),
    deviations   jsonb NOT NULL,
    unknown      text[] NOT NULL,      -- what the rule was shown that was not known
    cause        text NOT NULL,        -- why the result last changed
    input_hash   text NOT NULL,
    since        timestamptz NOT NULL,
    evaluated_at timestamptz NOT NULL,
    PRIMARY KEY (norm, item)
);

CREATE TABLE IF NOT EXISTS finding (
    id           bigserial PRIMARY KEY,
    norm         text NOT NULL,
    norm_version text NOT NULL,
    item         bigint NOT NULL REFERENCES item,
    kind         text NOT NULL,
    severity     text NOT NULL,
    state        text NOT NULL CHECK (state IN ('open', 'resolved')),
    opened_at    timestamptz NOT NULL,
    why_opened   text NOT NULL,
    deviations   jsonb NOT NULL,
    resolved_at  timestamptz,
    why_resolved text
);
-- A finding is its norm and its item: at most one is open at a time.
CREATE UNIQUE INDEX IF NOT EXISTS finding_open ON finding (norm, item) WHERE state = 'open';

-- The facts a finding rests on. Thinning keeps every version cited here.
CREATE TABLE IF NOT EXISTS finding_cite (
    finding    bigint NOT NULL REFERENCES finding,
    s          bigint NOT NULL,
    p          int NOT NULL,
    o_is_item  boolean NOT NULL,
    o          bigint NOT NULL,
    valid_from timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS finding_cite_fact ON finding_cite (s, p, valid_from);

-- Everything that happened to a finding, in order. Append-only.
CREATE TABLE IF NOT EXISTS finding_event (
    seq     bigserial PRIMARY KEY,
    finding bigint NOT NULL REFERENCES finding,
    at      timestamptz NOT NULL,
    event   text NOT NULL,
    detail  jsonb NOT NULL DEFAULT '{}'
);

-- Reconciliation (DESIGN 6.3, 6.4) ------------------------------------------

-- Source records whose facts changed since the reconciler last ran. Written
-- by ingest, emptied by the reconciler.
CREATE TABLE IF NOT EXISTS dirty_item (
    item bigint PRIMARY KEY
);

-- A source's standing. The lower rank wins a disagreement; graphs with no
-- row rank equally, below every graph that has one. Inferred sources rank last.
CREATE TABLE IF NOT EXISTS source (
    g        int PRIMARY KEY REFERENCES dict_graph,
    rank     int NOT NULL,
    inferred boolean NOT NULL DEFAULT false
);

-- An exception to rank for one predicate of one class: these graphs, in
-- this order, before any other.
CREATE TABLE IF NOT EXISTS precedence (
    class     text NOT NULL,
    predicate text NOT NULL,
    graphs    text[] NOT NULL,
    PRIMARY KEY (class, predicate)
);

-- Which keys, held together, establish that two records of a class are one
-- thing. Tried in order of rank.
CREATE TABLE IF NOT EXISTS identity_rule (
    id    serial PRIMARY KEY,
    name  text NOT NULL UNIQUE,
    class text NOT NULL,
    rank  int NOT NULL,
    keys  text[] NOT NULL
);
INSERT INTO identity_rule (name, class, rank, keys) VALUES
    ('person-by-verified-email', 'Person', 10, '{verified_email}'),
    ('host-by-serial-number', 'Host', 10, '{serial_number}'),
    ('host-by-hostname-and-mac', 'Host', 20, '{hostname,mac_address}'),
    -- A directory that records someone's GitHub login, and GitHub's own user.
    ('person-by-github-login', 'Person', 20, '{github_login}'),
    -- A group a cloud grants a role to, and the directory's group.
    ('team-by-email', 'Team', 10, '{email}'),
    -- An Azure role assignment's principal, and Entra's user or group.
    ('person-by-entra-id', 'Person', 5, '{entra_object_id}'),
    ('team-by-entra-id', 'Team', 5, '{entra_object_id}'),
    -- An AWS account as its own reader sees it, and as Identity Center does.
    ('aws-account-by-id', 'Account', 5, '{account_id}'),
    -- An IAM role, as AWS's reader and as usage read from CloudTrail name
    -- it: `<account>/<name>`.
    ('aws-role-by-name', 'Account', 5, '{iam_role}'),
    -- A GCP project, and a service account, as GCP's reader sees them and
    -- as usage read from audit logs names them.
    ('gcp-project-by-id', 'Account', 5, '{project_id}'),
    ('gcp-service-account-by-email', 'Account', 5, '{service_account_email}'),
    ('gcp-folder-by-id', 'Account', 5, '{folder_id}'),
    ('gcp-organization-by-id', 'Account', 5, '{organization_id}'),
    -- An S3 bucket as AWS's reader sees it, and as a Terraform file in a
    -- repository declares it (STACK 90). Bucket names are global.
    ('aws-bucket-by-name', 'Datastore', 5, '{s3_bucket}'),
    -- A domain as the list of the company's names declares it, and as
    -- robertparker saw it from outside (STACK 117). Names are global.
    ('domain-by-fqdn', 'Domain', 5, '{fqdn}')
ON CONFLICT (name) DO NOTHING;

-- Each record's value under each rule it satisfies, so that "who else has
-- this serial number" is an index lookup.
CREATE TABLE IF NOT EXISTS identity_key (
    item  bigint NOT NULL REFERENCES item,
    rule  int NOT NULL REFERENCES identity_rule ON DELETE CASCADE,
    value text NOT NULL,
    g     int NOT NULL,
    PRIMARY KEY (item, rule)
);
CREATE INDEX IF NOT EXISTS identity_key_value ON identity_key (rule, value);

-- A judgement that two source records are the same thing, or are not. A
-- link is withdrawn, never deleted. `rule` is set when a rule made it.
CREATE TABLE IF NOT EXISTS identity_link (
    id           bigserial PRIMARY KEY,
    a            bigint NOT NULL REFERENCES item,
    b            bigint NOT NULL REFERENCES item,
    same         boolean NOT NULL,
    rule         int REFERENCES identity_rule,
    made_by      text NOT NULL,
    evidence     jsonb NOT NULL DEFAULT '{}',
    made_at      timestamptz NOT NULL,
    withdrawn_at timestamptz,
    withdrawn_by text,
    blocked      boolean NOT NULL DEFAULT false,  -- a not-same link stands in its way
    CHECK (a < b)
);
CREATE INDEX IF NOT EXISTS identity_link_a ON identity_link (a) WHERE withdrawn_at IS NULL;
CREATE INDEX IF NOT EXISTS identity_link_b ON identity_link (b) WHERE withdrawn_at IS NULL;

-- A key that should name one thing and names several in one source. No
-- link is made from it; it is a finding about the inventory.
CREATE TABLE IF NOT EXISTS identity_doubt (
    rule  int NOT NULL REFERENCES identity_rule ON DELETE CASCADE,
    value text NOT NULL,
    items bigint[] NOT NULL,
    since timestamptz NOT NULL,
    PRIMARY KEY (rule, value)
);

-- A reconciled item belongs to its oldest source record for ever, so its
-- identifier survives links being made and undone.
CREATE TABLE IF NOT EXISTS view_anchor (
    anchor bigint PRIMARY KEY REFERENCES item,
    view   bigint NOT NULL UNIQUE REFERENCES item
);

-- Which reconciled item each source record is part of now.
CREATE TABLE IF NOT EXISTS view_of (
    source bigint PRIMARY KEY REFERENCES item,
    view   bigint NOT NULL REFERENCES item
);
CREATE INDEX IF NOT EXISTS view_of_view ON view_of (view);

-- Sources that disagree about a value.
CREATE TABLE IF NOT EXISTS view_conflict (
    view   bigint NOT NULL REFERENCES item,
    p      int NOT NULL,
    detail jsonb NOT NULL,   -- {graph: [values]}
    tied   boolean NOT NULL, -- the best sources rank equally, so none won
    since  timestamptz NOT NULL,
    PRIMARY KEY (view, p)
);

-- Which graphs have ever stated which predicate: who would have to be read
-- before "nothing points here" can be believed.
CREATE TABLE IF NOT EXISTS predicate_source (
    g int NOT NULL REFERENCES dict_graph,
    p int NOT NULL REFERENCES dict_predicate,
    PRIMARY KEY (p, g)
);

-- Systems (DESIGN 6.5) --------------------------------------------------------

-- A system is proposed as a candidate and confirmed by a person. Its
-- membership is a rule over the view, not a list.
CREATE TABLE IF NOT EXISTS system (
    id           bigserial PRIMARY KEY,
    name         text NOT NULL,
    state        text NOT NULL CHECK (state IN ('candidate', 'confirmed', 'retired')),
    rule         jsonb NOT NULL,
    owner        bigint REFERENCES item,   -- a source record of a person or team
    attributes   jsonb NOT NULL DEFAULT '{}',
    evidence     jsonb NOT NULL DEFAULT '{}',
    proposed_by  text NOT NULL,
    proposed_at  timestamptz NOT NULL,
    confirmed_by text,
    confirmed_at timestamptz,
    retired_at   timestamptz
);

-- Which reconciled items each confirmed system holds now, by its rule.
CREATE TABLE IF NOT EXISTS system_member (
    system bigint NOT NULL REFERENCES system,
    view   bigint NOT NULL REFERENCES item,
    PRIMARY KEY (system, view)
);
CREATE INDEX IF NOT EXISTS system_member_view ON system_member (view);

-- Relationships between reconciled items that Nomos itself derives, such as
-- membership of a system. The reconciler writes them into the view beside
-- what the sources say.
CREATE TABLE IF NOT EXISTS view_edge (
    s      bigint NOT NULL REFERENCES item,
    p      int NOT NULL REFERENCES dict_predicate,
    o      bigint NOT NULL REFERENCES item,
    origin text NOT NULL,
    since  timestamptz NOT NULL,
    run    bigint NOT NULL,
    PRIMARY KEY (s, p, o)
);
CREATE INDEX IF NOT EXISTS view_edge_origin ON view_edge (origin);

-- Feeds (FEEDS.md) ------------------------------------------------------------

-- Every line ever published, in one order across all feeds. Append-only:
-- an old cursor always returns the same lines.
CREATE TABLE IF NOT EXISTS feed_log (
    cursor       bigserial PRIMARY KEY,
    feed         text NOT NULL,
    v            int NOT NULL,
    op           text NOT NULL CHECK (op IN ('upsert', 'retire')),
    key          jsonb NOT NULL,
    key_text     text NOT NULL,
    record       jsonb NOT NULL,
    recorded_at  timestamptz NOT NULL,
    effective_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS feed_log_key ON feed_log (feed, key_text, cursor);

CREATE OR REPLACE FUNCTION feed_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'feed_log is append-only';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS feed_log_no_update ON feed_log;
CREATE TRIGGER feed_log_no_update BEFORE UPDATE OR DELETE ON feed_log
    FOR EACH ROW EXECUTE FUNCTION feed_log_append_only();

CREATE SEQUENCE IF NOT EXISTS feed_event_seq;

-- Relationships the structure feed has published that are no longer held,
-- and since when: a connection is retired only once it has been gone for a
-- while (FEEDS 6b), so one that comes back is never said to have ended.
CREATE TABLE IF NOT EXISTS structure_gone (
    key_text text PRIMARY KEY,
    since    timestamptz NOT NULL
);

-- Where each finding was sent, and what became of it (DESIGN 6.6).
-- Append-only: the state of a finding's routing is its latest line.
CREATE TABLE IF NOT EXISTS route_log (
    seq       bigserial PRIMARY KEY,
    finding   bigint NOT NULL REFERENCES finding,
    at        timestamptz NOT NULL,
    event     text NOT NULL CHECK (event IN ('sent', 'held', 'failed', 'closed')),
    recipient bigint REFERENCES item,   -- the view item routed to
    basis     text,                     -- 'owner' or 'default'
    channel   text NOT NULL,
    ref       text,                     -- what the channel calls it, e.g. an issue
    detail    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS route_log_finding ON route_log (finding, seq);

-- How each person is told (STACK 89): which channel, and whether at once or
-- in a digest. With no row, the run's channel, daily. There is no "never":
-- an owner always has visibility over their assets.
CREATE TABLE IF NOT EXISTS notify_pref (
    person  bigint PRIMARY KEY REFERENCES item,
    channel text,
    cadence text NOT NULL CHECK (cadence IN ('now', 'daily', 'weekly')),
    at      timestamptz NOT NULL
);

-- What a person is told that is not a finding: a briefing, a remediation
-- undone, failed, reverted, handed back or applied automatically, a stop.
-- Each event once to each person (`source` names it).
CREATE TABLE IF NOT EXISTS message (
    id      bigserial PRIMARY KEY,
    person  bigint NOT NULL REFERENCES item,
    kind    text NOT NULL,
    source  text NOT NULL,
    subject text NOT NULL,
    body    text NOT NULL,
    at      timestamptz NOT NULL,
    sent_at timestamptz,
    channel text,
    ref     text,
    digest  bigint,
    failed  text,
    UNIQUE (person, source)
);
CREATE INDEX IF NOT EXISTS message_unsent ON message (person) WHERE sent_at IS NULL;

-- A digest sent: what it carried, and what was waiting on the person.
CREATE TABLE IF NOT EXISTS digest (
    id       bigserial PRIMARY KEY,
    person   bigint NOT NULL REFERENCES item,
    at       timestamptz NOT NULL,
    channel  text NOT NULL,
    ref      text,
    messages bigint[] NOT NULL,
    waiting  jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS digest_person ON digest (person, at);

-- Answers given where a finding was sent (STACK 93): each command read
-- from a comment, once, and what came of it.
CREATE TABLE IF NOT EXISTS channel_reply (
    id         bigserial PRIMARY KEY,
    channel    text NOT NULL,
    comment    text NOT NULL,
    ref        text NOT NULL,
    finding    bigint NOT NULL REFERENCES finding,
    login      text NOT NULL,
    person     bigint REFERENCES item,
    outcome    text NOT NULL CHECK (outcome IN ('recorded', 'refused')),
    said       text NOT NULL,
    at         timestamptz NOT NULL,
    written_at timestamptz,
    UNIQUE (channel, comment)
);

-- The scheduler (STACK 92): every run of every task, and how it ended.
CREATE TABLE IF NOT EXISTS schedule_run (
    id        bigserial PRIMARY KEY,
    task      text NOT NULL,
    argv      jsonb NOT NULL,
    started   timestamptz NOT NULL,
    finished  timestamptz,
    outcome   text NOT NULL
              CHECK (outcome IN ('running', 'ok', 'failed', 'timed_out', 'abandoned')),
    exit_code int,
    output    text
);
CREATE INDEX IF NOT EXISTS schedule_run_task ON schedule_run (task, id);

CREATE OR REPLACE FUNCTION route_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'route_log is append-only';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS route_log_no_update ON route_log;
CREATE TRIGGER route_log_no_update BEFORE UPDATE OR DELETE ON route_log
    FOR EACH ROW EXECUTE FUNCTION route_log_append_only();

-- Who owns each norm, by its package name, across its versions (DESIGN 12.3).
CREATE TABLE IF NOT EXISTS norm_owner (
    name   text PRIMARY KEY,
    owner  bigint NOT NULL REFERENCES item,   -- a source record of a person or team
    set_by text NOT NULL,
    set_at timestamptz NOT NULL
);

-- Who answers for each team (STACK 24). Both are source records, as a
-- system's owner is; placement turns each into the team being owned by its
-- lead in the view, so a finding owned by a team reaches a person.
CREATE TABLE IF NOT EXISTS team_lead (
    team     bigint PRIMARY KEY REFERENCES item,
    lead     bigint NOT NULL REFERENCES item,
    named_by text NOT NULL,
    named_at timestamptz NOT NULL
);

-- What people said to a finding, and what lapsed on its own (DESIGN 8.3, 8.4).
-- Append-only: a finding's answered state is worked out from these in order.
CREATE TABLE IF NOT EXISTS finding_answer (
    seq     bigserial PRIMARY KEY,
    finding bigint NOT NULL REFERENCES finding,
    at      timestamptz NOT NULL,
    kind    text NOT NULL CHECK (kind IN (
                'acknowledged', 'disputed', 'dispute_upheld', 'dispute_accepted',
                'waiver_requested', 'waiver_approved', 'waiver_refused', 'waiver_lapsed')),
    by_item bigint REFERENCES item,   -- the view item of who said it; null for Nomos
    detail  jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS finding_answer_finding ON finding_answer (finding, seq);

CREATE OR REPLACE FUNCTION finding_answer_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'finding_answer is append-only';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS finding_answer_no_update ON finding_answer;
CREATE TRIGGER finding_answer_no_update BEFORE UPDATE OR DELETE ON finding_answer
    FOR EACH ROW EXECUTE FUNCTION finding_answer_append_only();

-- Who holds which of Nomos's own roles (DESIGN 12.3). The decisions that
-- granted and revoked them are in `decision`.
CREATE TABLE IF NOT EXISTS role (
    person     bigint NOT NULL REFERENCES item,   -- a person's view item
    role       text NOT NULL CHECK (role IN ('nomos_owner', 'auditor')),
    granted_at timestamptz NOT NULL,
    PRIMARY KEY (person, role)
);
-- An auditor reads a person's use (DESIGN 6.8), which a Nomos owner does not.
ALTER TABLE role DROP CONSTRAINT IF EXISTS role_role_check;
ALTER TABLE role ADD CONSTRAINT role_role_check CHECK (role IN ('nomos_owner', 'auditor'));

-- What people decided, who, and how they signed in (DESIGN 12.1). Append-only.
CREATE TABLE IF NOT EXISTS decision (
    seq     bigserial PRIMARY KEY,
    at      timestamptz NOT NULL,
    action  text NOT NULL,
    subject text NOT NULL,          -- what it was about: a norm, a system, a person
    by_item bigint REFERENCES item, -- the person's view item; null at bootstrap
    via     jsonb NOT NULL,         -- how they signed in, never the token
    detail  jsonb NOT NULL DEFAULT '{}'
);

CREATE OR REPLACE FUNCTION decision_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'decision is append-only';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS decision_no_update ON decision;
CREATE TRIGGER decision_no_update BEFORE UPDATE OR DELETE ON decision
    FOR EACH ROW EXECUTE FUNCTION decision_append_only();

-- Every tool call, read or write (TOOLS 1): who, what, and for a write its
-- idempotency key, rationale and result, so a repeated call returns the
-- first result and records nothing new. Append-only.
CREATE TABLE IF NOT EXISTS tool_call (
    seq       bigserial PRIMARY KEY,
    at        timestamptz NOT NULL,
    tool      text NOT NULL,
    subject   text NOT NULL,           -- the token's subject
    person    bigint REFERENCES item,  -- the person it stands for
    via       jsonb NOT NULL,          -- how they signed in, never the token
    idem_key  text,
    rationale text,
    outcome   text NOT NULL,           -- ok, or the error's code
    result    jsonb,                   -- kept for writes only
    UNIQUE (subject, tool, idem_key)
);

CREATE OR REPLACE FUNCTION tool_call_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'tool_call is append-only';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS tool_call_no_update ON tool_call;
CREATE TRIGGER tool_call_no_update BEFORE UPDATE OR DELETE ON tool_call
    FOR EACH ROW EXECUTE FUNCTION tool_call_append_only();

-- Bindings: which norms check a sub-control on which class of item (DESIGN
-- 11.2, STACK 26). A binding is one sub-control and one class; each change
-- is a new version, proposed by anyone and approved or refused by the
-- sub-control's owner. The approved version with the highest number is the
-- one in force.
CREATE TABLE IF NOT EXISTS binding (
    id          bigserial PRIMARY KEY,
    sub_control text NOT NULL,
    class       text NOT NULL,
    UNIQUE (sub_control, class)
);

CREATE TABLE IF NOT EXISTS binding_version (
    binding     bigint NOT NULL REFERENCES binding,
    version     int NOT NULL,
    norms       text[] NOT NULL,         -- norm package names
    state       text NOT NULL CHECK (state IN ('proposed', 'approved', 'refused', 'retired')),
    rationale   text NOT NULL,
    proposed_by text NOT NULL,
    proposed_at timestamptz NOT NULL,
    decided_by  bigint REFERENCES item,  -- a person's view item
    decided_at  timestamptz,
    PRIMARY KEY (binding, version)
);

-- Why a sub-control stays unbound, where someone has said (FEEDS 4).
CREATE TABLE IF NOT EXISTS unbindable (
    sub_control text PRIMARY KEY,
    reason      text NOT NULL CHECK (reason IN ('too_vague', 'no_source')),
    said_by     bigint REFERENCES item,
    said_at     timestamptz NOT NULL
);

-- How many steps each reason raises a finding's severity (DESIGN 7.2,
-- nomos/severity.py). A reason with no row raises by the default.
CREATE TABLE IF NOT EXISTS severity_rule (
    reason text PRIMARY KEY CHECK (reason IN ('outside_obligation', 'tier_1_system')),
    steps  int NOT NULL CHECK (steps BETWEEN 0 AND 3),
    set_by text NOT NULL,
    set_at timestamptz NOT NULL
);


-- Remediation (DESIGN 9, nomos/actuate.py). An action Nomos's owners have
-- enabled; withdrawing it deletes the row. Each change is in the ledger.
CREATE TABLE IF NOT EXISTS action_enabled (
    action     text PRIMARY KEY,
    enabled_by bigint NOT NULL REFERENCES item,
    enabled_at timestamptz NOT NULL
);

-- An enabled action made automatic (DESIGN 9.3): a second, separate decision
-- by Nomos's owners. Withdrawing the action withdraws this with it.
CREATE TABLE IF NOT EXISTS action_automatic (
    action  text PRIMARY KEY REFERENCES action_enabled ON DELETE CASCADE,
    made_by bigint NOT NULL REFERENCES item,
    made_at timestamptz NOT NULL
);

-- An owner's items kept from automatic remediation: all they own (item
-- null), or one. Lifted, not deleted.
CREATE TABLE IF NOT EXISTS auto_exclusion (
    id        bigserial PRIMARY KEY,
    person    bigint NOT NULL REFERENCES item,
    item      bigint REFERENCES item,
    by_item   bigint NOT NULL REFERENCES item,
    at        timestamptz NOT NULL,
    lifted_by bigint REFERENCES item,
    lifted_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS auto_exclusion_one ON auto_exclusion
    (person, coalesce(item, 0)) WHERE lifted_at IS NULL;

-- What stops actions: all of them (a Nomos owner), those on one person's
-- items (that person), or one action on one item (two reversals).
CREATE TABLE IF NOT EXISTS action_stop (
    id        bigserial PRIMARY KEY,
    scope     text NOT NULL CHECK (scope IN ('all', 'owner', 'item')),
    person    bigint REFERENCES item,
    item      bigint REFERENCES item,
    action    text,
    why       text NOT NULL,
    by_item   bigint REFERENCES item,
    at        timestamptz NOT NULL,
    lifted_by bigint REFERENCES item,
    lifted_at timestamptz
);

CREATE TABLE IF NOT EXISTS remediation (
    id         bigserial PRIMARY KEY,
    action     text NOT NULL,
    version    text NOT NULL,
    finding    bigint NOT NULL REFERENCES finding,
    item       bigint NOT NULL REFERENCES item,   -- a view item
    params     jsonb NOT NULL,                    -- every one from facts
    blast      jsonb NOT NULL,
    state      text NOT NULL CHECK (state IN ('requested', 'refused', 'approved', 'not_needed',
                   'failed', 'applied', 'verified', 'undone', 'reverted')),
    previous   jsonb,                             -- what the action replaced, for undo
    change_ref text,
    applied_at timestamptz,
    due_by     timestamptz
);
-- Approved by the automatic tier, not by the item's owner.
ALTER TABLE remediation ADD COLUMN IF NOT EXISTS automatic boolean NOT NULL DEFAULT false;
-- Applied to the live item, or proposed as a change to the declaration it
-- is built from (DESIGN 9.2, STACK 90).
ALTER TABLE remediation ADD COLUMN IF NOT EXISTS via text NOT NULL DEFAULT 'live'
    CHECK (via IN ('live', 'declaration'));
-- One at a time in flight for a finding.
CREATE UNIQUE INDEX IF NOT EXISTS remediation_in_flight ON remediation (finding)
    WHERE state IN ('requested', 'approved', 'applied');

-- Each step of a remediation, by whom: append-only.
CREATE TABLE IF NOT EXISTS remediation_step (
    seq         bigserial PRIMARY KEY,
    remediation bigint NOT NULL REFERENCES remediation,
    at          timestamptz NOT NULL,
    state       text NOT NULL,
    by_item     bigint REFERENCES item,   -- null for the actuator itself
    detail      jsonb NOT NULL DEFAULT '{}'
);

-- The change process's records, where no product is connected: the
-- adapter of last resort (nomos/actuate.py, TableChanges).
CREATE TABLE IF NOT EXISTS change_record (
    id          bigserial PRIMARY KEY,
    remediation bigint NOT NULL REFERENCES remediation,
    raised_at   timestamptz NOT NULL,
    record      jsonb NOT NULL,
    closed_at   timestamptz,
    result      text
);

-- Human-only actions prepared for a person to commit (DESIGN 13.4): what
-- would be done, why, what it would change (a what-if, where it has one),
-- and the state it was prepared against, so a commit can tell it has moved
-- on. The decision itself is also in `decision`.
CREATE TABLE IF NOT EXISTS draft (
    id           bigserial PRIMARY KEY,
    kind         text NOT NULL,         -- an action in auth.HUMAN_ONLY
    args         jsonb NOT NULL,
    rationale    text NOT NULL,
    says         text NOT NULL,         -- what committing does, in words
    what_if      jsonb,                 -- for norms: what would open, close or change
    basis        jsonb NOT NULL,        -- the state it was prepared against
    prepared_by  bigint REFERENCES item,    -- the person, or the person an agent acts for
    prepared_via jsonb NOT NULL,        -- how they signed in, never the token
    prepared_at  timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    state        text NOT NULL DEFAULT 'waiting'
                 CHECK (state IN ('waiting', 'committed', 'declined')),
    decided_by   bigint REFERENCES item,
    decided_at   timestamptz,
    decided_why  text
);
CREATE INDEX IF NOT EXISTS draft_waiting ON draft (id) WHERE state = 'waiting';

-- Platform agents (DESIGN 10, STACK 8, 77) -------------------------------------

-- A job: one assignment to a platform agent in a named role. The agent acts
-- under an identity tied to the job, which reads only the job's context and
-- holds only its role's tools, and only while the job is running.
CREATE TABLE IF NOT EXISTS agent_job (
    id          bigserial PRIMARY KEY,
    role        text NOT NULL,
    question    text NOT NULL,          -- Nomos's own words, never the estate's
    status      text NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    created_at  timestamptz NOT NULL,
    started_at  timestamptz,
    deadline    timestamptz,            -- the identity lapses then
    finished_at timestamptz,
    backend     text,                   -- which runner drove the model
    report      jsonb,                  -- what complete_job said
    failure     text
);
CREATE INDEX IF NOT EXISTS agent_job_queued ON agent_job (id) WHERE status = 'queued';
-- What drove the job (STACK 118): the model, a digest of the words and tools
-- it was given, the tokens it used and what they cost. Null where not held.
ALTER TABLE agent_job ADD COLUMN IF NOT EXISTS run jsonb;

-- The findings in a job's bounded context, and why each is there, in Nomos's
-- own words: new, a waiver ending, a remediation waiting. A finding is given
-- to a role once for each reason.
CREATE TABLE IF NOT EXISTS agent_job_finding (
    job     bigint NOT NULL REFERENCES agent_job,
    finding bigint NOT NULL REFERENCES finding,
    PRIMARY KEY (job, finding)
);
ALTER TABLE agent_job_finding ADD COLUMN IF NOT EXISTS why text;
CREATE INDEX IF NOT EXISTS agent_job_finding_finding ON agent_job_finding (finding);

-- The items in a job's bounded context that are not there for a finding:
-- records that may be one thing, things no one owns. Why, in Nomos's words.
CREATE TABLE IF NOT EXISTS agent_job_item (
    job  bigint NOT NULL REFERENCES agent_job,
    item bigint NOT NULL REFERENCES item,   -- a view item
    why  text,
    PRIMARY KEY (job, item)
);
CREATE INDEX IF NOT EXISTS agent_job_item_item ON agent_job_item (item);

-- What an agent proposes about what Nomos believes (STACK 80): that two
-- records are one thing or not, an inferred fact, an owner. Decided by the
-- person it is to, or by Nomos's owners where it is to no one. Evidence and
-- rationale are an agent's words: shown as untrusted.
CREATE TABLE IF NOT EXISTS proposal (
    id          bigserial PRIMARY KEY,
    kind        text NOT NULL,
    job         bigint REFERENCES agent_job,
    proposed_by text NOT NULL,
    via         jsonb NOT NULL,
    to_person   bigint REFERENCES item,         -- a person's view item; null: Nomos's owners
    subject     bigint[] NOT NULL,              -- the view items it is about
    payload     jsonb NOT NULL,
    evidence    text NOT NULL,
    rationale   text,
    effect      jsonb,                          -- what it would open, close or change
    state       text NOT NULL CHECK (state IN ('open', 'applied', 'accepted', 'declined')),
    at          timestamptz NOT NULL,
    decided_at  timestamptz,
    decided_by  bigint REFERENCES item,
    note        text
);
CREATE INDEX IF NOT EXISTS proposal_open ON proposal (state, kind);
ALTER TABLE proposal DROP CONSTRAINT IF EXISTS proposal_kind_check;
ALTER TABLE proposal ADD CONSTRAINT proposal_kind_check
    CHECK (kind IN ('identity_link', 'inferred_fact', 'owner', 'source_scope', 'norm', 'baseline',
                    'retirement', 'mapping'));

-- Who answers for a source: keeps its access and coverage working, and
-- answers its coverage gaps (DESIGN 14). Named by Nomos's owners.
CREATE TABLE IF NOT EXISTS source_owner (
    g      int PRIMARY KEY REFERENCES dict_graph,
    person bigint NOT NULL REFERENCES item,  -- a person's view item
    set_by text NOT NULL,
    at     timestamptz NOT NULL
);

-- Where a source is approved to look, beyond the scopes it has read
-- already: a scope, or a pattern of them (`account:*`). Approved by
-- Nomos's owners (DESIGN 9.3).
CREATE TABLE IF NOT EXISTS source_scope (
    g           int NOT NULL REFERENCES dict_graph,
    pattern     text NOT NULL,
    approved_by text NOT NULL,
    at          timestamptz NOT NULL,
    via         text,                   -- a proposal, if one asked for it
    PRIMARY KEY (g, pattern)
);

-- A source the scheduler reads, kept here rather than in the schedule file
-- (STACK 101): what `[[source]]` holds, set by a Nomos owner in person
-- (an `add_source` draft). The credential it reads with stays in the
-- scheduler's environment, placed by a person.
CREATE TABLE IF NOT EXISTS source_def (
    name   text PRIMARY KEY,
    spec   jsonb NOT NULL,              -- every, run, and maybe graph, on_request, timeout
    set_by text NOT NULL,
    at     timestamptz NOT NULL
);

-- How each platform agent role did on its evaluation, the latest per role
-- (STACK 102): while it meets NOMOS_EVAL_BAR on the model the agents run,
-- its agents apply at once what needs no person. Recorded by a Nomos owner.
CREATE TABLE IF NOT EXISTS eval_result (
    role        text PRIMARY KEY,
    model       text NOT NULL,
    runs        int NOT NULL CHECK (runs > 0),
    passed      int NOT NULL CHECK (passed >= 0 AND passed <= runs),
    by_scenario jsonb NOT NULL DEFAULT '{}',
    recorded_by text NOT NULL,
    at          timestamptz NOT NULL
);

-- A collector run asked for. Agents do not collect; whatever runs the
-- collectors reads these. One is done once a complete full run has covered
-- its scope since it was asked for.
CREATE TABLE IF NOT EXISTS run_request (
    id           bigserial PRIMARY KEY,
    g            int NOT NULL REFERENCES dict_graph,
    scope        text NOT NULL,
    requested_by text NOT NULL,
    via          jsonb NOT NULL,
    job          bigint REFERENCES agent_job,
    why          text,                  -- the requester's words
    at           timestamptz NOT NULL,
    withdrawn_at timestamptz
);
CREATE INDEX IF NOT EXISTS run_request_scope ON run_request (g, scope);

-- Findings a triage agent says share a cause. Changes no finding's state.
-- The cause is a model's words, drawn from estate text: shown as untrusted.
CREATE TABLE IF NOT EXISTS finding_group (
    id    bigserial PRIMARY KEY,
    job   bigint NOT NULL REFERENCES agent_job,
    cause text NOT NULL,
    at    timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_group_member (
    grp     bigint NOT NULL REFERENCES finding_group,
    finding bigint NOT NULL REFERENCES finding,
    PRIMARY KEY (grp, finding)
);
CREATE INDEX IF NOT EXISTS finding_group_member_finding ON finding_group_member (finding);

-- Explanations an agent wrote to a person about what they own: the outbox.
-- Shown to them in list_my_actions; the words are a model's, so untrusted.
CREATE TABLE IF NOT EXISTS briefing (
    id        bigserial PRIMARY KEY,
    job       bigint NOT NULL REFERENCES agent_job,
    to_person bigint NOT NULL REFERENCES item,
    subject   text NOT NULL,
    body      text NOT NULL,
    findings  bigint[] NOT NULL,
    at        timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS briefing_to ON briefing (to_person, at);

-- Benchmark releases (STACK 84): a new version of a published benchmark,
-- with what moved or was removed in its numbering, recorded by Nomos's
-- owners. `job` is the norm job it was given to.
CREATE TABLE IF NOT EXISTS benchmark_release (
    id          bigserial PRIMARY KEY,
    benchmark   text NOT NULL,
    version     text NOT NULL,
    changes     jsonb NOT NULL DEFAULT '{}',
    recorded_by bigint NOT NULL REFERENCES item (id),
    at          timestamptz NOT NULL,
    job         bigint REFERENCES agent_job (id),
    UNIQUE (benchmark, version)
);

-- Large or unstructured configuration, kept whole by its hash (DESIGN 5.3,
-- STACK 87): an item carries the hash as a fact. Never changed or removed;
-- the same text is kept once however many items hold it.
CREATE TABLE IF NOT EXISTS document (
    hash       text PRIMARY KEY,           -- sha256:<hex> of the body
    media_type text NOT NULL,
    size       int NOT NULL,
    body       text NOT NULL,
    first_seen timestamptz NOT NULL
);

-- Short-lived instances of an immutable template (DESIGN 6.6, STACK 4.3):
-- a log, not items. `template` is the template's source record. A row is
-- open while the instance is seen; `stopped` is the first complete read
-- that did not see it, so it stopped between `last_seen` and then.
CREATE TABLE IF NOT EXISTS instance_log (
    template   bigint NOT NULL REFERENCES item,
    instance   text NOT NULL,
    place      text,
    version    text,
    started    timestamptz,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    stopped    timestamptz,
    PRIMARY KEY (template, instance, first_seen)
);
CREATE INDEX IF NOT EXISTS instance_log_open ON instance_log (template) WHERE stopped IS NULL;

-- The schema as data (DESIGN 5.4): a type a source gives no class
-- (`Unmapped`) mapped to one, and a source's relationship mapped onto a
-- general verb. The reconciler applies both to the view.
CREATE TABLE IF NOT EXISTS type_mapping (
    type     text PRIMARY KEY,
    class    text NOT NULL,
    by       text NOT NULL,
    at       timestamptz NOT NULL,
    proposal bigint
);
CREATE TABLE IF NOT EXISTS verb_mapping (
    predicate text PRIMARY KEY,
    verb      text NOT NULL,
    by        text NOT NULL,
    at        timestamptz NOT NULL,
    proposal  bigint
);

-- Which service client may read which feed (FEEDS 2.3 rule 8, issue #102).
-- Granted and revoked by a Nomos owner; each grant and revocation is in
-- `decision`. Grants named in NOMOS_FEED_READERS are recorded here once, by
-- the operator, when `serve` starts.
CREATE TABLE IF NOT EXISTS feed_grant (
    client     text NOT NULL,
    feed       text NOT NULL,
    granted_at timestamptz NOT NULL,
    PRIMARY KEY (client, feed)
);

-- Connections outside the company that no recorded supplier accounts for
-- (STACK 112, nomos/external.py): reported by the discovery agent or a person
-- from a lead, and published as dependency.external_added until the lead is
-- no longer named from the system, or someone withdraws it.
CREATE TABLE IF NOT EXISTS external_connection (
    id          bigserial PRIMARY KEY,
    system      text NOT NULL,
    lead        bigint NOT NULL,
    reference   text NOT NULL,
    provider    text,
    service     text,
    why         text NOT NULL,
    reported_by text NOT NULL,
    via         jsonb NOT NULL,
    job         bigint,
    at          timestamptz NOT NULL,
    ended_at    timestamptz,
    ended_why   text
);
CREATE UNIQUE INDEX IF NOT EXISTS external_connection_open
    ON external_connection (system, lead) WHERE ended_at IS NULL;
