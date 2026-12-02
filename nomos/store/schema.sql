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
