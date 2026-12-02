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

CREATE TABLE IF NOT EXISTS run (
    id          bigserial PRIMARY KEY,
    g           int NOT NULL REFERENCES dict_graph,
    kind        text NOT NULL CHECK (kind IN ('full', 'diff')),
    scopes      text[] NOT NULL,
    observed_at timestamptz NOT NULL,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz,
    complete    boolean
);

-- When each scope was last covered by a complete full run. A fact's "last
-- seen" is derived from this and is not stored per fact, so a run that
-- finds nothing changed writes nothing to the fact tables.
CREATE TABLE IF NOT EXISTS scope_seen (
    g         int NOT NULL REFERENCES dict_graph,
    scope     text NOT NULL,
    last_seen timestamptz NOT NULL,
    run       bigint NOT NULL REFERENCES run,
    PRIMARY KEY (g, scope)
);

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
