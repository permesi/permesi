-- Genesis schema bootstrap.
-- Requires PostgreSQL 19.
-- Idempotent: safe to run multiple times.

-- Without this psql would go on after a refusal, up to the grants at the end.
\set ON_ERROR_STOP on
DO $$
DECLARE
    prefix text := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)genesis$'),'');
BEGIN
    -- An instance's owner in a renamed database would hand it to another instance's runtime.
    IF current_user ~ '^openbao_([a-z][a-z0-9]{0,15}_)?genesis$'
        AND current_user <> 'openbao_'||prefix||'genesis' THEN
        RAISE EXCEPTION 'The database % does not belong to the instance of %', pg_catalog.current_database(), current_user;
    END IF;
END $$;

-- Which schema a database has. The first schema change after a release raises the revision here, in
-- upgrade_genesis.sql, in verify_genesis.sql and in the service (SCHEMA_REVISION). 0.7.1 and older
-- record none, the version after it is 1.
CREATE TABLE IF NOT EXISTS schema_revisions (
    revision INTEGER PRIMARY KEY CHECK (revision > 0),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
DO $$
BEGIN
    IF EXISTS (SELECT FROM schema_revisions WHERE revision > 1) THEN
        RAISE EXCEPTION 'The database schema is newer than this file: use the SQL of the installed release';
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS clients (
    id SMALLINT PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    name text NOT NULL,
    uuid UUID DEFAULT uuidv7() UNIQUE,
    is_reserved boolean NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS tokens (
    id UUID NOT NULL DEFAULT uuidv7(),
    client_id SMALLINT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ip_address INET,
    country CHAR(2),
    user_agent text,
    metadata JSONB,
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- Catches receipts for days whose partition does not exist yet.
-- genesis_tokens_rollover moves them into dated partitions and applies
-- retention to whatever remains here.
CREATE TABLE IF NOT EXISTS tokens_default PARTITION OF tokens DEFAULT;

-- No query filters receipts by country or address: inserts only append, and retention
-- goes by created_at, so neither has an index.

-- Optional: schedule partition maintenance if pg_cron is available.
\ir partitioning.sql

-- Runtime identities can read configuration and append admission receipts via the
-- partitioned parent. Future tables receive no implicit runtime write authority.
DO $$
DECLARE
    -- The database names the instance: shop_genesis belongs to shop_genesis_runtime, any other
    -- database to genesis_runtime.
    prefix text := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)genesis$'),'');
BEGIN
    EXECUTE pg_catalog.replace($policy$
DO $body$
DECLARE
    own record;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='genesis_runtime') THEN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='genesis_runtime'
            AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolcanlogin))
            OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member='genesis_runtime'::regrole) THEN
            RAISE EXCEPTION 'Runtime role has unexpected attributes or role memberships';
        END IF;
        -- Not what other roles own, such as the views of an extension: this role can't change the
        -- rights there, and PostgreSQL would warn about every column.
        FOR own IN SELECT relname, relkind='S' AS is_sequence FROM pg_class
            WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p','v','m','f','S')
                AND pg_has_role(relowner,'USAGE')
        LOOP
            EXECUTE pg_catalog.format('REVOKE ALL ON %s public.%I FROM genesis_runtime, PUBLIC',
                CASE WHEN own.is_sequence THEN 'SEQUENCE' ELSE 'TABLE' END,own.relname);
        END LOOP;
        REVOKE CREATE ON SCHEMA public FROM genesis_runtime, PUBLIC;
        GRANT USAGE ON SCHEMA public TO genesis_runtime;
        EXECUTE pg_catalog.format('REVOKE ALL ON DATABASE %I FROM genesis_runtime',current_database());
        EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO genesis_runtime',current_database());
        GRANT SELECT ON schema_revisions TO genesis_runtime;
        GRANT SELECT (id, uuid, is_reserved) ON clients TO genesis_runtime;
        GRANT INSERT (client_id, ip_address, country, user_agent), SELECT (id) ON tokens TO genesis_runtime;
        ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM genesis_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM genesis_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM genesis_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM genesis_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    END IF;
END $body$
$policy$, 'genesis_runtime', prefix||'genesis_runtime');
END $$;

-- Last, so that it is recorded only when everything above succeeded.
INSERT INTO schema_revisions (revision) VALUES (1) ON CONFLICT DO NOTHING;
