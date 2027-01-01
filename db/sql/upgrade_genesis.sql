-- Offline upgrade of an existing Genesis database to this version's schema.
--
-- Stop every Genesis replica and take a backup, then run it as the schema owner:
--
--   psql -X -w "host=<host> dbname=genesis user=openbao_genesis sslmode=verify-full" \
--       -f db/sql/upgrade_genesis.sql
--
-- For a further instance use its database and owner, <instance>_genesis and
-- openbao_<instance>_genesis. Only that instance's runtime role gets access.
--
-- It accepts the schema of every release since 0.7.0, also when releases are skipped. 0.7.0 and
-- 0.7.1 record no revision. It refuses anything else, and tables that lack something, before it
-- changes something. Schema and revision are committed together, after the result was checked; a
-- failure leaves the old schema in place. Running it again, or twice at once, is safe.

\set ON_ERROR_STOP on
\set ECHO none
SET search_path = public, pg_temp;
SET client_min_messages = warning;

BEGIN;
-- Something else that still uses the tables must not keep this waiting for ever.
SET LOCAL lock_timeout = '10s';
-- The bootstrap takes the same lock.
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint) \g /dev/null
DO $$
DECLARE
    -- The revision that 01_genesis.sql in this directory brings.
    target CONSTANT INTEGER := 1;
    found INTEGER;
    missing TEXT;
    prefix TEXT := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)genesis$'),'');
    runtime TEXT := prefix||'genesis_runtime';
BEGIN
    IF to_regclass('public.clients') IS NULL AND to_regclass('public.tokens') IS NULL THEN
        RAISE EXCEPTION 'This is not a Genesis database: create a new one with 00_init.sql';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_class
        WHERE oid = COALESCE(to_regclass('public.tokens'), to_regclass('public.clients'))
            AND pg_catalog.pg_get_userbyid(relowner) = current_user) THEN
        RAISE EXCEPTION 'Run the upgrade as the role that owns the Genesis tables';
    END IF;
    -- As in upgrade_permesi.sql: the name of a restored copy decides who gets access below, so the
    -- owner that 00_init.sql created for this instance has to confirm it.
    IF current_user <> 'openbao_'||prefix||'genesis' AND (current_database() <> 'genesis'
        OR current_user ~ '^openbao_[a-z][a-z0-9]{0,15}_genesis$') THEN
        RAISE EXCEPTION 'The database % does not belong to the instance of %', current_database(), current_user;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = runtime) THEN
        RAISE EXCEPTION 'The role % is missing: finish 00_init.sql first', runtime;
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS session
        JOIN pg_catalog.pg_roles AS login ON login.oid = session.usesysid
        WHERE session.datname = current_database() AND login.rolname <> current_user AND NOT login.rolsuper
            AND pg_catalog.pg_has_role(login.oid, runtime, 'MEMBER')) THEN
        RAISE EXCEPTION 'Genesis is still connected to this database: stop every replica first';
    END IF;

    IF to_regclass('public.schema_revisions') IS NOT NULL THEN
        SELECT max(revision) INTO found FROM schema_revisions;
        IF found > target THEN
            RAISE EXCEPTION 'Schema revision % is newer than this script, which brings %: use the SQL of the release that made it', found, target;
        END IF;
        IF found IS NULL THEN
            RAISE EXCEPTION 'The schema of this database is unknown: it has the tables of Genesis but no revision';
        END IF;
    END IF;
    -- No release has other ones so far. The schema file would create a missing table again, empty, and
    -- leave a wrong one as it is. What an operator added is no reason to refuse.
    SELECT string_agg(expected, ', ' ORDER BY place) INTO missing FROM unnest(ARRAY[
            'clients.id smallint', 'clients.name text', 'clients.uuid uuid', 'clients.is_reserved boolean',
            'tokens.id uuid', 'tokens.client_id smallint', 'tokens.created_at timestamp with time zone',
            'tokens.ip_address inet', 'tokens.country character(2)', 'tokens.user_agent text',
            'tokens.metadata jsonb']) WITH ORDINALITY AS known(expected, place)
        WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
            WHERE c.oid = to_regclass('public.'||split_part(expected, '.', 1))
                AND c.relkind = CASE c.relname WHEN 'tokens' THEN 'p' ELSE 'r' END
                AND a.attnum > 0 AND NOT a.attisdropped
                AND format('%s.%s %s', c.relname, a.attname, format_type(a.atttypid, a.atttypmod)) = expected);
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'The schema of this database is not the one of Genesis, these columns are missing or different: %. Restore the backup, nothing was changed', missing;
    END IF;
END $$;
\ir 01_genesis.sql
\ir verify_genesis.sql
COMMIT;
\echo The Genesis database is up to date.
