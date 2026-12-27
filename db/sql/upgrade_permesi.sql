-- Offline upgrade of an existing Permesi database to this version's schema.
--
-- Stop every Permesi replica and take a backup, then run it as the schema owner:
--
--   psql -X -w "host=<host> dbname=permesi user=openbao_permesi sslmode=verify-full" \
--       -f db/sql/upgrade_permesi.sql
--
-- For a further instance use its database and owner, <instance>_permesi and
-- openbao_<instance>_permesi. Only that instance's runtime role gets access.
--
-- It accepts the schema of the previous release and the current one, and refuses anything
-- else before it changes something. Schema and revision are committed together, after the
-- result was checked; a failure leaves the old schema in place. Running it again, or twice at once, is safe.

\set ON_ERROR_STOP on
\set ECHO none
SET search_path = public, pg_temp;
SET client_min_messages = warning;

BEGIN;
-- Something else that still uses the tables must not keep this waiting for ever.
SET LOCAL lock_timeout = '10s';
-- The bootstrap takes the same lock.
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint) \g /dev/null
DO $$
DECLARE
    -- The revision that 02_permesi.sql in this directory brings.
    target CONSTANT INTEGER := 2;
    found INTEGER;
    missing TEXT;
    prefix TEXT := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)permesi$'),'');
    runtime TEXT := prefix||'permesi_runtime';
BEGIN
    IF to_regclass('public.users') IS NULL OR to_regclass('public.oauth_clients') IS NULL THEN
        RAISE EXCEPTION 'This is not a Permesi database: create a new one with 00_init.sql';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_class
        WHERE oid = to_regclass('public.users') AND pg_catalog.pg_get_userbyid(relowner) = current_user) THEN
        RAISE EXCEPTION 'Run the upgrade as the role that owns the Permesi tables';
    END IF;
    -- A restored copy may have another owner or name. Its name decides who gets access below, so
    -- the owner that 00_init.sql created for this instance has to confirm it. Only the database
    -- permesi may have an owner with a name of its own, because nothing else can be meant.
    IF current_user <> 'openbao_'||prefix||'permesi' AND (current_database() <> 'permesi'
        OR current_user ~ '^openbao_[a-z][a-z0-9]{0,15}_permesi$') THEN
        RAISE EXCEPTION 'The database % does not belong to the instance of %', current_database(), current_user;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = runtime) THEN
        RAISE EXCEPTION 'The role % is missing: finish 00_init.sql first', runtime;
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS session
        JOIN pg_catalog.pg_roles AS login ON login.oid = session.usesysid
        WHERE session.datname = current_database() AND login.rolname <> current_user AND NOT login.rolsuper
            AND pg_catalog.pg_has_role(login.oid, runtime, 'MEMBER')) THEN
        RAISE EXCEPTION 'Permesi is still connected to this database: stop every replica first';
    END IF;

    IF to_regclass('public.schema_revisions') IS NOT NULL THEN
        SELECT max(revision) INTO found FROM schema_revisions;
        IF found IS DISTINCT FROM target THEN
            RAISE EXCEPTION 'Schema revision % cannot be upgraded to %: use the release that follows it first',
                coalesce(found::text, 'none'), target;
        END IF;
        RETURN;
    END IF;

    -- 0.6.12 did not record a revision yet, so its schema is recognized by what it added.
    SELECT string_agg(part, ', ') INTO missing FROM (
        SELECT name AS part FROM unnest(ARRAY[
            'network_bans','network_blocks','network_limits','network_limit_requests','network_limit_events',
            'user_public_keys','public_key_audit_log','sign_in_activity','tenant_audit_log','user_profile_audit_log',
            'avatar_moderation_events','username_withdrawal_events','user_image_switch_events'
        ]) AS name WHERE to_regclass('public.' || name) IS NULL
        UNION ALL
        SELECT format('%s.%s', wanted.tab, wanted.col) FROM (VALUES
            ('sign_in_activity','country'),('auth_rate_limits','blocked_until'),
            ('totp_credentials','locked_until'),('totp_credentials','failures'),
            ('user_public_profiles','ssh_keys_public'),('user_public_profiles','gpg_keys_public')
        ) AS wanted(tab, col) WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_attribute
            WHERE attrelid = to_regclass('public.' || wanted.tab) AND attname = wanted.col AND NOT attisdropped)
    ) AS parts;
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'This schema is older than 0.6.12 (missing: %): upgrade to 0.6.12 first', missing;
    END IF;
END $$;
\ir 02_permesi.sql

-- Checks the result and undoes what the checks wrote. It says BEGIN again, which only warns.
SET LOCAL client_min_messages = error;
\set verify_inside 1
\ir verify_permesi.sql
COMMIT;
\echo The Permesi database is up to date.
