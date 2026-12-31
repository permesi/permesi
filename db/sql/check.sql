-- Post-bootstrap verification for Permesi IAM.
--
-- Run as a superuser against the `postgres` database:
--   psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/check.sql
--
-- This script validates:
--   - Databases and roles exist
--   - pg_cron is installed and preloaded in postgres, and the scheduled jobs are registered; or,
--     with `-v external_cleanup=1`, that no such job exists because something else runs the cleanup.
--     0 is the same as leaving it out
--   - Genesis/Permesi schemas and key functions exist
--
-- `-v instance=<name>` checks a further instance; see instance.sql.
-- `-v owner_login=1` signs in as the owner of each database for the checks inside it, and also
-- checks the recorded schema revision. It needs the passwords of both owners, so use it before
-- OpenBao rotates them. Without it the administrator looks at system catalogs only.

\set ON_ERROR_STOP 1
\ir instance.sql

\echo 'Checking core databases and roles...'

DO $$
DECLARE
    prefix text := CASE WHEN current_setting('permesi_bootstrap.instance') = '' THEN ''
        ELSE current_setting('permesi_bootstrap.instance') || '_' END;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = prefix || 'genesis') THEN
        RAISE EXCEPTION 'Missing database: %genesis', prefix;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = prefix || 'permesi') THEN
        RAISE EXCEPTION 'Missing database: %permesi', prefix;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_' || prefix || 'genesis') THEN
        RAISE EXCEPTION 'Missing role: openbao_%genesis', prefix;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_' || prefix || 'permesi') THEN
        RAISE EXCEPTION 'Missing role: openbao_%permesi', prefix;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = prefix || 'genesis_runtime') THEN
        RAISE EXCEPTION 'Missing role: %genesis_runtime', prefix;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = prefix || 'permesi_runtime') THEN
        RAISE EXCEPTION 'Missing role: %permesi_runtime', prefix;
    END IF;
    IF NOT pg_has_role('openbao_' || prefix || 'genesis', prefix || 'genesis_runtime', 'MEMBER') THEN
        RAISE EXCEPTION 'Missing role membership: openbao_genesis -> genesis_runtime';
    END IF;
    IF NOT pg_has_role('openbao_' || prefix || 'permesi', prefix || 'permesi_runtime', 'MEMBER') THEN
        RAISE EXCEPTION 'Missing role membership: openbao_permesi -> permesi_runtime';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_database
        WHERE datname IN (prefix || 'permesi', prefix || 'genesis') AND datconnlimit <= 0) THEN
        RAISE EXCEPTION 'Missing connection limit: run 00_init.sql again';
    END IF;
    IF NOT has_database_privilege(prefix || 'genesis_runtime', prefix || 'genesis', 'CONNECT') THEN
        RAISE EXCEPTION 'Missing grant: genesis_runtime CONNECT on genesis';
    END IF;
    IF NOT has_database_privilege(prefix || 'permesi_runtime', prefix || 'permesi', 'CONNECT') THEN
        RAISE EXCEPTION 'Missing grant: permesi_runtime CONNECT on permesi';
    END IF;
END;
$$;

\if :{?external_cleanup}
\else
\set external_cleanup 0
\endif
\if :external_cleanup
\echo 'Checking that no pg_cron job does the external cleanup a second time...'

DO $$
DECLARE
    prefix text := CASE WHEN current_setting('permesi_bootstrap.instance') = '' THEN ''
        ELSE current_setting('permesi_bootstrap.instance') || '_' END;
    found text;
BEGIN
    IF to_regclass('cron.job') IS NOT NULL THEN
        -- By name, or a job of another name that does the same work in one of the two databases.
        EXECUTE $jobs$SELECT string_agg(format('%s (%s)', jobid, coalesce(jobname, 'no name')), ', ' ORDER BY jobid)
            FROM cron.job WHERE jobname IN ($1 || 'genesis_tokens_rollover', $1 || 'permesi_cleanup_expired_tokens')
                OR ("database" = $1 || 'genesis' AND command ~* '(genesis_tokens_rollover|daily_cleanup)"?\s*\(')
                OR ("database" = $1 || 'permesi' AND command ~* '(cleanup_expired_tokens|daily_cleanup)"?\s*\(')$jobs$
            INTO found USING prefix;
    END IF;
    IF found IS NOT NULL THEN
        RAISE EXCEPTION 'pg_cron still runs the cleanup: job %', found
            USING HINT = 'Remove it with SELECT cron.unschedule(<jobid>), or check without external_cleanup.';
    END IF;
END;
$$;
\else
\echo 'Checking pg_cron in postgres...'

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_cron') THEN
        RAISE EXCEPTION 'pg_cron extension is not installed';
    END IF;
    IF position(
        'pg_cron' IN coalesce(current_setting('shared_preload_libraries', true), '')
    ) = 0 THEN
        RAISE EXCEPTION 'pg_cron is not preloaded in shared_preload_libraries';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
        RAISE EXCEPTION 'pg_cron extension is not created in postgres';
    END IF;
END;
$$;

DO $$
DECLARE
    prefix text := CASE WHEN current_setting('permesi_bootstrap.instance') = '' THEN ''
        ELSE current_setting('permesi_bootstrap.instance') || '_' END;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM cron.job
        WHERE jobname = prefix || 'genesis_tokens_rollover'
          AND schedule = '5 0 * * *'
          AND command = 'SELECT genesis_tokens_rollover(7, 2);'
          AND "database" = prefix || 'genesis'
          AND username = 'openbao_' || prefix || 'genesis'
          AND active
    ) THEN
        RAISE EXCEPTION 'Missing, misconfigured or inactive cron job: %genesis_tokens_rollover', prefix
            USING HINT = 'Look for it with SELECT jobid, jobname, username, database, active FROM cron.job; remove a wrong one of this instance with SELECT cron.unschedule(<jobid>); then run cron_jobs.sql again.';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM cron.job
        WHERE jobname = prefix || 'permesi_cleanup_expired_tokens'
          AND schedule = '15 0 * * *'
          AND command = 'SELECT cleanup_expired_tokens();'
          AND "database" = prefix || 'permesi'
          AND username = 'openbao_' || prefix || 'permesi'
          AND active
    ) THEN
        RAISE EXCEPTION 'Missing, misconfigured or inactive cron job: %permesi_cleanup_expired_tokens', prefix
            USING HINT = 'Look for it with SELECT jobid, jobname, username, database, active FROM cron.job; remove a wrong one of this instance with SELECT cron.unschedule(<jobid>); then run cron_jobs.sql again.';
    END IF;
END;
$$;
\endif

\echo 'Checking genesis schema...'
\if :{?owner_login}
\connect :genesis_db :genesis_owner
\else
\set catalog_only 1
\connect :genesis_db
\endif
SET search_path = pg_catalog, pg_temp;
SET quote_all_identifiers = off;

DO $$
BEGIN
    IF to_regclass('public.clients') IS NULL THEN
        RAISE EXCEPTION 'Missing genesis table: clients';
    END IF;
    IF to_regclass('public.tokens') IS NULL THEN
        RAISE EXCEPTION 'Missing genesis table: tokens';
    END IF;
    IF to_regprocedure('public.genesis_tokens_rollover(integer, integer)') IS NULL THEN
        RAISE EXCEPTION 'Missing function: public.genesis_tokens_rollover(integer, integer)';
    END IF;
END;
$$;
\ir verify_genesis.sql

\echo 'Checking permesi schema...'
\if :{?owner_login}
\connect :permesi_db :permesi_owner
\else
\connect :permesi_db
\endif
SET search_path = pg_catalog, pg_temp;
SET quote_all_identifiers = off;

DO $$
BEGIN
    IF to_regclass('public.users') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: users';
    END IF;
    IF to_regclass('public.applications') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: applications';
    END IF;
    IF to_regclass('public.application_users') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: application_users';
    END IF;
    IF to_regclass('public.user_sessions') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: user_sessions';
    END IF;
    IF to_regclass('public.platform_operator_elevations') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: platform_operator_elevations';
    END IF;
    IF to_regclass('public.operator_link') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: operator_link';
    END IF;
    IF to_regclass('public.webauthn_exchanges') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: webauthn_exchanges';
    END IF;
    IF to_regclass('public.opaque_exchanges') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: opaque_exchanges';
    END IF;
    IF to_regclass('public.identity_providers') IS NULL OR to_regclass('public.user_identities') IS NULL
        OR to_regclass('public.provider_exchanges') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi tables for sign-in providers';
    END IF;
    IF to_regclass('public.auth_rate_limits') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: auth_rate_limits';
    END IF;
    IF to_regprocedure('public.cleanup_expired_tokens()') IS NULL THEN
        RAISE EXCEPTION 'Missing function: public.cleanup_expired_tokens()';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'citext') THEN
        RAISE EXCEPTION 'Missing extension: citext';
    END IF;
    IF to_regclass('public.totp_deks') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: totp_deks';
    END IF;
    IF to_regclass('public.totp_credentials') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: totp_credentials';
    END IF;
    IF to_regclass('public.totp_audit_log') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: totp_audit_log';
    END IF;
    IF to_regclass('public.passkeys') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: passkeys';
    END IF;
    IF to_regclass('public.passkey_audit_log') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: passkey_audit_log';
    END IF;
    IF to_regclass('public.user_mfa_state') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: user_mfa_state';
    END IF;
    IF to_regclass('public.security_keys') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: security_keys';
    END IF;
    IF to_regclass('public.security_key_audit_log') IS NULL THEN
        RAISE EXCEPTION 'Missing permesi table: security_key_audit_log';
    END IF;
END;
$$;

\if :{?owner_login}
\echo 'Check complete.'
\else
\echo 'Check complete, without the schema revision recorded in the Genesis database: that needs -v owner_login=1. Genesis checks it at every start.'
\endif
