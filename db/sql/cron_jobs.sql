-- Centralized pg_cron scheduler for Permesi IAM.
--
-- Run this as a superuser against the `postgres` database after schemas exist.
-- It registers jobs that execute in the target databases using pg_cron.
--
--   psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/cron_jobs.sql
--
-- `-v instance=<name>` schedules the jobs of a further instance; see instance.sql. Its
-- names carry that prefix, also in the pg_ident.conf and pg_hba.conf lines below.
--
-- Requirements:
--   - cron.database_name = 'postgres'
--   - cron.host = the directory of the Unix socket, for the peer rules below; the default is TCP
--   - pg_cron installed and listed in shared_preload_libraries
--   - genesis/permesi databases and openbao_* roles already created
--
-- Authentication for OpenBao-Managed Users (Critical):
--   These cron jobs run as `openbao_genesis` and `openbao_permesi`. Because OpenBao can
--   rotate passwords for these roles (either automatically in OpenBao Enterprise or
--   manually via API), `pg_cron` cannot safely use password authentication.
--   Instead, it must use `peer` authentication over the local socket, mapping the
--   internal system user (usually `postgres`) to the target OpenBao roles.
--
--   Manual Rotation Command (for reference):
--     bao write -f database/rotate-root/permesi
--     bao write -f database/rotate-root/genesis
--
--   1. Update `pg_ident.conf` (User Name Maps):
--      # MAPNAME   SYSTEM-USERNAME   PG-USERNAME
--      cronmap     postgres          openbao_genesis
--      cronmap     postgres          openbao_permesi
--
--   2. Update `pg_hba.conf` (Host-Based Authentication):
--      Insert these lines *before* generic local rules:
--      # TYPE  DATABASE  USER            ADDRESS  METHOD  OPTIONS
--      local   genesis   openbao_genesis            peer    map=cronmap
--      local   permesi   openbao_permesi            peer    map=cronmap
--
--   3. Reload configuration:
--      SELECT pg_reload_conf();

\set ON_ERROR_STOP 1
\ir instance.sql

DO $$
DECLARE
    cron_ns oid;
    prefix text := CASE WHEN current_setting('permesi_bootstrap.instance') = '' THEN ''
        ELSE current_setting('permesi_bootstrap.instance') || '_' END;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_cron') THEN
        RAISE EXCEPTION 'pg_cron extension is not installed';
    END IF;

    IF position(
        'pg_cron' IN coalesce(current_setting('shared_preload_libraries', true), '')
    ) = 0 THEN
        RAISE EXCEPTION 'pg_cron must be preloaded via shared_preload_libraries';
    END IF;

    CREATE EXTENSION IF NOT EXISTS pg_cron;

    SELECT oid INTO cron_ns
    FROM pg_namespace
    WHERE nspname = 'cron';

    IF NOT EXISTS (
        SELECT 1
        FROM pg_proc
        WHERE proname = 'schedule_in_database'
          AND pronamespace = cron_ns
    ) THEN
        RAISE EXCEPTION 'pg_cron schedule_in_database is unavailable; upgrade pg_cron';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = prefix || 'genesis') THEN
        RAISE EXCEPTION '%genesis database is missing', prefix;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = prefix || 'permesi') THEN
        RAISE EXCEPTION '%permesi database is missing', prefix;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_' || prefix || 'genesis') THEN
        RAISE EXCEPTION 'openbao_%genesis role is missing', prefix;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_' || prefix || 'permesi') THEN
        RAISE EXCEPTION 'openbao_%permesi role is missing', prefix;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM cron.job WHERE jobname = prefix || 'genesis_tokens_rollover') THEN
        PERFORM cron.schedule_in_database(
            prefix || 'genesis_tokens_rollover',
            '5 0 * * *',
            $cron$SELECT genesis_tokens_rollover(7, 2);$cron$,
            prefix || 'genesis',
            'openbao_' || prefix || 'genesis'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM cron.job WHERE jobname = prefix || 'permesi_cleanup_expired_tokens') THEN
        PERFORM cron.schedule_in_database(
            prefix || 'permesi_cleanup_expired_tokens',
            '15 0 * * *',
            $cron$SELECT cleanup_expired_tokens();$cron$,
            prefix || 'permesi',
            'openbao_' || prefix || 'permesi'
        );
    END IF;
END;
$$;
