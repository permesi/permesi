-- Optional: a role that may run the daily cleanup of one database and nothing else, so that a
-- scheduler outside PostgreSQL can do it. Not needed with pg_cron, see cron_jobs.sql.
--
-- OpenBao makes a short-lived login with this role for every run. Nobody can log in as the role
-- itself. It may connect and call one function:
--
--   SELECT public.daily_cleanup();
--
-- The function takes no arguments, so a run cannot choose what is deleted. It fails when another
-- cleanup of the same database is still running, instead of doing nothing.
--
-- Run it once in each of the two databases, as its administrator or as the role OpenBao uses:
--
--   psql -X -w "host=<host> dbname=permesi user=postgres sslmode=verify-full" -f db/sql/cleanup_role.sql
--   psql -X -w "host=<host> dbname=genesis user=postgres sslmode=verify-full" -f db/sql/cleanup_role.sql
--
-- The services may keep running, and running it again changes nothing. For a further instance use
-- its databases, <instance>_permesi and <instance>_genesis.

\set ON_ERROR_STOP on
\set ECHO none
SET search_path = pg_catalog, pg_temp;
SET client_min_messages = warning;

BEGIN;
SET LOCAL lock_timeout = '10s';
DO $$
DECLARE
    -- shop_genesis is the service genesis of the instance shop.
    service text := pg_catalog.substring(pg_catalog.current_database(),'^(?:[a-z][a-z0-9]{0,15}_)?(permesi|genesis)$');
    manager text := 'openbao_'||pg_catalog.current_database();
    cleanup text := pg_catalog.current_database()||'_cleanup';
    -- What cron_jobs.sql schedules, and the function without arguments that calls it.
    routine text;
    daily CONSTANT text := 'public.daily_cleanup()';
    owner text;
BEGIN
    IF service IS NULL THEN
        RAISE EXCEPTION 'Run this in the database of Permesi or Genesis, not in %', pg_catalog.current_database();
    END IF;
    routine := CASE service WHEN 'permesi' THEN 'public.cleanup_expired_tokens()'
        ELSE 'public.genesis_tokens_rollover(integer,integer)' END;
    -- The bootstrap and the upgrade take the same lock.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(service||'-schema-bootstrap')::bigint);
    IF current_user <> manager AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION 'Run this as the database administrator or as %', manager;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_database WHERE datname = pg_catalog.current_database()
        AND pg_get_userbyid(datdba) = manager) THEN
        RAISE EXCEPTION 'The database % does not belong to %', pg_catalog.current_database(), manager;
    END IF;
    -- The owner of the tables, also after separate_owner.sql.
    SELECT pg_get_userbyid(proowner) INTO owner FROM pg_proc WHERE oid = to_regprocedure(routine);
    IF owner IS NULL OR owner NOT IN (manager, pg_catalog.current_database()||'_schema_owner') THEN
        RAISE EXCEPTION 'The function % is missing or has another owner: finish 00_init.sql first', routine;
    END IF;

    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = cleanup) THEN
        EXECUTE format('CREATE ROLE %I NOLOGIN', cleanup);
    ELSIF EXISTS (SELECT FROM pg_roles WHERE rolname = cleanup AND (rolcanlogin OR rolsuper OR rolcreaterole
            OR rolcreatedb OR rolreplication OR rolbypassrls))
        OR EXISTS (SELECT FROM pg_auth_members WHERE member = cleanup::regrole) THEN
        RAISE EXCEPTION 'The role % has unexpected attributes or memberships', cleanup;
    ELSIF EXISTS (SELECT FROM pg_auth_members AS held JOIN pg_roles AS holder ON holder.oid = held.member
        -- Only OpenBao's role and the logins it made hold the role, and only OpenBao's role passes it on.
        WHERE held.roleid = cleanup::regrole AND holder.rolname <> manager
            AND (held.admin_option OR held.set_option OR NOT holder.rolcanlogin
                OR pg_get_userbyid(held.grantor) <> manager)) THEN
        RAISE EXCEPTION 'Somebody else holds the role %', cleanup
            USING HINT = 'Drop the role if nothing needs it, then run this again.';
    ELSIF EXISTS (SELECT FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass AND refobjid = cleanup::regrole
        -- Everything the role owns or may use, in every database of the server.
        AND (deptype = 'a' AND (
            dbid = 0 AND classid = 'pg_database'::regclass
                AND objid = (SELECT oid FROM pg_database WHERE datname = pg_catalog.current_database())
            OR dbid = (SELECT oid FROM pg_database WHERE datname = pg_catalog.current_database())
                AND (classid = 'pg_namespace'::regclass AND objid = 'public'::regnamespace
                    OR classid = 'pg_proc'::regclass AND objid = to_regprocedure(daily)))) IS NOT TRUE)
        OR EXISTS (SELECT FROM pg_database, aclexplode(datacl) WHERE datname = pg_catalog.current_database()
            AND grantee = cleanup::regrole AND (privilege_type <> 'CONNECT' OR is_grantable))
        OR EXISTS (SELECT FROM pg_namespace, aclexplode(nspacl) WHERE nspname = 'public'
            AND grantee = cleanup::regrole AND (privilege_type <> 'USAGE' OR is_grantable))
        OR EXISTS (SELECT FROM pg_proc, aclexplode(proacl) WHERE pg_proc.oid = to_regprocedure(daily)
            AND grantee = cleanup::regrole AND is_grantable) THEN
        RAISE EXCEPTION 'The role % already has other rights than the cleanup needs', cleanup
            USING HINT = 'Drop the role if nothing needs it, then run this again.';
    END IF;
    -- ADMIN lets OpenBao pass the role on. A role that OpenBao's own role creates has that already.
    IF NOT pg_has_role(manager, cleanup, 'MEMBER WITH ADMIN OPTION') THEN
        EXECUTE format('GRANT %I TO %I WITH ADMIN TRUE', cleanup, manager);
    END IF;

    IF service = 'genesis' THEN
        CREATE OR REPLACE FUNCTION public.daily_cleanup() RETURNS void
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
        BEGIN
            -- genesis_tokens_rollover takes the same lock, and returns without an error if it is busy.
            IF NOT pg_try_advisory_xact_lock(hashtext('genesis_tokens_rollover')) THEN
                RAISE EXCEPTION 'Another cleanup of this database is still running' USING ERRCODE = 'lock_not_available';
            END IF;
            PERFORM public.genesis_tokens_rollover(7, 2);
        END $body$;
    ELSE
        CREATE OR REPLACE FUNCTION public.daily_cleanup() RETURNS void
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
        BEGIN
            PERFORM public.cleanup_expired_tokens();
        END $body$;
    END IF;
    EXECUTE format('ALTER FUNCTION %s OWNER TO %I', daily, owner);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, %I', daily, pg_catalog.current_database()||'_runtime');

    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', pg_catalog.current_database(), cleanup);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', cleanup);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', daily, cleanup);
END $$;
COMMIT;
\echo The daily cleanup of this database has a role of its own.
