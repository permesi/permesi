-- Optional: gives the Permesi tables to a role of their own, so that OpenBao can issue a
-- short-lived login for a schema upgrade.
--
-- By default openbao_permesi owns the tables. OpenBao rotates its password, so nobody else can log
-- in as it. After this script the role permesi_schema_owner owns them. Nobody can log in as that
-- role; OpenBao may make a login that acts as it, and still ends the logins of the service.
--
-- Take a backup, then run it once in the Permesi database, as its administrator or as the role
-- OpenBao uses:
--
--   psql -X -w "host=<host> dbname=permesi user=postgres sslmode=verify-full" \
--       -f db/sql/separate_owner.sql
--
-- Permesi may keep running. Everything is committed together or not at all, and running it again
-- changes nothing. For a further instance use its database, <instance>_permesi.

\set ON_ERROR_STOP on
\set ECHO none
SET search_path = pg_catalog, pg_temp;
SET client_min_messages = warning;

BEGIN;
SET LOCAL lock_timeout = '10s';
-- The bootstrap and the upgrade take the same lock.
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint) \g /dev/null
DO $$
DECLARE
    prefix text := pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)?permesi$');
    manager text;
    owner text;
    item record;
BEGIN
    IF pg_catalog.current_database() !~ '^([a-z][a-z0-9]{0,15}_)?permesi$' THEN
        RAISE EXCEPTION 'Run this in the database of Permesi, not in %', pg_catalog.current_database();
    END IF;
    prefix := COALESCE(prefix,'');
    manager := 'openbao_'||prefix||'permesi';
    owner := prefix||'permesi_schema_owner';
    IF current_user <> manager AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION 'Run this as the database administrator or as %', manager;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_database WHERE datname = pg_catalog.current_database()
        AND pg_get_userbyid(datdba) = manager) THEN
        RAISE EXCEPTION 'The database % does not belong to %', pg_catalog.current_database(), manager;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = owner) THEN
        EXECUTE format('CREATE ROLE %I NOLOGIN', owner);
    ELSIF EXISTS (SELECT FROM pg_roles WHERE rolname = owner AND (rolcanlogin OR rolsuper OR rolcreaterole
            OR rolcreatedb OR rolreplication OR rolbypassrls))
        OR EXISTS (SELECT FROM pg_auth_members WHERE member = owner::regrole) THEN
        RAISE EXCEPTION 'The role % has unexpected attributes or memberships', owner;
    ELSIF EXISTS (SELECT FROM pg_auth_members AS held JOIN pg_roles AS holder ON holder.oid = held.member
        -- Only OpenBao's role and the logins it made for an upgrade hold the role, and only OpenBao's role passes it on.
        WHERE held.roleid = owner::regrole AND holder.rolname <> manager
            AND (held.admin_option OR NOT holder.rolcanlogin OR pg_get_userbyid(held.grantor) <> manager)) THEN
        RAISE EXCEPTION 'Somebody else holds the role %', owner
            USING HINT = pg_catalog.format('Find the holders with \du or in pg_auth_members. Take the role away with'
                ' REVOKE %I FROM <holder> CASCADE, or drop it if it owns nothing, then run this again.', owner);
    END IF;
    -- ADMIN lets OpenBao pass the role on to the login of an upgrade. A role that openbao_permesi
    -- creates itself has that already.
    IF NOT pg_has_role(manager, owner, 'MEMBER WITH ADMIN OPTION') THEN
        EXECUTE format('GRANT %I TO %I WITH ADMIN TRUE', owner, manager);
    END IF;
    EXECUTE format('GRANT %I TO %I WITH INHERIT TRUE, SET TRUE', owner, manager);

    -- Creating objects during an upgrade, and the temporary functions of its checks.
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', pg_catalog.current_database(), owner);
    EXECUTE format('GRANT USAGE, CREATE ON SCHEMA public TO %I', owner);
    FOR item IN
        SELECT CASE relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
                ELSE 'TABLE' END AS kind, format('public.%I', relname) AS name, relkind = 'S' AS later
            FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p','v','m','S')
                AND pg_get_userbyid(relowner) = manager
                AND NOT EXISTS (SELECT FROM pg_depend WHERE classid = 'pg_class'::regclass
                    AND objid = pg_class.oid AND deptype IN ('e','a','i'))
        UNION ALL
        SELECT 'ROUTINE', format('public.%I(%s)', proname, pg_get_function_identity_arguments(oid)), true
            FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND pg_get_userbyid(proowner) = manager
                AND NOT EXISTS (SELECT FROM pg_depend WHERE classid = 'pg_proc'::regclass
                    AND objid = pg_proc.oid AND deptype = 'e')
        UNION ALL
        SELECT 'TYPE', format('public.%I', typname), true
            FROM pg_type WHERE typnamespace = 'public'::regnamespace AND typtype IN ('e','d')
                AND pg_get_userbyid(typowner) = manager
                AND NOT EXISTS (SELECT FROM pg_depend WHERE classid = 'pg_type'::regclass
                    AND objid = pg_type.oid AND deptype = 'e')
        ORDER BY later
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO %I', item.kind, item.name, owner);
    END LOOP;
    EXECUTE format('ALTER SCHEMA public OWNER TO %I', owner);
END $$;
COMMIT;
\echo The Permesi tables belong to a role of their own.
