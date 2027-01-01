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
-- With -v time_limit=30min before -f it ends and undoes the upgrade after this time. 10min is the
-- default, 0 means no limit. To try the upgrade first, run try_upgrade_permesi.sql instead.
--
-- It accepts the schema of every release since 0.7.0, also when releases are skipped, and refuses
-- anything else before it changes something. A database of 0.6 cannot be upgraded: 0.7.0 starts with
-- a new, empty one. Schema and revision are committed together, after the result was checked; a
-- failure leaves the old schema in place. Running it again, or twice at once, is safe.
--
-- A step that was released is never changed afterwards, only followed by a new one: databases that
-- took it and databases that skip it have to end up the same.

\set ON_ERROR_STOP on
\set ECHO none
SET search_path = public, pg_temp;
SET client_min_messages = warning;
\ir act_as_owner.sql
\ir required_tables.sql

\ir upgrade_steps.sql
-- The bootstrap takes the same lock.
SELECT pg_temp.take_turn('permesi-schema-bootstrap') \g /dev/null
DO $$
DECLARE
    -- The revision that 02_permesi.sql in this directory brings.
    target CONSTANT INTEGER := 12;
    -- The oldest revision it upgrades, that of 0.7.0. The tests try every release since then. If it
    -- is ever raised, the older ones of 0.7 need a message that names the release to go through.
    oldest CONSTANT INTEGER := 3;
    found INTEGER;
    missing TEXT;
    reserved TEXT;
    prefix TEXT := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)permesi$'),'');
    runtime TEXT := prefix||'permesi_runtime';
BEGIN
    IF to_regclass('public.users') IS NULL AND to_regclass('public.oauth_clients') IS NULL THEN
        RAISE EXCEPTION 'This is not a Permesi database: create a new one with 00_init.sql';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_class
        WHERE oid = COALESCE(to_regclass('public.users'), to_regclass('public.oauth_clients'))
            AND pg_catalog.pg_get_userbyid(relowner) = current_user) THEN
        RAISE EXCEPTION 'Run the upgrade as the role that owns the Permesi tables';
    END IF;
    -- A restored copy may have another owner or name. Its name decides who gets access below, so
    -- the owner that 00_init.sql created for this instance has to confirm it. Only the database
    -- permesi may have an owner with a name of its own, because nothing else can be meant.
    IF current_user NOT IN ('openbao_'||prefix||'permesi', prefix||'permesi_schema_owner')
        AND (current_database() <> 'permesi'
            OR current_user ~ '^(openbao_[a-z][a-z0-9]{0,15}_permesi|[a-z][a-z0-9]{0,15}_permesi_schema_owner)$') THEN
        RAISE EXCEPTION 'The database % does not belong to the instance of %', pg_temp.plain(current_database()), current_user;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = runtime) THEN
        RAISE EXCEPTION 'The role % is missing: finish 00_init.sql first', runtime;
    END IF;
    IF current_setting('permesi_upgrade.mode') <> 'first checks'
        AND EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS session
        JOIN pg_catalog.pg_roles AS login ON login.oid = session.usesysid
        WHERE session.datname = current_database() AND NOT login.rolsuper
            -- OpenBao keeps a connection of its own, in some installations with a separate manager.
            AND login.rolname NOT IN (current_user, 'openbao_'||prefix||'permesi', 'openbao_'||prefix||'permesi_manager')
            AND pg_catalog.pg_has_role(login.oid, runtime, 'MEMBER')) THEN
        PERFORM set_config('permesi_upgrade.connected', 'on', true);
        RETURN;
    END IF;

    IF to_regclass('public.schema_revisions') IS NOT NULL THEN
        SELECT max(revision) INTO found FROM schema_revisions;
    END IF;
    IF found IS NULL AND to_regclass('public.application_users') IS NOT NULL THEN
        RAISE EXCEPTION 'The schema of this database is unknown: it has the tables of Permesi but no revision';
    END IF;
    IF COALESCE(found, 0) < oldest THEN
        RAISE EXCEPTION 'This database belongs to Permesi 0.6 or older: 0.7.0 starts with a new, empty database';
    END IF;
    IF found > target THEN
        RAISE EXCEPTION 'Schema revision % is newer than this script, which brings %: use the SQL of the release that made it', found, target;
    END IF;
    SELECT string_agg(name, ', ' ORDER BY name) INTO missing
        FROM string_to_table(current_setting('permesi_bootstrap.tables'), ';') AS line,
            string_to_table(split_part(line, ': ', 2), ' ') AS name
        WHERE split_part(line, ':', 1)::INTEGER <= found
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid = to_regclass('public.'||name) AND relkind IN ('r', 'p'));
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'Tables that belong to revision % are missing: %. Restore them from a backup, nothing was changed', found, missing;
    END IF;
    -- From revision 9 on this beginning means a server that an operator added, with more columns than
    -- a row that somebody wrote by hand before can have. Permesi never used such a row.
    IF found < 9 THEN
        SELECT string_agg(pg_temp.plain(provider), ', ' ORDER BY provider) INTO reserved FROM identity_providers
            WHERE starts_with(provider, 'oidc_');
        IF reserved IS NOT NULL THEN
            RAISE EXCEPTION 'The rows % of identity_providers use the reserved beginning oidc_: give them another ID as docs/upgrade-by-version.md describes, nothing was changed', reserved;
        END IF;
    END IF;
    PERFORM set_config('permesi_upgrade.found', COALESCE(found::text, 'none'), true);
END $$;
SELECT COALESCE(NULLIF(current_setting('permesi_upgrade.connected', true), ''), 'off') AS connected \gset
\if :connected
    -- A line of its own for a program that repeats the upgrade. Nothing that somebody else named can
    -- end up in the standard output before it.
    \echo permesi-upgrade: service-connected
    DO $$ BEGIN
        RAISE EXCEPTION 'Permesi is still connected to this database: stop every replica first';
    END $$;
\endif
\if :first_checks
    ROLLBACK;
    \echo ONLY THE FIRST CHECKS RAN, and they found no problem. No definitions or rows changed.
    \echo The upgrade itself was not tried: whether your data fits the new rules, and how long it takes, is not known.
    \echo To try it, restore a backup as a copy and add -v offline=yes there. It locks every table until it ends.
    \quit
\endif
\if :{?trial_run}
    SELECT pg_temp.refuse_other_sequences() \g /dev/null
\endif
SELECT pg_temp.take_tables() \g /dev/null
\if :{?trial_run}
    SELECT pg_temp.keep_sequences(true) \g /dev/null
\endif
\ir 02_permesi.sql

-- Checks the result and undoes what the checks wrote. It says BEGIN again, which only warns.
SET LOCAL client_min_messages = error;
\set verify_inside 1
SET LOCAL permesi_verify.inside = on;
\ir verify_permesi.sql
\if :{?trial_run}
    -- What a COMMIT would still check.
    SET CONSTRAINTS ALL IMMEDIATE;
    SELECT pg_temp.report() AS report \gset
    ROLLBACK;
    \echo :report
    \echo THIS WAS A FULL TRIAL. The upgrade ran and was undone: no definitions or rows changed.
    \echo The daily cleanup was tried on empty copies of its tables, not on your rows.
    \quit
\endif
COMMIT;
\echo The Permesi database is up to date.
