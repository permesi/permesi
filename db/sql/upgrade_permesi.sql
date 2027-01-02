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

\set ON_ERROR_STOP on
-- This file always upgrades. What it says here replaces anything from the command line or a psqlrc.
\set upgrade_mode upgrade
\ir upgrade_permesi_body.sql
\unset upgrade_mode

-- Whatever happened above, this ends well only if the database has the new revision.
DO $$
DECLARE
    target CONSTANT INTEGER := 12;
BEGIN
    IF (SELECT max(revision) FROM public.schema_revisions) IS DISTINCT FROM target THEN
        RAISE EXCEPTION 'The upgrade did not reach revision %', target;
    END IF;
END $$;
\echo The Permesi database is up to date.
