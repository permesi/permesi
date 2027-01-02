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
-- With -v time_limit=30min before -f it ends and undoes the upgrade after this time. 10min is the
-- default, 0 means no limit. To try the upgrade first, run try_upgrade_genesis.sql instead.
--
-- It accepts the schema of every release since 0.7.0, also when releases are skipped. 0.7.0 and
-- 0.7.1 record no revision. It refuses anything else, and tables that lack something, before it
-- changes something. Schema and revision are committed together, after the result was checked; a
-- failure leaves the old schema in place. Running it again, or twice at once, is safe.

\set ON_ERROR_STOP on
-- This file always upgrades. What it says here replaces anything from the command line or a psqlrc.
\set upgrade_mode upgrade
\ir upgrade_genesis_body.sql
\unset upgrade_mode

-- Whatever happened above, this ends well only if the database has the new revision.
DO $$
DECLARE
    target CONSTANT INTEGER := 1;
BEGIN
    IF (SELECT max(revision) FROM public.schema_revisions) IS DISTINCT FROM target THEN
        RAISE EXCEPTION 'The upgrade did not reach revision %', target;
    END IF;
END $$;
\echo The Genesis database is up to date.
