-- Checks one existing database for 00_init.sql before that changes roles or any database.
--
-- The administrator runs it in the database of the service that permesi_bootstrap.service names,
-- permesi or genesis. It accepts an empty database, which an interrupted installation leaves, and
-- one that this version made and that still has every table. Everything else is refused, with the
-- name of the script that helps.
-- The schema files refuse some of this as well, but only after ownership and grants were changed.
--
-- It looks at catalogs and at the revision, and never runs code that the owner of the tables wrote.

SET search_path = pg_catalog, pg_temp;
\ir required_tables.sql
BEGIN;
SET LOCAL lock_timeout = '10s';
DO $$
DECLARE
    -- The revisions that 02_permesi.sql and 01_genesis.sql in this directory bring.
    permesi_target CONSTANT INTEGER := 11;
    genesis_target CONSTANT INTEGER := 1;
    is_permesi CONSTANT BOOLEAN := current_setting('permesi_bootstrap.service') = 'permesi';
    service CONSTANT TEXT := CASE WHEN is_permesi THEN 'Permesi' ELSE 'Genesis' END;
    upgrade CONSTANT TEXT := CASE WHEN is_permesi THEN 'upgrade_permesi.sql' ELSE 'upgrade_genesis.sql' END;
    target CONSTANT INTEGER := CASE WHEN is_permesi THEN permesi_target ELSE genesis_target END;
    used CONSTANT BOOLEAN := CASE WHEN is_permesi THEN to_regclass('public.users') IS NOT NULL
        ELSE to_regclass('public.clients') IS NOT NULL OR to_regclass('public.tokens') IS NOT NULL END;
    missing TEXT;
    revisions oid := to_regclass('public.schema_revisions');
    found INTEGER;
BEGIN
    IF revisions IS NOT NULL THEN
        -- The owner of the table could have code of its own run by whoever reads it: through a view,
        -- or through the expression of an index or of statistics, which the planner evaluates. So
        -- read only a plain table, and lock it first, so that none of that is added in between.
        IF (SELECT relkind FROM pg_class WHERE oid = revisions) = 'r' THEN
            LOCK TABLE ONLY public.schema_revisions IN SHARE ROW EXCLUSIVE MODE;
            revisions := to_regclass('public.schema_revisions');
        END IF;
        IF NOT EXISTS (SELECT FROM pg_class AS c JOIN pg_attribute AS a ON a.attrelid = c.oid
                WHERE c.oid = revisions AND c.relkind = 'r'
                    AND NOT c.relrowsecurity
                    AND a.attname = 'revision' AND a.atttypid = 'int4'::regtype AND a.attgenerated = '')
            OR EXISTS (SELECT FROM pg_index WHERE indrelid = revisions AND (indexprs IS NOT NULL OR indpred IS NOT NULL))
            -- Not relhasrules and relhassubclass: they may stay set after the last one is gone.
            OR EXISTS (SELECT FROM pg_rewrite WHERE ev_class = revisions)
            OR EXISTS (SELECT FROM pg_inherits WHERE revisions IN (inhparent, inhrelid))
            OR EXISTS (SELECT FROM pg_statistic_ext WHERE stxrelid = revisions) THEN
            RAISE EXCEPTION 'The table schema_revisions of the database % is not the one of %', current_database(), service;
        END IF;
        SELECT max(revision) INTO found FROM ONLY public.schema_revisions;
    ELSIF used AND NOT is_permesi THEN
        -- 0.7.1 and older recorded none.
        RAISE EXCEPTION 'The database % has no schema revision: stop Genesis and upgrade it with %, nothing was changed', current_database(), upgrade;
    END IF;
    -- 0.7.0 began with revision 3.
    IF is_permesi AND used AND to_regclass('public.application_users') IS NULL AND COALESCE(found, 0) < 3 THEN
        RAISE EXCEPTION 'This database belongs to Permesi 0.6 or older: 0.7.0 starts with a new, empty database';
    END IF;
    IF found IS NULL AND used THEN
        RAISE EXCEPTION 'The schema of this database is unknown: % has the tables of % but no revision', current_database(), service;
    END IF;
    IF found < target THEN
        RAISE EXCEPTION 'The database % has schema revision %, older than %: stop % and upgrade it with %, nothing was changed', current_database(), found, target, service, upgrade;
    ELSIF found > target THEN
        RAISE EXCEPTION 'The database % has schema revision %, newer than %: use the SQL of the release that made it, nothing was changed', current_database(), found, target;
    END IF;
    -- Without a revision the database is new, or an installation stopped before its first table.
    SELECT string_agg(name, ', ' ORDER BY name) INTO missing
        FROM string_to_table(CASE WHEN is_permesi THEN current_setting('permesi_bootstrap.tables')
            ELSE '1: clients tokens' END, ';') AS line,
            string_to_table(split_part(line, ': ', 2), ' ') AS name
        WHERE split_part(line, ':', 1)::INTEGER <= found
            AND NOT EXISTS (SELECT FROM pg_class WHERE oid = to_regclass('public.' || name) AND relkind IN ('r', 'p'));
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'The database % has lost tables of %: %. Restore them from a backup, nothing was changed', current_database(), service, missing;
    END IF;
END $$;
COMMIT;
