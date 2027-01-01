-- What upgrade_permesi.sql and upgrade_genesis.sql share: their options, their locks and the report
-- of a trial run. Everything here ends with the session or is undone with the transaction.

\if :{?trial}
\else
    \set trial off
\endif
\if :{?time_limit}
\else
    \set time_limit 10min
\endif
-- A word that psql does not understand would count as "off", and the upgrade would be a real one.
SELECT :'trial'::boolean AS trial \gset

BEGIN;
-- The server ends the session then, and nothing of the upgrade stays. It is shorter than the 15
-- minutes that a login from OpenBao lasts.
SET LOCAL transaction_timeout = :'time_limit';
-- Something else that still uses the tables must not keep this waiting for ever.
SET LOCAL lock_timeout = '10s';
SELECT pg_catalog.set_config('permesi_upgrade.trial', :'trial', true) \g /dev/null

-- Who holds the locks of these processes. Never their statements, which can contain private data.
CREATE OR REPLACE FUNCTION pg_temp.describe(processes INTEGER[]) RETURNS TEXT LANGUAGE sql AS $$
    SELECT COALESCE(string_agg(CASE WHEN process IS NULL THEN 'a prepared transaction, see pg_prepared_xacts'
        ELSE format('process %s of %s%s', process, COALESCE(usename::text, 'PostgreSQL itself'),
            COALESCE(' ('||NULLIF(application_name, '')||')', '')) END, ', ' ORDER BY process),
        'something that has just ended')
    FROM (SELECT DISTINCT unnest(processes) AS process) AS holder
        LEFT JOIN pg_catalog.pg_stat_activity ON pid = process
$$;

-- Waits until no other upgrade and no 00_init.sql works on this database.
CREATE OR REPLACE FUNCTION pg_temp.take_turn(name TEXT) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    key CONSTANT BIGINT := pg_catalog.hashtext(name);
    holders INTEGER[];
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(key);
EXCEPTION WHEN lock_not_available THEN
    SELECT array_agg(pid) INTO holders FROM pg_catalog.pg_locks
        WHERE locktype = 'advisory' AND granted AND objsubid = 1
            AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
            AND classid::bigint = (key >> 32) & 4294967295 AND objid::bigint = key & 4294967295;
    RAISE EXCEPTION 'Another upgrade works on this database: %. Wait for it, nothing was changed', pg_temp.describe(holders)
        USING ERRCODE = 'lock_not_available';
END $$;

-- Locks every table of this role at once. So a backup or a job that still runs is found before the
-- work begins, and by name.
CREATE OR REPLACE FUNCTION pg_temp.take_tables() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    own RECORD;
    holders INTEGER[];
BEGIN
    FOR own IN SELECT oid, relname FROM pg_catalog.pg_class
        WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p')
            AND pg_catalog.pg_get_userbyid(relowner) = current_user ORDER BY oid LOOP
        BEGIN
            EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', own.relname);
        EXCEPTION WHEN lock_not_available THEN
            SELECT array_agg(pid) INTO holders FROM pg_catalog.pg_locks
                WHERE locktype = 'relation' AND granted AND pid IS DISTINCT FROM pg_catalog.pg_backend_pid()
                    AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
                    AND relation IN (SELECT own.oid UNION SELECT relid FROM pg_catalog.pg_partition_tree(own.oid));
            RAISE EXCEPTION 'The table % is in use by %. Wait for it or end it, then repeat; nothing was changed',
                own.relname, pg_temp.describe(holders) USING ERRCODE = 'lock_not_available';
        END;
    END LOOP;
END $$;

-- PostgreSQL never takes back a number that a sequence gave away, unless the sequence itself changed
-- in the same transaction. So each one is set to what it is.
CREATE OR REPLACE FUNCTION pg_temp.keep_sequences() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    own RECORD;
BEGIN
    FOR own IN SELECT relname, seqincrement FROM pg_catalog.pg_sequence JOIN pg_catalog.pg_class ON oid = seqrelid
        WHERE relnamespace = 'public'::regnamespace AND pg_catalog.pg_get_userbyid(relowner) = current_user LOOP
        EXECUTE format('ALTER SEQUENCE public.%I INCREMENT BY %s', own.relname, own.seqincrement);
    END LOOP;
END $$;

-- The tables and columns as they are now.
CREATE OR REPLACE FUNCTION pg_temp.parts() RETURNS JSONB LANGUAGE sql AS $$
    SELECT COALESCE(jsonb_object_agg(relname, columns), '{}') FROM (
        SELECT relname, jsonb_agg(attname) AS columns FROM pg_catalog.pg_class
            JOIN pg_catalog.pg_attribute ON attrelid = pg_class.oid AND attnum > 0 AND NOT attisdropped
        WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') GROUP BY relname) AS own
$$;

-- What a trial run says at its end.
CREATE OR REPLACE FUNCTION pg_temp.report() RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN
    RETURN (WITH state AS (
        SELECT current_setting('permesi_upgrade.before')::jsonb AS old, pg_temp.parts() AS new
    ), changes AS (
        SELECT 'New tables' AS what, 1 AS place, name FROM state, jsonb_object_keys(new) AS name WHERE NOT old ? name
        UNION ALL SELECT 'Removed tables', 2, name FROM state, jsonb_object_keys(old) AS name WHERE NOT new ? name
        UNION ALL SELECT 'New columns', 3, relation||'.'||name FROM state, jsonb_each(new) AS own(relation, columns),
            jsonb_array_elements_text(columns) AS name WHERE old ? relation AND NOT old->relation ? name
        UNION ALL SELECT 'Removed columns', 4, relation||'.'||name FROM state, jsonb_each(old) AS own(relation, columns),
            jsonb_array_elements_text(columns) AS name WHERE new ? relation AND NOT new->relation ? name
    )
    SELECT format('The upgrade works here. It takes the schema from revision %s to %s and took %s seconds.',
        current_setting('permesi_upgrade.found'), (SELECT max(revision) FROM public.schema_revisions),
        round(extract(epoch FROM clock_timestamp() - transaction_timestamp()), 1))
        ||COALESCE((SELECT string_agg(line, '' ORDER BY place) FROM (
            SELECT place, E'\n'||what||': '||string_agg(name, ', ' ORDER BY name) AS line FROM changes GROUP BY what, place) AS lines), ''));
END $$;
SELECT pg_catalog.set_config('permesi_upgrade.before', pg_temp.parts()::text, true) \g /dev/null
