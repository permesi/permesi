-- What upgrade_permesi_body.sql and upgrade_genesis_body.sql share: their options, their locks and the report
-- of a trial. Everything here ends with the session or is undone with the transaction.
--
-- The file that somebody runs sets `upgrade_mode`, so nobody can ask for a trial in another way and get
-- an upgrade, or the other way round.

\if :{?upgrade_mode}
\else
    DO $$ BEGIN
        RAISE EXCEPTION 'This file is only a part: run upgrade_permesi.sql or upgrade_genesis.sql, nothing was changed';
    END $$;
\endif
SELECT :'upgrade_mode' <> 'upgrade' AS trial_run \gset
\if :{?trial}
    DO $$ BEGIN
        RAISE EXCEPTION 'There is no option trial: run try_upgrade_permesi.sql or try_upgrade_genesis.sql, nothing was changed';
    END $$;
\endif
\if :{?time_limit}
\else
    \set time_limit 10min
\endif
\if :{?offline}
    \if :trial_run
    \else
        DO $$ BEGIN
            RAISE EXCEPTION 'The option offline belongs to a trial: run try_upgrade_permesi.sql or try_upgrade_genesis.sql, or leave it out for the real upgrade, nothing was changed';
        END $$;
    \endif
\else
    \set offline no
\endif
\set mode upgrade
\if :trial_run
    -- Anything but this one word, also one that is spelled wrong, gets the first checks only.
    SELECT CASE WHEN :'offline' = 'yes' THEN 'full trial' ELSE 'first checks' END AS mode \gset
\endif
SELECT :'mode' = 'first checks' AS first_checks \gset

BEGIN;
-- The server ends the session then, and nothing of the upgrade stays. It is shorter than the 15
-- minutes that a login from OpenBao lasts.
SET LOCAL transaction_timeout = :'time_limit';
-- Something else that still uses the tables must not keep this waiting for ever.
SET LOCAL lock_timeout = '10s';
SELECT pg_catalog.set_config('permesi_upgrade.mode', :'mode', true) \g /dev/null

-- A name that somebody else chose, as one short line of plain characters.
CREATE OR REPLACE FUNCTION pg_temp.plain(name TEXT) RETURNS TEXT LANGUAGE sql AS $$
    SELECT string_agg(CASE WHEN letter COLLATE "C" ~ '^[ -~]$' THEN letter
        ELSE '\x'||encode(convert_to(letter, 'UTF8'), 'hex') END, '' ORDER BY place)
        ||CASE WHEN length(name) > 63 THEN '...' ELSE '' END
    FROM string_to_table(left(name, 63), NULL) WITH ORDINALITY AS part(letter, place)
$$;

-- Who holds the locks of these processes. Never their statements, which can contain private data.
CREATE OR REPLACE FUNCTION pg_temp.describe(processes INTEGER[]) RETURNS TEXT LANGUAGE sql AS $$
    SELECT COALESCE(string_agg(CASE WHEN process IS NULL THEN 'a prepared transaction, see pg_prepared_xacts'
        ELSE format('process %s of %s%s', process, COALESCE(pg_temp.plain(usename::text), 'PostgreSQL itself'),
            COALESCE(' ('||pg_temp.plain(NULLIF(application_name, ''))||')', '')) END, ', ' ORDER BY process)
            FILTER (WHERE place <= 5)||CASE WHEN count(*) > 5 THEN format(' and %s more', count(*) - 5) ELSE '' END,
        'something that has just ended')
    FROM (SELECT process, row_number() OVER (ORDER BY process) AS place
            FROM (SELECT DISTINCT unnest(processes) AS process) AS each) AS holder
        LEFT JOIN pg_catalog.pg_stat_activity ON pid = process
$$;

-- Who uses this table or sequence.
CREATE OR REPLACE FUNCTION pg_temp.users_of(relation OID) RETURNS TEXT LANGUAGE sql AS $$
    SELECT pg_temp.describe(array_agg(pid)) FROM pg_catalog.pg_locks
        WHERE locktype = 'relation' AND granted AND pid IS DISTINCT FROM pg_catalog.pg_backend_pid()
            AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
            AND pg_locks.relation IN (SELECT users_of.relation
                UNION SELECT relid FROM pg_catalog.pg_partition_tree(users_of.relation))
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
BEGIN
    FOR own IN SELECT oid, relname FROM pg_catalog.pg_class
        WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p')
            AND pg_catalog.pg_get_userbyid(relowner) = current_user ORDER BY oid LOOP
        BEGIN
            EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', own.relname);
        EXCEPTION WHEN lock_not_available THEN
            RAISE EXCEPTION 'The table % is in use by %. Wait for it or end it, then repeat; nothing was changed',
                pg_temp.plain(own.relname), pg_temp.users_of(own.oid) USING ERRCODE = 'lock_not_available';
        END;
    END LOOP;
END $$;

-- PostgreSQL never takes back a number that a sequence gave away, unless the sequence itself changed
-- in the same transaction. So each one is set to what it is. Only its owner can do that.
CREATE OR REPLACE FUNCTION pg_temp.sequences() RETURNS TABLE (id OID, place TEXT, step BIGINT, kept BOOLEAN)
LANGUAGE sql AS $$
    SELECT seqrelid, format('%I.%I', nspname, relname), seqincrement,
        pg_catalog.pg_has_role(relowner, 'USAGE') AND pg_catalog.has_schema_privilege(relnamespace, 'USAGE')
    FROM pg_catalog.pg_sequence JOIN pg_catalog.pg_class ON pg_class.oid = seqrelid
        JOIN pg_catalog.pg_namespace ON pg_namespace.oid = relnamespace
    WHERE relpersistence <> 't'
$$;

-- A real upgrade keeps those in public, and goes on without one that is in use. A full trial keeps
-- all of them.
CREATE OR REPLACE FUNCTION pg_temp.keep_sequences(everywhere BOOLEAN) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    own RECORD;
BEGIN
    FOR own IN SELECT * FROM pg_temp.sequences() JOIN pg_catalog.pg_class ON oid = id
        WHERE kept AND (everywhere OR relnamespace = 'public'::regnamespace) ORDER BY id LOOP
        BEGIN
            EXECUTE format('ALTER SEQUENCE %s INCREMENT BY %s', own.place, own.step);
        EXCEPTION WHEN lock_not_available THEN
            IF everywhere THEN
                RAISE EXCEPTION 'The sequence % is in use by %. Wait for it or end it, then repeat; nothing was changed',
                    pg_temp.plain(own.place), pg_temp.users_of(own.id) USING ERRCODE = 'lock_not_available';
            END IF;
        END;
    END LOOP;
END $$;

-- Defaults and triggers that an operator added can move a sequence of somebody else, which the end
-- of a trial would not undo. Those of an extension count only if a column uses them.
CREATE OR REPLACE FUNCTION pg_temp.refuse_other_sequences() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    others TEXT;
BEGIN
    SELECT string_agg(pg_temp.plain(place), ', ' ORDER BY place) INTO others FROM pg_temp.sequences()
        WHERE NOT kept AND (NOT EXISTS (SELECT FROM pg_catalog.pg_depend
                WHERE classid = 'pg_catalog.pg_class'::regclass AND objid = id AND deptype = 'e')
            OR EXISTS (SELECT FROM pg_catalog.pg_depend WHERE classid = 'pg_catalog.pg_attrdef'::regclass
                AND refclassid = 'pg_catalog.pg_class'::regclass AND refobjid = id));
    IF others IS NOT NULL THEN
        RAISE EXCEPTION 'The full trial was not started, because it could move sequences that it cannot set back: %. On a restored copy, make % the owner of them, or of the tables that they belong to, first', others, current_user;
    END IF;
END $$;

-- The tables and columns as they are now.
CREATE OR REPLACE FUNCTION pg_temp.parts() RETURNS JSONB LANGUAGE sql AS $$
    SELECT COALESCE(jsonb_object_agg(relname, columns), '{}') FROM (
        SELECT relname, jsonb_agg(attname) AS columns FROM pg_catalog.pg_class
            JOIN pg_catalog.pg_attribute ON attrelid = pg_class.oid AND attnum > 0 AND NOT attisdropped
        WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') GROUP BY relname) AS own
$$;

-- What a full trial says at its end.
CREATE OR REPLACE FUNCTION pg_temp.report() RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN
    RETURN (WITH state AS (
        SELECT current_setting('permesi_upgrade.before')::jsonb AS old, pg_temp.parts() AS new
    ), changes AS (
        SELECT 'New tables' AS what, 1 AS place, pg_temp.plain(name) AS name FROM state, jsonb_object_keys(new) AS name WHERE NOT old ? name
        UNION ALL SELECT 'Removed tables', 2, pg_temp.plain(name) FROM state, jsonb_object_keys(old) AS name WHERE NOT new ? name
        UNION ALL SELECT 'New columns', 3, pg_temp.plain(relation)||'.'||pg_temp.plain(name) FROM state, jsonb_each(new) AS own(relation, columns),
            jsonb_array_elements_text(columns) AS name WHERE old ? relation AND NOT old->relation ? name
        UNION ALL SELECT 'Removed columns', 4, pg_temp.plain(relation)||'.'||pg_temp.plain(name) FROM state, jsonb_each(old) AS own(relation, columns),
            jsonb_array_elements_text(columns) AS name WHERE new ? relation AND NOT new->relation ? name
    )
    SELECT format('The upgrade works here. It takes the schema from revision %s to %s and took %s seconds.',
        current_setting('permesi_upgrade.found'), (SELECT max(revision) FROM public.schema_revisions),
        round(extract(epoch FROM clock_timestamp() - transaction_timestamp()), 1))
        ||COALESCE((SELECT string_agg(line, '' ORDER BY place) FROM (
            SELECT place, E'\n'||what||': '||string_agg(name, ', ' ORDER BY name) AS line FROM changes GROUP BY what, place) AS lines), ''));
END $$;
SELECT pg_catalog.set_config('permesi_upgrade.before', pg_temp.parts()::text, true) \g /dev/null
\if :first_checks
    -- From here on PostgreSQL itself refuses every change.
    SET TRANSACTION READ ONLY;
\endif
