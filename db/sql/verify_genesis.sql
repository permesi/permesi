-- Genesis schema verification. It only reads, so it can run at any time as the schema owner, also
-- while Genesis is serving.
--
-- The revision is the only row it reads. With `catalog_only` set it looks at system catalogs only.

\if :{?catalog_only}
\else
DO $$ BEGIN
    IF (SELECT max(revision) FROM public.schema_revisions) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'unexpected Genesis schema revision';
    END IF;
END $$;
\endif

DO $$
DECLARE
    runtime TEXT := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)genesis$'),'')
        ||'genesis_runtime';
    owner OID;
    object REGCLASS;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_partitioned_table
            WHERE partrelid = 'public.tokens'::regclass AND partstrat = 'r')
        OR NOT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid = 'public.tokens'::regclass
            AND contype = 'p' AND pg_catalog.pg_get_constraintdef(oid) = 'PRIMARY KEY (id, created_at)')
        OR NOT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid = 'public.tokens'::regclass
            AND contype = 'f' AND confrelid = 'public.clients'::regclass AND confdeltype = 'c')
        OR NOT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid = 'public.clients'::regclass
            AND contype = 'u' AND pg_catalog.pg_get_constraintdef(oid) = 'UNIQUE (uuid)') THEN
        RAISE EXCEPTION 'invalid Genesis tables';
    END IF;
    SELECT relowner INTO owner FROM pg_catalog.pg_class WHERE oid = 'public.tokens'::regclass;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_proc
        WHERE oid = to_regprocedure('public.genesis_tokens_rollover(integer,integer)')
            AND prosecdef AND proowner = owner AND proconfig @> ARRAY['search_path=public, pg_temp']) THEN
        RAISE EXCEPTION 'invalid Genesis partition maintenance';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = runtime) THEN
        RETURN;
    END IF;
    -- The service finds a client and appends a receipt. It changes or deletes nothing.
    IF NOT has_table_privilege(runtime, 'public.schema_revisions', 'SELECT')
        OR NOT has_column_privilege(runtime, 'public.clients', 'uuid', 'SELECT')
        OR has_column_privilege(runtime, 'public.clients', 'name', 'SELECT')
        OR NOT has_column_privilege(runtime, 'public.tokens', 'client_id', 'INSERT')
        OR has_column_privilege(runtime, 'public.tokens', 'created_at', 'INSERT')
        OR has_column_privilege(runtime, 'public.tokens', 'ip_address', 'SELECT')
        OR has_function_privilege(runtime, 'public.genesis_tokens_rollover(integer,integer)', 'EXECUTE') THEN
        RAISE EXCEPTION 'invalid Genesis runtime privileges';
    END IF;
    FOR object IN SELECT oid::regclass FROM pg_catalog.pg_class
        WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') LOOP
        IF has_table_privilege(runtime, object, 'DELETE') OR has_table_privilege(runtime, object, 'TRUNCATE')
            OR has_any_column_privilege(runtime, object, 'UPDATE')
            OR (object <> 'public.tokens'::regclass AND has_any_column_privilege(runtime, object, 'INSERT')) THEN
            RAISE EXCEPTION 'invalid Genesis runtime privileges on %', object;
        END IF;
    END LOOP;
END $$;
