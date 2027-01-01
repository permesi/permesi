-- Canonical PostgreSQL bootstrap for fresh and current-format clusters.
--
-- Start as the cluster administrator; apply application SQL as separately
-- authenticated database owners.
--
-- `-v instance=<name>` creates a further instance beside an existing one; see instance.sql.
--
-- `CREATE DATABASE` can't run inside a transaction block, so we use `psql`'s `\gexec` to
-- conditionally emit and execute the statement.

\set ON_ERROR_STOP on
\set ECHO none
\set ECHO_HIDDEN off
\set SHOW_CONTEXT never
\set bootstrap_admin :USER
SET search_path = pg_catalog, pg_temp;
DO $$ BEGIN
    IF pg_catalog.current_database()<>'postgres' THEN
        RAISE EXCEPTION 'Start canonical bootstrap in the postgres maintenance database';
    END IF;
END $$;
\ir instance.sql

-- Guard against concurrent init runs (entrypoint + `just postgres`).
SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtext('permesi-initdb')::bigint);

-- Check an existing database before bootstrap changes cluster roles or either
-- service database. Only inspect catalogs, never execute owner-defined code.
SELECT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname=:'permesi_db') AS inspect_permesi \gset
\if :inspect_permesi
\connect :permesi_db :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
-- 02_permesi.sql refuses some of this as well, but only after ownership and grants were changed.
BEGIN;
SET LOCAL lock_timeout = '10s';
DO $$
DECLARE
    -- The revision that 02_permesi.sql in this directory brings.
    target CONSTANT INTEGER := 11;
    revisions oid := to_regclass('public.schema_revisions');
    found INTEGER;
BEGIN
    IF to_regclass('public.users') IS NOT NULL AND to_regclass('public.application_users') IS NULL THEN
        RAISE EXCEPTION 'This database belongs to Permesi 0.6 or older: 0.7.0 starts with a new, empty database';
    END IF;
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
                    AND NOT c.relrowsecurity AND NOT c.relhasrules AND NOT c.relhassubclass
                    AND a.attname = 'revision' AND a.atttypid = 'int4'::regtype AND a.attgenerated = '')
            OR EXISTS (SELECT FROM pg_index WHERE indrelid = revisions AND (indexprs IS NOT NULL OR indpred IS NOT NULL))
            OR EXISTS (SELECT FROM pg_statistic_ext WHERE stxrelid = revisions) THEN
            RAISE EXCEPTION 'The table schema_revisions of this database is not the one of Permesi';
        END IF;
        SELECT max(revision) INTO found FROM ONLY public.schema_revisions;
    END IF;
    IF found IS NULL AND to_regclass('public.users') IS NOT NULL THEN
        RAISE EXCEPTION 'The schema of this database is unknown: it has the tables of Permesi but no revision';
    END IF;
    IF found < target THEN
        RAISE EXCEPTION 'This database has schema revision %, older than %: stop Permesi and upgrade it with upgrade_permesi.sql, nothing was changed', found, target;
    ELSIF found > target THEN
        RAISE EXCEPTION 'This database has schema revision %, newer than %: use the SQL of the release that made it, nothing was changed', found, target;
    END IF;
END $$;
COMMIT;
\connect postgres :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtext('permesi-initdb')::bigint);
\endif

-- A reconnect forgets the setting the blocks below read the instance name from.
SELECT pg_catalog.set_config('permesi_bootstrap.instance', :'instance', false) \g /dev/null

-- Further instances join a cluster that may hold anything: take over nothing that only
-- happens to have one of their names. Runs before the first object is created.
DO $$
DECLARE
    instance text := pg_catalog.current_setting('permesi_bootstrap.instance');
    service text;
BEGIN
    IF instance = '' THEN RETURN; END IF;
    FOREACH service IN ARRAY ARRAY['permesi','genesis'] LOOP
        IF EXISTS (SELECT 1 FROM pg_database WHERE datname = instance || '_' || service) THEN
            IF NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = instance || '_' || service
                AND pg_get_userbyid(datdba) = 'openbao_' || instance || '_' || service) THEN
                RAISE EXCEPTION 'The database %_% exists and is not of this instance', instance, service;
            END IF;
        ELSIF EXISTS (SELECT 1 FROM pg_auth_members AS held
            JOIN pg_roles AS runtime ON runtime.oid = held.roleid
            JOIN pg_roles AS holder ON holder.oid = held.member
            WHERE runtime.rolname = instance || '_' || service || '_runtime'
                AND holder.rolname <> 'openbao_' || instance || '_' || service AND NOT holder.rolsuper) THEN
            RAISE EXCEPTION 'The role %_%_runtime is already in use', instance, service;
        -- An interrupted bootstrap leaves roles that own nothing and may do nothing yet.
        ELSIF EXISTS (SELECT 1 FROM pg_shdepend AS used JOIN pg_roles AS role ON role.oid = used.refobjid
            WHERE used.refclassid = 'pg_authid'::regclass AND used.classid <> 'pg_auth_members'::regclass
                AND role.rolname IN ('openbao_' || instance || '_' || service, instance || '_' || service || '_runtime'))
            OR EXISTS (SELECT 1 FROM pg_auth_members AS held
                JOIN pg_roles AS granted ON granted.oid = held.roleid
                JOIN pg_roles AS holder ON holder.oid = held.member
                WHERE holder.rolname = instance || '_' || service || '_runtime'
                    OR (holder.rolname = 'openbao_' || instance || '_' || service
                        AND granted.rolname NOT IN (instance || '_' || service || '_runtime', 'pg_signal_backend'))
                    OR (granted.rolname = 'openbao_' || instance || '_' || service AND NOT holder.rolsuper)) THEN
            RAISE EXCEPTION 'A role of %_% already owns or may use something else', instance, service;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_' || instance || '_' || service
                AND (rolsuper OR rolbypassrls OR rolreplication OR rolcreatedb OR NOT rolcanlogin OR NOT rolcreaterole))
            OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname = instance || '_' || service || '_runtime'
                AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
            OR EXISTS (SELECT 1 FROM pg_auth_members AS held JOIN pg_roles AS runtime ON runtime.oid = held.member
                WHERE runtime.rolname = instance || '_' || service || '_runtime')
            -- The logins that OpenBao creates later are the only other roles an owner may hold,
            -- and the roles of separate_owner.sql and cleanup_role.sql.
            OR EXISTS (SELECT 1 FROM pg_auth_members AS held JOIN pg_roles AS granted ON granted.oid = held.roleid
                JOIN pg_roles AS holder ON holder.oid = held.member
                WHERE holder.rolname = 'openbao_' || instance || '_' || service AND NOT granted.rolcanlogin
                    AND granted.rolname NOT IN (instance || '_' || service || '_runtime',
                        instance || '_' || service || '_cleanup', instance || '_permesi_schema_owner', 'pg_signal_backend')) THEN
            RAISE EXCEPTION 'A role of %_% exists with other rights than this instance needs', instance, service;
        END IF;
    END LOOP;
END $$;

-- Clear any caller-supplied psql values; \getenv leaves its target unchanged
-- when the environment variable is missing. Bind the pair, never paste it into
-- query text, and use SQL literal quoting for dynamic CREATE ROLE.
\set permesi_owner_password
\set genesis_owner_password
\getenv permesi_owner_password PERMESI_DB_OWNER_PASSWORD
\getenv genesis_owner_password GENESIS_DB_OWNER_PASSWORD
BEGIN;
SET LOCAL log_statement = 'none';
SET LOCAL log_min_duration_statement = -1;
SET LOCAL log_min_duration_sample = -1;
SET LOCAL log_transaction_sample_rate = 0;
SET LOCAL log_parameter_max_length = 0;
SET LOCAL log_parameter_max_length_on_error = 0;
SET LOCAL log_min_error_statement = 'panic';
SET LOCAL log_min_messages = 'panic';
SET LOCAL password_encryption = 'scram-sha-256';
SELECT pg_catalog.set_config('permesi_bootstrap.permesi_owner_password', $1, true) IS NOT NULL
   AND pg_catalog.set_config('permesi_bootstrap.genesis_owner_password', $2, true) IS NOT NULL
    AS bootstrap_inputs_loaded
\bind :permesi_owner_password :genesis_owner_password
\gset
\unset permesi_owner_password
\unset genesis_owner_password
\unset bootstrap_inputs_loaded
DO $$
DECLARE
    permesi_password text := pg_catalog.current_setting('permesi_bootstrap.permesi_owner_password');
    genesis_password text := pg_catalog.current_setting('permesi_bootstrap.genesis_owner_password');
    prefix text := CASE WHEN pg_catalog.current_setting('permesi_bootstrap.instance') = '' THEN ''
        ELSE pg_catalog.current_setting('permesi_bootstrap.instance') || '_' END;
    permesi_owner text := 'openbao_' || prefix || 'permesi';
    genesis_owner text := 'openbao_' || prefix || 'genesis';
BEGIN
    IF pg_catalog.lower(pg_catalog.btrim(permesi_password)) IN ('', 'change-me')
        OR pg_catalog.lower(pg_catalog.btrim(genesis_password)) IN ('', 'change-me')
        OR permesi_password = genesis_password THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'Distinct nonempty non-placeholder database owner passwords are required';
    END IF;

    -- Existing passwords are managed separately; bootstrap is not rotation.
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = permesi_owner) THEN
            EXECUTE pg_catalog.format('CREATE ROLE %I WITH LOGIN PASSWORD %L CREATEROLE',
                                      permesi_owner, permesi_password);
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = genesis_owner) THEN
            EXECUTE pg_catalog.format('CREATE ROLE %I WITH LOGIN PASSWORD %L CREATEROLE',
                                      genesis_owner, genesis_password);
        END IF;
    EXCEPTION WHEN OTHERS THEN
        -- Dynamic SQL may be in the original diagnostic. Keep only its code.
        RAISE EXCEPTION USING ERRCODE = SQLSTATE, MESSAGE = 'Database owner role creation failed';
    END;
END $$;
COMMIT;

-- Validate roles before any membership or database-ownership mutation.
SELECT pg_catalog.format('CREATE ROLE %I NOLOGIN', :'genesis_runtime')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'genesis_runtime')\gexec
SELECT pg_catalog.format('CREATE ROLE %I NOLOGIN', :'permesi_runtime')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'permesi_runtime')\gexec
\ir bootstrap_ownership.sql

-- OpenBao ends the sessions of a login when it revokes the lease. The owner may do that for the
-- logins it created itself, because it inherits their rights, which are those of its own runtime
-- role. It cannot become one of them (no SET).
ALTER ROLE :"permesi_owner" SET createrole_self_grant = 'inherit';
ALTER ROLE :"genesis_owner" SET createrole_self_grant = 'inherit';

SELECT pg_catalog.format('CREATE DATABASE %I OWNER %I', :'genesis_db', :'genesis_owner')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'genesis_db')\gexec

SELECT pg_catalog.format('CREATE DATABASE %I OWNER %I', :'permesi_db', :'permesi_owner')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'permesi_db')\gexec

-- Ensure the databases are owned by the OpenBao root users.
ALTER DATABASE :"genesis_db" OWNER TO :"genesis_owner";
ALTER DATABASE :"permesi_db" OWNER TO :"permesi_owner";

-- Prevent cross-database access via the default PUBLIC grants.
REVOKE ALL ON DATABASE :"genesis_db" FROM PUBLIC;
REVOKE ALL ON DATABASE :"permesi_db" FROM PUBLIC;
-- This bootstrap owns the dedicated cluster's maintenance and template ACLs.
-- Role creation and revocation connect to postgres, outside the edge database cap.
REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO :"genesis_owner", :"permesi_owner";
-- One instance must not take the connections of the whole cluster. Each limit covers all replicas
-- together, with room for the old ones during an update, and for OpenBao and the scheduled jobs.
\if :{?genesis_connection_limit}
\else
\set genesis_connection_limit 32
\endif
\if :{?permesi_connection_limit}
\else
\set permesi_connection_limit 48
\endif
CREATE TEMP TABLE capacity (datname name NOT NULL, cap integer NOT NULL CHECK (cap > 0));
INSERT INTO pg_temp.capacity VALUES
    (:'genesis_db', :'genesis_connection_limit'::integer),
    (:'permesi_db', :'permesi_connection_limit'::integer);
SELECT pg_catalog.format('ALTER DATABASE %I CONNECTION LIMIT %s', datname, cap) FROM pg_temp.capacity\gexec
DROP TABLE pg_temp.capacity;
GRANT CONNECT ON DATABASE :"genesis_db" TO :"genesis_owner";
GRANT CONNECT ON DATABASE :"permesi_db" TO :"permesi_owner";

SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtext('permesi-initdb')::bigint);

-- Administrator passes only inspect catalogs and transfer ownership under a pinned path.
-- Application DDL/DML runs in a fresh owner-authenticated connection: SET ROLE would
-- retain an administrator session identity that an owner-controlled trigger could restore.
\connect :genesis_db :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
GRANT :"genesis_runtime" TO :"genesis_owner" WITH ADMIN OPTION;
COMMIT;

\connect :genesis_db :genesis_owner
SET search_path = public, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint);
\ir 01_genesis.sql
COMMIT;

\connect :genesis_db :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
COMMIT;

\connect :permesi_db :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
GRANT :"permesi_runtime" TO :"permesi_owner" WITH ADMIN OPTION;
COMMIT;

\connect :permesi_db :permesi_owner
SET search_path = public, pg_temp;
\ir act_as_owner.sql
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint);
\ir 02_permesi.sql
COMMIT;
-- Verification exercises application code, so it also runs as the authenticated owner.
\ir verify_permesi.sql

\connect :permesi_db :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
COMMIT;
