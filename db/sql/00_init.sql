-- Canonical PostgreSQL bootstrap for fresh and current-format clusters.
--
-- Start as the cluster administrator; apply application SQL as separately
-- authenticated database owners.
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

-- Guard against concurrent init runs (entrypoint + `just postgres`).
SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtext('permesi-initdb')::bigint);

-- Check an existing database before bootstrap changes cluster roles or either
-- service database. Only inspect catalogs, never execute owner-defined code.
SELECT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname='permesi') AS inspect_permesi \gset
\if :inspect_permesi
\connect permesi :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
DO $$ BEGIN
    IF to_regclass('public.email_outbox') IS NOT NULL AND (
        EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.email_outbox')
                AND attname='payload_json' AND NOT attisdropped)
        OR NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.email_outbox')
                       AND attname='sealed_payload' AND atttypid='bytea'::regtype AND NOT attisdropped)
    ) THEN
        RAISE EXCEPTION 'Unsupported email outbox layout: provision a fresh database';
    END IF;
END $$;
\connect postgres :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtext('permesi-initdb')::bigint);
\endif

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
BEGIN
    IF pg_catalog.lower(pg_catalog.btrim(permesi_password)) IN ('', 'change-me')
        OR pg_catalog.lower(pg_catalog.btrim(genesis_password)) IN ('', 'change-me')
        OR permesi_password = genesis_password THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'Distinct nonempty non-placeholder database owner passwords are required';
    END IF;

    -- Existing passwords are managed separately; bootstrap is not rotation.
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_permesi') THEN
            EXECUTE pg_catalog.format('CREATE ROLE openbao_permesi WITH LOGIN PASSWORD %L CREATEROLE',
                                      permesi_password);
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_genesis') THEN
            EXECUTE pg_catalog.format('CREATE ROLE openbao_genesis WITH LOGIN PASSWORD %L CREATEROLE',
                                      genesis_password);
        END IF;
    EXCEPTION WHEN OTHERS THEN
        -- Dynamic SQL may be in the original diagnostic. Keep only its code.
        RAISE EXCEPTION USING ERRCODE = SQLSTATE, MESSAGE = 'Database owner role creation failed';
    END;
END $$;
COMMIT;

-- Validate roles before any membership or database-ownership mutation.
SELECT pg_catalog.format('CREATE ROLE %I NOLOGIN', 'genesis_runtime')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'genesis_runtime')\gexec
SELECT pg_catalog.format('CREATE ROLE %I NOLOGIN', 'permesi_runtime')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'permesi_runtime')\gexec
\ir bootstrap_ownership.sql

-- Allow OpenBao to terminate sessions during lease revocation (non-superuser).
GRANT pg_signal_backend TO openbao_permesi;
GRANT pg_signal_backend TO openbao_genesis;

SELECT pg_catalog.format('CREATE DATABASE %I', 'genesis')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'genesis')\gexec

SELECT pg_catalog.format('CREATE DATABASE %I', 'permesi')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'permesi')\gexec

-- Ensure the databases are owned by the OpenBao root users.
ALTER DATABASE genesis OWNER TO openbao_genesis;
ALTER DATABASE permesi OWNER TO openbao_permesi;

-- Prevent cross-database access via the default PUBLIC grants.
REVOKE ALL ON DATABASE genesis FROM PUBLIC;
REVOKE ALL ON DATABASE permesi FROM PUBLIC;
-- This bootstrap owns the dedicated cluster's maintenance and template ACLs.
-- Role creation and revocation connect to postgres, outside the edge database cap.
REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO openbao_genesis, openbao_permesi;
\if :{?genesis_connection_limit}
\else
\set genesis_connection_limit 32
\endif
CREATE TEMP TABLE genesis_capacity (cap integer NOT NULL CHECK (cap > 0));
INSERT INTO pg_temp.genesis_capacity VALUES (:'genesis_connection_limit'::integer);
SELECT pg_catalog.format('ALTER DATABASE genesis CONNECTION LIMIT %s', cap) FROM pg_temp.genesis_capacity\gexec
DROP TABLE pg_temp.genesis_capacity;
DO $$ BEGIN
    IF (SELECT datconnlimit FROM pg_database WHERE datname='genesis') <= 0 THEN
        RAISE EXCEPTION 'Genesis requires a positive aggregate connection limit';
    END IF;
END $$;
GRANT CONNECT ON DATABASE genesis TO openbao_genesis;
GRANT CONNECT ON DATABASE permesi TO openbao_permesi;

SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtext('permesi-initdb')::bigint);

-- Administrator passes only inspect catalogs and transfer ownership under a pinned path.
-- Application DDL/DML runs in a fresh owner-authenticated connection: SET ROLE would
-- retain an administrator session identity that an owner-controlled trigger could restore.
\connect genesis :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
GRANT genesis_runtime TO openbao_genesis WITH ADMIN OPTION;
COMMIT;

\connect genesis openbao_genesis
SET search_path = public, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint);
\ir 01_genesis.sql
COMMIT;

\connect genesis :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('genesis-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
COMMIT;

\connect permesi :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
GRANT permesi_runtime TO openbao_permesi WITH ADMIN OPTION;
COMMIT;

\connect permesi openbao_permesi
SET search_path = public, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint);
\ir 02_permesi.sql
COMMIT;
-- Verification exercises application code, so it also runs as the authenticated owner.
\ir verify_permesi.sql

\connect permesi :bootstrap_admin
SET search_path = pg_catalog, pg_temp;
BEGIN;
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('permesi-schema-bootstrap')::bigint);
\ir bootstrap_ownership.sql
COMMIT;
