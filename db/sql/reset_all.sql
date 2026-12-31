-- Reset script for local/dev/test environments.
--
-- WARNING: This destroys ALL data, schemas, and roles created by the Permesi
-- bootstrap scripts. It is not reversible.
--
-- Run as a Postgres superuser against the `postgres` database:
--   psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/reset_all.sql
--
-- This will:
--   - Terminate active connections to the `genesis` and `permesi` databases.
--   - Drop the `genesis` and `permesi` databases.
--   - Drop the OpenBao root roles, the runtime roles and the roles of separate_owner.sql and cleanup_role.sql.
--
-- Further instances (00_init.sql with `-v instance=<name>`) are not touched.

\set ON_ERROR_STOP 1
\if :{?instance}
DO $$ BEGIN RAISE EXCEPTION 'reset_all.sql removes the first instance only: run it without a name'; END $$;
\endif

\echo 'Resetting Permesi databases and roles...'

SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE datname IN ('genesis', 'permesi')
  AND pid <> pg_backend_pid();

SELECT format('DROP DATABASE %I', 'genesis')
WHERE EXISTS (SELECT 1 FROM pg_database WHERE datname = 'genesis')\gexec

SELECT format('DROP DATABASE %I', 'permesi')
WHERE EXISTS (SELECT 1 FROM pg_database WHERE datname = 'permesi')\gexec

SELECT format('DROP ROLE %I', 'genesis_runtime')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'genesis_runtime')\gexec

SELECT format('DROP ROLE %I', 'permesi_runtime')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'permesi_runtime')\gexec

SELECT format('DROP ROLE %I', 'permesi_schema_owner')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'permesi_schema_owner')\gexec

SELECT format('DROP ROLE %I', rolname)
FROM pg_roles WHERE rolname IN ('permesi_cleanup', 'genesis_cleanup')\gexec

-- 00_init.sql lets them connect to this database.
SELECT format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), rolname)
FROM pg_roles WHERE rolname IN ('openbao_genesis', 'openbao_permesi')\gexec

SELECT format('DROP ROLE %I', 'openbao_genesis')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_genesis')\gexec

SELECT format('DROP ROLE %I', 'openbao_permesi')
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openbao_permesi')\gexec

\echo 'Reset complete.'
