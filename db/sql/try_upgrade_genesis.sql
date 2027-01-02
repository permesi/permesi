-- Tries the upgrade of an existing Genesis database. It never upgrades: no definitions or rows change.
--
-- Run it as the schema owner, as upgrade_genesis.sql:
--
--   psql -X -w "host=<host> dbname=genesis user=openbao_genesis sslmode=verify-full" \
--       -f db/sql/try_upgrade_genesis.sql
--
-- By itself it makes only the first checks, and Genesis can keep running. With -v offline=yes before
-- -f it does the whole upgrade and undoes it. That locks every table until it ends, so say it only
-- for a restored copy, which is better, or when every Genesis is stopped. Anything else than this exact
-- option gets the first checks. The last lines of the output say which of the two ran.

\set ON_ERROR_STOP on
-- With this mode every way through the file ends with a ROLLBACK.
\set upgrade_mode trial
\ir upgrade_genesis_body.sql
\unset upgrade_mode
