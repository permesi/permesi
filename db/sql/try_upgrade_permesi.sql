-- Tries the upgrade of an existing Permesi database. It never upgrades: no definitions or rows change.
--
-- Run it as the schema owner, as upgrade_permesi.sql:
--
--   psql -X -w "host=<host> dbname=permesi user=openbao_permesi sslmode=verify-full" \
--       -f db/sql/try_upgrade_permesi.sql
--
-- By itself it makes only the first checks, and Permesi can keep running. With -v offline=yes before
-- -f it does the whole upgrade and undoes it. That locks every table until it ends, so say it only
-- for a restored copy, which is better, or when every Permesi is stopped. Anything else than this exact
-- option gets the first checks. The last lines of the output say which of the two ran.

-- upgrade_permesi.sql ends with a ROLLBACK as soon as this variable exists, whatever its value is.
\set ON_ERROR_STOP on
\set trial_run on
\ir upgrade_permesi.sql
\unset trial_run
