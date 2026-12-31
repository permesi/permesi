-- Names of the databases and roles one bootstrap run is about.
--
-- One PostgreSQL cluster can serve further instances of Permesi and Genesis. Pass
-- `-v instance=<name>` to the scripts that start in the `postgres` database (00_init.sql,
-- cron_jobs.sql, check.sql); without it they work on the first instance and its unprefixed
-- names. Scripts that run inside a service database take the name from that database.
--
-- The name has no underscore, so no two instances can arrive at the same object name.
\if :{?instance}
\else
\set instance ''
\endif
SELECT pg_catalog.set_config('permesi_bootstrap.instance', :'instance', false) \g /dev/null
DO $$
DECLARE
    instance text := pg_catalog.current_setting('permesi_bootstrap.instance');
    prefix text := CASE WHEN instance = '' THEN '' ELSE instance || '_' END;
    generated text;
BEGIN
    IF instance = '' THEN RETURN; END IF;
    -- The name also becomes an OpenBao namespace and an OpenTofu workspace.
    IF instance !~ '^[a-z][a-z0-9]{0,15}$'
        OR instance IN ('pg','default','permesi','genesis','openbao','root','sys','audit','auth',
            'cubbyhole','identity','secret','transit','database') THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'The instance name needs 1 to 16 lowercase letters and digits, starting with a letter, and must not be a reserved name';
    END IF;
    -- PostgreSQL cuts a longer name off, which could make it another object's name.
    FOREACH generated IN ARRAY ARRAY[prefix || 'permesi', prefix || 'genesis',
        'openbao_' || prefix || 'permesi', 'openbao_' || prefix || 'genesis',
        prefix || 'permesi_runtime', prefix || 'genesis_runtime', prefix || 'permesi_schema_owner',
        prefix || 'permesi_cleanup', prefix || 'genesis_cleanup',
        prefix || 'genesis_tokens_rollover', prefix || 'permesi_cleanup_expired_tokens'] LOOP
        IF pg_catalog.octet_length(generated) > 63 THEN
            RAISE EXCEPTION 'The name % is longer than PostgreSQL allows', generated;
        END IF;
    END LOOP;
END $$;
SELECT prefix || 'permesi' AS permesi_db, prefix || 'genesis' AS genesis_db,
    'openbao_' || prefix || 'permesi' AS permesi_owner, 'openbao_' || prefix || 'genesis' AS genesis_owner,
    prefix || 'permesi_runtime' AS permesi_runtime, prefix || 'genesis_runtime' AS genesis_runtime
FROM (SELECT CASE WHEN :'instance' = '' THEN '' ELSE :'instance' || '_' END AS prefix) AS chosen \gset
