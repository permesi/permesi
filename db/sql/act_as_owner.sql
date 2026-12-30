-- After separate_owner.sql a role of their own owns the Permesi tables. What the schema files create
-- has to belong to it too, so the rest of this session acts as that role. Without it nothing changes.
SELECT pg_catalog.format('SET ROLE %I', owner.rolname)
FROM pg_catalog.pg_class AS relation JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
WHERE relation.oid = pg_catalog.to_regclass('public.users')
    AND owner.rolname ~ '^([a-z][a-z0-9]{0,15}_)?permesi_schema_owner$'
    AND pg_catalog.pg_has_role(owner.oid, 'SET') \gexec
