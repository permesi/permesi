-- Validate roles in postgres; transfer only application objects in this dedicated service database's public schema.
-- Run as the bootstrap administrator, inside the bootstrap transaction. Extension
-- members retain extension-managed ownership; system/shared objects are never reassigned.
-- Unexpected owners or privileged runtime roles abort rather than silently retaining authority.
DO $$
DECLARE
    service_owner name;
    runtime_role name;
    owner_id oid;
    runtime_id oid;
    -- The role of cleanup_role.sql, if there is one.
    cleanup_id oid;
    -- Owns the application objects: the service owner, or the role of separate_owner.sql.
    object_owner name;
    object_owner_id oid;
    config record;
    item record;
    -- Empty for the first instance. One run never judges or changes another instance.
    prefix text;
BEGIN
    -- Never invoke application overloads or use owner-controlled database defaults as administrator.
    PERFORM pg_catalog.set_config('search_path','pg_catalog, pg_temp',true);
    prefix := CASE WHEN pg_catalog.current_database()='postgres'
        THEN COALESCE(NULLIF(pg_catalog.current_setting('permesi_bootstrap.instance',true),'')||'_','')
        ELSE COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)(?:genesis|permesi)$'),'') END;
    IF pg_catalog.current_database() NOT IN ('postgres',prefix||'genesis',prefix||'permesi') THEN
        RAISE EXCEPTION 'Ownership bootstrap requires a dedicated service or maintenance database';
    END IF;
    FOR config IN SELECT * FROM (VALUES
        (prefix||'genesis','openbao_'||prefix||'genesis',prefix||'genesis_runtime',NULL),
        (prefix||'permesi','openbao_'||prefix||'permesi',prefix||'permesi_runtime',prefix||'permesi_schema_owner'))
            AS services(database_name,owner_name,runtime_name,schema_owner_name)
        WHERE pg_catalog.current_database() IN ('postgres',database_name)
    LOOP
        service_owner := config.owner_name;
        runtime_role := config.runtime_name;
        SELECT oid INTO STRICT owner_id FROM pg_catalog.pg_roles WHERE rolname=service_owner;
        SELECT oid INTO STRICT runtime_id FROM pg_catalog.pg_roles WHERE rolname=runtime_role;
        SELECT rolname,oid INTO object_owner,object_owner_id FROM pg_catalog.pg_roles
            WHERE rolname=config.schema_owner_name
            -- separate_owner.sql gives OpenBao the role. One that only has the name decides nothing.
            AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE roleid=pg_roles.oid AND member=owner_id);
        IF object_owner_id IS NULL THEN
            object_owner := service_owner;
            object_owner_id := owner_id;
        ELSIF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid=object_owner_id
            AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=object_owner_id) THEN
            RAISE EXCEPTION 'Schema owner has unexpected attributes or role memberships';
        END IF;
        SELECT oid INTO cleanup_id FROM pg_catalog.pg_roles WHERE rolname=config.database_name||'_cleanup'
            -- A login of that name is an ordinary login of the service.
            AND NOT rolcanlogin
            AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE roleid=pg_roles.oid AND member=owner_id);
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid=cleanup_id
            AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=cleanup_id) THEN
            RAISE EXCEPTION 'Cleanup role has unexpected attributes or role memberships';
        END IF;
        -- Only OpenBao's role and the logins it made hold it, and only OpenBao's role passes it on.
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members held JOIN pg_catalog.pg_roles holder ON holder.oid=held.member
            WHERE held.roleid=cleanup_id AND held.member<>owner_id
            AND (held.admin_option OR held.set_option OR NOT holder.rolcanlogin OR held.grantor<>owner_id)) THEN
            RAISE EXCEPTION 'Somebody else holds the cleanup role';
        END IF;
        IF pg_catalog.current_database()='postgres' AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba
            WHERE d.datname=config.database_name AND r.rolname NOT IN (service_owner,current_user,'postgres')) THEN
            RAISE EXCEPTION 'Service database has an unexpected owner';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid=owner_id
            AND (rolsuper OR rolbypassrls OR rolreplication OR rolcreatedb OR NOT rolcanlogin OR NOT rolcreaterole)) THEN
            RAISE EXCEPTION 'OpenBao database roles require non-superuser login and CREATEROLE attributes';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid=runtime_id
            AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=runtime_id) THEN
            RAISE EXCEPTION 'Runtime role has unexpected attributes or role memberships';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
            JOIN pg_catalog.pg_roles granted ON granted.oid=m.roleid
            WHERE m.member=owner_id AND m.roleid<>runtime_id AND m.roleid IS DISTINCT FROM cleanup_id
            AND (object_owner_id=owner_id OR m.roleid<>object_owner_id)
            -- CREATEROLE gives OpenBao ADMIN-only membership in the safe runtime logins it creates.
            -- With createrole_self_grant it also inherits their rights, to end their sessions.
            AND NOT (NOT m.set_option
                AND ((m.admin_option AND NOT m.inherit_option AND EXISTS (
                        SELECT 1 FROM pg_catalog.pg_roles grantor
                        WHERE grantor.oid=m.grantor AND grantor.rolsuper))
                    OR (m.inherit_option AND NOT m.admin_option AND m.grantor=owner_id))
                AND granted.rolcanlogin AND NOT granted.rolsuper AND NOT granted.rolcreaterole
                AND NOT granted.rolcreatedb AND NOT granted.rolreplication AND NOT granted.rolbypassrls
                AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members child
                    WHERE child.member=m.roleid AND child.roleid IN (runtime_id,object_owner_id,cleanup_id))
                -- A login of the service, of an upgrade or of the cleanup, never of two of them.
                AND (SELECT count(DISTINCT child.roleid) FROM pg_catalog.pg_auth_members child
                    WHERE child.member=m.roleid)=1)) THEN
            RAISE EXCEPTION 'OpenBao database owner has unexpected role memberships';
        END IF;
    END LOOP;
    -- The maintenance database pass validates roles before granting any authority.
    IF pg_catalog.current_database()='postgres' THEN RETURN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_database
        WHERE datname=pg_catalog.current_database() AND datdba=owner_id) THEN
        RAISE EXCEPTION 'Service database has an unexpected owner';
    END IF;
    EXECUTE pg_catalog.format('ALTER SCHEMA public OWNER TO %I', object_owner);
    REVOKE ALL ON SCHEMA public FROM PUBLIC;
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA public FROM %I',runtime_role);

    FOR item IN
        SELECT c.oid,c.relname,c.relkind,c.relowner,pg_catalog.pg_get_userbyid(c.relowner) AS old_owner
        FROM pg_catalog.pg_class c WHERE c.relnamespace='public'::regnamespace
        AND c.relkind IN ('r','p','S','v','m')
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
            WHERE d.classid='pg_catalog.pg_class'::regclass AND d.objid=c.oid AND d.deptype='e')
        ORDER BY c.relkind='S',c.oid
    LOOP
        IF item.old_owner NOT IN (service_owner,object_owner,current_user,'postgres') THEN
            RAISE EXCEPTION 'Application relation has an unexpected owner';
        END IF;
        IF item.relowner<>object_owner_id THEN
            EXECUTE pg_catalog.format('ALTER %s public.%I OWNER TO %I',
                CASE item.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW'
                    WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END,item.relname,object_owner);
        END IF;
    END LOOP;
    FOR item IN
        SELECT p.oid,p.proname,p.proowner,pg_catalog.pg_get_userbyid(p.proowner) AS old_owner,
            pg_catalog.pg_get_function_identity_arguments(p.oid) AS arguments
        FROM pg_catalog.pg_proc p WHERE p.pronamespace='public'::regnamespace
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
            WHERE d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e')
    LOOP
        IF item.old_owner NOT IN (service_owner,object_owner,current_user,'postgres') THEN
            RAISE EXCEPTION 'Application routine has an unexpected owner';
        END IF;
        IF item.proowner<>object_owner_id THEN
            EXECUTE pg_catalog.format('ALTER ROUTINE public.%I(%s) OWNER TO %I',item.proname,item.arguments,object_owner);
        END IF;
    END LOOP;
    FOR item IN
        SELECT t.oid,t.typname,t.typowner,pg_catalog.pg_get_userbyid(t.typowner) AS old_owner
        FROM pg_catalog.pg_type t WHERE t.typnamespace='public'::regnamespace AND t.typtype IN ('e','d')
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
            WHERE d.classid='pg_catalog.pg_type'::regclass AND d.objid=t.oid AND d.deptype='e')
    LOOP
        IF item.old_owner NOT IN (service_owner,object_owner,current_user,'postgres') THEN
            RAISE EXCEPTION 'Application type has an unexpected owner';
        END IF;
        IF item.typowner<>object_owner_id THEN
            EXECUTE pg_catalog.format('ALTER TYPE public.%I OWNER TO %I',item.typname,object_owner);
        END IF;
    END LOOP;
END $$;
