-- Permesi schema verification (transactional smoke test).
-- Rolls back all changes so it is safe to run against dev DBs. With the psql variable
-- `verify_inside` it runs inside the transaction of upgrade_permesi_body.sql and leaves that open. Then
-- it tries the cleanup on empty copies of the tables, because the real one would go through all data.

BEGIN;
SAVEPOINT verification;
-- In an upgrade, the numbers that the checks below use come back with the savepoint.
DO $$ BEGIN
    IF current_setting('permesi_verify.inside', true) = 'on' THEN
        PERFORM pg_temp.keep_sequences(false);
    END IF;
END $$;
-- Some checks compare the text of definitions.
SET LOCAL quote_all_identifiers = off;

-- The runtime role of this database's instance; see instance.sql.
CREATE OR REPLACE FUNCTION pg_temp.runtime_role() RETURNS name LANGUAGE sql STABLE AS $$
    SELECT (COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)permesi$'),'')
        ||'permesi_runtime')::name
$$;

-- Containment must survive status recovery and keep operator audit append-only at runtime.
DO $$
DECLARE
    account UUID;
    revision UUID;
    changed_revision UUID;
BEGIN
    INSERT INTO users(email,opaque_registration_record,status)
        VALUES ('containment-schema-'||uuidv4()::text||'@test.invalid',decode('01','hex'),'active')
        RETURNING id,authorization_revision INTO account,revision;
    UPDATE users SET status='disabled' WHERE id=account;
    SELECT authorization_revision INTO changed_revision FROM users WHERE id=account;
    IF revision=changed_revision THEN RAISE EXCEPTION 'suspension must advance authorization revision'; END IF;
    UPDATE users SET status='active' WHERE id=account;
    IF EXISTS(SELECT 1 FROM users WHERE id=account AND (authorization_revision=changed_revision OR authentication_not_before='-infinity')) THEN
        RAISE EXCEPTION 'recovery must advance authority and login cutoff';
    END IF;
    IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
        NOT has_table_privilege(pg_temp.runtime_role(),'user_lifecycle_audit_log','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_lifecycle_audit_log','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'user_lifecycle_audit_log','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'user_lifecycle_audit_log','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_deletion_audit_log','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'user_deletion_audit_log','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'user_deletion_audit_log','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_profile_audit_log','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'user_profile_audit_log','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'user_profile_audit_log','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'application_audit_log','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'application_audit_log','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'application_audit_log','DELETE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'platform_operators','enabled','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'network_limit_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'network_limit_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'network_limit_events','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'network_limits','SELECT,INSERT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'network_limits','DELETE')
        OR has_any_column_privilege(pg_temp.runtime_role(),'network_limits','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'totp_credentials','failures','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'totp_credentials','locked_until','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_public_keys','INSERT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_public_keys','DELETE')
        OR has_any_column_privilege(pg_temp.runtime_role(),'user_public_keys','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'public_key_audit_log','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'public_key_audit_log','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'spent_admissions','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'spent_admissions','INSERT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'spent_admissions','DELETE')
        OR has_any_column_privilege(pg_temp.runtime_role(),'spent_admissions','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'schema_revisions','SELECT')
        OR has_table_privilege(pg_temp.runtime_role(),'schema_revisions','INSERT')
        OR has_any_column_privilege(pg_temp.runtime_role(),'schema_revisions','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'schema_revisions','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'network_bans','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'network_bans','INSERT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'network_bans','DELETE')
        OR has_any_column_privilege(pg_temp.runtime_role(),'network_bans','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'network_blocks','DELETE')
        OR has_column_privilege(pg_temp.runtime_role(),'network_limit_requests','note','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'platform_operators','token_revision','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'platform_operator_enable_requests','INSERT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'platform_operator_enable_requests','DELETE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'platform_operator_enable_requests','reason','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'platform_operator_enable_requests','target_id','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'platform_operator_audit_log','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'platform_operator_audit_log','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'platform_operator_audit_log','DELETE')
        OR has_column_privilege(pg_temp.runtime_role(),'platform_operators','user_id','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'operator_link','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'operator_link','DELETE')
        OR has_table_privilege(pg_temp.runtime_role(),'operator_link','INSERT')
        OR has_any_column_privilege(pg_temp.runtime_role(),'operator_link','UPDATE')
        OR has_function_privilege(pg_temp.runtime_role(),'create_operator_link(bytea,text,integer)','EXECUTE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'had_platform_operator()','EXECUTE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_image_switch_events','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_image_switch_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'user_image_switch_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'user_image_switch_events','DELETE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'user_images_enabled()','EXECUTE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'sign_out_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'sign_out_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'sign_out_events','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'email_registration_events','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'email_registration_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'email_registration_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'email_registration_events','DELETE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'email_registration_enabled()','EXECUTE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'human_check_events','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'human_check_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'human_check_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'human_check_events','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'avatar_moderation_events','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'avatar_moderation_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'avatar_moderation_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'avatar_moderation_events','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'username_withdrawal_events','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'username_withdrawal_events','INSERT')
        OR has_table_privilege(pg_temp.runtime_role(),'username_withdrawal_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'username_withdrawal_events','DELETE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'avatar_uploads_allowed(uuid)','EXECUTE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'avatar_image_blocked(text)','EXECUTE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'sign_in_activity','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'sign_in_activity','INSERT')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'sign_in_activity','attempts','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'sign_in_activity','last_at','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'sign_in_activity','ip_address','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'sign_in_activity','country','UPDATE')
        OR NOT EXISTS (SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('sign_in_activity_bucket_idx')
            AND indisvalid AND indisunique AND indnullsnotdistinct AND indpred IS NOT NULL)
        OR NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='sign_in_activity'::regclass
            AND tgname='protect_sign_in_activity' AND tgenabled IN ('O','A'))
        OR has_column_privilege(pg_temp.runtime_role(),'sign_in_activity','user_id','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'sign_in_activity','outcome','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'sign_in_activity','DELETE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'purge_sign_in_activity(integer,integer)','EXECUTE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'record_sign_in_event(text,text,uuid[],uuid,inet,text)','EXECUTE')) THEN
        RAISE EXCEPTION 'invalid runtime containment audit/operator lock privileges';
    END IF;
END $$;

-- An operator elevation belongs to exactly one session and cannot outlive it; the
-- runtime role may replace a grant in place but never re-home or delete one directly.
DO $$
DECLARE
    account UUID;
    v_session UUID;
BEGIN
    INSERT INTO users(email,opaque_registration_record,status)
        VALUES ('elevation-schema-'||uuidv4()::text||'@test.invalid',decode('01','hex'),'active')
        RETURNING id INTO account;
    INSERT INTO user_sessions(user_id,session_hash,expires_at)
        VALUES (account,sha256(convert_to(uuidv4()::text,'UTF8')),NOW()+INTERVAL '1 hour')
        RETURNING id INTO v_session;
    INSERT INTO platform_operator_elevations(session_id,operator_revision,expires_at)
        VALUES (v_session,uuidv4(),NOW()+INTERVAL '10 minutes');
    BEGIN
        INSERT INTO platform_operator_elevations(session_id,operator_revision,expires_at)
            VALUES (v_session,uuidv4(),NOW()+INTERVAL '10 minutes');
        RAISE EXCEPTION 'expected one elevation per session';
    EXCEPTION WHEN unique_violation THEN
        -- expected
    END;
    BEGIN
        INSERT INTO platform_operator_elevations(session_id,operator_revision,expires_at)
            VALUES (uuidv4(),uuidv4(),NOW()+INTERVAL '10 minutes');
        RAISE EXCEPTION 'expected an elevation to require an existing session';
    EXCEPTION WHEN foreign_key_violation THEN
        -- expected
    END;
    BEGIN
        INSERT INTO platform_operator_elevations(session_id,operator_revision,created_at,expires_at)
            SELECT id,uuidv4(),NOW(),NOW() FROM user_sessions WHERE user_id=account AND id<>v_session;
        UPDATE platform_operator_elevations SET expires_at=created_at WHERE session_id=v_session;
        RAISE EXCEPTION 'expected an elevation to expire after its creation';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;
    DELETE FROM user_sessions WHERE id=v_session;
    IF EXISTS(SELECT 1 FROM platform_operator_elevations WHERE session_id=v_session) THEN
        RAISE EXCEPTION 'elevation must be deleted with its session';
    END IF;
    IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
        NOT has_table_privilege(pg_temp.runtime_role(),'platform_operator_elevations','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'platform_operator_elevations','INSERT')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'platform_operator_elevations','operator_revision','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'platform_operator_elevations','expires_at','UPDATE')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'platform_operator_elevations','created_at','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'platform_operator_elevations','session_id','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'platform_operator_elevations','DELETE')) THEN
        RAISE EXCEPTION 'invalid runtime operator elevation privileges';
    END IF;
END $$;

-- The service cannot delete applications, clients or consents, so only deleting an account removes
-- its receipts and refresh history. Nothing else may keep an account from being deleted.
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_constraint
        WHERE conrelid IN ('public.oauth_refresh_families'::regclass,'public.oauth_token_issuances'::regclass)
            AND confrelid='public.oauth_grants'::regclass AND contype='f' AND confdeltype='c')<>2 THEN
        RAISE EXCEPTION 'token history does not follow its account';
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_constraint
        WHERE confrelid='public.users'::regclass AND contype='f' AND confdeltype NOT IN ('c','n')) THEN
        RAISE EXCEPTION 'a reference keeps accounts from being deleted';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) THEN
        IF EXISTS (SELECT 1 FROM unnest(ARRAY['applications','oauth_clients','oauth_grants']) relation
                WHERE has_table_privilege(pg_temp.runtime_role(),relation,'DELETE'))
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c,unnest(ARRAY['TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) privilege
                WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p')
                    AND has_table_privilege(pg_temp.runtime_role(),c.oid,privilege)) THEN
            RAISE EXCEPTION 'runtime role retains destructive parent or maintenance privileges';
        END IF;
    END IF;
END $$;

-- Saved consent remains lockable without permitting existing scope bindings to change.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
        WHERE tgrelid='public.oauth_grant_scopes'::pg_catalog.regclass
        AND tgname='forbid_oauth_grant_scope_rewrite' AND tgenabled='O' AND NOT tgisinternal
        AND tgtype=19 AND tgattr=''::pg_catalog.int2vector AND tgqual IS NULL AND tgnargs=0
        AND tgfoid='public.forbid_oauth_grant_scope_rewrite()'::pg_catalog.regprocedure) THEN
        RAISE EXCEPTION 'missing immutable consent bindings';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
        NOT pg_catalog.has_column_privilege(pg_temp.runtime_role(),'public.oauth_grant_scopes','scope_id','UPDATE')
        OR pg_catalog.has_column_privilege(pg_temp.runtime_role(),'public.oauth_grant_scopes','grant_id','UPDATE')
        OR pg_catalog.has_column_privilege(pg_temp.runtime_role(),'public.oauth_grant_scopes','client_id','UPDATE')
        OR pg_catalog.has_column_privilege(pg_temp.runtime_role(),'public.oauth_grant_scopes','application_id','UPDATE')
        OR pg_catalog.has_table_privilege(pg_temp.runtime_role(),'public.oauth_grant_scopes','DELETE')) THEN
        RAISE EXCEPTION 'invalid runtime consent-lock privileges';
    END IF;
END $$;

-- Refresh history and only the irreversible transition columns survive bootstrap grants.
DO $$
BEGIN
    IF to_regclass('oauth_refresh_tokens_active_idx') IS NULL OR to_regclass('oauth_refresh_tokens_root_idx') IS NULL THEN
        RAISE EXCEPTION 'missing refresh lineage uniqueness';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) THEN
        IF has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','DELETE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','TRUNCATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','REFERENCES')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','TRIGGER')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','MAINTAIN')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','DELETE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','TRUNCATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','REFERENCES')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','TRIGGER')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','MAINTAIN')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_families','INSERT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','INSERT')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'oauth_refresh_families','revoked_at','UPDATE')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'oauth_refresh_families','revocation_reason','UPDATE')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'oauth_refresh_tokens','consumed_at','UPDATE') THEN
            RAISE EXCEPTION 'invalid runtime refresh privileges';
        END IF;
    END IF;
END $$;

-- Shared pending admission metadata must remain hash-only and indexed after upgrades.
DO $$
BEGIN
    IF to_regclass('opaque_exchanges_subject_idx') IS NULL OR to_regclass('webauthn_exchanges_subject_idx') IS NULL
        OR NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='opaque_exchanges' AND column_name='subject_tag' AND data_type='bytea')
        OR NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='webauthn_exchanges' AND column_name='subject_tag' AND data_type='bytea') THEN
        RAISE EXCEPTION 'missing authentication subject admission metadata';
    END IF;
END $$;

-- Every MFA challenge must retain its bounded, durable proof-failure state.
DO $$
DECLARE
    account UUID;
    challenge_hash BYTEA := decode(repeat('e7',32),'hex');
    attempts INTEGER;
    limit_value INTEGER;
BEGIN
    INSERT INTO users (email,opaque_registration_record,status)
    VALUES ('mfa-schema-' || uuidv4()::text || '@example.test',decode(repeat('01',32),'hex'),'active')
    RETURNING id INTO account;
    INSERT INTO user_mfa_challenge_sessions (user_id,session_hash,expires_at)
    VALUES (account,challenge_hash,NOW()+INTERVAL '5 minutes');
    SELECT failed_attempts,max_attempts INTO attempts,limit_value
    FROM user_mfa_challenge_sessions WHERE session_hash=challenge_hash;
    IF attempts<>0 OR limit_value<>5 THEN
        RAISE EXCEPTION 'invalid MFA challenge attempt defaults';
    END IF;
    BEGIN
        UPDATE user_mfa_challenge_sessions SET max_attempts=0 WHERE session_hash=challenge_hash;
        RAISE EXCEPTION 'missing positive MFA challenge attempt limit';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE user_mfa_challenge_sessions SET max_attempts=21 WHERE session_hash=challenge_hash;
        RAISE EXCEPTION 'missing upper MFA challenge attempt limit';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE user_mfa_challenge_sessions SET failed_attempts=-1 WHERE session_hash=challenge_hash;
        RAISE EXCEPTION 'missing nonnegative MFA challenge attempt constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;

-- Credential lifecycle backstops must survive schema reapplication and bootstrap grants.
DO $$
DECLARE
    protection text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('oauth_client_secrets_current_idx')
        AND indisunique AND indisvalid AND indpred IS NOT NULL) THEN
        RAISE EXCEPTION 'missing unique current credential index';
    END IF;
    FOREACH protection IN ARRAY ARRAY['protect_oauth_client_secret','initialize_oauth_client_secret','limit_oauth_client_secret_overlap',
        'require_secret_method_of_oauth_client'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='oauth_client_secrets'::regclass
            AND tgname=protection AND tgenabled='O' AND NOT tgisinternal) THEN
            RAISE EXCEPTION 'missing credential protection: %',protection;
        END IF;
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) THEN
        IF NOT has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','INSERT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','DELETE')
            OR has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','TRUNCATE')
            OR has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','REFERENCES')
            OR has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','TRIGGER')
            OR has_table_privilege(pg_temp.runtime_role(),'opaque_exchanges','MAINTAIN') THEN
            RAISE EXCEPTION 'invalid runtime OPAQUE exchange privileges';
        END IF;
        IF has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','DELETE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','TRUNCATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','REFERENCES')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','TRIGGER')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_token_issuances','INSERT') THEN
            RAISE EXCEPTION 'invalid runtime token receipt privileges';
        END IF;
        IF has_any_column_privilege(pg_temp.runtime_role(),'oauth_access_revocations','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_access_revocations','DELETE')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_access_revocations','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_access_revocations','INSERT')
            OR NOT has_function_privilege(pg_temp.runtime_role(),'oauth_access_token_live(uuid)','EXECUTE') THEN
            RAISE EXCEPTION 'invalid runtime access token revocation privileges';
        END IF;
        -- Only the triggers write messages, and nobody can point one at another person.
        IF has_table_privilege(pg_temp.runtime_role(),'oauth_logout_messages','INSERT')
            OR has_column_privilege(pg_temp.runtime_role(),'oauth_logout_messages','subject','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'oauth_logout_messages','client_id','UPDATE')
            OR has_function_privilege(pg_temp.runtime_role(),'queue_logout_of_user()','EXECUTE')
            OR has_function_privilege(pg_temp.runtime_role(),'queue_logout_of_grants()','EXECUTE')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_logout_messages','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'oauth_logout_messages','DELETE')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'oauth_logout_messages','next_attempt_at','UPDATE') THEN
            RAISE EXCEPTION 'invalid runtime sign-out message privileges';
        END IF;
        IF has_table_privilege(pg_temp.runtime_role(),'oauth_client_secrets','DELETE')
            OR has_table_privilege(pg_temp.runtime_role(),'oauth_client_secrets','TRUNCATE') THEN
            RAISE EXCEPTION 'runtime role may erase credential revocation history';
        END IF;
    END IF;
END $$;

-- Durable WebAuthn state cannot be rewritten by the runtime role.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) THEN
        IF NOT has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','SELECT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','INSERT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','DELETE')
            OR has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','TRUNCATE')
            OR has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','REFERENCES')
            OR has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','TRIGGER')
            OR has_table_privilege(pg_temp.runtime_role(),'webauthn_exchanges','MAINTAIN') THEN
            RAISE EXCEPTION 'invalid runtime WebAuthn exchange privileges';
        END IF;
    END IF;
    INSERT INTO webauthn_exchanges (id_hash,purpose,origin,rp_id,sealed_state,created_at,expires_at)
    VALUES (decode(repeat('b1',32),'hex'),'passkey_login','https://example.com','example.com',decode(repeat('00',40),'hex'),NOW(),NOW()+INTERVAL '5 minutes');
    BEGIN
        UPDATE webauthn_exchanges SET purpose='security_key_authentication' WHERE id_hash=decode(repeat('b1',32),'hex');
        RAISE EXCEPTION 'expected WebAuthn ceremony authority constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE webauthn_exchanges SET expires_at=created_at+INTERVAL '2 hours' WHERE id_hash=decode(repeat('b1',32),'hex');
        RAISE EXCEPTION 'expected bounded WebAuthn TTL';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;

-- Sign-in providers: secrets only encrypted, one owner for each outside account, and round trips
-- that end with the session that started them.
DO $$
DECLARE
    first_account UUID;
    second_account UUID;
    session bytea := decode(repeat('c1',32),'hex');
    state bytea := decode(repeat('c2',32),'hex');
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) THEN
        IF NOT has_table_privilege(pg_temp.runtime_role(),'identity_providers','INSERT')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'identity_providers','enabled','UPDATE')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'identity_providers','client_secret','UPDATE')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'identity_providers','address','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'identity_providers','provider','UPDATE')
            OR EXISTS (SELECT 1 FROM unnest(ARRAY['name','domains','authorization_endpoint','token_endpoint','jwks_uri',
                'userinfo_endpoint','client_auth','names_issuer','pairwise','discovered_at']) AS added
                WHERE NOT has_column_privilege(pg_temp.runtime_role(),'identity_providers',added,'UPDATE'))
            -- The trigger protect_identity_provider limits it to servers that nobody uses.
            OR NOT has_table_privilege(pg_temp.runtime_role(),'identity_providers','DELETE')
            OR has_function_privilege(pg_temp.runtime_role(),'protect_identity_provider()','EXECUTE')
            OR has_table_privilege(pg_temp.runtime_role(),'identity_providers','TRUNCATE')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'identity_provider_audit_log','INSERT')
            OR has_any_column_privilege(pg_temp.runtime_role(),'identity_provider_audit_log','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'identity_provider_audit_log','DELETE')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'user_identities','INSERT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'user_identities','DELETE')
            OR NOT has_column_privilege(pg_temp.runtime_role(),'user_identities','last_used_at','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'user_identities','user_id','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'user_identities','subject','UPDATE')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'provider_exchanges','INSERT')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'provider_exchanges','DELETE')
            OR has_any_column_privilege(pg_temp.runtime_role(),'provider_exchanges','UPDATE')
            OR NOT has_table_privilege(pg_temp.runtime_role(),'user_origins','INSERT')
            -- Without its row, somebody from a company would count as registered here.
            OR has_table_privilege(pg_temp.runtime_role(),'user_origins','DELETE')
            OR has_column_privilege(pg_temp.runtime_role(),'user_origins','company','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'user_origins','subject','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'user_origins','provider','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'entry_rules','value','UPDATE')
            OR has_any_column_privilege(pg_temp.runtime_role(),'entry_rule_audit_log','UPDATE')
            OR has_table_privilege(pg_temp.runtime_role(),'entry_rule_audit_log','DELETE')
            OR NOT has_function_privilege(pg_temp.runtime_role(),'end_lost_entry()','EXECUTE')
            OR NOT has_function_privilege(pg_temp.runtime_role(),'end_lost_entry(uuid,bigint)','EXECUTE')
            OR NOT has_function_privilege(pg_temp.runtime_role(),'session_allowed(uuid)','EXECUTE')
            OR NOT has_function_privilege(pg_temp.runtime_role(),'own_sign_in_allowed(uuid)','EXECUTE') THEN
            RAISE EXCEPTION 'invalid runtime sign-in provider privileges';
        END IF;
    END IF;
    BEGIN
        INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('google','verify','plain',TRUE)
        ON CONFLICT (provider) DO UPDATE SET client_secret=EXCLUDED.client_secret;
        RAISE EXCEPTION 'expected encrypted provider secret constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('Not a name','verify','vault:v1:x',TRUE);
        RAISE EXCEPTION 'expected a plain provider identifier';
    EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('google','verify','vault:v1:x',TRUE)
    ON CONFLICT (provider) DO NOTHING;
    INSERT INTO users (email,opaque_registration_record,status)
    VALUES ('provider-one-' || uuidv4()::text || '@example.test',decode(repeat('01',32),'hex'),'active')
    RETURNING id INTO first_account;
    INSERT INTO users (email,opaque_registration_record,status)
    VALUES ('provider-two-' || uuidv4()::text || '@example.test',decode(repeat('01',32),'hex'),'active')
    RETURNING id INTO second_account;
    INSERT INTO user_identities (user_id,provider,subject) VALUES (first_account,'google','verify-subject');
    BEGIN
        INSERT INTO user_identities (user_id,provider,subject) VALUES (second_account,'google','verify-subject');
        RAISE EXCEPTION 'expected one owner for an outside account';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        INSERT INTO user_identities (user_id,provider,subject) VALUES (first_account,'google','another-subject');
        RAISE EXCEPTION 'expected one outside account of a provider for each account';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    INSERT INTO user_sessions (user_id,session_hash,expires_at)
    VALUES (first_account,session,NOW()+INTERVAL '5 minutes');
    BEGIN
        INSERT INTO provider_exchanges (state_hash,browser_hash,provider,revision,purpose,subject_tag,expires_at)
        VALUES (state,state,'google',uuidv4(),'connect',state,NOW()+INTERVAL '5 minutes');
        RAISE EXCEPTION 'expected a person for a pending connection';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO provider_exchanges (state_hash,browser_hash,provider,revision,purpose,subject_tag,expires_at)
        VALUES (state,state,'google',uuidv4(),'login',state,NOW()+INTERVAL '2 hours');
        RAISE EXCEPTION 'expected bounded provider round trip';
    EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO provider_exchanges (state_hash,browser_hash,provider,revision,purpose,user_id,session_hash,subject_tag,expires_at)
    VALUES (state,state,'google',uuidv4(),'connect',first_account,session,state,NOW()+INTERVAL '5 minutes');
    DELETE FROM user_sessions WHERE session_hash=session;
    IF EXISTS (SELECT 1 FROM provider_exchanges WHERE state_hash=state) THEN
        RAISE EXCEPTION 'a pending connection must end with its session';
    END IF;
END $$;

-- Servers that operators add: complete or not at all, one for each issuer, and removable only
-- while nobody depends on them.
DO $$
DECLARE
    added TEXT := 'oidc_' || substr(replace(uuidv4()::text,'-',''),1,20);
    issuer TEXT := 'https://' || uuidv4()::text || '.example/realms/a';
    built_in TEXT := 'verify_' || left(replace(uuidv4()::text,'-',''),8);
    person UUID;
    broken TEXT;
BEGIN
    INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,authorization_endpoint,
        token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at)
    VALUES (added,'verify','vault:v1:x',TRUE,issuer,'Example (staff) 2',ARRAY['company.example','a-b.example'],
        issuer||'/auth?x=1',issuer||'/token',issuer||'/keys','basic',FALSE,FALSE,NOW());
    UPDATE identity_providers SET domains='{}',userinfo_endpoint=issuer||'/userinfo' WHERE provider=added;
    FOREACH broken IN ARRAY ARRAY[
        'name=NULL','domains=NULL','address=NULL','authorization_endpoint=NULL','token_endpoint=NULL','jwks_uri=NULL',
        'client_auth=NULL','names_issuer=NULL','pairwise=NULL','discovered_at=NULL',
        'name=''''','name='' a''','name=repeat(''a'',161)','name=''a''||chr(10)','name=''a''||chr(127)',
        'domains=ARRAY[''Company.example'']','domains=ARRAY[''company'']','domains=ARRAY[''a@company.example'']',
        'domains=ARRAY[''a.example b.example'']','domains=ARRAY[''a.example'','''']','domains=ARRAY[''a.example'',NULL]',
        'domains=ARRAY[ARRAY[''a.example'',''b.example'']]','domains=array_fill(''a.example''::text,ARRAY[51])',
        'client_auth=''none''','address=''http://sign-in.example''','authorization_endpoint=''http://sign-in.example''',
        'token_endpoint=''http://sign-in.example''','jwks_uri=''https://''','userinfo_endpoint=''https://a b''',
        'token_endpoint=''https://''||repeat(''a'',1024)','authorization_endpoint=''https://''||repeat(''a'',1024)'
    ] LOOP
        BEGIN
            EXECUTE format('UPDATE identity_providers SET %s WHERE provider=%L',broken,added);
            RAISE EXCEPTION 'expected a complete added server: %', broken;
        EXCEPTION WHEN check_violation THEN NULL; END;
    END LOOP;
    -- Other databases have no such character.
    IF current_setting('server_encoding') = 'UTF8' THEN
        BEGIN
            UPDATE identity_providers SET name='a'||chr(8238)||'b' WHERE provider=added;
            RAISE EXCEPTION 'expected no character that changes the direction of the text';
        EXCEPTION WHEN check_violation THEN NULL; END;
    END IF;
    -- 40 characters of four bytes, as the service sends them.
    UPDATE identity_providers SET name=convert_from(decode(repeat('f09f9880',40),'hex'),current_setting('server_encoding'))
    WHERE provider=added;
    BEGIN
        INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES (added||'_b','verify','vault:v1:x',FALSE);
        RAISE EXCEPTION 'expected the facts of an added server';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE identity_providers SET provider='oidc_a' WHERE provider=added;
        RAISE EXCEPTION 'expected at least two characters behind oidc_';
    EXCEPTION WHEN check_violation THEN NULL; END;
    -- Off and without rules, so nothing but its kind keeps it.
    INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES (built_in,'verify','vault:v1:x',FALSE);
    BEGIN
        UPDATE identity_providers SET userinfo_endpoint='https://a.example/userinfo' WHERE provider=built_in;
        RAISE EXCEPTION 'expected no address of an added server for a built-in provider';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE identity_providers SET provider='verify_other' WHERE provider=added;
        RAISE EXCEPTION 'expected no facts of an added server for a built-in provider';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO identity_providers SELECT (jsonb_populate_record(p,jsonb_build_object('provider',added||'_b'))).*
        FROM identity_providers p WHERE provider=added;
        RAISE EXCEPTION 'expected one entry for each issuer';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    BEGIN
        DELETE FROM identity_providers WHERE provider=built_in;
        RAISE EXCEPTION 'expected a built-in provider to stay';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        DELETE FROM identity_providers WHERE provider=added;
        RAISE EXCEPTION 'expected a server that is on to stay';
    EXCEPTION WHEN check_violation THEN NULL; END;
    UPDATE identity_providers SET enabled=FALSE WHERE provider=added;
    INSERT INTO entry_rules (provider,kind,value) VALUES (added,'domain','company.example');
    BEGIN
        DELETE FROM identity_providers WHERE provider=added;
        RAISE EXCEPTION 'expected a server with a rule to stay';
    EXCEPTION WHEN check_violation THEN NULL; END;
    DELETE FROM entry_rules WHERE provider=added;
    INSERT INTO users (email,opaque_registration_record,status)
    VALUES ('added-' || uuidv4()::text || '@example.test',decode(repeat('01',32),'hex'),'active') RETURNING id INTO person;
    INSERT INTO user_identities (user_id,provider,subject) VALUES (person,added,'verify-subject');
    BEGIN
        DELETE FROM identity_providers WHERE provider=added;
        RAISE EXCEPTION 'expected a server with a connected account to stay';
    EXCEPTION WHEN foreign_key_violation OR restrict_violation THEN NULL; END;
    DELETE FROM user_identities WHERE provider=added;
    INSERT INTO user_origins (user_id,provider,subject,address,company) VALUES (person,added,'verify-subject','a@company.example',FALSE);
    BEGIN
        DELETE FROM identity_providers WHERE provider=added;
        RAISE EXCEPTION 'expected a server where an account came from to stay';
    EXCEPTION WHEN foreign_key_violation OR restrict_violation THEN NULL; END;
    DELETE FROM user_origins WHERE provider=added;
    DELETE FROM identity_providers WHERE provider=added;
    IF EXISTS (SELECT 1 FROM identity_providers WHERE provider=added) THEN
        RAISE EXCEPTION 'expected an unused server to be removable';
    END IF;
    INSERT INTO identity_provider_audit_log (provider,client_id,enabled,secret_replaced,actor_id) VALUES (added,'verify',FALSE,FALSE,person);
    IF NOT EXISTS (SELECT 1 FROM identity_provider_audit_log WHERE provider=added AND action='change') THEN
        RAISE EXCEPTION 'expected a change without an action, as 0.7.5 records it';
    END IF;
    BEGIN
        INSERT INTO identity_provider_audit_log (provider,client_id,enabled,secret_replaced,action) VALUES (added,'verify',FALSE,FALSE,'other');
        RAISE EXCEPTION 'expected a known action';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;

-- Who comes in with a provider, and into what. Accounts that registered here are never affected.
DO $$
DECLARE
    operator UUID;
    registered UUID;
    alice UUID;
    worker UUID;
    open_app UUID;
    app UUID;
    ends TIMESTAMPTZ;
    address TEXT := 'alice-' || uuidv4()::text || '@gmail.com';
    company TEXT := uuidv4()::text || '.example';
BEGIN
    INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('google','verify','vault:v1:x',TRUE)
    ON CONFLICT (provider) DO NOTHING;
    UPDATE identity_providers SET new_people='nobody',company_hours=24 WHERE provider='google';
    INSERT INTO users (email,opaque_registration_record,status)
    VALUES ('entry-' || uuidv4()::text || '@example.test',decode(repeat('01',32),'hex'),'active') RETURNING id INTO operator;
    registered := operator;
    INSERT INTO users (email,status) VALUES (address,'active') RETURNING id INTO alice;
    INSERT INTO users (email,status) VALUES ('worker@' || company,'active') RETURNING id INTO worker;
    INSERT INTO user_origins (user_id,provider,subject,address,company)
    VALUES (alice,'google','verify-alice',address,FALSE);
    INSERT INTO user_origins (user_id,provider,subject,address,organization,company)
    VALUES (worker,'google','verify-worker','worker@' || company,company,TRUE);
    INSERT INTO applications (name,access,issuer,created_by)
    VALUES ('Entry ' || uuidv4()::text,'everyone','https://issuer.example',operator) RETURNING id INTO open_app;
    INSERT INTO applications (name,access,issuer,created_by)
    VALUES ('Entry ' || uuidv4()::text,'assigned','https://issuer.example',operator) RETURNING id INTO app;

    IF NOT own_sign_in_allowed(registered) OR NOT application_access_allowed(open_app,registered)
        OR company_deadline(registered) IS NOT NULL THEN
        RAISE EXCEPTION 'an account that registered here must not depend on a provider';
    END IF;
    IF entry_allowed(alice) OR entry_allowed(worker) OR application_access_allowed(open_app,alice) THEN
        RAISE EXCEPTION 'nobody may come in without a setting or a rule';
    END IF;
    INSERT INTO entry_rules (provider,application_id,kind,value) VALUES ('google',app,'address',address);
    IF entry_allowed(alice) THEN
        RAISE EXCEPTION 'a rule for an address must not count before it belongs to somebody';
    END IF;
    UPDATE entry_rules SET subject='somebody-else' WHERE value=address;
    IF entry_allowed(alice) THEN
        RAISE EXCEPTION 'a rule for an address must count only for its first person';
    END IF;
    UPDATE entry_rules SET subject='verify-alice' WHERE value=address;
    IF NOT entry_allowed(alice) OR NOT application_access_allowed(app,alice)
        OR application_access_allowed(open_app,alice) THEN
        RAISE EXCEPTION 'a rule of an application must open exactly this application';
    END IF;
    INSERT INTO application_users (application_id,user_id,status,assigned_by) VALUES (app,alice,'blocked',operator);
    IF entry_allowed(alice) OR application_access_allowed(app,alice) THEN
        RAISE EXCEPTION 'a block must win over a rule';
    END IF;
    INSERT INTO entry_rules (provider,kind,value) VALUES ('google','domain',company);
    IF entry_allowed(worker) THEN
        RAISE EXCEPTION 'a rule of the instance must count only while the setting says so';
    END IF;
    UPDATE identity_providers SET new_people='listed' WHERE provider='google';
    IF NOT application_access_allowed(open_app,worker) OR application_access_allowed(app,worker)
        OR own_sign_in_allowed(worker) OR entry_allowed(alice) THEN
        RAISE EXCEPTION 'unexpected access of a listed company';
    END IF;
    INSERT INTO user_sessions (user_id,session_hash,expires_at)
    VALUES (worker,decode(repeat('c3',32),'hex'),NOW()+INTERVAL '30 days') RETURNING expires_at INTO ends;
    IF ends > NOW()+INTERVAL '25 hours' THEN
        RAISE EXCEPTION 'a session of a company account must end when the company has to confirm it';
    END IF;
    BEGIN
        UPDATE users SET opaque_registration_record=decode(repeat('01',32),'hex') WHERE id=worker;
        RAISE EXCEPTION 'expected a company account to have no password';
    EXCEPTION WHEN check_violation THEN NULL; END;
    UPDATE user_origins SET confirmed_at=NOW()-INTERVAL '25 hours' WHERE user_id=worker;
    IF application_access_allowed(open_app,worker) OR NOT application_permits(open_app,worker) THEN
        RAISE EXCEPTION 'applications must wait for the company to confirm somebody again';
    END IF;
    -- Only this account in an upgrade, which runs this check beside the real ones. Elsewhere all of
    -- them, as the cleanup does it.
    IF current_setting('permesi_verify.inside', true) = 'on' THEN
        PERFORM end_lost_entry(COALESCE((SELECT user_id FROM user_origins WHERE user_id < worker
            ORDER BY user_id DESC LIMIT 1), '00000000-0000-0000-0000-000000000000'), 1);
    ELSE
        PERFORM end_lost_entry();
    END IF;
    IF EXISTS (SELECT 1 FROM user_sessions WHERE user_id=worker) THEN
        RAISE EXCEPTION 'the session of an unconfirmed company account must end';
    END IF;
END $$;

-- An added server lets nobody in outside of its domains, whatever the setting and the rules say.
DO $$
DECLARE
    added TEXT := 'oidc_' || substr(replace(uuidv4()::text,'-',''),1,20);
    issuer TEXT := 'https://' || uuidv4()::text || '.example';
    worker UUID;
    guest UUID;
    app UUID;
    operator UUID;
    setting TEXT;
BEGIN
    INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,authorization_endpoint,
        token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at)
    VALUES (added,'verify','vault:v1:x',TRUE,issuer,'Added',ARRAY['other.example','company.example'],issuer,issuer,issuer,'basic',
        FALSE,FALSE,NOW());
    INSERT INTO users (email,opaque_registration_record,status) VALUES (added||'-o@example.test',decode(repeat('01',32),'hex'),'active')
    RETURNING id INTO operator;
    INSERT INTO platform_operators (user_id) VALUES (operator);
    INSERT INTO users (email,status) VALUES (added||'@company.example','active') RETURNING id INTO worker;
    INSERT INTO users (email,status) VALUES (added||'-g@company.example','active') RETURNING id INTO guest;
    INSERT INTO user_origins (user_id,provider,subject,address,organization,company) VALUES
        (worker,added,'1',added||'@company.example','company.example',TRUE),
        (guest,added,'2',added||'-g@company.example','company.example',FALSE);
    INSERT INTO applications (name,access,issuer,created_by) VALUES (added,'assigned','https://verify.test',operator) RETURNING id INTO app;
    INSERT INTO entry_rules (provider,application_id,kind,value,subject) VALUES
        (added,NULL,'domain','company.example',NULL),(added,app,'domain','company.example',NULL),
        (added,app,'address',added||'-g@company.example','2');
    IF NOT entry_allowed(worker) OR NOT entry_allowed(guest) OR NOT application_permits(app,worker) OR instance_admits(worker) THEN
        RAISE EXCEPTION 'expected the rules of an added server to count inside of its domains';
    END IF;
    UPDATE identity_providers SET new_people='anyone' WHERE provider=added;
    IF NOT instance_admits(worker) OR NOT instance_admits(guest) THEN
        RAISE EXCEPTION 'expected an open added server to admit addresses in its domains';
    END IF;
    UPDATE identity_providers SET domains=ARRAY['other.example','sub.company.example'] WHERE provider=added;
    FOREACH setting IN ARRAY ARRAY['nobody','listed','anyone'] LOOP
        UPDATE identity_providers SET new_people=setting WHERE provider=added;
        IF entry_allowed(worker) OR entry_allowed(guest) OR instance_admits(worker) OR application_permits(app,guest)
            OR entry_rule_matches(worker,NULL) OR session_allowed(worker) THEN
            RAISE EXCEPTION 'a removed domain must let nobody in: %', setting;
        END IF;
    END LOOP;
    UPDATE identity_providers SET domains='{}' WHERE provider=added;
    IF entry_allowed(worker) OR instance_admits(guest) THEN
        RAISE EXCEPTION 'an added server without domains must let nobody in';
    END IF;
END $$;

-- Exchange rows are transient and bounded; application crypto authenticates their contents.
DO $$
DECLARE
    identifier bytea := decode(repeat('a1',32),'hex');
BEGIN
    INSERT INTO opaque_exchanges (id_hash,purpose,sealed_state,created_at,expires_at)
    VALUES (identifier,'login',decode(repeat('00',41),'hex'),NOW(),NOW()+INTERVAL '5 minutes');
    BEGIN
        UPDATE opaque_exchanges SET expires_at=created_at WHERE id_hash=identifier;
        RAISE EXCEPTION 'expected positive exchange TTL constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE opaque_exchanges SET expires_at=created_at+INTERVAL '2 hours' WHERE id_hash=identifier;
        RAISE EXCEPTION 'expected bounded exchange TTL constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE opaque_exchanges SET purpose='reauth' WHERE id_hash=identifier;
        RAISE EXCEPTION 'expected verified reauthentication binding constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE opaque_exchanges SET credential_hash=identifier WHERE id_hash=identifier;
        RAISE EXCEPTION 'expected paired user and credential binding constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE opaque_exchanges SET sealed_state=decode('00','hex') WHERE id_hash=identifier;
        RAISE EXCEPTION 'expected sealed state length constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE opaque_exchanges SET sealed_state=decode(repeat('00',40),'hex') WHERE id_hash=identifier;
        RAISE EXCEPTION 'expected v2 nonce/tag/nonempty ciphertext constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO opaque_exchanges (id_hash,purpose,sealed_state,created_at,expires_at)
        VALUES (decode('00','hex'),'login',decode(repeat('00',41),'hex'),NOW(),NOW()+INTERVAL '5 minutes');
        RAISE EXCEPTION 'expected reference hash length constraint';
    EXCEPTION WHEN check_violation THEN NULL; END;
    DELETE FROM opaque_exchanges WHERE id_hash=identifier;
END $$;

-- Constraint checks live inside a DO block so we can assert failures explicitly.
DO $$
DECLARE
    v_user_id uuid := uuidv4();
    v_op_id uuid := uuidv4();
    suffix text := substr(replace(uuidv4()::text, '-', ''), 1, 8);
    bad_email text := 'owner-' || substr(replace(uuidv4()::text, '-', ''), 1, 8) || '@example.com';
    app_id uuid := uuidv4();
    other_app uuid := uuidv4();
    client uuid;
    before_change timestamptz;
    app_name text := 'app-' || substr(replace(uuidv4()::text, '-', ''), 1, 12);
    started timestamptz;
    place text;
    kept timestamptz[];
BEGIN
    -- Users: lowercase enforcement + basic insert.
    INSERT INTO users (id, email, opaque_registration_record, status)
    VALUES (v_user_id, 'owner-' || suffix || '@example.com', decode('00', 'hex'), 'active');

    -- Ensure users.updated_at advances only when tracked fields change.
    PERFORM pg_sleep(0.001);
    UPDATE users
    SET display_name = 'Owner ' || suffix
    WHERE id = v_user_id;

    PERFORM 1
    FROM users
    WHERE id = v_user_id
      AND updated_at > created_at;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected users.updated_at to advance on tracked field updates';
    END IF;

    -- Reject uppercase email normalization (users.email).
    BEGIN
        INSERT INTO users (id, email, opaque_registration_record)
        VALUES (uuidv4(), upper(bad_email), decode('00', 'hex'));
        RAISE EXCEPTION 'expected lowercase email check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    -- Platform Operators: basic insert + enabled default + cascade delete.
    INSERT INTO users (id, email, opaque_registration_record, status)
    VALUES (v_op_id, 'operator-' || suffix || '@example.com', decode('00', 'hex'), 'active');

    INSERT INTO platform_operators (user_id, note)
    VALUES (v_op_id, 'Initial operator');

    PERFORM 1 FROM platform_operators WHERE user_id = v_op_id AND enabled = TRUE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected platform_operator to be enabled by default';
    END IF;

    -- Applications: the access rule has no default, names are clean and unique while in use, and
    -- the audience follows from issuer and ID.
    BEGIN
        INSERT INTO applications (name, issuer, created_by) VALUES (app_name, 'https://issuer.example', v_op_id);
        RAISE EXCEPTION 'expected an application to need an access rule';
    EXCEPTION WHEN not_null_violation THEN NULL; END;
    INSERT INTO applications (id, name, access, issuer, created_by)
    VALUES (app_id, app_name, 'everyone', 'https://issuer.example', v_op_id),
        (other_app, app_name || '-other', 'assigned', 'https://issuer.example', v_op_id);
    IF (SELECT audience FROM applications WHERE id = app_id) <> 'https://issuer.example/apps/' || app_id THEN
        RAISE EXCEPTION 'unexpected application audience';
    END IF;
    DECLARE
        bad text;
    BEGIN
        FOREACH bad IN ARRAY ARRAY['', ' padded ', E'line\nbreak'] LOOP
            BEGIN
                INSERT INTO applications (name, access, issuer, created_by)
                VALUES (bad, 'everyone', 'https://issuer.example', v_op_id);
                RAISE EXCEPTION 'expected an unclean application name to fail';
            EXCEPTION WHEN check_violation THEN NULL; END;
        END LOOP;
    END;
    BEGIN
        INSERT INTO applications (name, access, issuer, created_by)
        VALUES (app_name, 'everyone', 'https://issuer.example', v_op_id);
        RAISE EXCEPTION 'expected active application name uniqueness to fail';
    EXCEPTION WHEN unique_violation THEN NULL; END;

    -- Who may sign in: the exception of a person decides before the rule of the application.
    IF NOT application_access_allowed(app_id, v_user_id) OR application_access_allowed(other_app, v_user_id)
        OR application_access_allowed(uuidv4(), v_user_id) OR application_access_allowed(app_id, uuidv4()) THEN
        RAISE EXCEPTION 'unexpected access without an exception';
    END IF;
    INSERT INTO application_users (application_id, user_id, status, assigned_by)
    VALUES (app_id, v_user_id, 'blocked', v_op_id), (other_app, v_user_id, 'allowed', v_op_id);
    IF application_access_allowed(app_id, v_user_id) OR NOT application_access_allowed(other_app, v_user_id) THEN
        RAISE EXCEPTION 'unexpected access with an exception';
    END IF;
    UPDATE users SET status = 'disabled' WHERE id = v_user_id;
    IF application_access_allowed(other_app, v_user_id) THEN
        RAISE EXCEPTION 'a disabled account must not have access';
    END IF;
    UPDATE users SET status = 'active' WHERE id = v_user_id;
    UPDATE applications SET disabled_at = clock_timestamp() WHERE id = other_app;
    IF application_access_allowed(other_app, v_user_id) THEN
        RAISE EXCEPTION 'a disabled application must not give access';
    END IF;

    -- Consent is bound to the audience of its own application.
    INSERT INTO oauth_clients (application_id, name, client_type) VALUES (app_id, 'Schema check', 'public')
    RETURNING id INTO client;
    BEGIN
        INSERT INTO oauth_grants (user_id, client_id, application_id, audience)
        SELECT v_op_id, client, app_id, audience FROM applications WHERE id = other_app;
        RAISE EXCEPTION 'expected consent for a foreign audience to fail';
    EXCEPTION WHEN check_violation OR foreign_key_violation THEN NULL; END;

    -- A deleted application is disabled too, and its name is free again.
    BEGIN
        UPDATE applications SET deleted_at = clock_timestamp() WHERE id = app_id;
        RAISE EXCEPTION 'expected a deleted application to be disabled';
    EXCEPTION WHEN check_violation THEN NULL; END;
    SELECT updated_at INTO before_change FROM applications WHERE id = app_id;
    UPDATE applications SET disabled_at = clock_timestamp(), deleted_at = clock_timestamp() WHERE id = app_id;
    IF (SELECT updated_at FROM applications WHERE id = app_id) <= before_change THEN
        RAISE EXCEPTION 'expected applications.updated_at to advance';
    END IF;
    INSERT INTO applications (name, access, issuer, created_by)
    VALUES (app_name, 'everyone', 'https://issuer.example', v_op_id);

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
        NOT has_table_privilege(pg_temp.runtime_role(),'applications','SELECT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'applications','INSERT')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'applications','access','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'applications','issuer','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'applications','id','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'applications','created_by','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'oauth_clients','application_id','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'oauth_clients','client_type','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'oauth_clients','auth_method','UPDATE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'application_users','DELETE')
        OR has_column_privilege(pg_temp.runtime_role(),'application_users','user_id','UPDATE')
        OR has_column_privilege(pg_temp.runtime_role(),'application_users','application_id','UPDATE')
        OR NOT has_function_privilege(pg_temp.runtime_role(),'application_access_allowed(uuid,uuid)','EXECUTE')) THEN
        RAISE EXCEPTION 'invalid runtime application privileges';
    END IF;

    -- Hash length checks + timestamp ordering constraints.
    -- Reject session hashes with incorrect length.
    BEGIN
        INSERT INTO user_sessions (id, user_id, session_hash, expires_at)
        VALUES (uuidv4(), v_user_id, decode('00', 'hex'), NOW() + INTERVAL '1 hour');
        RAISE EXCEPTION 'expected session hash length check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    INSERT INTO user_sessions (id, user_id, session_hash, expires_at)
    VALUES (
        uuidv4(),
        v_user_id,
        decode(repeat('00', 32), 'hex'),
        NOW() + INTERVAL '1 hour'
    );

    -- Reject sessions that expire at or before creation time.
    BEGIN
        INSERT INTO user_sessions (id, user_id, session_hash, created_at, expires_at)
        VALUES (
            uuidv4(),
            v_user_id,
            decode(repeat('00', 32), 'hex'),
            NOW(),
            NOW()
        );
        RAISE EXCEPTION 'expected expires_at > created_at check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    -- Reject last_seen_at earlier than created_at.
    BEGIN
        INSERT INTO user_sessions (id, user_id, session_hash, created_at, expires_at, last_seen_at)
        VALUES (
            uuidv4(),
            v_user_id,
            decode(repeat('00', 32), 'hex'),
            NOW(),
            NOW() + INTERVAL '1 hour',
            NOW() - INTERVAL '1 minute'
        );
        RAISE EXCEPTION 'expected last_seen_at >= created_at check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    -- Reject auth_time earlier than created_at.
    BEGIN
        INSERT INTO user_sessions (id, user_id, session_hash, created_at, auth_time, expires_at)
        VALUES (
            uuidv4(),
            v_user_id,
            decode(repeat('01', 32), 'hex'),
            NOW(),
            NOW() - INTERVAL '1 minute',
            NOW() + INTERVAL '1 hour'
        );
        RAISE EXCEPTION 'expected auth_time >= created_at check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    -- Reject verification token hashes that are too short.
    DECLARE
        reset UUID;
        revision UUID;
    BEGIN
        SELECT authorization_revision INTO STRICT revision FROM users WHERE id=v_user_id;
        INSERT INTO password_reset_tokens(user_id,user_revision,token_hash,expires_at)
            VALUES(v_user_id,revision,sha256(uuidv4()::text::bytea),clock_timestamp()+interval '15 minutes')
            RETURNING id INTO reset;
        BEGIN
            INSERT INTO password_reset_tokens(user_id,user_revision,token_hash,expires_at)
                VALUES(v_user_id,revision,decode('01','hex'),clock_timestamp()+interval '15 minutes');
            RAISE EXCEPTION 'expected reset digest length check';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        IF EXISTS (SELECT FROM pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
            NOT has_column_privilege(pg_temp.runtime_role(),'password_reset_tokens','consumed_at','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'password_reset_tokens','user_revision','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'password_reset_tokens','expires_at','UPDATE')
            OR has_column_privilege(pg_temp.runtime_role(),'password_reset_tokens','token_hash','UPDATE')
        ) THEN RAISE EXCEPTION 'invalid reset authority privileges'; END IF;
        UPDATE password_reset_tokens SET consumed_at=clock_timestamp() WHERE id=reset;
    END;

    BEGIN
        INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
        VALUES (uuidv4(), v_user_id, decode('00', 'hex'), NOW() + INTERVAL '1 hour');
        RAISE EXCEPTION 'expected token hash length check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
    VALUES (
        uuidv4(),
        v_user_id,
        decode(repeat('00', 32), 'hex'),
        NOW() + INTERVAL '1 hour'
    );

    -- Reject verification tokens that expire at or before creation time.
    BEGIN
        INSERT INTO email_verification_tokens (id, user_id, token_hash, created_at, expires_at)
        VALUES (
            uuidv4(),
            v_user_id,
            decode(repeat('00', 32), 'hex'),
            NOW(),
            NOW()
        );
        RAISE EXCEPTION 'expected token expires_at > created_at check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    -- Reject consumed_at earlier than created_at.
    BEGIN
        INSERT INTO email_verification_tokens (id, user_id, token_hash, created_at, expires_at, consumed_at)
        VALUES (
            uuidv4(),
            v_user_id,
            decode(repeat('00', 32), 'hex'),
            NOW(),
            NOW() + INTERVAL '1 hour',
            NOW() - INTERVAL '1 minute'
        );
        RAISE EXCEPTION 'expected consumed_at >= created_at check to fail';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;

    -- Pending jobs retain only sealed content. Verification must not rely on
    -- spare production capacity; this verifier's entire transaction rolls back.
    DECLARE
        job UUID := uuidv4();
        rejected UUID := uuidv4();
    BEGIN
        IF EXISTS (SELECT FROM pg_attribute WHERE attrelid='public.email_outbox'::regclass
                   AND attname IN ('payload_json','template','last_error','sent_at') AND NOT attisdropped)
           OR (SELECT count(*) FROM email_outbox_slot)<>40000 THEN
            RAISE EXCEPTION 'Unsupported email outbox layout';
        END IF;
        INSERT INTO email_outbox(id,to_email,purpose,user_id,user_revision,verification_id,
            message_id,deliver_by,key_id,sealed_payload,attempts)
        SELECT job,u.email,'verify_email',u.id,u.authorization_revision,t.id,
               '<'||job||'@fixture.invalid>',t.expires_at,'fixture',decode(repeat('00',42),'hex'),101
        FROM users u JOIN email_verification_tokens t ON t.user_id=u.id
        WHERE t.token_hash=decode(repeat('00',32),'hex');
        BEGIN
            UPDATE email_outbox SET claim_id=uuidv4() WHERE id=job;
            RAISE EXCEPTION 'expected unpaired email lease to fail';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        BEGIN
            UPDATE email_outbox SET to_email=upper(to_email::text) WHERE id=job;
            RAISE EXCEPTION 'expected uppercase recipient to fail';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        INSERT INTO email_outbox(id,to_email,purpose,user_id,user_revision,verification_id,
            message_id,deliver_by,key_id,sealed_payload)
        SELECT rejected,to_email,purpose,user_id,user_revision,verification_id,
               '<'||rejected||'@fixture.invalid>',deliver_by,key_id,sealed_payload
        FROM email_outbox WHERE id=job;
        UPDATE email_outbox SET status='failed',outcome='smtp_rejected' WHERE id=rejected;
        IF NOT EXISTS (SELECT FROM email_outbox WHERE id=rejected AND terminal_at IS NOT NULL
                       AND status='failed' AND outcome='smtp_rejected'
                       AND key_id IS NULL AND verification_id IS NULL AND sealed_payload IS NULL) THEN
            RAISE EXCEPTION 'Rejected mail retains delivery authority';
        END IF;
        UPDATE email_outbox SET status='sent',outcome='smtp_accepted' WHERE id=job;
        IF NOT EXISTS (SELECT FROM email_outbox WHERE id=job AND terminal_at IS NOT NULL
                       AND key_id IS NULL AND verification_id IS NULL AND sealed_payload IS NULL) THEN
            RAISE EXCEPTION 'Terminal mail retains delivery authority';
        END IF;
        BEGIN
            UPDATE email_outbox SET claim_id=uuidv4(),claim_expires_at=NOW() WHERE id=job;
            RAISE EXCEPTION 'expected terminal email lease to fail';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        BEGIN
            UPDATE email_outbox SET terminal_at=created_at-INTERVAL '1 second' WHERE id=job;
            RAISE EXCEPTION 'expected out-of-order terminal timestamp to fail';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
    END;

    -- Cleanup function should delete expired rows and retain active rows. During an upgrade the same
    -- function works on empty copies of the tables it names, and so does the one that it calls for
    -- mail. They have the columns, defaults and checks of the real ones, but neither their triggers
    -- nor their references, and no rows of users. Both functions can't see the real tables, so they
    -- fail here when they name one that is not copied.
    IF current_setting('permesi_verify.inside', true) = 'on' THEN
        DECLARE
            outbox TEXT := pg_get_functiondef('public.maintain_email_outbox()'::regprocedure);
            source TEXT := pg_get_functiondef('public.cleanup_expired_tokens()'::regprocedure);
            replaced TEXT;
            change TEXT[];
            own TEXT;
        BEGIN
            -- Every table that the function names, and the one of maintain_email_outbox.
            FOREACH own IN ARRAY ARRAY[
                'admin_attempts', 'application_audit_log', 'application_machine_secrets',
                'application_machine_tokens', 'application_machine_use', 'auth_rate_limits',
                'avatar_moderation_events', 'email_outbox', 'email_verification_tokens', 'entry_rule_audit_log',
                'identity_provider_audit_log', 'network_bans', 'network_blocks', 'network_limit_events',
                'network_limit_requests', 'network_limits', 'oauth_authorization_codes',
                'oauth_authorization_requests', 'oauth_client_secrets', 'oauth_refresh_families',
                'oauth_token_issuances', 'opaque_exchanges', 'password_reset_tokens',
                'platform_operators', 'provider_exchanges', 'public_key_audit_log', 'role_audit_log',
                'spent_admissions', 'user_deletion_audit_log', 'user_lifecycle_audit_log',
                'user_mfa_bootstrap_sessions', 'user_mfa_challenge_sessions', 'user_profile_audit_log',
                'user_sessions', 'username_reservations', 'username_withdrawal_events', 'users',
                'webauthn_exchanges'] LOOP
                EXECUTE format('CREATE TEMPORARY TABLE %1$I (LIKE public.%1$I INCLUDING DEFAULTS INCLUDING CONSTRAINTS
                    INCLUDING GENERATED INCLUDING IDENTITY)', own);
            END LOOP;
            -- What ends lost entries was checked above, for one account. Here the call for everybody has to
            -- ask for all accounts at once and to return the answer, which a stand-in gives.
            CREATE FUNCTION pg_temp.end_lost_entry(start UUID, portion BIGINT, OUT last UUID, OUT people BIGINT)
            LANGUAGE sql AS $stand_in$
                SELECT start, CASE WHEN start = '00000000-0000-0000-0000-000000000000' AND portion IS NULL THEN 7 END
            $stand_in$;
            EXECUTE replace(replace(pg_get_functiondef('public.end_lost_entry()'::regprocedure),
                'FUNCTION public.end_lost_entry(', 'FUNCTION pg_temp.end_lost_entry('),
                'FROM end_lost_entry(', 'FROM pg_temp.end_lost_entry(');
            IF pg_temp.end_lost_entry() IS DISTINCT FROM 7 THEN
                RAISE EXCEPTION 'end_lost_entry() must end the lost entries of all accounts';
            END IF;
            FOREACH change SLICE 1 IN ARRAY ARRAY[
                ['FUNCTION public.cleanup_expired_tokens(', 'FUNCTION pg_temp.cleanup_expired_tokens('],
                ['SET search_path TO ''public'', ''pg_temp''', 'SET search_path TO ''pg_temp'''],
                ['PERFORM maintain_email_outbox();', 'PERFORM pg_temp.maintain_email_outbox();'],
                ['PERFORM end_lost_entry();', 'PERFORM pg_temp.end_lost_entry();']] LOOP
                replaced := replace(source, change[1], change[2]);
                IF replaced = source THEN
                    RAISE EXCEPTION 'cleanup_expired_tokens cannot be tried on copies: no %', change[1];
                END IF;
                source := replaced;
            END LOOP;
            EXECUTE source;
            FOREACH change SLICE 1 IN ARRAY ARRAY[
                ['FUNCTION public.maintain_email_outbox(', 'FUNCTION pg_temp.maintain_email_outbox('],
                ['SET search_path TO ''public'', ''pg_temp''', 'SET search_path TO ''pg_temp''']] LOOP
                replaced := replace(outbox, change[1], change[2]);
                IF replaced = outbox THEN
                    RAISE EXCEPTION 'maintain_email_outbox cannot be tried on copies: no %', change[1];
                END IF;
                outbox := replaced;
            END LOOP;
            EXECUTE outbox;
            PERFORM set_config('search_path', 'pg_temp, public', true);
        END;
    END IF;
    INSERT INTO user_sessions (id, user_id, session_hash, created_at, expires_at)
    VALUES (
        uuidv4(),
        v_user_id,
        decode(repeat('02', 32), 'hex'),
        NOW() - INTERVAL '9 days',
        NOW() - INTERVAL '8 days'
    );

    INSERT INTO user_sessions (id, user_id, session_hash, created_at, expires_at)
    VALUES (
        uuidv4(),
        v_user_id,
        decode(repeat('03', 32), 'hex'),
        NOW() - INTERVAL '1 hour',
        NOW() + INTERVAL '1 hour'
    );

    INSERT INTO email_verification_tokens (id, user_id, token_hash, created_at, expires_at)
    VALUES (
        uuidv4(),
        v_user_id,
        decode(repeat('04', 32), 'hex'),
        NOW() - INTERVAL '9 days',
        NOW() - INTERVAL '8 days'
    );

    INSERT INTO email_verification_tokens (id, user_id, token_hash, created_at, expires_at)
    VALUES (
        uuidv4(),
        v_user_id,
        decode(repeat('05', 32), 'hex'),
        NOW() - INTERVAL '1 hour',
        NOW() + INTERVAL '1 hour'
    );

    INSERT INTO admin_attempts (id, user_id, ip_address, created_at)
    VALUES (uuidv4(), v_user_id, '203.0.113.10', NOW() - INTERVAL '2 days');

    INSERT INTO admin_attempts (id, user_id, ip_address, created_at)
    VALUES (uuidv4(), v_user_id, '203.0.113.11', NOW() - INTERVAL '1 hour');

    INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at)
    VALUES ('ip', decode(repeat('06', 32), 'hex'), 'login', 3, NOW() - INTERVAL '1 hour');

    INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at)
    VALUES ('ip', decode(repeat('07', 32), 'hex'), 'login', 2, NOW() + INTERVAL '1 hour');

    INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at, strikes, blocked_until)
    VALUES ('ip', decode(repeat('08', 32), 'hex'), 'login', 2, NOW() - INTERVAL '2 hours', 3, NOW() - INTERVAL '2 hours'),
        ('ip', decode(repeat('09', 32), 'hex'), 'login', 2, NOW() - INTERVAL '25 hours', 3, NOW() - INTERVAL '25 hours');

    -- Sign-ins that nobody finished, each with one that can still go on.
    FOR started IN SELECT NOW() - INTERVAL '2 minutes' UNION ALL SELECT NOW() LOOP
        INSERT INTO user_mfa_bootstrap_sessions (user_id, session_hash, created_at, expires_at)
        VALUES (v_user_id, sha256(started::text::bytea), started, started + INTERVAL '1 minute');
        INSERT INTO user_mfa_challenge_sessions (user_id, session_hash, created_at, expires_at)
        VALUES (v_user_id, sha256(started::text::bytea), started, started + INTERVAL '1 minute');
        INSERT INTO webauthn_exchanges (id_hash, purpose, origin, rp_id, sealed_state, created_at, expires_at)
        VALUES (sha256(started::text::bytea), 'passkey_login', 'https://example.com', 'example.com',
            decode(repeat('00', 40), 'hex'), started, started + INTERVAL '1 minute');
        INSERT INTO opaque_exchanges (id_hash, purpose, sealed_state, created_at, expires_at)
        VALUES (sha256(started::text::bytea), 'login', decode(repeat('00', 41), 'hex'), started, started + INTERVAL '1 minute');
        INSERT INTO provider_exchanges (state_hash, browser_hash, provider, revision, purpose, subject_tag, created_at, expires_at)
        VALUES (sha256(started::text::bytea), sha256('browser'), 'google', uuidv4(), 'login', sha256('subject'),
            started, started + INTERVAL '1 minute');
    END LOOP;

    -- Signups from long ago. Only the one that nobody confirmed and that has no link goes.
    INSERT INTO users (email, opaque_registration_record, status, email_verified_at, created_at)
    SELECT kind || '-' || suffix || '@signup.invalid', decode('00', 'hex'), status::user_status, verified, NOW() - INTERVAL '31 days'
    FROM (VALUES ('abandoned', 'pending_verification', NULL::timestamptz), ('linked', 'pending_verification', NULL),
        ('verified', 'pending_verification', NOW()), ('confirmed', 'active', NULL)) AS signup (kind, status, verified);
    INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
    SELECT id, sha256('linked'), NOW() + INTERVAL '1 hour' FROM users WHERE email = 'linked-' || suffix || '@signup.invalid';

    IF current_setting('permesi_verify.inside', true) = 'on' THEN
        PERFORM pg_temp.cleanup_expired_tokens();
    ELSE
        PERFORM cleanup_expired_tokens();
    END IF;

    PERFORM 1
    FROM user_sessions
    WHERE session_hash = decode(repeat('02', 32), 'hex');
    IF FOUND THEN
        RAISE EXCEPTION 'expected expired user_session to be deleted by cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM user_sessions
    WHERE session_hash = decode(repeat('03', 32), 'hex');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected active user_session to remain after cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM email_verification_tokens
    WHERE token_hash = decode(repeat('04', 32), 'hex');
    IF FOUND THEN
        RAISE EXCEPTION 'expected expired email_verification_token to be deleted by cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM email_verification_tokens
    WHERE token_hash = decode(repeat('05', 32), 'hex');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected active email_verification_token to remain after cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM admin_attempts
    WHERE ip_address = '203.0.113.10';
    IF FOUND THEN
        RAISE EXCEPTION 'expected old admin_attempt to be deleted by cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM admin_attempts
    WHERE ip_address = '203.0.113.11';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected recent admin_attempt to remain after cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM auth_rate_limits
    WHERE subject_hash = decode(repeat('06', 32), 'hex');
    IF FOUND THEN
        RAISE EXCEPTION 'expected expired auth rate limit to be deleted by cleanup_expired_tokens';
    END IF;

    PERFORM 1
    FROM auth_rate_limits
    WHERE subject_hash = decode(repeat('07', 32), 'hex');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected active auth rate limit to remain after cleanup_expired_tokens';
    END IF;

    IF ARRAY(SELECT subject_hash FROM auth_rate_limits
             WHERE subject_hash IN (decode(repeat('08', 32), 'hex'), decode(repeat('09', 32), 'hex')))
        <> ARRAY[decode(repeat('08', 32), 'hex')] THEN
        RAISE EXCEPTION 'expected a block to be remembered for one day by cleanup_expired_tokens';
    END IF;

    FOR place, kept IN
        SELECT 'user_mfa_bootstrap_sessions', array_agg(created_at) FROM user_mfa_bootstrap_sessions WHERE user_id = v_user_id
        UNION ALL SELECT 'user_mfa_challenge_sessions', array_agg(created_at) FROM user_mfa_challenge_sessions WHERE user_id = v_user_id
        UNION ALL SELECT 'webauthn_exchanges', array_agg(created_at) FROM webauthn_exchanges
            WHERE id_hash IN (sha256((NOW() - INTERVAL '2 minutes')::text::bytea), sha256(NOW()::text::bytea))
        UNION ALL SELECT 'opaque_exchanges', array_agg(created_at) FROM opaque_exchanges
            WHERE id_hash IN (sha256((NOW() - INTERVAL '2 minutes')::text::bytea), sha256(NOW()::text::bytea))
        UNION ALL SELECT 'provider_exchanges', array_agg(created_at) FROM provider_exchanges WHERE browser_hash = sha256('browser')
    LOOP
        IF kept IS DISTINCT FROM ARRAY[NOW()] THEN
            RAISE EXCEPTION 'expected cleanup_expired_tokens to delete exactly the expired row of %', place;
        END IF;
    END LOOP;

    IF (SELECT array_agg(split_part(email, '-', 1) ORDER BY email) FROM users WHERE email LIKE '%-' || suffix || '@signup.invalid')
        IS DISTINCT FROM ARRAY['confirmed', 'linked', 'verified'] THEN
        RAISE EXCEPTION 'expected cleanup_expired_tokens to delete exactly the signup that nobody confirmed';
    END IF;

    PERFORM set_config('search_path', 'public, pg_temp', true);

    -- Cascade deletions: ensure deleting a user removes their operator record.
    DELETE FROM users WHERE id = v_op_id;
    PERFORM 1 FROM platform_operators WHERE user_id = v_op_id;
    IF FOUND THEN
        RAISE EXCEPTION 'expected platform_operator to be deleted via user cascade';
    END IF;
END $$;

-- Public profile privacy defaults, username constraints, avatar storage cascade, and runtime grants.
DO $$
DECLARE
    v_user UUID;
    v_pub UUID;
BEGIN
    INSERT INTO users(email,opaque_registration_record,status)
        VALUES ('public-id-schema-'||uuidv4()::text||'@test.invalid',decode('01','hex'),'active')
        RETURNING id INTO v_user;
    INSERT INTO user_public_profiles(user_id,username)
        VALUES (v_user,'alice-test')
        RETURNING public_id INTO v_pub;
    IF v_pub = v_user THEN
        RAISE EXCEPTION 'public_id must remain distinct from internal user_id';
    END IF;
    IF EXISTS (SELECT 1 FROM user_public_profiles WHERE user_id=v_user AND (profile_public OR avatar_public)) THEN
        RAISE EXCEPTION 'public profile and avatar visibility must default to private';
    END IF;
    BEGIN
        UPDATE user_public_profiles SET username='Invalid_Handle' WHERE user_id=v_user;
        RAISE EXCEPTION 'expected uppercase/underscore username to be rejected';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;
    BEGIN
        UPDATE user_public_profiles SET website_url='javascript:alert(1)' WHERE user_id=v_user;
        RAISE EXCEPTION 'expected non-http(s) website_url to be rejected';
    EXCEPTION WHEN check_violation THEN
        -- expected
    END;
    DECLARE
        v_ver UUID := uuidv4();
        v_prefix TEXT;
    BEGIN
        v_prefix := 'avatars/'||v_pub::text||'/'||v_ver::text;
        INSERT INTO user_avatars(user_id,avatar_version,storage_key_prefix,content_type,width,height,byte_size_64,byte_size_128,byte_size_256,byte_size_512,sha256_etag)
            VALUES (v_user,v_ver,v_prefix,'image/webp',512,512,10,20,30,40,repeat('a',64));
        DELETE FROM users WHERE id=v_user;
        IF EXISTS (SELECT 1 FROM user_public_profiles WHERE user_id=v_user) THEN
            RAISE EXCEPTION 'public profile must cascade on user delete';
        END IF;
        IF (SELECT count(*) FROM avatar_storage_deletions WHERE storage_key_prefix = v_prefix AND claim_id IS NULL) <> 4 THEN
            RAISE EXCEPTION 'deleting an avatar must queue all four variant keys for cleanup';
        END IF;
        IF (SELECT array_agg(object_key ORDER BY object_key) FROM avatar_storage_deletions WHERE storage_key_prefix = v_prefix)
            IS DISTINCT FROM (SELECT array_agg(v_prefix || '/' || size || '.webp' ORDER BY v_prefix || '/' || size || '.webp') FROM unnest(ARRAY[64,128,256,512]) AS size) THEN
            RAISE EXCEPTION 'deleting an avatar must queue its .webp files';
        END IF;
    END;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
        NOT has_table_privilege(pg_temp.runtime_role(),'user_public_profiles','INSERT')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_public_profiles','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'user_public_profiles','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'user_avatars','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'username_reservations','DELETE')
        OR NOT has_table_privilege(pg_temp.runtime_role(),'avatar_storage_deletions','DELETE')) THEN
        RAISE EXCEPTION 'invalid runtime public-identity/avatar privileges';
    END IF;
END $$;

-- Runtime can append and read request limit events. The table itself enforces the
-- same bounds as the operator API for each surface.
DO $$
DECLARE
    actor UUID := uuidv4();
    bad INTEGER;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname=pg_temp.runtime_role()) AND (
        NOT has_table_privilege(pg_temp.runtime_role(),'request_limit_events','SELECT')
        OR has_table_privilege(pg_temp.runtime_role(),'request_limit_events','INSERT')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'request_limit_events','actor_id','INSERT')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'request_limit_events','public_rate','INSERT')
        OR NOT has_column_privilege(pg_temp.runtime_role(),'request_limit_events','protocol_rate','INSERT')
        OR has_column_privilege(pg_temp.runtime_role(),'request_limit_events','id','INSERT')
        OR has_column_privilege(pg_temp.runtime_role(),'request_limit_events','created_at','INSERT')
        OR has_any_column_privilege(pg_temp.runtime_role(),'request_limit_events','UPDATE')
        OR has_table_privilege(pg_temp.runtime_role(),'request_limit_events','DELETE')
        OR has_table_privilege(pg_temp.runtime_role(),'request_limit_events','TRUNCATE')
        OR has_any_column_privilege(pg_temp.runtime_role(),'request_limit_events','REFERENCES')
        OR has_table_privilege(pg_temp.runtime_role(),'request_limit_events','TRIGGER')
        OR has_table_privilege(pg_temp.runtime_role(),'request_limit_events','MAINTAIN')) THEN
        RAISE EXCEPTION 'invalid runtime request limit event privileges';
    END IF;

    INSERT INTO request_limit_events (id, actor_id, public_rate, protocol_rate)
        OVERRIDING SYSTEM VALUE VALUES (-1, actor, 64, 1024), (-2, actor, NULL, NULL);
    FOREACH bad IN ARRAY ARRAY[63, 1025]
    LOOP
        BEGIN
            INSERT INTO request_limit_events (id, actor_id, public_rate) OVERRIDING SYSTEM VALUE VALUES (-3, actor, bad);
            RAISE EXCEPTION 'public request limit accepted an out-of-bounds rate';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        BEGIN
            INSERT INTO request_limit_events (id, actor_id, protocol_rate) OVERRIDING SYSTEM VALUE VALUES (-3, actor, bad);
            RAISE EXCEPTION 'protocol request limit accepted an out-of-bounds rate';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
    END LOOP;
END $$;

-- A provider hint is part of the immutable request. Only its choice can change,
-- and a consumed hint cannot be restored. Silent authorization has no hint.
DO $$
DECLARE
    account UUID;
    app UUID;
    client UUID;
    audience_name TEXT;
    openid_scope UUID;
    pending UUID;
BEGIN
    INSERT INTO users (email, opaque_registration_record, status)
        VALUES ('provider-hint-'||uuidv4()::text||'@test.invalid', decode('01','hex'), 'active')
        RETURNING id INTO account;
    INSERT INTO applications (name, access, issuer, created_by)
        VALUES ('Provider hint check', 'everyone', 'https://issuer.test', account)
        RETURNING id, audience INTO app, audience_name;
    INSERT INTO oauth_clients (application_id, client_id, name, client_type)
        VALUES (app, uuidv4(), 'Provider hint check', 'public')
        RETURNING id INTO client;
    INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri)
        VALUES (client, 'https://client.test/callback');
    SELECT id INTO STRICT openid_scope FROM oauth_scopes WHERE name='openid' AND application_id=app;
    INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names,
        code_challenge, nonce, prompt, issuer, audience, browser_hash, expires_at, provider_hint)
        VALUES (client, app, 'https://client.test/callback', ARRAY[openid_scope], ARRAY['openid'],
            repeat('A',43), 'nonce', 'default', 'https://issuer.test', audience_name,
            sha256('test browser'), now()+interval '5 minutes', 'google')
        RETURNING id INTO pending;
    BEGIN
        UPDATE oauth_authorization_requests SET provider_hint='github' WHERE id=pending;
        RAISE EXCEPTION 'provider hint could change';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    UPDATE oauth_authorization_requests
        SET provider_hint_used=TRUE WHERE id=pending;
    BEGIN
        UPDATE oauth_authorization_requests SET provider_hint_used=FALSE WHERE id=pending;
        RAISE EXCEPTION 'provider hint could be used again';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names,
        code_challenge, nonce, prompt, issuer, audience, browser_hash, expires_at)
        VALUES (client, app, 'https://client.test/callback', ARRAY[openid_scope], ARRAY['openid'],
            repeat('A',43), 'nonce', 'none', 'https://issuer.test', audience_name,
            sha256('test browser'), now()+interval '5 minutes');
    BEGIN
        INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names,
            code_challenge, nonce, prompt, issuer, audience, browser_hash, expires_at, provider_hint)
            VALUES (client, app, 'https://client.test/callback', ARRAY[openid_scope], ARRAY['openid'],
                repeat('A',43), 'nonce', 'none', 'https://issuer.test', audience_name,
                sha256('test browser'), now()+interval '5 minutes', 'google');
        RAISE EXCEPTION 'silent authorization could store a provider hint';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END $$;

-- Only a confidential client may ask for openid without a nonce, and a nonce always needs openid.
DO $$
DECLARE
    account UUID;
    app UUID;
    audience_name TEXT;
    openid_scope UUID;
    profile_scope UUID;
    kind TEXT;
    client UUID;
    consent UUID;
    pending UUID;
    code BYTEA;
BEGIN
    INSERT INTO users (email, opaque_registration_record, status)
        VALUES ('nonce-'||uuidv4()::text||'@test.invalid', decode('01','hex'), 'active')
        RETURNING id INTO account;
    INSERT INTO applications (name, access, issuer, created_by)
        VALUES ('Nonce check', 'everyone', 'https://issuer.test', account)
        RETURNING id, audience INTO app, audience_name;
    SELECT id INTO STRICT openid_scope FROM oauth_scopes WHERE name='openid' AND application_id=app;
    SELECT id INTO STRICT profile_scope FROM oauth_scopes WHERE name='profile' AND application_id=app;
    FOREACH kind IN ARRAY ARRAY['public','confidential'] LOOP
        INSERT INTO oauth_clients (application_id, client_id, name, client_type)
            VALUES (app, uuidv4(), 'Nonce check '||kind, kind) RETURNING id INTO client;
        INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri)
            VALUES (client, 'https://client.test/callback');
        INSERT INTO oauth_client_scopes (client_id, application_id, scope_id) VALUES (client, app, openid_scope);
        INSERT INTO oauth_grants (user_id, client_id, application_id, audience)
            VALUES (account, client, app, audience_name) RETURNING id INTO consent;
        INSERT INTO oauth_grant_scopes (grant_id, client_id, application_id, scope_id)
            VALUES (consent, client, app, openid_scope);
        pending := NULL;
        BEGIN
            INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids,
                scope_names, code_challenge, prompt, issuer, audience, browser_hash, expires_at)
                VALUES (client, app, 'https://client.test/callback', ARRAY[openid_scope], ARRAY['openid'],
                    repeat('A',43), 'default', 'https://issuer.test', audience_name,
                    sha256('test browser'), now()+interval '5 minutes')
                RETURNING id INTO pending;
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        IF (pending IS NOT NULL) <> (kind = 'confidential') THEN
            RAISE EXCEPTION 'request for openid without a nonce, % client: %', kind, pending;
        END IF;
        BEGIN
            INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids,
                scope_names, code_challenge, nonce, prompt, issuer, audience, browser_hash, expires_at)
                VALUES (client, app, 'https://client.test/callback', ARRAY[profile_scope], ARRAY['profile'],
                    repeat('A',43), 'nonce', 'default', 'https://issuer.test', audience_name,
                    sha256('test browser'), now()+interval '5 minutes');
            RAISE EXCEPTION 'nonce without openid was stored';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        IF pending IS NULL THEN
            INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids,
                scope_names, code_challenge, nonce, prompt, issuer, audience, browser_hash, expires_at)
                VALUES (client, app, 'https://client.test/callback', ARRAY[openid_scope], ARRAY['openid'],
                    repeat('A',43), 'nonce', 'default', 'https://issuer.test', audience_name,
                    sha256('test browser'), now()+interval '5 minutes')
                RETURNING id INTO pending;
        END IF;
        UPDATE oauth_authorization_requests SET user_id = account, session_hash = sha256('session')
            WHERE id = pending;
        code := sha256(uuid_send(pending));
        BEGIN
            INSERT INTO oauth_authorization_codes (code_hash, request_id, grant_id, client_id, application_id,
                audience, user_id, redirect_uri, scope_ids, scope_names, code_challenge, issuer, auth_time, expires_at)
                VALUES (code, pending, consent, client, app, audience_name, account,
                    'https://client.test/callback', ARRAY[openid_scope], ARRAY['openid'], repeat('A',43),
                    'https://issuer.test', now(), statement_timestamp()+interval '2 minutes');
            IF kind = 'public' THEN
                RAISE EXCEPTION 'a public client got a code for openid without a nonce';
            END IF;
        EXCEPTION WHEN check_violation THEN
            IF kind = 'confidential' OR SQLERRM <> 'A public client needs a nonce' THEN RAISE; END IF;
            CONTINUE;
        END;
        UPDATE oauth_authorization_codes SET consumed_at = clock_timestamp() WHERE code_hash = code;
        -- openid decides about the ID token, with a nonce or without one.
        BEGIN
            INSERT INTO oauth_token_issuances (access_jti, code_hash, access_token_hash, grant_id, client_id,
                application_id, audience, user_id, issuer, issued_at, access_expires_at, scope_names,
                authorization_revision)
                SELECT uuidv4(), code, sha256('access'), consent, client, app, audience_name, account,
                    'https://issuer.test', clock_timestamp(), clock_timestamp()+interval '5 minutes',
                    ARRAY['openid'], authorization_revision FROM users WHERE id = account;
            RAISE EXCEPTION 'openid without an ID token was recorded';
        EXCEPTION WHEN check_violation THEN NULL;
        END;
        INSERT INTO oauth_token_issuances (access_jti, code_hash, access_token_hash, id_token_hash, grant_id,
            client_id, application_id, audience, user_id, issuer, issued_at, access_expires_at, id_expires_at,
            scope_names, authorization_revision)
            SELECT uuidv4(), code, sha256('access'), sha256('id'), consent, client, app, audience_name, account,
                'https://issuer.test', clock_timestamp(), clock_timestamp()+interval '5 minutes',
                clock_timestamp()+interval '5 minutes', ARRAY['openid'], authorization_revision
                FROM users WHERE id = account;
    END LOOP;
END $$;

-- A code says when its session was proved, never anything else, and a demand needs that in time. A
-- session without a proof serves only requests that demand none.
DO $$
DECLARE
    account UUID;
    app UUID;
    audience_name TEXT;
    profile_scope UUID;
    client UUID;
    consent UUID;
    proof CONSTANT TIMESTAMPTZ := now() - INTERVAL '10 minutes';
    demand TIMESTAMPTZ;
    session TIMESTAMPTZ;
    claimed TIMESTAMPTZ;
    fits BOOLEAN;
    stored BOOLEAN;
    pending UUID;
    violated TEXT;
BEGIN
    INSERT INTO users (email, opaque_registration_record, status)
        VALUES ('proof-'||uuidv4()::text||'@test.invalid', decode('01','hex'), 'active')
        RETURNING id INTO account;
    INSERT INTO applications (name, access, issuer, created_by)
        VALUES ('Proof check', 'everyone', 'https://issuer.test', account)
        RETURNING id, audience INTO app, audience_name;
    SELECT id INTO STRICT profile_scope FROM oauth_scopes WHERE name='profile' AND application_id=app;
    INSERT INTO oauth_clients (application_id, client_id, name, client_type)
        VALUES (app, uuidv4(), 'Proof check', 'public') RETURNING id INTO client;
    INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri) VALUES (client, 'https://client.test/callback');
    INSERT INTO oauth_client_scopes (client_id, application_id, scope_id) VALUES (client, app, profile_scope);
    INSERT INTO oauth_grants (user_id, client_id, application_id, audience)
        VALUES (account, client, app, audience_name) RETURNING id INTO consent;
    INSERT INTO oauth_grant_scopes (grant_id, client_id, application_id, scope_id)
        VALUES (consent, client, app, profile_scope);
    FOR demand, session, claimed, fits IN VALUES
        (NULL::timestamptz, NULL::timestamptz, NULL::timestamptz, true),
        (NULL, proof, NULL, true), (NULL, proof, proof, true), (NULL, proof, now(), false), (NULL, NULL, now(), false),
        (proof, proof, proof, true), (proof - INTERVAL '1 second', proof, proof, true),
        (proof, proof, NULL, false), (proof, NULL, NULL, false), (proof, NULL, now(), false),
        (proof + INTERVAL '1 second', proof, proof, false), (now(), proof, now(), false)
    LOOP
        INSERT INTO user_sessions (user_id, session_hash, proved_at, expires_at)
            VALUES (account, sha256(uuid_send(uuidv4())), session, now()+interval '1 hour')
            RETURNING id INTO pending;
        INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names,
            code_challenge, prompt, issuer, audience, browser_hash, expires_at, min_proved_at, user_id, session_hash)
            SELECT client, app, 'https://client.test/callback', ARRAY[profile_scope], ARRAY['profile'], repeat('A',43),
                'default', 'https://issuer.test', audience_name, sha256('test browser'), now()+interval '5 minutes',
                demand, account, session_hash FROM user_sessions WHERE id = pending
            RETURNING id INTO pending;
        stored := true;
        BEGIN
            INSERT INTO oauth_authorization_codes (code_hash, request_id, grant_id, client_id, application_id, audience,
                user_id, redirect_uri, scope_ids, scope_names, code_challenge, issuer, auth_time, expires_at, proved_at)
                VALUES (sha256(uuid_send(pending)), pending, consent, client, app, audience_name, account,
                    'https://client.test/callback', ARRAY[profile_scope], ARRAY['profile'], repeat('A',43),
                    'https://issuer.test', now(), statement_timestamp()+interval '2 minutes', claimed);
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS violated = CONSTRAINT_NAME;
            IF violated <> 'oauth_code_proved_at' THEN RAISE; END IF;
            stored := false;
        END;
        IF stored <> fits THEN
            RAISE EXCEPTION 'demand %, session proved %, code says %: stored %', demand, session, claimed, stored;
        END IF;
    END LOOP;

    -- Nobody lowers a demand or sets one in the future, and only the count of misses may change.
    INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names,
        code_challenge, prompt, issuer, audience, browser_hash, expires_at, min_proved_at)
        VALUES (client, app, 'https://client.test/callback', ARRAY[profile_scope], ARRAY['profile'], repeat('A',43),
            'default', 'https://issuer.test', audience_name, sha256('test browser'), now()+interval '5 minutes', proof)
        RETURNING id INTO pending;
    UPDATE oauth_authorization_requests SET unmet_session_hash=sha256('session'), unmet_count=1 WHERE id=pending;
    FOREACH demand IN ARRAY ARRAY[NULL, proof - INTERVAL '1 second'] LOOP
        BEGIN
            UPDATE oauth_authorization_requests SET min_proved_at=demand, unmet_session_hash=NULL, unmet_count=0
                WHERE id=pending;
            RAISE EXCEPTION 'the demand of a request could change to %', demand;
        EXCEPTION WHEN check_violation THEN NULL;
        END;
    END LOOP;
    BEGIN
        INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names,
            code_challenge, prompt, issuer, audience, browser_hash, expires_at, min_proved_at)
            VALUES (client, app, 'https://client.test/callback', ARRAY[profile_scope], ARRAY['profile'], repeat('A',43),
                'default', 'https://issuer.test', audience_name, sha256('test browser'), now()+interval '5 minutes',
                clock_timestamp()+interval '1 minute');
        RAISE EXCEPTION 'a demand in the future was stored';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO user_sessions (user_id, session_hash, proved_at, expires_at)
            VALUES (account, sha256('late'), now()+interval '1 second', now()+interval '1 hour');
        RAISE EXCEPTION 'a proof after the sign-in was stored';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
END $$;

-- Each client has one way to authenticate, which follows from its kind when nobody names it. Only a
-- client that uses a secret can get one.
DO $$
DECLARE
    account UUID;
    app UUID;
    kind TEXT;
    client UUID;
    method TEXT;
BEGIN
    INSERT INTO users (email, opaque_registration_record, status)
        VALUES ('method-'||uuidv4()::text||'@test.invalid', decode('01','hex'), 'active')
        RETURNING id INTO account;
    INSERT INTO applications (name, access, issuer, created_by)
        VALUES ('Method check', 'everyone', 'https://issuer.test', account) RETURNING id INTO app;
    FOREACH kind IN ARRAY ARRAY['public','confidential'] LOOP
        INSERT INTO oauth_clients (application_id, name, client_type) VALUES (app, 'Method check '||kind, kind)
            RETURNING id, auth_method INTO client, method;
        IF method <> (CASE kind WHEN 'public' THEN 'none' ELSE 'client_secret_basic' END) THEN
            RAISE EXCEPTION 'a % client got the method %', kind, method;
        END IF;
        FOREACH method IN ARRAY ARRAY['none','client_secret_basic','other'] LOOP
            CONTINUE WHEN method = CASE kind WHEN 'public' THEN 'none' ELSE 'client_secret_basic' END;
            BEGIN
                UPDATE oauth_clients SET auth_method=method WHERE id=client;
                RAISE EXCEPTION 'a % client took the method %', kind, method;
            EXCEPTION WHEN check_violation THEN NULL; END;
        END LOOP;
        BEGIN
            INSERT INTO oauth_client_secrets (client_id, secret_hash) VALUES (client, '$argon2id$check');
            IF kind = 'public' THEN
                RAISE EXCEPTION 'a public client got a secret';
            END IF;
        EXCEPTION WHEN check_violation THEN
            IF kind <> 'public' OR SQLERRM <> 'The client does not authenticate with a secret' THEN RAISE; END IF;
        END;
    END LOOP;
END $$;

-- Machines have their own tables. Their rules hold for direct SQL too, and the service can neither
-- change what a machine is nor erase what it got.
DO $$
DECLARE
    account UUID;
    app UUID;
    other UUID;
    app_audience TEXT;
    own_scope UUID;
    foreign_scope UUID;
    openid_scope UUID;
    machine UUID;
    old_secret UUID;
    new_secret UUID;
    receipt UUID := uuidv4();
    broken TEXT;
BEGIN
    INSERT INTO users (email, opaque_registration_record, status)
        VALUES ('machine-'||uuidv4()::text||'@test.invalid', decode('01','hex'), 'active')
        RETURNING id INTO account;
    INSERT INTO applications (name, access, issuer, created_by)
        VALUES ('Machine check', 'everyone', 'https://issuer.test', account) RETURNING id, audience INTO app, app_audience;
    INSERT INTO applications (name, access, issuer, created_by)
        VALUES ('Machine check 2', 'everyone', 'https://issuer.test', account) RETURNING id INTO other;
    INSERT INTO oauth_scopes (application_id, name, kind) VALUES (app, 'metrics:write', 'application')
        RETURNING id INTO own_scope;
    INSERT INTO oauth_scopes (application_id, name, kind) VALUES (other, 'metrics:write', 'application')
        RETURNING id INTO foreign_scope;
    SELECT id INTO STRICT openid_scope FROM oauth_scopes WHERE application_id = app AND name = 'openid';

    INSERT INTO application_machines (application_id, name, created_by) VALUES (app, 'Schema check', account)
        RETURNING id INTO machine;
    BEGIN
        INSERT INTO application_machines (application_id, name) VALUES (app, 'Schema check');
        RAISE EXCEPTION 'two living machines have one name';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    FOREACH broken IN ARRAY ARRAY['name=''''','name='' a''','name=''a''||chr(10)','name=repeat(''a'',1021)',
        'auth_method=''none''','id=uuidv4()','application_id='''||other||'''','created_at=NOW()-INTERVAL ''1 day''',
        'deleted_at=NOW()'] LOOP
        BEGIN
            EXECUTE pg_catalog.format('UPDATE application_machines SET %s WHERE id=$1', broken) USING machine;
            RAISE EXCEPTION 'a machine accepted %', broken;
        EXCEPTION WHEN check_violation THEN NULL; END;
    END LOOP;
    -- 255 characters of four bytes, as the service sends them.
    UPDATE application_machines SET name = convert_from(decode(repeat('f09f9880',255),'hex'),
        current_setting('server_encoding')) WHERE id = machine;

    INSERT INTO application_machine_scopes (machine_id, application_id, scope_id) VALUES (machine, app, own_scope);
    FOREACH broken IN ARRAY ARRAY[openid_scope::text, foreign_scope::text] LOOP
        BEGIN
            INSERT INTO application_machine_scopes (machine_id, application_id, scope_id)
                VALUES (machine, app, broken::uuid);
            RAISE EXCEPTION 'a machine got a permission about people or of another application';
        EXCEPTION WHEN foreign_key_violation THEN NULL; END;
    END LOOP;
    BEGIN
        INSERT INTO application_machine_scopes (machine_id, application_id, scope_id, scope_kind)
            VALUES (machine, app, openid_scope, 'protocol');
        RAISE EXCEPTION 'a machine got a permission about people';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE application_machine_scopes SET scope_id = foreign_scope WHERE machine_id = machine;
        RAISE EXCEPTION 'a permission of a machine was rewritten';
    EXCEPTION WHEN check_violation THEN NULL; END;

    INSERT INTO application_machine_secrets (machine_id, secret_hash) VALUES (machine, sha256('1'))
        RETURNING id INTO old_secret;
    BEGIN
        INSERT INTO application_machine_secrets (machine_id, secret_hash) VALUES (machine, sha256('2'));
        RAISE EXCEPTION 'a machine has two secrets without an end';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        UPDATE application_machine_secrets SET expires_at = NOW()+INTERVAL '8 days' WHERE id = old_secret;
        RAISE EXCEPTION 'an old secret works longer than a week';
    EXCEPTION WHEN check_violation THEN NULL; END;
    UPDATE application_machine_secrets SET expires_at = NOW()+INTERVAL '1 day' WHERE id = old_secret;
    INSERT INTO application_machine_secrets (machine_id, secret_hash) VALUES (machine, sha256('2'))
        RETURNING id INTO new_secret;
    UPDATE application_machine_secrets SET expires_at = NOW()+INTERVAL '1 day' WHERE id = new_secret;
    BEGIN
        INSERT INTO application_machine_secrets (machine_id, secret_hash) VALUES (machine, sha256('3'));
        RAISE EXCEPTION 'a machine has three valid secrets';
    EXCEPTION WHEN check_violation THEN NULL; END;
    UPDATE application_machine_secrets SET revoked_at = NOW() WHERE id = old_secret;
    FOREACH broken IN ARRAY ARRAY['revoked_at=NULL','expires_at=NULL','expires_at=expires_at+INTERVAL ''1 second''',
        'secret_hash=sha256(''4'')','machine_id=uuidv4()','created_at=NOW()-INTERVAL ''1 day'''] LOOP
        BEGIN
            EXECUTE pg_catalog.format('UPDATE application_machine_secrets SET %s WHERE id=$1', broken) USING old_secret;
            RAISE EXCEPTION 'an ended secret accepted %', broken;
        EXCEPTION WHEN check_violation THEN NULL; END;
    END LOOP;

    BEGIN
        INSERT INTO application_machine_tokens (access_jti, token_hash, machine_id, application_id, secret_id, issuer,
            audience, scope_names, issued_at, expires_at)
            VALUES (uuidv4(), sha256('long'), machine, app, new_secret, 'https://issuer.test', app_audience,
                ARRAY['metrics:write'], NOW(), NOW()+INTERVAL '61 minutes');
        RAISE EXCEPTION 'a token of a machine lives longer than an hour';
    EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO application_machine_tokens (access_jti, token_hash, machine_id, application_id, secret_id, issuer,
        audience, scope_names, issued_at, expires_at)
        VALUES (receipt, sha256('token'), machine, app, new_secret, 'https://issuer.test', app_audience,
            ARRAY['metrics:write'], NOW(), NOW()+INTERVAL '5 minutes');
    INSERT INTO application_machine_tokens (access_jti, token_hash, machine_id, application_id, secret_id, issuer,
        audience, scope_names, issued_at, expires_at)
        VALUES (uuidv4(), sha256('old'), machine, app, new_secret, 'https://issuer.test', app_audience,
            ARRAY['metrics:write'], NOW()-INTERVAL '10 minutes', NOW()-INTERVAL '5 minutes');
    IF (SELECT count(*) FILTER (WHERE application_machine_token_live(access_jti)) FROM application_machine_tokens
            WHERE machine_id = machine) <> 1 OR NOT application_machine_token_live(receipt) THEN
        RAISE EXCEPTION 'not exactly the token whose time has not run out counts';
    END IF;
    FOREACH broken IN ARRAY ARRAY[
        'UPDATE application_machines SET disabled_at=NOW() WHERE id=$1',
        'UPDATE application_machines SET disabled_at=NOW(),deleted_at=NOW() WHERE id=$1',
        'UPDATE application_machine_secrets SET revoked_at=NOW() WHERE machine_id=$1 AND revoked_at IS NULL',
        'DELETE FROM application_machine_scopes WHERE machine_id=$1',
        'DELETE FROM oauth_scopes WHERE application_id=$2 AND name=''metrics:write''',
        'UPDATE applications SET disabled_at=NOW() WHERE id=$2',
        'UPDATE applications SET disabled_at=NOW(),deleted_at=NOW() WHERE id=$2'] LOOP
        BEGIN
            EXECUTE broken||' AND $1 IS NOT NULL AND $2 IS NOT NULL' USING machine, app;
            IF application_machine_token_live(receipt) THEN
                RAISE EXCEPTION 'a token of a machine still counts after %', broken;
            END IF;
            RAISE EXCEPTION USING ERRCODE = 'PT001', MESSAGE = 'undo';
        EXCEPTION WHEN SQLSTATE 'PT001' THEN NULL; END;
    END LOOP;
    -- When the time of a secret runs out, the tokens made with it live to their own end.
    UPDATE application_machine_secrets SET expires_at = clock_timestamp() WHERE id = new_secret;
    IF NOT application_machine_token_live(receipt) THEN
        RAISE EXCEPTION 'a token ended with the time of its secret';
    END IF;

    FOR address IN 1..60 LOOP
        PERFORM record_application_machine_use(machine, new_secret, ('192.0.2.'||address)::cidr);
    END LOOP;
    PERFORM record_application_machine_use(machine, new_secret, NULL);
    PERFORM record_application_machine_use(machine, new_secret, NULL);
    IF (SELECT count(*) FROM application_machine_use WHERE machine_id = machine) <> 50
        OR (SELECT times FROM application_machine_use WHERE machine_id = machine AND network IS NULL) <> 2
        OR EXISTS (SELECT FROM application_machine_use WHERE machine_id = machine AND network = '192.0.2.11') THEN
        RAISE EXCEPTION 'the last 50 networks of a machine are not kept';
    END IF;
    BEGIN
        PERFORM record_application_machine_use(machine, new_secret, '2001:db8::/48');
        RAISE EXCEPTION 'a network of another size was stored';
    EXCEPTION WHEN check_violation THEN NULL; END;

    UPDATE application_machines SET disabled_at = NOW(), deleted_at = NOW() WHERE id = machine;
    BEGIN
        UPDATE application_machines SET deleted_at = NULL WHERE id = machine;
        RAISE EXCEPTION 'a deleted machine came back';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO application_machine_secrets (machine_id, secret_hash) VALUES (machine, sha256('5'));
        RAISE EXCEPTION 'a stopped machine got a secret';
    EXCEPTION WHEN check_violation THEN NULL; END;
    -- Its name is free again.
    INSERT INTO application_machines (application_id, name)
        SELECT application_id, name FROM application_machines WHERE id = machine;
    -- Whoever created it can still delete their account.
    UPDATE application_machines SET created_by = NULL WHERE id = machine;
END $$;

DO $$
DECLARE
    runtime TEXT := pg_temp.runtime_role();
    relation TEXT;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = runtime) THEN RETURN; END IF;
    FOREACH relation IN ARRAY ARRAY['application_machines','application_machine_scopes','application_machine_secrets',
        'application_machine_tokens','application_machine_use'] LOOP
        IF NOT has_table_privilege(runtime, relation, 'SELECT') OR has_table_privilege(runtime, relation, 'UPDATE')
            OR has_table_privilege(runtime, relation, 'DELETE') <> (relation = 'application_machine_scopes')
            OR has_table_privilege(runtime, relation, 'INSERT') = (relation = 'application_machine_use') THEN
            RAISE EXCEPTION 'invalid runtime privileges on %', relation;
        END IF;
    END LOOP;
    IF (SELECT string_agg(holder||'.'||attname, ' ' ORDER BY (holder||'.'||attname) COLLATE "C")
            FROM (SELECT attname, attrelid, attnum, attrelid::regclass::text AS holder FROM pg_attribute
                WHERE attrelid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace
                    AND relkind = 'r' AND relname LIKE 'application\_machine%') AND attnum > 0 AND NOT attisdropped) own
            WHERE has_column_privilege(runtime, attrelid, attnum, 'UPDATE'))
        IS DISTINCT FROM 'application_machine_scopes.scope_id application_machine_secrets.expires_at '
            'application_machine_secrets.revoked_at application_machines.deleted_at '
            'application_machines.disabled_at application_machines.name' THEN
        RAISE EXCEPTION 'the runtime role may change other columns of a machine';
    END IF;
    IF NOT has_function_privilege(runtime, 'record_application_machine_use(uuid,uuid,cidr)', 'EXECUTE')
        OR NOT has_function_privilege(runtime, 'application_machine_token_live(uuid)', 'EXECUTE') THEN
        RAISE EXCEPTION 'the runtime role cannot use the functions for machines';
    END IF;
END $$;

ROLLBACK TO SAVEPOINT verification;
\if :{?verify_inside}
\else
ROLLBACK;
\endif
