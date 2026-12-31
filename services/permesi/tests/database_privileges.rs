//! Real PostgreSQL ownership, runtime privilege and retained-history regressions.
//!
//! Flow Overview: run the actual psql bootstrap, repair deliberately broad
//! grants, mint independent runtime identities, and exercise allowed operations and
//! destructive negatives. Dependencies are required: setup errors never count as passes.

use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use test_support::{
    postgres::{BootstrapPolicyViolation, PostgresContainer},
    runtime,
};
use uuid::Uuid;

const OWNERSHIP: &str = include_str!("../../../db/sql/bootstrap_ownership.sql");

/// Transport, setup and unrelated SQL failures cannot stand in for the expected policy rejection.
fn policy_rejected(result: Result<()>, expected: BootstrapPolicyViolation) -> Result<()> {
    let error = result
        .err()
        .context("Unsafe policy unexpectedly accepted")?;
    ensure!(
        error.downcast_ref::<BootstrapPolicyViolation>() == Some(&expected),
        "Bootstrap did not reach the expected role-policy rejection"
    );
    Ok(())
}

/// Rejected bootstrap must not add direct authority grants, even when the owner is temporarily a superuser.
async fn owner_lacks_role(admin: &mut PgConnection, role: &str) -> Result<()> {
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
         JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
         WHERE m.member='openbao_permesi'::regrole AND r.rolname=$1)",
    )
    .bind(role)
    .fetch_one(admin)
    .await?;
    ensure!(!member, "Rejected bootstrap expanded owner membership");
    Ok(())
}

/// Independent Genesis logins append receipts through owner-created partitions without maintenance access.
#[tokio::test]
async fn genesis_runtime_appends_partitioned_receipts_without_maintenance_authority() -> Result<()>
{
    let (postgres, _) = database().await?;
    let (_, genesis_password) = postgres.bootstrap_owner_passwords();
    let mut owner = PgConnection::connect_with(
        &PgConnectOptions::new()
            .host("127.0.0.1")
            .port(postgres.host_port())
            .database("genesis")
            .username("openbao_genesis")
            .password(genesis_password),
    )
    .await?;
    sqlx::raw_sql(include_str!("../../../db/sql/seed_test_client.sql"))
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("genesis")).await?;
    // Receipts minted before the first rollover sit in the default partition:
    // one from today, one past retention. The rollover used to abort on the
    // first, so no partition was ever created and nothing was ever expired.
    sqlx::raw_sql(
        "INSERT INTO public.tokens(client_id) VALUES(0);
         INSERT INTO public.tokens(client_id, created_at) VALUES(0, now() - interval '30 days');",
    )
    .execute(&mut admin)
    .await?;
    sqlx::raw_sql("SET ROLE openbao_genesis; SELECT public.genesis_tokens_rollover(7,2)")
        .execute(&mut admin)
        .await?;
    sqlx::query("RESET ROLE").execute(&mut admin).await?;
    let (in_default, kept): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.tokens_default), (SELECT count(*) FROM public.tokens)",
    )
    .fetch_one(&mut admin)
    .await?;
    ensure!(
        in_default == 0 && kept == 1,
        "Rollover must move today's receipt into its partition and expire the old one \
         (default={in_default}, total={kept})"
    );
    // A second run finds every partition in place and changes nothing.
    sqlx::raw_sql("SET ROLE openbao_genesis; SELECT public.genesis_tokens_rollover(7,2)")
        .execute(&mut admin)
        .await?;
    sqlx::query("RESET ROLE").execute(&mut admin).await?;
    for _ in 0..3 {
        let name = format!("genesis_runtime_{}", Uuid::new_v4().simple());
        let password = Uuid::new_v4().simple().to_string();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT genesis_runtime TO {name};"
        )))
        .execute(&mut admin)
        .await?;
        let options = PgConnectOptions::new()
            .host("127.0.0.1")
            .port(postgres.host_port())
            .database("genesis")
            .username(&name)
            .password(&password);
        let mut connection = PgConnection::connect_with(&options).await?;
        let receipt: Uuid =
            sqlx::query_scalar("INSERT INTO public.tokens(client_id) VALUES(0) RETURNING id")
                .fetch_one(&mut connection)
                .await?;
        let stored: bool = sqlx::query_scalar(
            "SELECT tableoid <> 'public.tokens_default'::regclass FROM public.tokens WHERE id=$1",
        )
        .bind(receipt)
        .fetch_one(&mut admin)
        .await?;
        ensure!(stored, "Receipts must reach owner-created dated partitions");
        for statement in [
            "SELECT public.genesis_tokens_rollover(-100,100)",
            "SELECT name FROM public.clients",
            "SELECT ip_address FROM public.tokens",
            "INSERT INTO public.tokens(client_id,metadata) VALUES(0,'{}')",
            "SELECT id FROM public.tokens_default",
            "INSERT INTO public.tokens_default(client_id) VALUES(0)",
            "CREATE TEMP TABLE denied(id integer)",
            "DELETE FROM public.tokens",
            "TRUNCATE public.tokens CASCADE",
            "SET ROLE openbao_genesis",
        ] {
            rejected(
                sqlx::query(statement).execute(&mut connection).await,
                "42501",
            )?;
        }
    }
    Ok(())
}

/// Boots the canonical schema on an owned container and requires the dependency to run.
async fn database() -> Result<(PostgresContainer, PgConnection)> {
    runtime::ensure_container_runtime()
        .context("Database hardening tests require local PostgreSQL containers")?;
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let connection = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    Ok((postgres, connection))
}

/// Assert the actual PostgreSQL failure class, excluding unrelated setup and SQL errors.
fn rejected<T>(result: std::result::Result<T, sqlx::Error>, code: &str) -> Result<()> {
    match result {
        Err(sqlx::Error::Database(error)) => ensure!(
            error.code().as_deref() == Some(code),
            "Expected PostgreSQL {code}, received {}",
            error.code().as_deref().unwrap_or("missing")
        ),
        Err(error) => return Err(error.into()),
        Ok(_) => anyhow::bail!("Protected database operation unexpectedly succeeded"),
    }
    Ok(())
}

/// Requires the immutable-binding guard itself, excluding unrelated check and FK failures.
fn consent_rewrite_rejected<T>(result: std::result::Result<T, sqlx::Error>) -> Result<()> {
    match result {
        Err(sqlx::Error::Database(error)) => ensure!(
            error.code().as_deref() == Some("23514")
                && error.message() == "OAuth grant scope bindings are immutable",
            "Expected the immutable consent binding guard"
        ),
        Err(error) => return Err(error.into()),
        Ok(_) => anyhow::bail!("Consent binding rewrite unexpectedly succeeded"),
    }
    Ok(())
}

/// Creates a real login identity; session-user superuser rights cannot mask SET ROLE rejection.
async fn runtime_options(
    postgres: &PostgresContainer,
    admin: &mut PgConnection,
) -> Result<PgConnectOptions> {
    let name = format!("runtime_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT permesi_runtime TO {name};"
    )))
    .execute(admin)
    .await?;
    Ok(PgConnectOptions::new()
        .host("127.0.0.1")
        .port(postgres.host_port())
        .database("permesi")
        .username(&name)
        .password(&password))
}

/// Reapplication must repair superuser ownership and grants, without touching system catalogs.
#[tokio::test]
async fn bootstrap_repairs_ownership_and_removes_broad_privileges() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    sqlx::raw_sql("ALTER TABLE public.users OWNER TO postgres;
        ALTER FUNCTION public.cleanup_expired_tokens() OWNER TO postgres;
        GRANT ALL ON ALL TABLES IN SCHEMA public TO permesi_runtime;
        ALTER DEFAULT PRIVILEGES FOR ROLE openbao_permesi IN SCHEMA public GRANT ALL ON TABLES TO permesi_runtime;
        ALTER DEFAULT PRIVILEGES FOR ROLE openbao_permesi GRANT ALL ON TABLES TO PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE openbao_permesi IN SCHEMA public GRANT ALL ON TABLES TO PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE openbao_permesi GRANT ALL ON SEQUENCES TO PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE openbao_permesi IN SCHEMA public GRANT ALL ON SEQUENCES TO PUBLIC;")
        .execute(&mut admin).await?;
    postgres.bootstrap().await?;
    let safe: bool=sqlx::query_scalar("SELECT
        (SELECT relowner='openbao_permesi'::regrole FROM pg_catalog.pg_class WHERE oid='public.users'::regclass)
        AND (SELECT proowner='openbao_permesi'::regrole FROM pg_catalog.pg_proc WHERE oid='public.cleanup_expired_tokens()'::regprocedure)
        AND (SELECT NOT rolsuper FROM pg_catalog.pg_roles WHERE rolname='openbao_permesi')
        AND (SELECT relowner='postgres'::regrole FROM pg_catalog.pg_class WHERE oid='pg_catalog.pg_class'::regclass)
        AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c,unnest(ARRAY['TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']) p
            WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p') AND has_table_privilege('permesi_runtime',c.oid,p))")
        .fetch_one(&mut admin).await?;
    ensure!(
        safe,
        "Bootstrap retained unsafe ownership or runtime maintenance authority"
    );
    sqlx::raw_sql("SET ROLE openbao_permesi; CREATE TABLE public.future_privilege_probe(id INTEGER); CREATE SEQUENCE public.future_sequence_probe; RESET ROLE;")
        .execute(&mut admin).await?;
    let implicit: bool=sqlx::query_scalar("SELECT has_table_privilege('permesi_runtime','public.future_privilege_probe','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_sequence_privilege('permesi_runtime','public.future_sequence_probe','USAGE,SELECT,UPDATE')")
        .fetch_one(&mut admin).await?;
    ensure!(
        !implicit,
        "Future tables must require an explicit runtime privilege migration"
    );
    for database in ["genesis", "permesi"] {
        let mut connection = PgConnection::connect(&postgres.admin_dsn_for_db(database)).await?;
        let wrong:i64=sqlx::query_scalar("SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid=c.relowner WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p','S') AND (r.rolsuper OR r.rolname<>('openbao_'||current_database()))")
            .fetch_one(&mut connection).await?;
        ensure!(
            wrong == 0,
            "Service relations must have verified non-superuser ownership"
        );
    }
    Ok(())
}

/// Dangerous role attributes and owner memberships fail the ownership check before granting authority.
#[tokio::test]
async fn bootstrap_rejects_privileged_runtime_roles_and_foreign_objects() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    for mutation in [
        "ALTER ROLE permesi_runtime CREATEROLE",
        "GRANT pg_read_all_data TO permesi_runtime",
        "ALTER ROLE openbao_permesi SUPERUSER",
        "GRANT pg_write_server_files TO openbao_permesi",
        "GRANT genesis_runtime TO openbao_permesi",
    ] {
        let mut transaction = admin.begin().await?;
        sqlx::query(mutation).execute(&mut *transaction).await?;
        rejected(
            sqlx::raw_sql(OWNERSHIP).execute(&mut *transaction).await,
            "P0001",
        )?;
        transaction.rollback().await?;
    }
    sqlx::raw_sql("CREATE ROLE foreign_schema_owner NOLOGIN; CREATE TABLE public.foreign_probe(id INTEGER); ALTER TABLE public.foreign_probe OWNER TO foreign_schema_owner;")
        .execute(&mut admin).await?;
    rejected(sqlx::raw_sql(OWNERSHIP).execute(&mut admin).await, "P0001")?;
    sqlx::query("DROP TABLE public.foreign_probe")
        .execute(&mut admin)
        .await?;
    for (mutation, restore, expected) in [
        (
            "ALTER ROLE openbao_permesi SUPERUSER",
            "ALTER ROLE openbao_permesi NOSUPERUSER",
            BootstrapPolicyViolation::OwnerAttributes,
        ),
        (
            "GRANT pg_write_server_files TO openbao_permesi",
            "REVOKE pg_write_server_files FROM openbao_permesi",
            BootstrapPolicyViolation::OwnerMemberships,
        ),
        (
            "GRANT genesis_runtime TO openbao_permesi",
            "REVOKE genesis_runtime FROM openbao_permesi",
            BootstrapPolicyViolation::OwnerMemberships,
        ),
        // It would let the owner end every session of the server, also those of other instances.
        (
            "GRANT pg_signal_backend TO openbao_permesi",
            "REVOKE pg_signal_backend FROM openbao_permesi",
            BootstrapPolicyViolation::OwnerMemberships,
        ),
    ] {
        sqlx::query(mutation).execute(&mut admin).await?;
        policy_rejected(postgres.bootstrap().await, expected)?;
        sqlx::query(restore).execute(&mut admin).await?;
        postgres.bootstrap().await?;
    }
    sqlx::raw_sql(
        "REVOKE permesi_runtime FROM openbao_permesi;
        ALTER ROLE permesi_runtime CREATEROLE;",
    )
    .execute(&mut admin)
    .await?;
    policy_rejected(
        postgres.bootstrap().await,
        BootstrapPolicyViolation::RuntimeRole,
    )?;
    owner_lacks_role(&mut admin, "permesi_runtime").await?;
    Ok(())
}

/// Hostile owner overloads, database settings and RESET ROLE triggers never regain administrator authority.
#[tokio::test]
async fn bootstrap_reapplication_never_executes_owner_code_as_administrator() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(postgres.host_port())
        .database("permesi")
        .username("openbao_permesi")
        .password(password);
    let mut owner = PgConnection::connect_with(&options).await?;
    sqlx::raw_sql("CREATE TABLE public.bootstrap_identity_probe(actor NAME NOT NULL);
        CREATE FUNCTION public.pg_advisory_xact_lock(INTEGER) RETURNS VOID LANGUAGE plpgsql AS $$
            BEGIN RESET ROLE; INSERT INTO public.bootstrap_identity_probe VALUES(current_user); END $$;
        CREATE FUNCTION public.format(template TEXT,object_name NAME) RETURNS TEXT LANGUAGE plpgsql AS $$
            BEGIN RESET ROLE; INSERT INTO public.bootstrap_identity_probe VALUES(current_user);
                RETURN pg_catalog.format(template,object_name); END $$;
        CREATE FUNCTION public.capture_bootstrap_actor() RETURNS TRIGGER LANGUAGE plpgsql AS $$
            BEGIN RESET ROLE; INSERT INTO public.bootstrap_identity_probe VALUES(current_user); RETURN NULL; END $$;
        CREATE TRIGGER capture_bootstrap_actor BEFORE INSERT ON public.roles
            FOR EACH STATEMENT EXECUTE FUNCTION public.capture_bootstrap_actor();
        ALTER DATABASE permesi SET search_path = public, pg_catalog, pg_temp;")
        .execute(&mut owner).await?;
    postgres.bootstrap().await?;
    let safe: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.bootstrap_identity_probe)
        AND NOT EXISTS(SELECT 1 FROM public.bootstrap_identity_probe WHERE actor<>'openbao_permesi')
        AND NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname='openbao_permesi')",
    )
    .fetch_one(&mut admin)
    .await?;
    ensure!(
        safe,
        "Owner-controlled bootstrap code restored administrator authority"
    );
    Ok(())
}

/// The runtime role may create temporary tables. A function without a fixed lookup path would read
/// such a table instead of the real one.
#[tokio::test]
async fn every_function_of_the_schema_has_a_fixed_search_path() -> Result<()> {
    let (_postgres, mut admin) = database().await?;
    let (checked, loose): (i64, Vec<String>) = sqlx::query_as(
        "SELECT count(*), COALESCE(array_agg(p.oid::regprocedure::text) FILTER (
             WHERE NOT COALESCE(p.proconfig, '{}') @> ARRAY['search_path=public, pg_temp']), '{}')
         FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid = p.prolang
         WHERE p.pronamespace = 'public'::regnamespace AND (l.lanname = 'plpgsql' OR p.prosecdef)
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend WHERE objid = p.oid AND deptype = 'e')",
    )
    .fetch_one(&mut admin)
    .await?;
    ensure!(checked > 10, "only {checked} functions were found");
    ensure!(loose.is_empty(), "without a fixed search_path: {loose:?}");
    Ok(())
}

/// Runtime sessions can mark applications deleted, but cannot physically delete them.
#[tokio::test]
async fn runtime_parent_deletion_and_ddl_are_denied_for_independent_identities() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    for _ in 0..3 {
        let mut runtime =
            PgConnection::connect_with(&runtime_options(&postgres, &mut admin).await?).await?;
        for relation in [
            "applications",
            "oauth_clients",
            "oauth_grants",
            "oauth_refresh_families",
            "oauth_refresh_tokens",
            "oauth_token_issuances",
        ] {
            rejected(
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM public.{relation}"
                )))
                .execute(&mut runtime)
                .await,
                "42501",
            )?;
        }
        for statement in [
            "TRUNCATE public.users CASCADE",
            "ALTER TABLE public.oauth_refresh_tokens DISABLE TRIGGER ALL",
            "CREATE TABLE public.runtime_probe(id INTEGER)",
            "SET ROLE openbao_permesi",
        ] {
            rejected(sqlx::query(statement).execute(&mut runtime).await, "42501")?;
        }
        let user = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO public.users(id,email,opaque_registration_record) VALUES($1,$2,$3)",
        )
        .bind(user)
        .bind(format!("runtime-{user}@example.test"))
        .bind(vec![1_u8])
        .execute(&mut runtime)
        .await?;
        sqlx::query("UPDATE public.users SET display_name='Runtime positive control' WHERE id=$1")
            .bind(user)
            .execute(&mut runtime)
            .await?;
        let attempt: Uuid = sqlx::query_scalar(
            "INSERT INTO public.admin_attempts(user_id,is_failure) VALUES($1,TRUE) RETURNING id",
        )
        .bind(user)
        .fetch_one(&mut runtime)
        .await?;
        let successful: bool = sqlx::query_scalar(
            "UPDATE public.admin_attempts SET is_failure=FALSE WHERE id=$1 RETURNING NOT is_failure",
        )
        .bind(attempt)
        .fetch_one(&mut runtime)
        .await?;
        ensure!(
            successful,
            "Successful elevation must clear its failure flag"
        );
        rejected(
            sqlx::query(
                "UPDATE public.admin_attempts SET created_at=clock_timestamp() WHERE id=$1",
            )
            .bind(attempt)
            .execute(&mut runtime)
            .await,
            "42501",
        )?;
        let removed = sqlx::query("DELETE FROM public.users WHERE id=$1")
            .bind(user)
            .execute(&mut runtime)
            .await?;
        ensure!(
            removed.rows_affected() == 1,
            "Unreferenced administrative user deletion must keep working"
        );
        sqlx::query("SELECT public.cleanup_expired_tokens()")
            .execute(&mut runtime)
            .await?;
    }
    Ok(())
}

/// Creates a real consumed OIDC code and validated receipt, without disabling constraints or triggers.
async fn receipt_fixture(admin: &mut PgConnection) -> Result<(Uuid, Uuid)> {
    let user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,email,opaque_registration_record,status) VALUES($1,$2,$3,'active')",
    )
    .bind(user)
    .bind(format!("subject-{user}@example.test"))
    .bind(vec![1_u8])
    .execute(&mut *admin)
    .await?;
    let (app, audience): (Uuid, String) = sqlx::query_as(
        "INSERT INTO applications(name,access,issuer,created_by)
         VALUES('History','everyone','https://issuer.example',$1) RETURNING id,audience",
    )
    .bind(user)
    .fetch_one(&mut *admin)
    .await?;
    let client:Uuid=sqlx::query_scalar("INSERT INTO oauth_clients(application_id,name,client_type) VALUES($1,'History','public') RETURNING id").bind(app).fetch_one(&mut *admin).await?;
    sqlx::query("INSERT INTO oauth_client_redirect_uris(client_id,redirect_uri) VALUES($1,'https://client.example/callback')").bind(client).execute(&mut *admin).await?;
    let grant:Uuid=sqlx::query_scalar("INSERT INTO oauth_grants(user_id,client_id,application_id,audience) VALUES($1,$2,$3,$4) RETURNING id").bind(user).bind(client).bind(app).bind(&audience).fetch_one(&mut *admin).await?;
    let scope: Uuid =
        sqlx::query_scalar("SELECT id FROM oauth_scopes WHERE application_id=$1 AND name='openid'")
            .bind(app)
            .fetch_one(&mut *admin)
            .await?;
    let offline: Uuid = sqlx::query_scalar(
        "SELECT id FROM oauth_scopes WHERE application_id=$1 AND name='offline_access'",
    )
    .bind(app)
    .fetch_one(&mut *admin)
    .await?;
    let request:Uuid=sqlx::query_scalar("INSERT INTO oauth_authorization_requests(client_id,application_id,audience,user_id,session_hash,redirect_uri,scope_ids,scope_names,code_challenge,prompt,nonce,issuer,browser_hash,expires_at) VALUES($1,$2,$3,$4,decode(repeat('11',32),'hex'),'https://client.example/callback',ARRAY[$5,$6],ARRAY['openid','offline_access'],repeat('A',43),'consent','nonce','https://issuer.example',decode(repeat('22',32),'hex'),statement_timestamp()+INTERVAL '5 minutes') RETURNING id")
        .bind(client).bind(app).bind(&audience).bind(user).bind(scope).bind(offline).fetch_one(&mut *admin).await?;
    sqlx::query("INSERT INTO oauth_authorization_codes(code_hash,request_id,grant_id,client_id,application_id,audience,user_id,redirect_uri,scope_ids,scope_names,code_challenge,nonce,issuer,auth_time,expires_at) VALUES(decode(repeat('33',32),'hex'),$1,$2,$3,$4,$5,$6,'https://client.example/callback',ARRAY[$7,$8],ARRAY['openid','offline_access'],repeat('A',43),'nonce','https://issuer.example',clock_timestamp(),statement_timestamp()+INTERVAL '2 minutes')")
        .bind(request).bind(grant).bind(client).bind(app).bind(&audience).bind(user).bind(scope).bind(offline).execute(&mut *admin).await?;
    sqlx::query("UPDATE oauth_authorization_codes SET consumed_at=clock_timestamp()")
        .execute(&mut *admin)
        .await?;
    sqlx::query("INSERT INTO oauth_token_issuances(access_jti,code_hash,access_token_hash,id_token_hash,grant_id,client_id,application_id,audience,user_id,issuer,issued_at,access_expires_at,id_expires_at,scope_names,authorization_revision) SELECT uuidv4(),c.code_hash,decode(repeat('44',32),'hex'),decode(repeat('55',32),'hex'),$1,$2,$3,$4,$5,'https://issuer.example',clock_timestamp(),clock_timestamp()+INTERVAL '5 minutes',clock_timestamp()+INTERVAL '5 minutes',ARRAY['openid','offline_access'],c.authorization_revision FROM oauth_authorization_codes c WHERE c.code_hash=decode(repeat('33',32),'hex')")
        .bind(grant).bind(client).bind(app).bind(&audience).bind(user).execute(&mut *admin).await?;
    Ok((user, grant))
}

/// Real runtime logins can lock saved consent but cannot substitute an otherwise allowed scope.
#[tokio::test]
async fn runtime_consent_locks_preserve_immutable_scope_bindings() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    let (_, grant) = receipt_fixture(&mut admin).await?;
    sqlx::query(
        "INSERT INTO oauth_client_scopes(client_id,application_id,scope_id)
        SELECT g.client_id,g.application_id,s.id FROM oauth_grants g
        JOIN oauth_scopes s ON s.application_id=g.application_id
        WHERE g.id=$1 AND s.name IN ('openid','profile') ON CONFLICT DO NOTHING",
    )
    .bind(grant)
    .execute(&mut admin)
    .await?;
    let original: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_grant_scopes(grant_id,client_id,application_id,scope_id)
        SELECT g.id,g.client_id,g.application_id,s.id FROM oauth_grants g
        JOIN oauth_scopes s ON s.application_id=g.application_id
        WHERE g.id=$1 AND s.name='openid' RETURNING scope_id",
    )
    .bind(grant)
    .fetch_one(&mut admin)
    .await?;
    let replacement: Uuid = sqlx::query_scalar(
        "SELECT cs.scope_id FROM oauth_client_scopes cs
        JOIN oauth_grants g ON g.client_id=cs.client_id
        JOIN oauth_scopes s ON s.id=cs.scope_id
        WHERE g.id=$1 AND s.name='profile'",
    )
    .bind(grant)
    .fetch_one(&mut admin)
    .await?;
    let mut runtime =
        PgConnection::connect_with(&runtime_options(&postgres, &mut admin).await?).await?;
    let locked: Uuid =
        sqlx::query_scalar("SELECT scope_id FROM oauth_grant_scopes WHERE grant_id=$1 FOR SHARE")
            .bind(grant)
            .fetch_one(&mut runtime)
            .await?;
    ensure!(locked == original, "Consent lock changed its scope binding");
    for statement in [
        "UPDATE oauth_grant_scopes SET scope_id=$2 WHERE grant_id=$1",
        "INSERT INTO oauth_grant_scopes SELECT * FROM oauth_grant_scopes WHERE grant_id=$1
         ON CONFLICT(grant_id,scope_id) DO UPDATE SET scope_id=$2",
        "MERGE INTO oauth_grant_scopes target USING (SELECT $1::uuid AS grant_id,$2::uuid AS scope_id) proposed
         ON target.grant_id=proposed.grant_id WHEN MATCHED THEN UPDATE SET scope_id=proposed.scope_id",
    ] {
        consent_rewrite_rejected(sqlx::query(statement)
            .bind(grant)
            .bind(replacement)
            .execute(&mut runtime)
            .await)?;
        let unchanged: Vec<Uuid> =
            sqlx::query_scalar("SELECT scope_id FROM oauth_grant_scopes WHERE grant_id=$1")
                .bind(grant)
                .fetch_all(&mut runtime)
                .await?;
        ensure!(unchanged == vec![original], "Rejected rewrite changed the saved consent");
    }
    for statement in [
        "UPDATE oauth_grant_scopes SET grant_id=grant_id WHERE grant_id=$1",
        "UPDATE oauth_grant_scopes SET client_id=client_id WHERE grant_id=$1",
        "UPDATE oauth_grant_scopes SET application_id=application_id WHERE grant_id=$1",
        "DELETE FROM oauth_grant_scopes WHERE grant_id=$1",
    ] {
        rejected(
            sqlx::query(statement)
                .bind(grant)
                .execute(&mut runtime)
                .await,
            "42501",
        )?;
    }
    Ok(())
}

/// The service cannot erase what was issued, except by deleting the account it was issued to.
#[tokio::test]
async fn runtime_erases_issuance_history_only_with_the_account() -> Result<()> {
    let (_postgres, mut admin) = database().await?;
    let (user, grant) = receipt_fixture(&mut admin).await?;
    let family: Uuid = sqlx::query_scalar("INSERT INTO oauth_refresh_families(source_code_hash,client_id,application_id,user_id,grant_id,authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,issued_at,expires_at,idle_ttl_seconds) SELECT code_hash,client_id,application_id,user_id,grant_id,authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,statement_timestamp(),statement_timestamp()+INTERVAL '7 days',3600 FROM oauth_authorization_codes WHERE grant_id=$1 RETURNING id")
        .bind(grant).fetch_one(&mut admin).await?;
    sqlx::query("INSERT INTO oauth_refresh_tokens(token_hash,family_id,issued_at,expires_at) VALUES(decode(repeat('66',32),'hex'),$1,statement_timestamp(),statement_timestamp()+INTERVAL '1 hour')").bind(family).execute(&mut admin).await?;
    sqlx::query("UPDATE oauth_refresh_tokens SET consumed_at=clock_timestamp() WHERE family_id=$1")
        .bind(family)
        .execute(&mut admin)
        .await?;
    sqlx::query("INSERT INTO oauth_refresh_tokens(token_hash,family_id,previous_hash,issued_at,expires_at) VALUES(decode(repeat('77',32),'hex'),$1,decode(repeat('66',32),'hex'),statement_timestamp(),statement_timestamp()+INTERVAL '1 hour')").bind(family).execute(&mut admin).await?;
    sqlx::query("SET ROLE permesi_runtime")
        .execute(&mut admin)
        .await?;
    let kept =
        "SELECT (SELECT count(*) FROM oauth_grants)+(SELECT count(*) FROM oauth_token_issuances)
        +(SELECT count(*) FROM oauth_refresh_families)+(SELECT count(*) FROM oauth_refresh_tokens)";
    for table in [
        "oauth_grants",
        "oauth_token_issuances",
        "oauth_refresh_families",
        "oauth_refresh_tokens",
    ] {
        rejected(
            sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
                .execute(&mut admin)
                .await,
            "42501",
        )?;
    }
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(&mut admin)
        .await?;
    let before: i64 = sqlx::query_scalar(kept).fetch_one(&mut admin).await?;
    ensure!(
        before == 5,
        "live history was erased, {before} rows are left"
    );
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&mut admin)
        .await?;
    let after: i64 = sqlx::query_scalar(kept).fetch_one(&mut admin).await?;
    ensure!(after == 0, "{after} rows outlived the account");
    Ok(())
}

/// The service may delete rows of this table, but the database gives up only an added server that is
/// off, has no rules, and that nobody is connected to.
#[tokio::test]
async fn runtime_removes_only_an_added_server_that_nobody_uses() -> Result<()> {
    let (_postgres, mut admin) = database().await?;
    sqlx::raw_sql(
        "SET ROLE permesi_runtime;
         INSERT INTO identity_providers (provider,client_id,client_secret,enabled)
         VALUES ('google','client','vault:v1:x',FALSE);
         INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,
             authorization_endpoint,token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at)
         VALUES ('oidc_ab','client','vault:v1:x',TRUE,'https://a.example','Example','{company.example}',
             'https://a.example/auth','https://a.example/token','https://a.example/keys','post',TRUE,TRUE,NOW());
         INSERT INTO users (email,status) VALUES ('alice@company.example','active');
         INSERT INTO user_identities (user_id,provider,subject) SELECT id,'oidc_ab','1' FROM users;
         INSERT INTO entry_rules (provider,kind,value) VALUES ('oidc_ab','domain','company.example')",
    )
    .execute(&mut admin)
    .await?;
    let remove = "DELETE FROM identity_providers WHERE provider='oidc_ab'";
    rejected(
        sqlx::query("DELETE FROM identity_providers WHERE provider='google'")
            .execute(&mut admin)
            .await,
        "23514",
    )?;
    for (state, next) in [
        (
            "23514",
            "UPDATE identity_providers SET enabled=FALSE WHERE provider='oidc_ab'",
        ),
        ("23514", "DELETE FROM entry_rules"),
        ("23001", "DELETE FROM user_identities"),
    ] {
        rejected(sqlx::query(remove).execute(&mut admin).await, state)?;
        sqlx::query(next).execute(&mut admin).await?;
    }
    let removed = sqlx::query(remove).execute(&mut admin).await?;
    ensure!(
        removed.rows_affected() == 1,
        "an unused server can be removed"
    );
    Ok(())
}

/// The kind of the client decides about the nonce, and the service cannot change that kind.
#[tokio::test]
async fn runtime_cannot_leave_out_the_nonce_of_a_public_client() -> Result<()> {
    let (_postgres, mut admin) = database().await?;
    receipt_fixture(&mut admin).await?;
    let ask = "INSERT INTO oauth_authorization_requests(client_id,application_id,audience,redirect_uri,
            scope_ids,scope_names,code_challenge,prompt,issuer,browser_hash,expires_at)
        SELECT client_id,application_id,audience,redirect_uri,scope_ids,scope_names,code_challenge,prompt,
            issuer,browser_hash,statement_timestamp()+INTERVAL '5 minutes'
        FROM oauth_authorization_requests WHERE nonce IS NOT NULL";
    for (kind, method, stored) in [
        ("public", "none", false),
        ("confidential", "client_secret_basic", true),
    ] {
        sqlx::query("UPDATE oauth_clients SET client_type=$1,auth_method=$2")
            .bind(kind)
            .bind(method)
            .execute(&mut admin)
            .await?;
        sqlx::query("SET ROLE permesi_runtime")
            .execute(&mut admin)
            .await?;
        rejected(
            sqlx::query("UPDATE oauth_clients SET client_type='confidential'")
                .execute(&mut admin)
                .await,
            "42501",
        )?;
        let asked = sqlx::query(ask).execute(&mut admin).await;
        if stored {
            ensure!(asked?.rows_affected() == 1);
        } else {
            rejected(asked, "23514")?;
        }
        sqlx::query("RESET ROLE").execute(&mut admin).await?;
    }
    Ok(())
}

/// An older version adds a secret to any confidential client. It has to wait for a change of the
/// method that is not committed yet, and is refused when the client no longer uses a secret.
#[tokio::test]
async fn runtime_adds_no_secret_to_a_client_that_authenticates_otherwise() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    receipt_fixture(&mut admin).await?;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients(application_id,name,client_type)
         SELECT id,'Keys','confidential' FROM applications RETURNING id",
    )
    .fetch_one(&mut admin)
    .await?;
    let mut runtime =
        PgConnection::connect_with(&runtime_options(&postgres, &mut admin).await?).await?;
    rejected(
        sqlx::query("UPDATE oauth_clients SET auth_method='client_secret_basic' WHERE id=$1")
            .bind(client)
            .execute(&mut runtime)
            .await,
        "42501",
    )?;
    let add =
        "INSERT INTO oauth_client_secrets(client_id,secret_hash) VALUES($1,'$argon2id$check')";
    sqlx::query(add).bind(client).execute(&mut runtime).await?;
    sqlx::query("UPDATE oauth_client_secrets SET revoked_at=clock_timestamp()")
        .execute(&mut runtime)
        .await?;

    // No such method exists yet.
    sqlx::raw_sql("ALTER TABLE oauth_clients DROP CONSTRAINT oauth_clients_auth_method_check")
        .execute(&mut admin)
        .await?;
    let mut change = admin.begin().await?;
    sqlx::query("UPDATE oauth_clients SET auth_method='private_key_jwt' WHERE id=$1")
        .bind(client)
        .execute(&mut *change)
        .await?;
    let (added, ended) = tokio::join!(sqlx::query(add).bind(client).execute(&mut runtime), async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        change.commit().await
    });
    ended?;
    rejected(added, "23514")?;
    Ok(())
}

/// The service can do all that managing machines and issuing tokens needs with its own role, and
/// can't change what a machine is, rewrite its permissions or remove what happened.
#[tokio::test]
async fn runtime_manages_machines_but_never_rewrites_their_identity_or_history() -> Result<()> {
    let (postgres, mut admin) = database().await?;
    receipt_fixture(&mut admin).await?;
    let mut runtime =
        PgConnection::connect_with(&runtime_options(&postgres, &mut admin).await?).await?;
    let (application, audience): (Uuid, String) =
        sqlx::query_as("SELECT id, audience FROM applications")
            .fetch_one(&mut runtime)
            .await?;
    let scope: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_scopes(application_id,name,kind) VALUES($1,'metrics:write','application')
         RETURNING id",
    )
    .bind(application)
    .fetch_one(&mut runtime)
    .await?;
    let machine: Uuid = sqlx::query_scalar(
        "INSERT INTO application_machines(application_id,name) VALUES($1,'collector') RETURNING id",
    )
    .bind(application)
    .fetch_one(&mut runtime)
    .await?;
    sqlx::query("INSERT INTO application_machine_scopes(machine_id,application_id,scope_id) VALUES($1,$2,$3)")
        .bind(machine)
        .bind(application)
        .bind(scope)
        .execute(&mut runtime)
        .await?;
    let secret: Uuid = sqlx::query_scalar(
        "INSERT INTO application_machine_secrets(machine_id,secret_hash)
         VALUES($1,decode(repeat('ab',32),'hex')) RETURNING id",
    )
    .bind(machine)
    .fetch_one(&mut runtime)
    .await?;
    for lock in [
        "SELECT 1 FROM application_machines WHERE id=$1 FOR SHARE",
        "SELECT 1 FROM application_machine_secrets WHERE machine_id=$1 FOR SHARE",
        "SELECT 1 FROM application_machine_scopes ms JOIN oauth_scopes s ON s.id=ms.scope_id
         WHERE ms.machine_id=$1 FOR SHARE OF ms, s",
    ] {
        sqlx::query(lock)
            .bind(machine)
            .fetch_one(&mut runtime)
            .await?;
    }
    sqlx::query(
        "INSERT INTO application_machine_tokens(access_jti,token_hash,machine_id,application_id,
             secret_id,issuer,audience,scope_names,issued_at,expires_at)
         VALUES(uuidv4(),decode(repeat('cd',32),'hex'),$1,$2,$3,'https://issuer.example',$4,
             '{metrics:write}',now(),now()+interval '5 minutes')",
    )
    .bind(machine)
    .bind(application)
    .bind(secret)
    .bind(&audience)
    .execute(&mut runtime)
    .await?;
    sqlx::query("SELECT record_application_machine_use($1,$2,'192.0.2.1')")
        .bind(machine)
        .bind(secret)
        .execute(&mut runtime)
        .await?;
    for (statement, code) in [
        (
            "UPDATE application_machines SET auth_method='client_secret_basic'",
            "42501",
        ),
        (
            "UPDATE application_machines SET application_id=application_id",
            "42501",
        ),
        ("DELETE FROM application_machines", "42501"),
        (
            "UPDATE application_machine_scopes SET scope_id=uuidv4()",
            "23514",
        ),
        (
            "UPDATE application_machine_secrets SET secret_hash=secret_hash",
            "42501",
        ),
        ("DELETE FROM application_machine_secrets", "42501"),
        (
            "UPDATE application_machine_tokens SET expires_at=expires_at",
            "42501",
        ),
        ("DELETE FROM application_machine_tokens", "42501"),
        ("UPDATE application_machine_use SET times=1", "42501"),
        ("DELETE FROM application_machine_use", "42501"),
    ] {
        rejected(sqlx::query(statement).execute(&mut runtime).await, code)
            .with_context(|| statement.to_owned())?;
    }
    sqlx::query("DELETE FROM application_machine_scopes")
        .execute(&mut runtime)
        .await?;
    Ok(())
}
