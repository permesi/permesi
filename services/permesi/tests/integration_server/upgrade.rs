//! Upgrades a used database of the previous release with the shipped command and starts the
//! real service on it with runtime credentials.

use super::{
    API_HOST, OIDC_SIGNING_KEY, TestContext, prepare_tls_assets, spawn_permesi, test_https_client,
    wait_for_ready,
};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection};
use std::process::{Command, Stdio};
use test_support::{
    TestNetwork,
    postgres::{PostgresConfig, PostgresContainer},
};

/// The release the upgrade starts from. CI fetches this tag.
const PREVIOUS_RELEASE: &str = "0.6.12";
const PREVIOUS_SCRIPTS: &str = "/tmp/permesi-previous";
const OWNER: &str = "openbao_permesi";

/// What an account, a tenant and an operator leave behind.
const USED: &str = "
WITH account AS (
    INSERT INTO users (email, opaque_registration_record, status)
    VALUES ('alice@example.com', '\\x01', 'active'), ('bob@example.com', '\\x02', 'disabled')
    RETURNING id, email
), alice AS (SELECT id FROM account WHERE email = 'alice@example.com'),
session AS (
    INSERT INTO user_sessions (user_id, session_hash, expires_at)
    SELECT id, sha256('session'), now() + INTERVAL '1 hour' FROM alice
), ban AS (
    INSERT INTO network_bans (network, reason, created_by, expires_at)
    SELECT '192.0.2.0/24', 'test', id, now() + INTERVAL '1 day' FROM alice
), organization AS (
    INSERT INTO organizations (slug, name, created_by) SELECT 'acme', 'Acme', id FROM alice
    RETURNING id
)
INSERT INTO projects (org_id, slug, name) SELECT id, 'shop', 'Shop' FROM organization";

/// The rows of every table that existed before, without the order they are stored in.
const CONTENT: &str = "
SELECT string_agg(concat_ws(' ', relname, (xpath('/row/rows/text()', query_to_xml(format(
    'SELECT coalesce(md5(string_agg(entry::text, '','' ORDER BY entry::text)), ''-'') AS rows FROM %I AS entry',
    relname), false, true, '')))[1]::text), E'\n' ORDER BY relname)
FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p')
    AND relname <> 'schema_revisions'";

/// Every definition, owner and grant, independent of the order things were created in.
const DEFINITIONS: &str = "
WITH own AS (
    SELECT c.* FROM pg_class c WHERE relnamespace = 'public'::regnamespace
        AND NOT EXISTS (SELECT FROM pg_depend WHERE objid = c.oid AND deptype = 'e')
), own_functions AS (
    SELECT p.* FROM pg_proc p WHERE pronamespace = 'public'::regnamespace
        AND NOT EXISTS (SELECT FROM pg_depend WHERE objid = p.oid AND deptype = 'e')
), grants AS (
    SELECT 'relation ' || relname AS object, relacl AS acl FROM own
    UNION ALL SELECT format('column %s.%s', relname, attname), attacl FROM own
        JOIN pg_attribute ON attrelid = own.oid AND NOT attisdropped
    UNION ALL SELECT 'function ' || oid::regprocedure, proacl FROM own_functions
    UNION ALL SELECT 'type ' || typname, typacl FROM pg_type
        WHERE typnamespace = 'public'::regnamespace AND typtype = 'e'
    UNION ALL SELECT 'schema public', nspacl FROM pg_namespace WHERE nspname = 'public'
    UNION ALL SELECT format('default %s %s', defaclnamespace::regnamespace, defaclobjtype), defaclacl
        FROM pg_default_acl
), facts AS (
    SELECT format('relation %s %s %s', relname, relkind, relowner::regrole) AS fact FROM own
    UNION ALL SELECT format('column %s.%s %s %s %s', relname, attname,
        format_type(atttypid, atttypmod), attnotnull, pg_get_expr(adbin, adrelid))
        FROM own JOIN pg_attribute ON attrelid = own.oid AND attnum > 0 AND NOT attisdropped
        LEFT JOIN pg_attrdef ON adrelid = own.oid AND adnum = attnum WHERE relkind IN ('r', 'p')
    UNION ALL SELECT format('constraint %s %s %s %s', relname, conname, convalidated, pg_get_constraintdef(pg_constraint.oid))
        FROM own JOIN pg_constraint ON conrelid = own.oid
    UNION ALL SELECT format('index %s', pg_get_indexdef(oid)) FROM own WHERE relkind = 'i'
    UNION ALL SELECT format('trigger %s %s', tgenabled, pg_get_triggerdef(pg_trigger.oid))
        FROM own JOIN pg_trigger ON tgrelid = own.oid AND NOT tgisinternal
    UNION ALL SELECT format('function %s %s', proowner::regrole, pg_get_functiondef(oid)) FROM own_functions
    UNION ALL SELECT format('type %s %s', typname, enumlabel) FROM pg_type JOIN pg_enum ON enumtypid = pg_type.oid
        WHERE typnamespace = 'public'::regnamespace
    UNION ALL SELECT format('grant %s %s %s %s', object,
        CASE grantee WHEN 0 THEN 'PUBLIC' ELSE grantee::regrole::text END, privilege_type, is_grantable)
        FROM grants CROSS JOIN LATERAL aclexplode(acl)
)
SELECT fact FROM facts ORDER BY fact COLLATE \"C\"";

/// Reads the previous release's scripts from its tag.
fn previous_scripts() -> Result<Vec<(String, String)>> {
    [
        "00_init.sql",
        "01_genesis.sql",
        "02_permesi.sql",
        "bootstrap_ownership.sql",
        "partitioning.sql",
        "verify_permesi.sql",
    ]
    .into_iter()
    .map(|name| {
        let shown = Command::new("git")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["show", &format!("{PREVIOUS_RELEASE}:db/sql/{name}")])
            .output()?;
        ensure!(
            shown.status.success(),
            "the tag {PREVIOUS_RELEASE} is missing: git fetch --depth 1 origin tag {PREVIOUS_RELEASE}"
        );
        Ok((
            format!("{PREVIOUS_SCRIPTS}/{name}"),
            String::from_utf8(shown.stdout)?,
        ))
    })
    .collect()
}

async fn started(network: &str, config: PostgresConfig) -> Result<PostgresContainer> {
    let postgres = PostgresContainer::start_with_config(network, config).await?;
    postgres.wait_until_ready().await?;
    Ok(postgres)
}

/// Requires that the upgrade says no for this reason and changed nothing.
async fn refused(postgres: &PostgresContainer, reason: &str) -> Result<()> {
    let (owner_password, _) = postgres.bootstrap_owner_passwords();
    let (status, messages) = postgres.upgrade_permesi(OWNER, owner_password).await?;
    ensure!(
        status == 3 && messages.contains(reason),
        "expected a refusal ({reason}), got {status}: {messages}"
    );
    Ok(())
}

#[tokio::test]
async fn upgrade_from_the_previous_release_matches_a_fresh_install_and_serves() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade");
    let previous = PostgresConfig::new().with_files(previous_scripts()?);
    let (postgres, fresh) = tokio::try_join!(
        started(network.name(), previous),
        started(network.name(), PostgresConfig::new())
    )?;
    tokio::try_join!(postgres.bootstrap_from(PREVIOUS_SCRIPTS), fresh.bootstrap())?;
    let (owner_password, _) = postgres.bootstrap_owner_passwords();
    let owner_password = owner_password.to_owned();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    sqlx::raw_sql(USED).execute(&mut admin).await?;
    let before: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;

    refusals_change_nothing(&postgres, &mut admin).await?;

    // Two at once, and once more afterwards.
    let (first, second) = tokio::try_join!(
        postgres.upgrade_permesi(OWNER, &owner_password),
        postgres.upgrade_permesi(OWNER, &owner_password)
    )?;
    let again = postgres.upgrade_permesi(OWNER, &owner_password).await?;
    for (status, messages) in [first, second, again] {
        ensure!(status == 0, "the upgrade failed: {messages}");
    }

    let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    // A table the upgrade adds has no line before it, and must start empty.
    let kept = after
        .lines()
        .filter(|line| !line.ends_with(" -") || before.lines().any(|old| old == *line))
        .collect::<Vec<_>>();
    assert_eq!(
        kept,
        before.lines().collect::<Vec<_>>(),
        "the upgrade changed stored data"
    );
    let mut fresh_admin = PgConnection::connect(&fresh.admin_dsn_for_db("permesi")).await?;
    let upgraded: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;
    let installed: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut fresh_admin)
        .await?;
    assert!(installed.len() > 1000, "the comparison sees the schema");
    assert_eq!(
        upgraded
            .iter()
            .filter(|fact| !installed.contains(fact))
            .collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "only after the upgrade"
    );
    assert_eq!(
        installed
            .iter()
            .filter(|fact| !upgraded.contains(fact))
            .collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "only in a fresh install"
    );

    let ctx = TestContext::on(
        network.name(),
        postgres,
        &owner_password,
        prepare_tls_assets()?,
        true,
    )
    .await?;
    let client = test_https_client(&ctx.tls.ca, API_HOST, ctx.port)?;
    let service = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "error", Stdio::inherit())?;
    wait_for_ready(&client, &format!("https://{API_HOST}:{}", ctx.port)).await?;
    // Its connections belong to a runtime login, which the next upgrade must notice.
    refused(&ctx.postgres, "stop every replica first").await?;
    drop(service);

    // A database of a later release is left alone, by the upgrade and by the plain schema.
    sqlx::query("INSERT INTO schema_revisions (revision) VALUES (1000)")
        .execute(&mut admin)
        .await?;
    let bootstrap = ctx.postgres.bootstrap().await;
    ensure!(
        bootstrap.is_err_and(|error| error.to_string().contains("02_permesi.sql")),
        "an older schema file must not run over a newer database"
    );
    Ok(())
}

/// Tries the upgrade where it must stop, and checks that the old schema is still there.
async fn refusals_change_nothing(
    postgres: &PostgresContainer,
    admin: &mut PgConnection,
) -> Result<()> {
    let before: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut *admin)
        .await?;

    let (status, messages) = postgres
        .upgrade_permesi(postgres.user(), postgres.password())
        .await?;
    ensure!(
        status == 3 && messages.contains("role that owns the Permesi tables"),
        "only the owner may upgrade, got {status}: {messages}"
    );

    sqlx::query("ALTER TABLE network_bans RENAME TO other")
        .execute(&mut *admin)
        .await?;
    refused(postgres, "older than 0.6.12 (missing: network_bans)").await?;
    sqlx::query("ALTER TABLE other RENAME TO network_bans")
        .execute(&mut *admin)
        .await?;

    // Fails after the upgrade already created something.
    let mut busy = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let mut held = busy.begin().await?;
    sqlx::query("LOCK TABLE webauthn_exchanges IN ACCESS SHARE MODE")
        .execute(&mut *held)
        .await?;
    refused(postgres, "lock timeout").await?;
    held.rollback().await?;

    // Only the check of the finished schema notices this.
    let index: String =
        sqlx::query_scalar("SELECT pg_get_indexdef('sign_in_activity_bucket_idx'::regclass)")
            .fetch_one(&mut *admin)
            .await?;
    for drifted in [
        index
            .replace("UNIQUE ", "")
            .replace(" NULLS NOT DISTINCT", ""),
        index,
    ] {
        if drifted.contains("UNIQUE") {
            refused(postgres, "invalid runtime containment").await?;
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP INDEX sign_in_activity_bucket_idx; {drifted}"
        )))
        .execute(&mut *admin)
        .await?;
    }

    let after: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut *admin)
        .await
        .context("the old schema must stay usable")?;
    assert_eq!(after, before);
    Ok(())
}
