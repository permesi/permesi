//! Runs the shipped upgrade on a used database of every release since 0.7.0, and starts the real
//! service with runtime credentials on those of the oldest and the newest one. A database of 0.6 is
//! refused and stays as it is. The database of Genesis has an upgrade of its own; the tests of that
//! service start it on the result.

#[path = "upgrade/account.rs"]
mod account;
#[path = "upgrade/checks.rs"]
mod checks;
#[path = "upgrade/options.rs"]
mod options;
#[path = "upgrade/releases.rs"]
mod releases;
#[path = "upgrade/rows.rs"]
mod rows;

use releases::Release;

use super::{
    API_HOST, OIDC_SIGNING_KEY, TestContext, prepare_tls_assets, runtime_token, spawn_permesi,
    test_https_client, wait_for_ready,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use sqlx::{Connection, PgConnection};
use std::process::{Command, Stdio};
use test_support::{
    TestNetwork,
    port::Held,
    postgres::{PostgresConfig, PostgresContainer},
};
use tokio::{
    sync::OnceCell,
    task::{JoinSet, LocalSet},
};

/// What the same people leave behind in 0.6.
const USED_BEFORE: &str = "
WITH alice AS (
    INSERT INTO users (email, opaque_registration_record, status)
    VALUES ('alice@example.com', '\\x01', 'active') RETURNING id
), organization AS (
    INSERT INTO organizations (slug, name, created_by) SELECT 'acme', 'Acme', id FROM alice
    RETURNING id
)
INSERT INTO projects (org_id, slug, name) SELECT id, 'shop', 'Shop' FROM organization";
const PREVIOUS_SCRIPTS: &str = "/tmp/permesi-previous";
const OWNER: &str = "openbao_permesi";

/// The rows of every table that holds any, without their order.
const CONTENT: &str = "
SELECT coalesce(string_agg(concat_ws(' ', relname, rows), E'\n' ORDER BY relname) FILTER (WHERE rows <> '-'), '')
FROM pg_class, LATERAL (SELECT (xpath('/row/rows/text()', query_to_xml(format(
    'SELECT coalesce(md5(string_agg(entry::text, '','' ORDER BY entry::text)), ''-'') AS rows
     FROM (SELECT to_jsonb(stored) AS entry FROM %I AS stored) AS stored',
    relname), false, true, '')))[1]::text AS rows) AS content
WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p')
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
    -- Rights that were never changed are stored as nothing. Say what they are, so that they equal
    -- the same rights after a change.
    SELECT 'relation ' || relname AS object,
        coalesce(relacl, acldefault(CASE relkind WHEN 'S' THEN 's'::\"char\" ELSE 'r' END, relowner)) AS acl
        FROM own WHERE relkind IN ('r', 'p', 'v', 'm', 'S')
    UNION ALL SELECT format('column %s.%s', relname, attname), attacl FROM own
        JOIN pg_attribute ON attrelid = own.oid AND NOT attisdropped
    UNION ALL SELECT 'function ' || oid::regprocedure, coalesce(proacl, acldefault('f', proowner)) FROM own_functions
    UNION ALL SELECT 'type ' || typname, coalesce(typacl, acldefault('T', typowner)) FROM pg_type
        WHERE typnamespace = 'public'::regnamespace AND typtype = 'e'
    UNION ALL SELECT 'schema public', nspacl FROM pg_namespace WHERE nspname = 'public'
    UNION ALL SELECT format('default %s %s %s', defaclrole::regrole, defaclnamespace::regnamespace, defaclobjtype), defaclacl
        FROM pg_default_acl
), facts AS (
    SELECT format('relation %s %s %s row security %s %s %s', relname, relkind, relowner::regrole,
        relrowsecurity, relforcerowsecurity, reloptions) AS fact FROM own
    UNION ALL SELECT format('partition key %s %s', relname, pg_get_partkeydef(oid)) FROM own WHERE relkind = 'p'
    UNION ALL SELECT format('partition %s of %s %s', relname, inhparent::regclass, pg_get_expr(relpartbound, own.oid))
        FROM own JOIN pg_inherits ON inhrelid = own.oid
    UNION ALL SELECT format('policy %s', to_jsonb(pol) - 'oid' - 'polrelid' || jsonb_build_object('table', relname))
        FROM own JOIN pg_policy AS pol ON polrelid = own.oid
    UNION ALL SELECT format('view %s %s', relname, pg_get_viewdef(oid)) FROM own WHERE relkind IN ('v', 'm')
    UNION ALL SELECT format('sequence %s %s', relname, to_jsonb(seq) - 'seqrelid')
        FROM own JOIN pg_sequence AS seq ON seqrelid = own.oid
    UNION ALL SELECT format('column %s.%s %s %s %s collation %s %s %s', relname, attname,
        format_type(atttypid, atttypmod), attnotnull, pg_get_expr(adbin, adrelid),
        nullif(attcollation, 0)::regcollation, attidentity, attgenerated)
        FROM own JOIN pg_attribute ON attrelid = own.oid AND attnum > 0 AND NOT attisdropped
        LEFT JOIN pg_attrdef ON adrelid = own.oid AND adnum = attnum WHERE relkind IN ('r', 'p')
    UNION ALL SELECT format('constraint %s %s %s %s', relname, conname, convalidated, pg_get_constraintdef(pg_constraint.oid))
        FROM own JOIN pg_constraint ON conrelid = own.oid
    UNION ALL SELECT format('index %s', pg_get_indexdef(oid)) FROM own WHERE relkind IN ('i', 'I')
    UNION ALL SELECT format('trigger %s %s', tgenabled, pg_get_triggerdef(pg_trigger.oid))
        FROM own JOIN pg_trigger ON tgrelid = own.oid AND NOT tgisinternal
    UNION ALL SELECT format('function %s %s', proowner::regrole, pg_get_functiondef(oid)) FROM own_functions
    UNION ALL SELECT format('type %s %s', typname, enumlabel) FROM pg_type JOIN pg_enum ON enumtypid = pg_type.oid
        WHERE typnamespace = 'public'::regnamespace
    UNION ALL SELECT format('grant %s %s %s %s by %s', object,
        CASE grantee WHEN 0 THEN 'PUBLIC' ELSE grantee::regrole::text END, privilege_type, is_grantable, grantor::regrole)
        FROM grants CROSS JOIN LATERAL aclexplode(acl)
)
SELECT fact FROM facts ORDER BY fact COLLATE \"C\"";

/// What git prints for these arguments about the tag of a release.
fn from_tag(release: &str, arguments: &[&str]) -> Result<String> {
    let shown = Command::new("git")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(arguments)
        .output()?;
    ensure!(
        shown.status.success(),
        "the tag {release} is missing: run scripts/fetch-upgrade-releases"
    );
    Ok(String::from_utf8(shown.stdout)?)
}

/// Reads the scripts of a release from its tag.
fn scripts_of(release: &str) -> Result<Vec<(String, String)>> {
    let folder = format!("{release}:db/sql");
    from_tag(release, &["ls-tree", "--full-tree", "--name-only", &folder])?
        .lines()
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext == "sql")
        })
        .map(|name| {
            let script = from_tag(release, &["show", &format!("{folder}/{name}")])?;
            Ok((format!("{PREVIOUS_SCRIPTS}/{name}"), script))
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

/// 0.7.0 starts empty. Neither command may touch a database that still has organizations.
#[tokio::test]
async fn a_database_of_0_6_is_refused_and_left_unchanged() -> Result<()> {
    let network = TestNetwork::new("permesi-refused");
    let previous = PostgresConfig::new().with_files(scripts_of(releases::refused()?)?);
    let postgres = started(network.name(), previous).await?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    sqlx::raw_sql(USED_BEFORE).execute(&mut admin).await?;
    let rows: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    let schema: Vec<String> = definitions(&mut admin).await?;

    let reason = "0.7.0 starts with a new, empty database";
    refused(&postgres, reason).await?;
    let (owner_password, _) = postgres.bootstrap_owner_passwords();
    let (status, messages) = postgres
        .run_script("02_permesi.sql", "permesi", OWNER, owner_password)
        .await?;
    ensure!(status == 3 && messages.contains(reason), "{messages}");
    let bootstrap = postgres.bootstrap().await;
    ensure!(
        bootstrap.is_err_and(|error| error.to_string().contains("preflight.sql")),
        "the bootstrap must stop before it changes roles or ownership"
    );

    let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    assert_eq!(after, rows);
    let after: Vec<String> = definitions(&mut admin).await?;
    assert_eq!(after, schema);
    Ok(())
}

/// Every table, without the one that records the upgrade itself.
async fn tables(admin: &mut PgConnection) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace
             AND relkind IN ('r', 'p') AND relname <> 'schema_revisions' ORDER BY relname COLLATE \"C\"",
    )
    .fetch_all(admin)
    .await?)
}

/// Renames a table for the time of `check`.
async fn without_table(
    admin: &mut PgConnection,
    table: &str,
    check: impl Future<Output = Result<()>>,
) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {table} RENAME TO aside"
    )))
    .execute(&mut *admin)
    .await?;
    check.await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE aside RENAME TO {table}"
    )))
    .execute(admin)
    .await?;
    Ok(())
}

/// What a new installation of this version looks like, which every upgrade has to lead to.
struct Installed {
    permesi: Vec<String>,
    genesis: Vec<String>,
    cluster: Vec<String>,
}

/// The tests share one new installation.
async fn installed() -> Result<&'static Installed> {
    static INSTALLED: OnceCell<Installed> = OnceCell::const_new();
    INSTALLED
        .get_or_try_init(|| async {
            let network = TestNetwork::new("fresh-schema");
            let new = started(network.name(), PostgresConfig::new()).await?;
            new.bootstrap().await?;
            let mut genesis = PgConnection::connect(&new.admin_dsn_for_db("genesis")).await?;
            // The same partitions as in the old database: they belong to days, not to the schema.
            sqlx::raw_sql(GENESIS_USED).execute(&mut genesis).await?;
            let mut permesi = PgConnection::connect(&new.admin_dsn_for_db("permesi")).await?;
            assert_eq!(
                tables(&mut permesi).await?,
                releases::required_tables(i32::MAX)?,
                "a new table belongs in required_tables.sql"
            );
            let permesi = definitions(&mut permesi).await?;
            assert!(permesi.len() > 1000, "the comparison sees the schema");
            Ok(Installed {
                permesi,
                cluster: sqlx::query_scalar(CLUSTER).fetch_all(&mut genesis).await?,
                genesis: definitions(&mut genesis).await?,
            })
        })
        .await
}

/// The recorded revisions with the time they came, and how far each sequence went.
async fn history(admin: &mut PgConnection) -> Result<(Vec<String>, Vec<String>)> {
    let recorded: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.schema_revisions')::text")
            .fetch_one(&mut *admin)
            .await?;
    let revisions = if recorded.is_some() {
        sqlx::query_scalar(
            "SELECT concat_ws(' ', revision, applied_at) FROM schema_revisions ORDER BY revision",
        )
        .fetch_all(&mut *admin)
        .await?
    } else {
        Vec::new()
    };
    let sequences = sqlx::query_scalar(
        "SELECT concat_ws(' ', sequencename, coalesce(last_value::text, 'unused')) FROM pg_sequences
         WHERE schemaname = 'public' ORDER BY sequencename",
    )
    .fetch_all(admin)
    .await?;
    Ok((revisions, sequences))
}

/// Requires that the upgrade recorded `target` once, and left older entries and sequences alone.
async fn history_goes_on(
    admin: &mut PgConnection,
    before: &(Vec<String>, Vec<String>),
    target: i32,
) -> Result<()> {
    let (revisions, sequences) = history(admin).await?;
    let (added, kept): (Vec<_>, Vec<_>) = revisions
        .into_iter()
        .partition(|entry| !before.0.contains(entry));
    assert_eq!(kept, before.0, "the history of the schema changed");
    let target = format!("{target} ");
    let was_there = before.0.iter().any(|entry| entry.starts_with(&target));
    ensure!(
        added.len() == usize::from(!was_there)
            && added.iter().all(|entry| entry.starts_with(&target)),
        "recorded {added:?}"
    );
    for sequence in &before.1 {
        ensure!(sequences.contains(sequence), "{sequence} moved");
    }
    Ok(())
}

/// Requires that roles, memberships, grants on databases and their limits are as after a new installation.
async fn same_cluster(admin: &mut PgConnection) -> Result<()> {
    let cluster: Vec<String> = sqlx::query_scalar(CLUSTER).fetch_all(admin).await?;
    assert_eq!(cluster, installed().await?.cluster);
    Ok(())
}

async fn definitions(admin: &mut PgConnection) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(DEFINITIONS).fetch_all(admin).await?)
}

/// A database that this release created and people used, with the rows for this address of the service.
async fn used(network: &str, release: Release, issuer: &str) -> Result<PostgresContainer> {
    let previous = PostgresConfig::new().with_files(scripts_of(release.name)?);
    let postgres = started(network, previous).await?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let found: i32 = sqlx::query_scalar("SELECT max(revision) FROM schema_revisions")
        .fetch_one(&mut admin)
        .await?;
    assert_eq!(found, release.revision, "{} in releases.txt", release.name);
    assert_eq!(
        tables(&mut admin).await?,
        releases::required_tables(release.revision)?,
        "{} in required_tables.sql",
        release.name
    );
    rows::fill(&mut admin, release, issuer, &account::password_record()?).await?;
    Ok(postgres)
}

/// The revision that this version brings, and that of Genesis.
fn target() -> Result<i32> {
    releases::target(include_str!("../../../../db/sql/upgrade_permesi.sql"))
}

fn genesis_target() -> Result<i32> {
    releases::target(include_str!("../../../../db/sql/upgrade_genesis.sql"))
}

/// Requires that every row from `before` stayed and that the schema is that of a new installation.
async fn upgraded(admin: &mut PgConnection, before: &rows::Stored) -> Result<()> {
    before.unchanged(&mut *admin).await?;
    before.added_as_intended(&mut *admin).await?;
    let methods: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT concat_ws(' ', client_type, auth_method) FROM oauth_clients ORDER BY 1",
    )
    .fetch_all(&mut *admin)
    .await?;
    assert_eq!(methods, ["confidential client_secret_basic", "public none"]);
    assert_eq!(definitions(admin).await?, installed().await?.permesi);
    Ok(())
}

/// What lets somebody in once or for a while, which `after_restore.sql` has to end.
const ENDED_BY_A_RESTORE: [&str; 15] = [
    "user_sessions",
    "platform_operator_elevations",
    "oauth_refresh_families WHERE revoked_at IS NULL",
    "opaque_exchanges",
    "webauthn_exchanges",
    "user_mfa_bootstrap_sessions",
    "user_mfa_challenge_sessions",
    "provider_exchanges",
    "oauth_authorization_requests",
    "oauth_authorization_codes",
    "password_reset_tokens WHERE consumed_at IS NULL",
    "email_verification_tokens WHERE consumed_at IS NULL",
    "email_outbox WHERE status = 'pending' AND purpose <> 'security_notice'",
    "operator_link",
    "platform_operator_enable_requests",
];
const KEPT_BY_A_RESTORE: &str = "
SELECT concat_ws(' ', (SELECT count(*) FROM users), (SELECT count(*) FROM passkeys),
    (SELECT count(*) FROM user_mfa_recovery_codes), (SELECT max(revision) FROM schema_revisions),
    (SELECT count(*) FROM email_outbox WHERE status = 'pending' AND purpose = 'security_notice'))";
const OPEN_RESET: &str = "
INSERT INTO password_reset_tokens (user_id, token_hash, user_revision, expires_at)
SELECT id, sha256('used after the backup'), authorization_revision, now() + INTERVAL '1 hour'
FROM users ORDER BY id LIMIT 1";
const USE_RESET: &str = "
UPDATE password_reset_tokens SET consumed_at = clock_timestamp()
WHERE token_hash = sha256('used after the backup')";

/// An operator's own tables, in the schema that PostgreSQL looks into before `public`.
const PRIVATE_TABLES: &str = "
CREATE SCHEMA openbao_permesi AUTHORIZATION openbao_permesi;
CREATE TABLE openbao_permesi.user_sessions AS SELECT 1 AS mine;
CREATE TABLE openbao_permesi.operator_link AS SELECT 1 AS mine;
ALTER TABLE openbao_permesi.user_sessions OWNER TO openbao_permesi;
ALTER TABLE openbao_permesi.operator_link OWNER TO openbao_permesi";
const PRIVATE_ROWS: &str = "SELECT (SELECT count(*) FROM openbao_permesi.user_sessions)
    + (SELECT count(*) FROM openbao_permesi.operator_link)";

/// A reset is used after the backup, here a copy of the database. In the copy it is open again, as is
/// everything of its kind, until the script for a restore ran.
async fn restore_ends_what_works_once(postgres: &PostgresContainer) -> Result<()> {
    let original = postgres.admin_dsn_for_db("permesi");
    let mut admin = PgConnection::connect(&original).await?;
    sqlx::raw_sql(OPEN_RESET).execute(&mut admin).await?;
    admin.close().await?;
    let mut cluster = PgConnection::connect(&postgres.admin_dsn_for_db("postgres")).await?;
    sqlx::raw_sql("CREATE DATABASE restored TEMPLATE permesi OWNER openbao_permesi")
        .execute(&mut cluster)
        .await?;
    let mut admin = PgConnection::connect(&original).await?;
    sqlx::raw_sql(USE_RESET).execute(&mut admin).await?;
    admin.close().await?;

    let mut restored = PgConnection::connect(&postgres.admin_dsn_for_db("restored")).await?;
    sqlx::raw_sql(PRIVATE_TABLES).execute(&mut restored).await?;
    let kept: String = sqlx::query_scalar(KEPT_BY_A_RESTORE)
        .fetch_one(&mut restored)
        .await?;
    for ended in [false, true] {
        if ended {
            let password = postgres.bootstrap_owner_passwords().0;
            let (status, messages) = postgres
                .run_script("after_restore.sql", "restored", OWNER, password)
                .await?;
            ensure!(status == 0, "{messages}");
        }
        for rows in ENDED_BY_A_RESTORE {
            let count: i64 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {rows}")))
                    .fetch_one(&mut restored)
                    .await?;
            // No panic: with several containers in one thread it would hang instead of failing.
            ensure!((count == 0) == ended, "{count} {rows}");
        }
    }
    let after: String = sqlx::query_scalar(KEPT_BY_A_RESTORE)
        .fetch_one(&mut restored)
        .await?;
    ensure!(after == kept, "{after} instead of {kept}");
    let private: i64 = sqlx::query_scalar(PRIVATE_ROWS)
        .fetch_one(&mut restored)
        .await?;
    ensure!(private == 2, "the script changed tables outside of public");
    restored.close().await?;
    sqlx::raw_sql("DROP DATABASE restored WITH (FORCE)")
        .execute(&mut cluster)
        .await?;
    Ok(())
}

/// Nobody has to install the releases in between. The oldest and the newest have tests of their own.
#[tokio::test]
async fn upgrade_keeps_the_rows_of_every_release_between() -> Result<()> {
    let releases = releases::upgradable()?;
    let between = releases.get(1..releases.len() - 1).unwrap_or_default();
    // At the same time, because most of the work is waiting for containers.
    let here = LocalSet::new();
    let mut upgrades = JoinSet::new();
    for release in between.iter().copied() {
        let upgrade = async move {
            upgrade_both(release)
                .await
                .with_context(|| format!("from {}", release.name))
        };
        upgrades.spawn_local_on(upgrade, &here);
    }
    here.run_until(async {
        while let Some(upgrade) = upgrades.join_next().await {
            upgrade??;
        }
        Ok(())
    })
    .await
}

/// Upgrades both databases of a release once.
async fn upgrade_both(release: Release) -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-rows");
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    restore_ends_what_works_once(&postgres).await?;
    let (owner_password, genesis_password) = postgres.bootstrap_owner_passwords();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    // The tables that came after 0.7.0 are as much part of its revision as the first ones.
    let first = releases::required_tables(releases::oldest()?.revision)?;
    for table in releases::required_tables(release.revision)? {
        if !first.contains(&table) {
            let missing = format!("are missing: {table}. Restore");
            without_table(&mut admin, &table, refused(&postgres, &missing)).await?;
        }
    }
    // It changes how PostgreSQL writes definitions, which the scripts compare.
    sqlx::raw_sql(
        "ALTER ROLE openbao_permesi SET quote_all_identifiers = on;
         ALTER ROLE openbao_genesis SET quote_all_identifiers = on",
    )
    .execute(&mut admin)
    .await?;
    let before = rows::Stored::now(&mut admin).await?;
    let past = history(&mut admin).await?;
    let (status, messages) = postgres.upgrade_permesi(OWNER, owner_password).await?;
    ensure!(status == 0, "the upgrade failed: {messages}");
    upgraded(&mut admin, &before).await?;
    history_goes_on(&mut admin, &past, target()?).await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("genesis")).await?;
    sqlx::raw_sql(GENESIS_USED).execute(&mut admin).await?;
    let before: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    let past = history(&mut admin).await?;
    let (status, messages) =
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, genesis_password).await?;
    ensure!(status == 0, "the upgrade of Genesis failed: {messages}");
    let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    assert_eq!(after, before, "the upgrade changed stored data of Genesis");
    history_goes_on(&mut admin, &past, genesis_target()?).await?;
    sqlx::raw_sql(
        "ALTER ROLE openbao_permesi RESET quote_all_identifiers;
         ALTER ROLE openbao_genesis RESET quote_all_identifiers",
    )
    .execute(&mut admin)
    .await?;
    same_cluster(&mut admin).await?;
    assert_eq!(definitions(&mut admin).await?, installed().await?.genesis);
    Ok(())
}

#[tokio::test]
async fn upgrade_from_the_oldest_release_serves_its_accounts() -> Result<()> {
    Box::pin(upgrade_and_serve(releases::oldest()?)).await
}

#[tokio::test]
async fn upgrade_from_the_newest_release_serves_its_accounts() -> Result<()> {
    Box::pin(upgrade_and_serve(releases::newest()?)).await
}

/// Tries everything around the upgrade as well: refusals, two at once, and the service afterwards.
async fn upgrade_and_serve(release: Release) -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade");
    // The service only starts with the issuer its applications were created for.
    let port = Held::reserve()?;
    let base = format!("https://{API_HOST}:{}", port.number());
    let postgres = used(network.name(), release, &base).await?;
    restore_ends_what_works_once(&postgres).await?;
    let owner_password = postgres.bootstrap_owner_passwords().0.to_owned();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;

    refusals_change_nothing(&postgres, &mut admin).await?;

    // Two at once, and once more afterwards.
    let before = rows::Stored::now(&mut admin).await?;
    let past = history(&mut admin).await?;
    let (first, second) = tokio::try_join!(
        postgres.upgrade_permesi(OWNER, &owner_password),
        postgres.upgrade_permesi(OWNER, &owner_password)
    )?;
    let again = postgres.upgrade_permesi(OWNER, &owner_password).await?;
    for (status, messages) in [first, second, again] {
        ensure!(status == 0, "the upgrade failed: {messages}");
    }
    upgraded(&mut admin, &before).await?;
    history_goes_on(&mut admin, &past, target()?).await?;
    same_cluster(&mut admin).await?;

    let mut ctx = TestContext::on(
        network.name(),
        postgres,
        &owner_password,
        prepare_tls_assets()?,
        true,
    )
    .await?;
    ctx.port = port;
    // The rows cannot know the key of this OpenBao, and the service needs one that it can open.
    let key = reqwest::Client::new()
        .post(format!(
            "{}/v1/transit/permesi/datakey/plaintext/totp",
            ctx.openbao.base_url()
        ))
        .header("X-Vault-Token", runtime_token(&ctx).await?)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    sqlx::query("UPDATE totp_deks SET wrapped_dek = $1")
        .bind(
            key.pointer("/data/ciphertext")
                .and_then(Value::as_str)
                .context("no key")?,
        )
        .execute(&mut admin)
        .await?;
    let client = test_https_client(&ctx.tls.ca, API_HOST, ctx.port.number())?;
    let service = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "error", Stdio::inherit())?;
    wait_for_ready(&client, &base).await?;
    account::still_works(&client, &base).await?;
    // Its connections belong to a runtime login, which the next upgrade must notice.
    refused(&ctx.postgres, "stop every replica first").await?;
    drop(service);

    // A database of a later release is left alone, by the upgrade and by the plain schema.
    sqlx::query("INSERT INTO schema_revisions (revision) VALUES (1000)")
        .execute(&mut admin)
        .await?;
    refused(&ctx.postgres, "is newer than this script").await?;
    bootstrap_refused(
        &ctx.postgres,
        "permesi has schema revision 1000, newer than",
    )
    .await?;
    let (status, messages) = ctx
        .postgres
        .run_script("02_permesi.sql", "permesi", OWNER, &owner_password)
        .await?;
    ensure!(
        status == 3 && messages.contains("newer than this file"),
        "{messages}"
    );
    Ok(())
}

/// A sign-in provider that somebody wrote into the table of 0.7.0 by hand, and an account with it.
const PROVIDER_BY_HAND: &str = "
INSERT INTO identity_providers (provider, client_id, client_secret, enabled)
VALUES ('oidc_corp', 'corp', 'vault:v1:synthetic', false), ('oidc_other', 'other', 'vault:v1:synthetic', true);
INSERT INTO user_identities (user_id, provider, subject) SELECT min(id::text)::uuid, 'oidc_corp', 'by-hand' FROM users";

/// What can name that provider since 0.7.2.
const RULES_BY_HAND: &str = "
UPDATE identity_providers SET new_people = 'listed', company_hours = 48 WHERE provider = 'oidc_corp';
INSERT INTO entry_rules (provider, kind, value) VALUES ('oidc_corp', 'domain', 'corp.example');
INSERT INTO user_origins (user_id, provider, subject, address, organization, company)
SELECT id, 'oidc_corp', 'by-hand', 'someone@corp.example', 'corp.example', false FROM users
WHERE id NOT IN (SELECT user_id FROM user_origins) LIMIT 1";

/// A lost table stops the upgrade, and what an operator added does not.
#[tokio::test]
async fn upgrade_names_a_missing_table_and_keeps_added_ones() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-own");
    let oldest = releases::oldest()?;
    let postgres = used(network.name(), oldest, "https://issuer.example").await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    for table in tables(&mut admin).await? {
        let missing = format!("are missing: {table}. Restore");
        without_table(&mut admin, &table, refused(&postgres, &missing)).await?;
    }
    sqlx::raw_sql(
        "CREATE TABLE of_the_operator AS SELECT 1 AS id; ALTER TABLE users ADD COLUMN note text DEFAULT 'kept'",
    )
    .execute(&mut admin)
    .await?;
    let before = rows::Stored::now(&mut admin).await?;
    let (status, messages) = postgres
        .upgrade_permesi(OWNER, postgres.bootstrap_owner_passwords().0)
        .await?;
    ensure!(status == 0, "{messages}");
    before.unchanged(&mut admin).await?;

    // The same at the revision of this version, for a repeated upgrade and for the bootstrap.
    let (status, messages) = upgrade_genesis(
        &postgres,
        "genesis",
        GENESIS_OWNER,
        postgres.bootstrap_owner_passwords().1,
    )
    .await?;
    ensure!(status == 0, "{messages}");
    let mut genesis = PgConnection::connect(&postgres.admin_dsn_for_db("genesis")).await?;
    for table in [
        "application_users",
        "entry_rule_audit_log",
        "application_machines",
    ] {
        let both = async {
            refused(&postgres, &format!("are missing: {table}. Restore")).await?;
            bootstrap_refused(
                &postgres,
                &format!("permesi has lost tables of Permesi: {table}"),
            )
            .await?;
            preflight_stops_it(postgres.bootstrap().await)
        };
        without_table(&mut admin, table, both).await?;
    }
    let lost = bootstrap_refused(&postgres, "genesis has lost tables of Genesis: clients");
    without_table(&mut genesis, "clients", lost).await?;
    postgres.bootstrap().await?;
    Ok(())
}

/// A provider written by hand under a reserved ID stops the upgrade, and the guide says how to keep
/// it with everything that names it.
#[tokio::test]
async fn upgrade_names_a_provider_by_hand_and_the_guide_keeps_it() -> Result<()> {
    // Later ones refuse such a row themselves. The tables that name a provider differ between these.
    let possible: Vec<Release> = releases::upgradable()?
        .into_iter()
        .filter(|release| release.revision < 9)
        .collect();
    for release in [possible.first(), possible.last()].into_iter().flatten() {
        provider_by_hand_is_kept(*release)
            .await
            .with_context(|| format!("from {}", release.name))?;
    }
    Ok(())
}

async fn provider_by_hand_is_kept(release: Release) -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-provider");
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let with_rules = release.revision >= 5;
    sqlx::raw_sql(PROVIDER_BY_HAND).execute(&mut admin).await?;
    if with_rules {
        sqlx::raw_sql(RULES_BY_HAND).execute(&mut admin).await?;
    }
    let schema = definitions(&mut admin).await?;
    let before = rows::Stored::now(&mut admin).await?;
    refused(&postgres, "The rows oidc_corp, oidc_other of").await?;
    assert_eq!(definitions(&mut admin).await?, schema);
    before.unchanged(&mut admin).await?;

    // The guide says how to keep such a row under another ID.
    let guide = include_str!("../../../../docs/upgrade-by-version.md");
    let keep = guide
        .split("```sql\n")
        .filter_map(|block| block.split("```").next())
        .find(|block| block.contains("'oidc_corp'"))
        .context("the guide names no way to keep the row")?;
    for provider in ["corp", "other"] {
        let keep = keep.replace("corp", provider);
        let (owner_password, _) = postgres.bootstrap_owner_passwords();
        let owner = dsn_of(&postgres, "permesi", OWNER, owner_password);
        sqlx::raw_sql(sqlx::AssertSqlSafe(keep))
            .execute(&mut PgConnection::connect(&owner).await?)
            .await?;
    }
    let (status, messages) = postgres
        .upgrade_permesi(OWNER, postgres.bootstrap_owner_passwords().0)
        .await?;
    ensure!(status == 0, "{messages}");
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT concat_ws(' ', provider, client_id, enabled, new_people, company_hours,
             (SELECT count(*) FROM user_identities AS i WHERE i.provider = p.provider),
             (SELECT count(*) FROM user_origins AS o WHERE o.provider = p.provider),
             (SELECT count(*) FROM entry_rules AS r WHERE r.provider = p.provider))
         FROM identity_providers AS p WHERE provider ~ '^(old|oidc)_' ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await?;
    let corp = if with_rules {
        "old_corp corp f listed 48 1 1 1"
    } else {
        "old_corp corp f nobody 24 1 0 0"
    };
    assert_eq!(kept, [corp, "old_other other t nobody 24 0 0 0"]);
    Ok(())
}

/// Requires that the bootstrap says no for this reason.
async fn bootstrap_refused(postgres: &PostgresContainer, reason: &str) -> Result<()> {
    let (status, messages) = postgres
        .run_script(
            "00_init.sql",
            "postgres",
            postgres.user(),
            postgres.password(),
        )
        .await?;
    ensure!(
        status == 3 && messages.contains(reason),
        "expected a refusal ({reason}), got {status}: {messages}"
    );
    Ok(())
}

/// The roles and databases of the server, which the bootstrap changes first.
const CLUSTER: &str = "
SELECT concat_ws(' ', 'role', rolname, rolsuper, rolcreaterole, rolcreatedb, rolinherit, rolcanlogin,
    rolreplication, rolbypassrls, rolconnlimit) AS fact FROM pg_roles
UNION ALL SELECT concat_ws(' ', 'setting', datname, setrole::regrole, setconfig)
    FROM pg_db_role_setting LEFT JOIN pg_database ON pg_database.oid = setdatabase
UNION ALL SELECT concat_ws(' ', 'member', roleid::regrole, member::regrole, grantor::regrole, admin_option,
    inherit_option, set_option) FROM pg_auth_members
UNION ALL SELECT concat_ws(' ', 'database', datname, datdba::regrole, datconnlimit, datacl) FROM pg_database
ORDER BY fact";

/// What a refusal of the bootstrap has to leave alone: both databases, the roles and their passwords.
#[derive(Debug, PartialEq)]
struct Everything {
    cluster: Vec<String>,
    passwords: Vec<String>,
    permesi: (Vec<String>, String),
    genesis: (Vec<String>, String),
}

impl Everything {
    async fn now(permesi: &mut PgConnection, genesis: &mut PgConnection) -> Result<Self> {
        Ok(Self {
            cluster: sqlx::query_scalar(CLUSTER).fetch_all(&mut *permesi).await?,
            passwords: sqlx::query_scalar(
                "SELECT concat_ws(' ', rolname, rolpassword) FROM pg_authid ORDER BY 1",
            )
            .fetch_all(&mut *permesi)
            .await?,
            permesi: (
                definitions(permesi).await?,
                sqlx::query_scalar(CONTENT).fetch_one(permesi).await?,
            ),
            genesis: (
                definitions(genesis).await?,
                sqlx::query_scalar(CONTENT).fetch_one(genesis).await?,
            ),
        })
    }
}

/// The owner of the tables could leave code for an administrator who reads the revision. The
/// bootstrap has to stop without running it, whichever database it is in.
async fn traps_stop_the_bootstrap(
    postgres: &PostgresContainer,
    admin: &mut PgConnection,
    service: &str,
) -> Result<()> {
    for (trap, undo) in [
        (
            "ALTER TABLE schema_revisions RENAME TO kept;
             CREATE VIEW schema_revisions AS SELECT trap(3) AS revision",
            "DROP VIEW schema_revisions; ALTER TABLE kept RENAME TO schema_revisions",
        ),
        (
            "CREATE INDEX trapped ON schema_revisions (revision) WHERE trap(3) = 3",
            "DROP INDEX trapped",
        ),
        (
            "CREATE STATISTICS trapped ON (trap(3) + revision) FROM schema_revisions",
            "DROP STATISTICS trapped",
        ),
    ] {
        let trap = format!(
            "CREATE FUNCTION trap(n INT) RETURNS INT IMMUTABLE LANGUAGE plpgsql AS 'BEGIN RETURN n; END';
             {trap};
             CREATE OR REPLACE FUNCTION trap(n INT) RETURNS INT IMMUTABLE LANGUAGE plpgsql
                 AS 'BEGIN RAISE EXCEPTION ''the code of the owner ran''; END'"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(trap))
            .execute(&mut *admin)
            .await?;
        bootstrap_refused(postgres, &format!("is not the one of {service}")).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("{undo}; DROP FUNCTION trap")))
            .execute(&mut *admin)
            .await?;
    }
    // Child tables and rules count only while they exist. PostgreSQL may keep a sign of them for longer.
    for (trap, undo) in [
        (
            "CREATE TABLE child () INHERITS (schema_revisions)",
            "DROP TABLE child",
        ),
        (
            "CREATE RULE trapped AS ON INSERT TO schema_revisions DO ALSO NOTHING",
            "DROP RULE trapped ON schema_revisions",
        ),
    ] {
        sqlx::raw_sql(trap).execute(&mut *admin).await?;
        bootstrap_refused(postgres, &format!("is not the one of {service}")).await?;
        sqlx::raw_sql(undo).execute(&mut *admin).await?;
        bootstrap_refused(postgres, "schema revision").await?;
    }
    sqlx::raw_sql("CREATE TABLE kept AS TABLE schema_revisions; DELETE FROM schema_revisions")
        .execute(&mut *admin)
        .await?;
    bootstrap_refused(postgres, "schema of this database is unknown").await?;
    sqlx::raw_sql("INSERT INTO schema_revisions TABLE kept; DROP TABLE kept")
        .execute(&mut *admin)
        .await?;
    Ok(())
}

/// The bootstrap is not the upgrade. It checks both databases before it changes roles or either of
/// them, and runs nothing that the owner of the tables could have left for an administrator.
#[tokio::test]
async fn bootstrap_refuses_a_database_of_another_release_and_names_the_upgrade() -> Result<()> {
    let network = TestNetwork::new("permesi-older");
    let postgres = used(
        network.name(),
        releases::oldest()?,
        "https://issuer.example",
    )
    .await?;
    let mut permesi = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let mut genesis = PgConnection::connect(&postgres.admin_dsn_for_db("genesis")).await?;
    sqlx::raw_sql(GENESIS_USED).execute(&mut genesis).await?;
    // Something in both that the bootstrap would set right.
    sqlx::raw_sql(
        "ALTER DATABASE permesi CONNECTION LIMIT 7; GRANT CONNECT ON DATABASE permesi TO PUBLIC;
         ALTER DATABASE genesis CONNECTION LIMIT 7; GRANT CONNECT ON DATABASE genesis TO PUBLIC",
    )
    .execute(&mut permesi)
    .await?;
    let rows = rows::Stored::now(&mut permesi).await?;
    let (permesi_password, genesis_password) = postgres.bootstrap_owner_passwords();

    // Both are of 0.7.0. It names the one of Permesi first.
    let before = Everything::now(&mut permesi, &mut genesis).await?;
    bootstrap_refused(&postgres, "upgrade it with upgrade_permesi.sql").await?;
    traps_stop_the_bootstrap(&postgres, &mut permesi, "Permesi").await?;
    preflight_stops_it(postgres.bootstrap().await)?;
    assert_eq!(Everything::now(&mut permesi, &mut genesis).await?, before);

    // Only the one of Genesis is left.
    let (status, messages) = postgres.upgrade_permesi(OWNER, permesi_password).await?;
    ensure!(status == 0, "{messages}");
    let before = Everything::now(&mut permesi, &mut genesis).await?;
    bootstrap_refused(&postgres, "upgrade it with upgrade_genesis.sql").await?;
    preflight_stops_it(postgres.bootstrap().await)?;
    assert_eq!(Everything::now(&mut permesi, &mut genesis).await?, before);

    let (status, messages) =
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, genesis_password).await?;
    ensure!(status == 0, "{messages}");
    sqlx::raw_sql("INSERT INTO schema_revisions (revision) VALUES (1000)")
        .execute(&mut genesis)
        .await?;
    let before = Everything::now(&mut permesi, &mut genesis).await?;
    bootstrap_refused(&postgres, "genesis has schema revision 1000, newer than").await?;
    traps_stop_the_bootstrap(&postgres, &mut genesis, "Genesis").await?;
    preflight_stops_it(postgres.bootstrap().await)?;
    assert_eq!(Everything::now(&mut permesi, &mut genesis).await?, before);
    sqlx::raw_sql("DELETE FROM schema_revisions WHERE revision = 1000")
        .execute(&mut genesis)
        .await?;

    // After both upgrades it runs again, as often as somebody likes, and sets right what it should.
    postgres.bootstrap().await?;
    postgres.bootstrap().await?;
    let expected = installed().await?;
    assert_eq!(definitions(&mut permesi).await?, expected.permesi);
    same_cluster(&mut permesi).await?;
    rows.unchanged(&mut permesi).await?;
    further_instance_is_checked_by_itself(&postgres).await
}

/// Requires that a bootstrap with everything it needs, also the passwords, stopped in its first check.
fn preflight_stops_it(bootstrap: Result<()>) -> Result<()> {
    ensure!(
        bootstrap.is_err_and(|error| error.to_string().contains("preflight.sql")),
        "the bootstrap did not stop in its first check"
    );
    Ok(())
}

/// A further instance is installed beside the first one. Only its own databases can stop it.
async fn further_instance_is_checked_by_itself(postgres: &PostgresContainer) -> Result<()> {
    postgres.bootstrap_instance("shop").await?;
    let mut permesi = PgConnection::connect(&postgres.admin_dsn_for_db("shop_permesi")).await?;
    let mut genesis = PgConnection::connect(&postgres.admin_dsn_for_db("shop_genesis")).await?;
    sqlx::raw_sql(
        "ALTER DATABASE shop_genesis CONNECTION LIMIT 7;
         INSERT INTO schema_revisions (revision) VALUES (1000)",
    )
    .execute(&mut genesis)
    .await?;
    let before = Everything::now(&mut permesi, &mut genesis).await?;
    preflight_stops_it(postgres.bootstrap_instance("shop").await)?;
    assert_eq!(Everything::now(&mut permesi, &mut genesis).await?, before);
    postgres.bootstrap().await?;
    sqlx::raw_sql("DELETE FROM schema_revisions WHERE revision = 1000")
        .execute(&mut genesis)
        .await?;
    postgres.bootstrap_instance("shop").await
}

/// A first installation that stopped leaves roles and databases without tables, in either database.
#[tokio::test]
async fn bootstrap_finishes_an_interrupted_installation() -> Result<()> {
    let network = TestNetwork::new("permesi-interrupted");
    let postgres = started(network.name(), PostgresConfig::new()).await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("postgres")).await?;
    postgres.bootstrap().await?;
    for empty in ["genesis", "permesi"] {
        for statement in [
            format!("DROP DATABASE {empty} WITH (FORCE)"),
            format!("CREATE DATABASE {empty} OWNER openbao_{empty}"),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
                .execute(&mut admin)
                .await?;
        }
        postgres.bootstrap().await?;
    }
    let expected = installed().await?;
    let mut permesi = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    assert_eq!(definitions(&mut permesi).await?, expected.permesi);
    same_cluster(&mut admin).await?;
    Ok(())
}

/// The statements that OpenBao runs for a login that upgrades the schema, as in `upgrade.tf`.
const UPGRADE_LOGIN: &str = "
CREATE ROLE \"v-upgrade\" LOGIN PASSWORD 'upgrade' CONNECTION LIMIT 2;
GRANT permesi_schema_owner TO \"v-upgrade\" WITH INHERIT TRUE, SET TRUE;
ALTER ROLE \"v-upgrade\" SET role = 'permesi_schema_owner';";
const END_UPGRADE_LOGIN: &str = "
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'v-upgrade';
REVOKE permesi_schema_owner FROM \"v-upgrade\";
DROP ROLE \"v-upgrade\";";
/// The owners of everything in the schema that belongs to no extension.
const OWNERS: &str = "
SELECT string_agg(DISTINCT owner::regrole::text, ',') FROM (
    SELECT relowner AS owner FROM pg_class AS c WHERE relnamespace = 'public'::regnamespace
        AND NOT EXISTS (SELECT FROM pg_depend WHERE objid = c.oid AND deptype = 'e')
    UNION ALL SELECT proowner FROM pg_proc AS p WHERE pronamespace = 'public'::regnamespace
        AND NOT EXISTS (SELECT FROM pg_depend WHERE objid = p.oid AND deptype = 'e')
    UNION ALL SELECT typowner FROM pg_type WHERE typnamespace = 'public'::regnamespace AND typtype = 'e'
    UNION ALL SELECT nspowner FROM pg_namespace WHERE nspname = 'public'
) AS owned";

fn dsn_of(postgres: &PostgresContainer, database: &str, user: &str, password: &str) -> String {
    let admin = format!("{}:{}@", postgres.user(), postgres.password());
    postgres
        .admin_dsn_for_db(database)
        .replace(&admin, &format!("{user}:{password}@"))
}

/// Runs SQL as `user` and requires that `PostgreSQL` refuses it for this reason.
async fn denied(
    postgres: &PostgresContainer,
    user: &str,
    sql: &'static str,
    reason: &str,
) -> Result<()> {
    let dsn = dsn_of(postgres, "permesi", user, "upgrade");
    let mut connection = PgConnection::connect(&dsn).await?;
    let error = sqlx::raw_sql(sql).execute(&mut connection).await;
    ensure!(
        error
            .as_ref()
            .is_err_and(|error| error.to_string().contains(reason)),
        "{sql}: {error:?}"
    );
    Ok(())
}

/// Neither login may do more than its own work.
async fn only_the_upgrade(postgres: &PostgresContainer) -> Result<()> {
    denied(
        postgres,
        "v-upgrade",
        "CREATE ROLE other",
        "permission denied",
    )
    .await?;
    denied(
        postgres,
        "v-upgrade",
        "SET ROLE openbao_permesi",
        "permission denied",
    )
    .await?;
    denied(
        postgres,
        "v-upgrade",
        "GRANT permesi_schema_owner TO \"v-service\"",
        "permission denied",
    )
    .await?;
    denied(
        postgres,
        "v-service",
        "ALTER TABLE users ADD COLUMN other int",
        "must be owner",
    )
    .await?;
    denied(
        postgres,
        "v-service",
        "SET ROLE permesi_schema_owner",
        "permission denied",
    )
    .await?;
    let genesis = dsn_of(postgres, "genesis", "v-upgrade", "upgrade");
    ensure!(
        PgConnection::connect(&genesis).await.is_err(),
        "the login reaches Genesis"
    );
    Ok(())
}

/// After `separate_owner.sql` a short-lived login upgrades the schema, and can do nothing else.
#[tokio::test]
async fn a_short_lived_login_upgrades_a_database_with_a_separate_owner() -> Result<()> {
    let network = TestNetwork::new("permesi-separate-owner");
    let postgres = used(
        network.name(),
        releases::newest()?,
        "https://issuer.example",
    )
    .await?;
    let (owner_password, genesis_password) = postgres.bootstrap_owner_passwords();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let before = rows::Stored::now(&mut admin).await?;

    let (status, messages) = postgres
        .run_script(
            "separate_owner.sql",
            "genesis",
            GENESIS_OWNER,
            genesis_password,
        )
        .await?;
    ensure!(
        status == 3 && messages.contains("Run this in the database of Permesi"),
        "{messages}"
    );
    // Once is enough, and twice is harmless. The role that OpenBao uses may do it.
    for _ in 0..2 {
        let (status, messages) = postgres
            .run_script("separate_owner.sql", "permesi", OWNER, owner_password)
            .await?;
        ensure!(status == 0, "{messages}");
    }
    let owners: String = sqlx::query_scalar(OWNERS).fetch_one(&mut admin).await?;
    assert_eq!(owners, "permesi_schema_owner");

    let manager_dsn = dsn_of(&postgres, "permesi", OWNER, owner_password);
    let mut manager = PgConnection::connect(&manager_dsn).await?;
    sqlx::raw_sql(UPGRADE_LOGIN).execute(&mut manager).await?;
    sqlx::raw_sql(
        "CREATE ROLE \"v-service\" LOGIN PASSWORD 'upgrade'; GRANT permesi_runtime TO \"v-service\"",
    )
    .execute(&mut manager)
    .await?;
    let upgrade = || postgres.run_script("upgrade_permesi.sql", "permesi", "v-upgrade", "upgrade");

    // A replica that still runs stops the upgrade. OpenBao's own connection does not.
    let service =
        PgConnection::connect(&dsn_of(&postgres, "permesi", "v-service", "upgrade")).await?;
    let (status, messages) = upgrade().await?;
    ensure!(
        status == 3 && messages.contains("still connected"),
        "{messages}"
    );
    service.close().await?;
    // Some installations let OpenBao connect as a manager of its own, which may not stop it either.
    sqlx::raw_sql(
        "CREATE ROLE openbao_permesi_manager LOGIN CREATEROLE PASSWORD 'upgrade';
         GRANT permesi_runtime TO openbao_permesi_manager WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
         GRANT CONNECT ON DATABASE permesi TO openbao_permesi_manager",
    )
    .execute(&mut admin)
    .await?;
    let separate = dsn_of(&postgres, "permesi", "openbao_permesi_manager", "upgrade");
    let separate = PgConnection::connect(&separate).await?;
    // Two at once, and once more afterwards.
    let (first, second) = tokio::try_join!(upgrade(), upgrade())?;
    for (status, messages) in [first, second, upgrade().await?] {
        ensure!(status == 0, "the upgrade failed: {messages}");
    }
    separate.close().await?;
    before.unchanged(&mut admin).await?;
    let owners: String = sqlx::query_scalar(OWNERS).fetch_one(&mut admin).await?;
    assert_eq!(
        owners, "permesi_schema_owner",
        "a new table got another owner"
    );

    only_the_upgrade(&postgres).await?;

    // The nightly cleanup runs as OpenBao's role, and the bootstrap can run again.
    sqlx::raw_sql("SELECT cleanup_expired_tokens()")
        .execute(&mut manager)
        .await?;
    sqlx::raw_sql(END_UPGRADE_LOGIN)
        .execute(&mut manager)
        .await?;
    postgres.bootstrap().await?;
    let owners: String = sqlx::query_scalar(OWNERS).fetch_one(&mut admin).await?;
    assert_eq!(owners, "permesi_schema_owner");
    Ok(())
}

const GENESIS_OWNER: &str = "openbao_genesis";
/// Receipts in the table of a day and in the one for the rest, with and without the optional values,
/// and in both also some that the next cleanup would remove. The upgrade is no cleanup.
const GENESIS_USED: &str = "
WITH client AS (INSERT INTO clients (name, is_reserved) VALUES ('Example', false) RETURNING id)
INSERT INTO tokens (client_id, ip_address, country) SELECT id, '192.0.2.1', 'DE' FROM client;
SELECT genesis_tokens_rollover(7, 2);
CREATE TABLE tokens_2026_01_01 PARTITION OF tokens
    FOR VALUES FROM ('2026-01-01 00:00+00') TO ('2026-01-02 00:00+00');
ALTER TABLE tokens_2026_01_01 OWNER TO openbao_genesis;
INSERT INTO tokens (client_id, created_at, ip_address, country, user_agent, metadata)
SELECT id, created_at, ip_address, country, user_agent, metadata::jsonb FROM clients, (VALUES
    (now(), NULL::inet, NULL, NULL, NULL),
    ('2026-01-01 00:00+00', '2001:db8::1', 'FR', 'synthetic', '{\"kept\": [1, null]}'),
    ('2026-01-01 23:59:59.999999+00', NULL, NULL, NULL, NULL),
    ('2026-01-02 00:00+00', '192.0.2.2', 'ES', 'synthetic', '{}'),
    (now() - INTERVAL '7 days', NULL, NULL, NULL, NULL),
    (now() + INTERVAL '30 days', NULL, NULL, 'early', NULL)
) AS receipt (created_at, ip_address, country, user_agent, metadata) WHERE name = 'Example'";

const OF_THE_OPERATOR_IN_GENESIS: &str = "
ALTER TABLE tokens ADD COLUMN note text; CREATE TABLE of_the_operator (id int)";

/// 0.7.0 and 0.7.1 record no revision for Genesis, so its schema is recognized by its tables.
#[tokio::test]
async fn genesis_upgrade_keeps_a_used_database_and_refuses_an_unknown_one() -> Result<()> {
    let network = TestNetwork::new("genesis-upgrade");
    let previous = PostgresConfig::new().with_files(scripts_of(releases::oldest()?.name)?);
    let postgres = started(network.name(), previous).await?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("genesis")).await?;
    sqlx::raw_sql(GENESIS_USED).execute(&mut admin).await?;
    let before: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    let old: Vec<String> = definitions(&mut admin).await?;

    genesis_refusals(&postgres, &mut admin).await?;
    let after: Vec<String> = definitions(&mut admin).await?;
    assert_eq!(after, old, "a refusal changes nothing");

    // Two at once, and once more afterwards.
    let past = history(&mut admin).await?;
    let (_, owner_password) = postgres.bootstrap_owner_passwords();
    let (first, second) = tokio::try_join!(
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, owner_password),
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, owner_password)
    )?;
    let again = upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, owner_password).await?;
    for (status, messages) in [first, second, again] {
        ensure!(status == 0, "the upgrade failed: {messages}");
    }
    let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    assert_eq!(after, before, "the upgrade changed stored data");
    history_goes_on(&mut admin, &past, genesis_target()?).await?;
    assert_eq!(definitions(&mut admin).await?, installed().await?.genesis);

    genesis_receipt_fits_every_client(&postgres, &mut admin).await?;
    // A recorded revision is no proof that everything is there. What an operator added may stay.
    genesis_drift_is_refused(&postgres, &mut admin).await?;
    sqlx::raw_sql(OF_THE_OPERATOR_IN_GENESIS)
        .execute(&mut admin)
        .await?;
    let (status, messages) =
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, owner_password).await?;
    ensure!(status == 0, "{messages}");

    // A database of a later release is left alone, by the upgrade and by the plain schema.
    sqlx::query("INSERT INTO schema_revisions (revision) VALUES (1000)")
        .execute(&mut admin)
        .await?;
    let (status, messages) =
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, owner_password).await?;
    ensure!(
        status == 3 && messages.contains("revision 1000 is newer than this script"),
        "{messages}"
    );
    let (status, messages) = postgres
        .run_script("01_genesis.sql", "genesis", GENESIS_OWNER, owner_password)
        .await?;
    ensure!(
        status == 3 && messages.contains("newer than this file"),
        "{messages}"
    );
    Ok(())
}

async fn upgrade_genesis(
    postgres: &PostgresContainer,
    database: &str,
    user: &str,
    password: &str,
) -> Result<(i64, String)> {
    postgres
        .run_script("upgrade_genesis.sql", database, user, password)
        .await
}

/// The receipt of the check needs no certain number or name, with and without a client to use.
async fn genesis_receipt_fits_every_client(
    postgres: &PostgresContainer,
    admin: &mut PgConnection,
) -> Result<()> {
    sqlx::raw_sql(
        "ALTER TABLE clients ADD CONSTRAINT one_name UNIQUE (name);
         INSERT INTO clients (id, name, is_reserved) OVERRIDING SYSTEM VALUE
             VALUES (-32768, 'verification', false), (-1, 'other', false)",
    )
    .execute(&mut *admin)
    .await?;
    let (_, owner_password) = postgres.bootstrap_owner_passwords();
    for reserved in [false, true] {
        sqlx::query("UPDATE clients SET is_reserved = $1")
            .bind(reserved)
            .execute(&mut *admin)
            .await?;
        let before: String = sqlx::query_scalar(CONTENT).fetch_one(&mut *admin).await?;
        let (status, messages) =
            upgrade_genesis(postgres, "genesis", GENESIS_OWNER, owner_password).await?;
        ensure!(status == 0, "reserved {reserved}: {messages}");
        let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut *admin).await?;
        assert_eq!(after, before);
    }
    sqlx::raw_sql(
        "ALTER TABLE clients DROP CONSTRAINT one_name; DELETE FROM clients WHERE id < 0;
         UPDATE clients SET is_reserved = false",
    )
    .execute(admin)
    .await?;
    Ok(())
}

/// Something is missing or different, which mostly the schema file would hide. The last one is seen
/// only by the final check.
async fn genesis_drift_is_refused(
    postgres: &PostgresContainer,
    admin: &mut PgConnection,
) -> Result<()> {
    let (_, owner_password) = postgres.bootstrap_owner_passwords();
    for (change, undo, reason) in [
        (
            "ALTER TABLE clients RENAME TO aside",
            "ALTER TABLE aside RENAME TO clients",
            "missing or different: clients.id smallint NOT NULL IDENTITY, clients.name text NOT NULL",
        ),
        (
            "ALTER TABLE tokens RENAME TO aside",
            "ALTER TABLE aside RENAME TO tokens",
            "missing or different: tokens.id uuid",
        ),
        (
            "ALTER TABLE tokens RENAME COLUMN metadata TO details",
            "ALTER TABLE tokens RENAME COLUMN details TO metadata",
            "missing or different: tokens.metadata jsonb. Restore",
        ),
        (
            "ALTER TABLE clients ALTER COLUMN name TYPE varchar(99)",
            "ALTER TABLE clients ALTER COLUMN name TYPE text",
            "missing or different: clients.name text NOT NULL. Restore",
        ),
        (
            "ALTER TABLE tokens ALTER COLUMN created_at DROP DEFAULT",
            "ALTER TABLE tokens ALTER COLUMN created_at SET DEFAULT now()",
            "tokens.created_at timestamp with time zone NOT NULL DEFAULT now(). Restore",
        ),
        (
            "ALTER TABLE clients ALTER COLUMN is_reserved DROP NOT NULL",
            "ALTER TABLE clients ALTER COLUMN is_reserved SET NOT NULL",
            "clients.is_reserved boolean NOT NULL DEFAULT true. Restore",
        ),
        (
            "ALTER TABLE tokens RENAME TO aside;
             CREATE TABLE tokens (LIKE aside INCLUDING DEFAULTS) PARTITION BY RANGE (id);
             ALTER TABLE tokens OWNER TO openbao_genesis",
            "DROP TABLE tokens; ALTER TABLE aside RENAME TO tokens",
            "is not divided by created_at",
        ),
        // A rule of the operator that the service does not know. Only a real receipt shows it.
        (
            "ALTER TABLE tokens ADD CONSTRAINT extra CHECK (metadata IS NOT NULL) NOT VALID",
            "ALTER TABLE tokens DROP CONSTRAINT extra",
            "Genesis could not store a receipt",
        ),
        (
            "ALTER TABLE clients DROP CONSTRAINT clients_uuid_key",
            "ALTER TABLE clients ADD CONSTRAINT clients_uuid_key UNIQUE (uuid)",
            "invalid Genesis tables",
        ),
    ] {
        sqlx::raw_sql(change).execute(&mut *admin).await?;
        let (status, messages) =
            upgrade_genesis(postgres, "genesis", GENESIS_OWNER, owner_password).await?;
        ensure!(
            status == 3 && messages.contains(reason),
            "{reason}: {messages}"
        );
        sqlx::raw_sql(undo).execute(&mut *admin).await?;
    }
    Ok(())
}

/// Tries it where it must stop, each time with another reason.
async fn genesis_refusals(postgres: &PostgresContainer, admin: &mut PgConnection) -> Result<()> {
    let (_, owner_password) = postgres.bootstrap_owner_passwords();
    let (permesi_password, _) = postgres.bootstrap_owner_passwords();
    let (status, messages) = upgrade_genesis(postgres, "permesi", OWNER, permesi_password).await?;
    ensure!(
        status == 3 && messages.contains("not a Genesis database"),
        "{messages}"
    );
    let (status, messages) =
        upgrade_genesis(postgres, "genesis", "postgres", postgres.password()).await?;
    ensure!(
        status == 3 && messages.contains("role that owns the Genesis tables"),
        "{messages}"
    );
    genesis_drift_is_refused(postgres, admin).await?;
    // A login of the service.
    sqlx::raw_sql("CREATE ROLE old_replica LOGIN PASSWORD 'synthetic' IN ROLE genesis_runtime")
        .execute(&mut *admin)
        .await?;
    let service = PgConnection::connect(&postgres.admin_dsn_for_db("genesis").replace(
        &format!("{}:{}@", postgres.user(), postgres.password()),
        "old_replica:synthetic@",
    ))
    .await?;
    let (status, messages) =
        upgrade_genesis(postgres, "genesis", GENESIS_OWNER, owner_password).await?;
    ensure!(
        status == 3 && messages.contains("stop every replica first"),
        "{messages}"
    );
    service.close().await?;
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

    // It has the tables, but nothing says of which release.
    sqlx::raw_sql("ALTER TABLE schema_revisions RENAME TO revisions_elsewhere")
        .execute(&mut *admin)
        .await?;
    refused(postgres, "schema of this database is unknown").await?;
    sqlx::raw_sql("ALTER TABLE revisions_elsewhere RENAME TO schema_revisions")
        .execute(&mut *admin)
        .await?;

    // The schema file would create it again, without its rows.
    sqlx::raw_sql("ALTER TABLE user_deletion_audit_log RENAME TO aside")
        .execute(&mut *admin)
        .await?;
    refused(postgres, "are missing: user_deletion_audit_log. Restore").await?;
    sqlx::raw_sql("ALTER TABLE aside RENAME TO user_deletion_audit_log")
        .execute(&mut *admin)
        .await?;

    // Somebody still uses a table.
    let mut busy = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let mut held = busy.begin().await?;
    sqlx::query("LOCK TABLE oauth_grants IN ACCESS SHARE MODE")
        .execute(&mut *held)
        .await?;
    refused(postgres, "The table oauth_grants is in use by process").await?;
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
