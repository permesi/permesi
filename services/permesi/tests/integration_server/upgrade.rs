//! Runs the shipped upgrade on a used database and starts the real service on it with runtime
//! credentials. A database of 0.6 is refused and stays as it is. The database of Genesis has an
//! upgrade of its own; the tests of that service start it on the result.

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

/// The release that this version upgrades. CI fetches the tags of all releases named here.
const PREVIOUS_RELEASE: &str = "0.7.6";
/// The release after it, which this version upgrades as well. Its tag goes here once it exists; until
/// then it is the commit with its schema, which CI fetches in the same way.
const BETWEEN_RELEASE: &str = "ff0a55e8bc9d08cf658269c9173890669febf443";
/// The last release whose Genesis database this version still changes. Later ones have its schema.
const GENESIS_RELEASE: &str = "0.7.1";
/// The last release with organizations, whose databases are refused.
const REFUSED_RELEASE: &str = "0.6.13";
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

/// What an account, an application and an operator leave behind.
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
), application AS (
    INSERT INTO applications (name, access, issuer, created_by)
    SELECT 'Example shop', 'assigned', 'https://issuer.example', id FROM alice RETURNING id
), client AS (
    INSERT INTO oauth_clients (application_id, name, client_type, updated_at)
    SELECT id, kind, kind, now() - INTERVAL '1 day' FROM application, unnest('{public,confidential}'::text[]) kind
)
INSERT INTO application_users (application_id, user_id, status, assigned_by)
SELECT application.id, alice.id, 'allowed', alice.id FROM application, alice";

/// The rows of every table that holds any, without their order and without the columns that
/// older releases did not have.
const CONTENT: &str = "
SELECT string_agg(concat_ws(' ', relname, rows), E'\n' ORDER BY relname) FILTER (WHERE rows <> '-')
FROM pg_class, LATERAL (SELECT (xpath('/row/rows/text()', query_to_xml(format(
    'SELECT coalesce(md5(string_agg(entry::text, '','' ORDER BY entry::text)), ''-'') AS rows
     FROM (SELECT to_jsonb(stored) - ''from_origin'' - ''auth_method'' AS entry FROM %I AS stored) AS stored',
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

/// What git prints for these arguments about the tag of a release.
fn from_tag(release: &str, arguments: &[&str]) -> Result<String> {
    let shown = Command::new("git")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(arguments)
        .output()?;
    ensure!(
        shown.status.success(),
        "{release} is missing: git fetch --depth 1 origin {release}, with the word tag before a tag"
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
    let previous = PostgresConfig::new().with_files(scripts_of(REFUSED_RELEASE)?);
    let postgres = started(network.name(), previous).await?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    sqlx::raw_sql(USED_BEFORE).execute(&mut admin).await?;
    let rows: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    let schema: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;

    let reason = "0.7.0 starts with a new, empty database";
    refused(&postgres, reason).await?;
    let (owner_password, _) = postgres.bootstrap_owner_passwords();
    let (status, messages) = postgres
        .run_script("02_permesi.sql", "permesi", OWNER, owner_password)
        .await?;
    ensure!(status == 3 && messages.contains(reason), "{messages}");
    let bootstrap = postgres.bootstrap().await;
    ensure!(
        bootstrap.is_err_and(|error| error.to_string().contains("00_init.sql")),
        "the bootstrap must stop before it changes roles or ownership"
    );

    let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    assert_eq!(after, rows);
    let after: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;
    assert_eq!(after, schema);
    Ok(())
}

#[tokio::test]
async fn upgrade_keeps_a_used_database_and_it_serves() -> Result<()> {
    upgrade_from(PREVIOUS_RELEASE, 9).await
}

#[tokio::test]
async fn upgrade_from_the_release_between_keeps_a_used_database_and_it_serves() -> Result<()> {
    upgrade_from(BETWEEN_RELEASE, 10).await
}

async fn upgrade_from(release: &str, revision: i32) -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade");
    let previous = PostgresConfig::new().with_files(scripts_of(release)?);
    let (postgres, new) = tokio::try_join!(
        started(network.name(), previous),
        started(network.name(), PostgresConfig::new())
    )?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    new.bootstrap().await?;
    let (owner_password, _) = postgres.bootstrap_owner_passwords();
    let owner_password = owner_password.to_owned();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    // What a new installation of this version looks like: the upgrade has to lead to the same.
    let mut fresh = PgConnection::connect(&new.admin_dsn_for_db("permesi")).await?;
    let installed: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut fresh)
        .await?;
    assert!(installed.len() > 1000, "the comparison sees the schema");
    drop((fresh, new));
    let found: i32 = sqlx::query_scalar("SELECT max(revision) FROM schema_revisions")
        .fetch_one(&mut admin)
        .await?;
    assert_eq!(found, revision);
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
    assert_eq!(after, before, "the upgrade changed stored data");
    let methods: Vec<String> = sqlx::query_scalar(
        "SELECT concat_ws(' ', client_type, auth_method) FROM oauth_clients ORDER BY client_type",
    )
    .fetch_all(&mut admin)
    .await?;
    assert_eq!(methods, ["confidential client_secret_basic", "public none"]);
    let upgraded: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;
    assert_eq!(upgraded, installed);

    let ctx = TestContext::on(
        network.name(),
        postgres,
        &owner_password,
        prepare_tls_assets()?,
        true,
    )
    .await?;
    // The service only starts with the issuer its applications were created for, and this test
    // learns its own address only now.
    sqlx::query("UPDATE applications SET issuer = $1")
        .bind(format!("https://{API_HOST}:{}", ctx.port))
        .execute(&mut admin)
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
    let previous = PostgresConfig::new().with_files(scripts_of(PREVIOUS_RELEASE)?);
    let postgres = started(network.name(), previous).await?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    let (owner_password, genesis_password) = postgres.bootstrap_owner_passwords();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    sqlx::raw_sql(USED).execute(&mut admin).await?;
    let before: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;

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
    let after: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    assert_eq!(after, before, "the upgrade changed stored data");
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
const GENESIS_USED: &str = "
WITH client AS (INSERT INTO clients (name, is_reserved) VALUES ('Example', false) RETURNING id)
INSERT INTO tokens (client_id, ip_address, country) SELECT id, '192.0.2.1', 'DE' FROM client;
SELECT genesis_tokens_rollover(7, 2);";

/// 0.7.1 records no revision for Genesis, so its schema is recognized by its tables.
#[tokio::test]
async fn genesis_upgrade_keeps_a_used_database_and_refuses_an_unknown_one() -> Result<()> {
    let network = TestNetwork::new("genesis-upgrade");
    let previous = PostgresConfig::new().with_files(scripts_of(GENESIS_RELEASE)?);
    let (postgres, new) = tokio::try_join!(
        started(network.name(), previous),
        started(network.name(), PostgresConfig::new())
    )?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    new.bootstrap().await?;
    let mut fresh = PgConnection::connect(&new.admin_dsn_for_db("genesis")).await?;
    // The same partitions as below: they belong to days, not to the schema.
    sqlx::raw_sql(GENESIS_USED).execute(&mut fresh).await?;
    let installed: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut fresh)
        .await?;
    drop((fresh, new));
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("genesis")).await?;
    sqlx::raw_sql(GENESIS_USED).execute(&mut admin).await?;
    let before: String = sqlx::query_scalar(CONTENT).fetch_one(&mut admin).await?;
    let old: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;

    genesis_refusals(&postgres, &mut admin).await?;
    let after: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;
    assert_eq!(after, old, "a refusal changes nothing");

    // Two at once, and once more afterwards.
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
    let upgraded: Vec<String> = sqlx::query_scalar(DEFINITIONS)
        .fetch_all(&mut admin)
        .await?;
    // Rights of the owner on a partition are listed only once something was revoked there.
    let schema = |facts: Vec<String>| -> Vec<String> {
        let of_a_day = "grant relation tokens_2";
        facts
            .into_iter()
            .filter(|fact| !(fact.starts_with(of_a_day) && fact.contains(" openbao_genesis ")))
            .collect()
    };
    assert_eq!(schema(upgraded), schema(installed));

    // A database of a later release is left alone, by the upgrade and by the plain schema.
    sqlx::query("INSERT INTO schema_revisions (revision) VALUES (1000)")
        .execute(&mut admin)
        .await?;
    let (status, messages) =
        upgrade_genesis(&postgres, "genesis", GENESIS_OWNER, owner_password).await?;
    ensure!(
        status == 3 && messages.contains("Schema revision 1000 cannot be upgraded"),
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
    // Something nobody shipped, a login of the service, and drift that only the final check sees.
    for (change, undo, reason) in [
        (
            "ALTER TABLE tokens ADD COLUMN extra text",
            "ALTER TABLE tokens DROP COLUMN extra",
            "schema of this database is unknown",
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

    // Fails in the middle of the schema file.
    let mut busy = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let mut held = busy.begin().await?;
    sqlx::query("LOCK TABLE oauth_grants IN ACCESS SHARE MODE")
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
