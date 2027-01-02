//! The final check of an upgrade must notice a function that no longer does its work, although it
//! tries the cleanup only on empty copies of the tables.

use super::{OWNER, PREVIOUS_SCRIPTS, definitions, releases, scripts_of, started, target};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection};
use test_support::{TestNetwork, postgres::PostgresConfig};

const SCHEMA: &str = include_str!("../../../../../db/sql/02_permesi.sql");

/// What the upgrade reads besides the schema.
const OTHERS: [(&str, &str); 6] = [
    (
        "upgrade_permesi.sql",
        include_str!("../../../../../db/sql/upgrade_permesi.sql"),
    ),
    (
        "upgrade_permesi_body.sql",
        include_str!("../../../../../db/sql/upgrade_permesi_body.sql"),
    ),
    (
        "upgrade_steps.sql",
        include_str!("../../../../../db/sql/upgrade_steps.sql"),
    ),
    (
        "act_as_owner.sql",
        include_str!("../../../../../db/sql/act_as_owner.sql"),
    ),
    (
        "required_tables.sql",
        include_str!("../../../../../db/sql/required_tables.sql"),
    ),
    (
        "verify_permesi.sql",
        include_str!("../../../../../db/sql/verify_permesi.sql"),
    ),
];

/// A part of the schema, what stands there instead, and what the check then says.
const BROKEN: [(&str, &str, &str); 13] = [
    (
        "SELECT id FROM user_sessions WHERE expires_at < NOW() - INTERVAL '7 days' FOR UPDATE",
        "SELECT id FROM user_sessions WHERE expires_at < NOW() - INTERVAL '70 days' FOR UPDATE",
        "expected expired user_session to be deleted",
    ),
    (
        "SELECT id FROM user_sessions WHERE expires_at < NOW() - INTERVAL '7 days' FOR UPDATE",
        "SELECT id FROM user_sessions FOR UPDATE",
        "expected active user_session to remain",
    ),
    (
        "SELECT id FROM user_mfa_bootstrap_sessions WHERE expires_at < NOW()",
        "SELECT id FROM user_mfa_bootstrap_sessions WHERE false",
        "the expired row of user_mfa_bootstrap_sessions",
    ),
    (
        "SELECT id FROM user_mfa_challenge_sessions WHERE expires_at < NOW()",
        "SELECT id FROM user_mfa_challenge_sessions WHERE true",
        "the expired row of user_mfa_challenge_sessions",
    ),
    (
        "SELECT id_hash FROM webauthn_exchanges WHERE expires_at <= NOW()",
        "SELECT id_hash FROM webauthn_exchanges WHERE false",
        "the expired row of webauthn_exchanges",
    ),
    (
        "SELECT id_hash FROM opaque_exchanges WHERE expires_at <= NOW()",
        "SELECT id_hash FROM opaque_exchanges WHERE true",
        "the expired row of opaque_exchanges",
    ),
    (
        "SELECT state_hash FROM provider_exchanges WHERE expires_at <= NOW()",
        "SELECT state_hash FROM provider_exchanges WHERE false",
        "the expired row of provider_exchanges",
    ),
    (
        "DELETE FROM users WHERE id = abandoned",
        "DELETE FROM users WHERE false",
        "exactly the signup that nobody confirmed",
    ),
    (
        "WHERE status = 'pending_verification' AND email_verified_at IS NULL
            AND created_at < NOW() - INTERVAL '30 days'
            AND NOT EXISTS (SELECT 1 FROM email_verification_tokens t WHERE t.user_id = users.id)
            AND NOT EXISTS (SELECT 1 FROM platform_operators o WHERE o.user_id = users.id)
        ORDER BY created_at LIMIT 10000 FOR UPDATE SKIP LOCKED
    LOOP
        -- A new statement sees what changed while the row was being locked, such as a link that was sent.
        DELETE FROM users WHERE id = abandoned
            AND status = 'pending_verification' AND email_verified_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM email_verification_tokens t WHERE t.user_id = abandoned)",
        "WHERE status = 'pending_verification' AND email_verified_at IS NULL
            AND created_at < NOW() - INTERVAL '30 days'
    LOOP
        DELETE FROM users WHERE id = abandoned",
        "exactly the signup that nobody confirmed",
    ),
    (
        "SELECT people FROM end_lost_entry('00000000-0000-0000-0000-000000000000', NULL);",
        "SELECT 0::bigint;",
        "end_lost_entry() must end the lost entries of all accounts",
    ),
    (
        "SELECT people FROM end_lost_entry('00000000-0000-0000-0000-000000000000', NULL);",
        "SELECT people FROM end_lost_entry('00000000-0000-0000-0000-000000000000', 1000);",
        "end_lost_entry() must end the lost entries of all accounts",
    ),
    (
        "    PERFORM end_lost_entry();",
        "",
        "cleanup_expired_tokens cannot be tried on copies",
    ),
    (
        "IF candidates IS NULL THEN",
        "IF TRUE THEN",
        "the session of an unconfirmed company account must end",
    ),
];

#[tokio::test]
async fn upgrade_refuses_a_cleanup_that_does_not_work() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-checks");
    let release = releases::newest()?;
    let mut files = scripts_of(release.name)?;
    for (case, (part, instead, _)) in BROKEN.into_iter().enumerate() {
        ensure!(
            SCHEMA.matches(part).count() == 1,
            "the schema does not have this once: {part}"
        );
        let schema = SCHEMA.replace(part, instead);
        for (name, script) in OTHERS
            .into_iter()
            .chain([("02_permesi.sql", schema.as_str())])
        {
            files.push((format!("/tmp/broken-{case}/{name}"), script.to_string()));
        }
    }
    let postgres = started(network.name(), PostgresConfig::new().with_files(files)).await?;
    postgres.bootstrap_from(PREVIOUS_SCRIPTS).await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    let before = definitions(&mut admin).await?;
    for (case, (part, _, says)) in BROKEN.into_iter().enumerate() {
        let script = format!("../broken-{case}/upgrade_permesi.sql");
        let (status, messages) = postgres
            .run_script(&script, "permesi", OWNER, password)
            .await?;
        ensure!(
            status == 3 && messages.contains(says),
            "without {part}: {status} {messages}"
        );
        ensure!(definitions(&mut admin).await? == before, "{part} stayed");
    }
    // Without a fault the same database takes the upgrade.
    let (status, messages) = postgres.upgrade_permesi(OWNER, password).await?;
    ensure!(status == 0, "{messages}");
    let found: i32 = sqlx::query_scalar("SELECT max(revision) FROM schema_revisions")
        .fetch_one(&mut admin)
        .await
        .context("no revision")?;
    ensure!(found == target()?, "revision {found}");
    Ok(())
}
