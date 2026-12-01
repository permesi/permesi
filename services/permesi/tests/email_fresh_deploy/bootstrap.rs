//! The canonical bootstrap refuses an unsupported old email outbox layout before it mutates anything.
//!
//! Flow Overview: a separate owned cluster holds a synthetic `permesi` database whose
//! `email_outbox` has the retired `payload_json` column. The shipped `00_init.sql` must stop at
//! its catalog preflight with its own SQLSTATE; roles, databases, ACLs, the table and its row
//! must be identical afterwards, so no deployment is half-migrated by the refusal.

use super::outbox::{digest, rows_of, schema_digest};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection as _, PgConnection};
use test_support::{
    TestNetwork,
    ownership::record_fixture,
    postgres::{PostgresConfig, PostgresContainer},
};
use uuid::Uuid;

/// Runs the refusal on an owned cluster and returns its secret-free evidence line.
/// The separate PostgreSQL start participates in the optional fixture ownership receipt.
pub(super) async fn refuses_old_outbox_layout() -> Result<String> {
    let network = TestNetwork::new("email-oldshape");
    let postgres = record_fixture(&network, async {
        PostgresContainer::start_with_config(
            network.name(),
            PostgresConfig::new().with_password(Uuid::new_v4().simple().to_string()),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Cannot start owned PostgreSQL"))
    })
    .await?;
    let verdict = async {
        postgres.wait_until_ready().await?;
        inspect(&postgres).await
    }
    .await;
    let removed = postgres.remove().await;
    let evidence = verdict?;
    removed?;
    Ok(evidence)
}

async fn inspect(postgres: &PostgresContainer) -> Result<String> {
    let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db("postgres")).await?;
    sqlx::query("CREATE DATABASE permesi")
        .execute(&mut admin)
        .await?;
    let mut shaped = PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    sqlx::query("CREATE TABLE email_outbox (id uuid PRIMARY KEY, payload_json jsonb NOT NULL)")
        .execute(&mut shaped)
        .await?;
    sqlx::query("INSERT INTO email_outbox VALUES (uuidv4(), '{}')")
        .execute(&mut shaped)
        .await?;
    let before = snapshot(&mut admin, &mut shaped).await?;
    let refusal = postgres
        .bootstrap()
        .await
        .err()
        .context("Canonical bootstrap accepted an old email outbox layout")?
        .to_string();
    ensure!(
        refusal.contains("00_init.sql") && refusal.contains("SQLSTATE P0001"),
        "Bootstrap failed for a reason other than its layout preflight"
    );
    ensure!(
        snapshot(&mut admin, &mut shaped).await? == before,
        "The refused bootstrap changed roles, databases, ACLs or the old schema"
    );
    Ok(format!(
        "old_layout_bootstrap=refused sqlstate=P0001 cluster_and_schema_unchanged=true snapshot_sha256={}",
        &before[..16]
    ))
}

/// Digest of the cluster's roles, databases and database ACLs plus the old table's shape and data.
async fn snapshot(admin: &mut PgConnection, shaped: &mut PgConnection) -> Result<String> {
    let cluster: Vec<String> = sqlx::query_scalar(
        "SELECT 'role ' || rolname FROM pg_roles WHERE rolname !~ '^pg_'
         UNION ALL SELECT 'db ' || datname || ' ' || pg_get_userbyid(datdba) || ' ' || coalesce(datacl::text, '')
                   || ' ' || datconnlimit FROM pg_database
         ORDER BY 1",
    )
    .fetch_all(&mut *admin)
    .await?;
    let rows = rows_of(&mut *shaped, "email_outbox").await?;
    let schema = schema_digest(&mut *shaped).await?;
    Ok(digest(cluster.into_iter().chain([rows, schema])))
}
