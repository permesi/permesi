//! A throwaway PostgreSQL with the real schema, shared by handler tests.

use anyhow::{Context, Result};
use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use test_support::{postgres::PostgresContainer, runtime};
use uuid::Uuid;

use crate::api::handlers::auth::{generate_session_token, hash_session_token};

const PERMESI_SCHEMA_SQL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/sql/02_permesi.sql"
));

pub(in crate::api) struct TestDb {
    _postgres: PostgresContainer,
    pub(in crate::api) pool: PgPool,
}

impl TestDb {
    /// Starts a container and applies the schema. Returns `None` only when no container runtime
    /// is available so callers can skip; any other setup failure fails the test.
    pub(in crate::api) async fn new() -> Result<Option<Self>> {
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(None);
        }
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        let mut connection = PgConnection::connect(&postgres.admin_dsn())
            .await
            .context("failed to connect for schema setup")?;
        test_support::sql::execute_script(&mut connection, "02_permesi.sql", PERMESI_SCHEMA_SQL)
            .await?;
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&postgres.admin_dsn())
            .await
            .context("failed to connect test pool")?;
        Ok(Some(Self {
            _postgres: postgres,
            pool,
        }))
    }
}

/// Inserts an active account with a placeholder password record.
pub(in crate::api) async fn insert_active_user(pool: &PgPool, email: &str) -> Result<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO users (email, opaque_registration_record, status)
         VALUES ($1, $2, 'active') RETURNING id",
    )
    .bind(email)
    .bind(vec![0u8; 16])
    .fetch_one(pool)
    .await
    .context("insert active user")
}

/// Creates a full session and returns its token; only the hash is stored.
pub(in crate::api) async fn insert_session(pool: &PgPool, user_id: Uuid) -> Result<String> {
    let token = generate_session_token()?;
    sqlx::query(
        "INSERT INTO user_sessions (user_id, session_hash, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '1 hour')",
    )
    .bind(user_id)
    .bind(hash_session_token(&token))
    .execute(pool)
    .await
    .context("insert session")?;
    Ok(token)
}
