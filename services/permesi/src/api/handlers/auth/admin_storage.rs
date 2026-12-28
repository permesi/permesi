//! Database access for platform operator bootstrap and lookup.
//!
//! Flow Overview:
//! 1) Read the operator history to determine bootstrap availability.
//! 2) Check enabled status for operator gating.
//! 3) Insert the first operator under the lock of every change of who runs this instance.

use anyhow::{Context, Result};
use sqlx::{PgConnection, PgExecutor, PgPool, Row};
use tracing::Instrument;
use uuid::Uuid;

use crate::api::handlers::users::operator::DESIGNATION_LOCK_ID;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapOutcome {
    Inserted,
    /// Somebody runs this instance, or once did.
    Closed,
    /// No such link, or not for this account.
    LinkRefused,
}

pub async fn platform_operator_count(pool: &PgPool) -> Result<i64> {
    let query = "SELECT COUNT(*) AS count FROM platform_operators";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .fetch_one(pool)
        .instrument(span)
        .await
        .context("failed to count platform operators")?;
    Ok(row.get("count"))
}

pub async fn operator_enabled(pool: &PgPool, user_id: Uuid) -> Result<bool> {
    let query = r"
        SELECT enabled
        FROM platform_operators
        WHERE user_id = $1
        LIMIT 1
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(user_id)
        .fetch_optional(pool)
        .instrument(span)
        .await
        .context("failed to lookup platform operator")?;
    Ok(row.is_some_and(|row| row.get::<bool, _>("enabled")))
}

/// Whether anybody ever ran this instance, today or in the history. The answer decides only
/// inside a transaction that holds [`DESIGNATION_LOCK_ID`].
pub(super) async fn had_operator<'e>(db: impl PgExecutor<'e>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT had_platform_operator()")
        .fetch_one(db)
        .await
}

/// What allows somebody to become the first operator.
#[derive(Clone, Copy)]
pub(super) enum FirstOperator<'a> {
    /// The caller validated an OpenBao token with the operator policy.
    ByToken,
    /// The hash of a one-time link's code; checked here, against the account's address.
    ByLink { code: &'a [u8] },
}

/// Names the first operator of an instance that never had one, and ends every open link.
///
/// The caller holds the locks of the account and its session and commits. The lock of every
/// change of who runs this instance is taken after those, as elsewhere, so of a token, a link
/// and a second link at the same time exactly one succeeds. A link counts only while it lasts
/// and for the account that confirmed its address.
///
/// # Errors
/// Returns the database error; the caller's transaction must then roll back.
pub(super) async fn become_first_operator(
    connection: &mut PgConnection,
    user: Uuid,
    by: FirstOperator<'_>,
    note: Option<&str>,
) -> Result<BootstrapOutcome, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DESIGNATION_LOCK_ID)
        .execute(&mut *connection)
        .await?;
    if had_operator(&mut *connection).await? {
        return Ok(BootstrapOutcome::Closed);
    }
    let method = match by {
        FirstOperator::ByToken => "openbao_token",
        FirstOperator::ByLink { code } => {
            let valid: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM operator_link l JOIN users u ON u.email=l.email
                     WHERE l.code_hash=$1 AND l.expires_at>clock_timestamp()
                       AND u.id=$2 AND u.status='active' AND u.email_verified_at IS NOT NULL)",
            )
            .bind(code)
            .bind(user)
            .fetch_one(&mut *connection)
            .await?;
            if !valid {
                return Ok(BootstrapOutcome::LinkRefused);
            }
            "operator_link"
        }
    };
    sqlx::query("DELETE FROM operator_link")
        .execute(&mut *connection)
        .await?;
    sqlx::query("INSERT INTO platform_operators (user_id, created_by, note) VALUES ($1, $1, $2)")
        .bind(user)
        .bind(note)
        .execute(&mut *connection)
        .await?;
    sqlx::query("INSERT INTO platform_operator_audit_log(actor_id,target_id,action,reason,method) VALUES($1,$1,'bootstrap','administrative',$2)")
        .bind(user)
        .bind(method)
        .execute(connection)
        .await?;
    Ok(BootstrapOutcome::Inserted)
}

#[cfg(test)]
mod tests {
    use super::{
        BootstrapOutcome, FirstOperator, become_first_operator, operator_enabled,
        platform_operator_count,
    };
    use anyhow::{Context, Result};
    use sqlx::{PgPool, Row, postgres::PgPoolOptions};
    use test_support::{postgres::PostgresContainer, runtime};
    use uuid::Uuid;

    const SCHEMA_SQL: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../db/sql/02_permesi.sql"
    ));

    async fn get_test_pool() -> Result<(PgPool, PostgresContainer)> {
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;

        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect(&postgres.admin_dsn())
            .await?;

        sqlx::Executor::execute(
            &pool,
            sqlx::AssertSqlSafe(test_support::sql::strip_psql_meta_commands(SCHEMA_SQL)),
        )
        .await
        .context("failed to execute schema SQL")?;

        Ok((pool, postgres))
    }

    async fn bootstrap_operator(
        pool: &PgPool,
        user: Uuid,
        note: Option<&str>,
    ) -> Result<BootstrapOutcome> {
        let mut tx = pool.begin().await?;
        let outcome = become_first_operator(&mut tx, user, FirstOperator::ByToken, note).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn insert_user(pool: &PgPool, email: &str) -> Result<Uuid> {
        let row = sqlx::query(
            "INSERT INTO users (email, opaque_registration_record, status) VALUES ($1, $2, 'active') RETURNING id",
        )
        .bind(email)
        .bind(vec![1_u8, 2_u8, 3_u8])
        .fetch_one(pool)
        .await
        .context("failed to insert user")?;
        Ok(row.get("id"))
    }

    #[tokio::test]
    async fn bootstrap_only_once() -> Result<()> {
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }

        let (pool, _container) = get_test_pool().await?;
        sqlx::query("TRUNCATE users, platform_operators, platform_operator_audit_log CASCADE")
            .execute(&pool)
            .await?;

        let user_id = insert_user(&pool, "operator@example.com").await?;
        let first = bootstrap_operator(&pool, user_id, Some("first")).await?;
        let second = bootstrap_operator(&pool, user_id, Some("second")).await?;
        let count = platform_operator_count(&pool).await?;

        assert_eq!(first, BootstrapOutcome::Inserted);
        assert_eq!(second, BootstrapOutcome::Closed);
        assert_eq!(count, 1);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_operator_audit_log WHERE target_id=$1 AND action='bootstrap'",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(audit_count, 1);

        // The only operator deletes their account: nobody may become the first one again.
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(user_id)
            .execute(&pool)
            .await?;
        assert_eq!(platform_operator_count(&pool).await?, 0);
        let stranger = insert_user(&pool, "stranger@example.com").await?;
        let third = bootstrap_operator(&pool, stranger, None).await?;
        assert_eq!(third, BootstrapOutcome::Closed);
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_concurrent_only_inserts_once() -> Result<()> {
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }

        let (pool, _container) = get_test_pool().await?;
        sqlx::query("TRUNCATE users, platform_operators, platform_operator_audit_log CASCADE")
            .execute(&pool)
            .await?;

        let user_a = insert_user(&pool, "a@example.com").await?;
        let user_b = insert_user(&pool, "b@example.com").await?;

        let pool_a = pool.clone();
        let task_a = tokio::spawn(async move { bootstrap_operator(&pool_a, user_a, None).await });
        let pool_b = pool.clone();
        let task_b = tokio::spawn(async move { bootstrap_operator(&pool_b, user_b, None).await });

        let (result_a, result_b) = tokio::try_join!(task_a, task_b)?;
        assert!(result_a.is_ok());
        assert!(result_b.is_ok());
        let count = platform_operator_count(&pool).await?;
        assert_eq!(count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn operator_enabled_false_when_missing() -> Result<()> {
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }

        let (pool, _container) = get_test_pool().await?;
        sqlx::query("TRUNCATE users, platform_operators, platform_operator_audit_log CASCADE")
            .execute(&pool)
            .await?;

        let user_id = insert_user(&pool, "missing@example.com").await?;
        let enabled = operator_enabled(&pool, user_id).await?;
        assert!(!enabled);
        Ok(())
    }
}
