//! Deadlines, authority and audit records for managing applications.
//!
//! Flow Overview: after HTTP input extraction, bound authentication, resolution and
//! persistence with one handler deadline. Each mutation transaction also installs
//! local PostgreSQL lock/statement deadlines before taking row locks. Timeout
//! drops the owned future; shared transaction startup finishes tracking BEGIN before
//! rolling back abandoned work. Pool reuse cannot inherit transaction-local settings.
//! Existing row locks and authorization checks remain authoritative across replicas.
//! A lost response or deadline during commit can have an ambiguous outcome: callers
//! must reconcile state rather than automatically replay a mutation. These bounds
//! do not establish writer fairness, a body-read timeout or a production load SLO.
//!
//! Handlers check authority before opening a transaction, so unauthorized callers never
//! join a lock queue. `lock_operator` repeats that check inside the transaction: a designation
//! or account change that commits first wins over the waiting mutation. Every writer takes its
//! locks in this order: application, client, operator, then what it changes.

use std::{future::Future, time::Duration};

use anyhow::{Result, ensure};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::handlers::auth::principal::{Permission, holds_permission};

/// Records who changed what, in the transaction that makes the change. It authorizes nothing.
///
/// `application` is the application the change belongs to.
/// Only IDs are kept, never names, addresses or secrets. Repeating the same change to the same
/// target within a minute adds no row, so a loop cannot fill the table.
pub(crate) async fn record_change(
    connection: &mut PgConnection,
    application: Uuid,
    actor: Uuid,
    action: &'static str,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO application_audit_log (application_id, actor_id, action, target_id)
         SELECT $1, $2, $3, $4
         WHERE NOT EXISTS (SELECT 1 FROM application_audit_log WHERE application_id=$1 AND target_id=$4 AND action=$3
             AND actor_id=$2 AND created_at > clock_timestamp() - INTERVAL '1 minute')",
    )
    .bind(application)
    .bind(actor)
    .bind(action)
    .bind(target)
    .execute(connection)
    .await?;
    Ok(())
}

/// As [`record_change`], for changes that decide who may sign in: each one is kept, however
/// quickly they follow each other. Call it only after something really changed.
pub(crate) async fn record_transition(
    connection: &mut PgConnection,
    application: Uuid,
    actor: Uuid,
    action: &'static str,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO application_audit_log (application_id, actor_id, action, target_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(application)
    .bind(actor)
    .bind(action)
    .bind(target)
    .execute(connection)
    .await?;
    Ok(())
}

/// Holds an existing application until the transaction ends. Its access rule, its people and its
/// lifecycle cannot change meanwhile, because every such change takes this row exclusively.
/// Proves nothing about the caller.
pub(crate) async fn lock_application(
    tx: &mut Transaction<'_, Postgres>,
    application: Uuid,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM applications WHERE id=$1 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(application)
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}

/// Authorizes managing applications: an active account with an enabled operator designation,
/// both held until the transaction ends. Global user roles do not count. Callers must already
/// hold the application and client rows they change.
pub(crate) async fn lock_operator(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
) -> Result<bool, sqlx::Error> {
    let active = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM users WHERE id=$1 AND status='active' FOR SHARE",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(active.is_some() && holds_permission(tx, user, Permission::ManageApplications).await?)
}

/// Validated deadlines for creating, changing and deleting applications.
#[derive(Clone, Copy, Debug)]
pub struct MutationPolicy {
    lock_timeout_ms: i64,
    timeout_ms: u32,
}

impl MutationPolicy {
    /// Validates operator budgets; the lock deadline cannot exceed the handler budget.
    ///
    /// # Errors
    /// Rejects zero/out-of-range budgets and inconsistent deadlines.
    pub fn new(lock_timeout_ms: i64, timeout_ms: u64) -> Result<Self> {
        ensure!(
            (1..=10_000).contains(&lock_timeout_ms),
            "--application-lock-timeout-ms must be between 1 and 10000"
        );
        ensure!(
            (1..=30_000).contains(&timeout_ms),
            "--application-change-timeout-ms must be between 1 and 30000"
        );
        ensure!(
            u64::try_from(lock_timeout_ms)? <= timeout_ms,
            "--application-lock-timeout-ms must not exceed --application-change-timeout-ms"
        );
        Ok(Self {
            lock_timeout_ms,
            timeout_ms: u32::try_from(timeout_ms)?,
        })
    }

    /// Bounds all handler work after extraction, including session lookup and pool waits.
    /// Shared transaction startup survives cancelled BEGIN; tracked transactions roll back on drop.
    /// An ambiguous commit is never retried.
    pub(crate) async fn respond<F, R>(self, operation: F) -> Response
    where
        F: Future<Output = R>,
        R: IntoResponse,
    {
        match tokio::time::timeout(Duration::from_millis(u64::from(self.timeout_ms)), operation)
            .await
        {
            Ok(response) => response.into_response(),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    /// The deadline in milliseconds for work that follows a committed change in its own transaction.
    pub(crate) fn follow_up_ms(self) -> i64 {
        i64::from(self.timeout_ms).min(10_000)
    }

    /// Installs transaction-local deadlines before any mutation or row lock.
    /// Existing nonzero database deadlines remain in force when they are stricter.
    /// The handler bounds pool acquisition; server deadlines also bound cancelled SQL work.
    pub(crate) async fn begin(
        self,
        pool: &PgPool,
    ) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
        let mut tx = service_utils::database::begin(pool).await?;
        sqlx::query(r"WITH budgets(name,milliseconds) AS (
                VALUES ('lock_timeout',$1::bigint),('statement_timeout',$2::bigint)
            ) SELECT pg_catalog.set_config(s.name,
                LEAST(COALESCE(NULLIF(s.setting::bigint,0),b.milliseconds),b.milliseconds)::text || 'ms',true)
            FROM pg_catalog.pg_settings s JOIN budgets b ON b.name=s.name")
        .bind(self.lock_timeout_ms)
        .bind(i64::from(self.timeout_ms))
        .execute(&mut *tx)
        .await?;
        Ok(tx)
    }

    /// Mirrors CLI defaults only in test fixtures; production policy always comes from dispatch.
    #[cfg(test)]
    pub(crate) const fn for_tests() -> Self {
        Self {
            lock_timeout_ms: 1000,
            timeout_ms: 5000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_policy_rejects_invalid_and_inconsistent_budgets() {
        for (lock, total) in [
            (0, 1000),
            (-1, 1000),
            (10_001, 30_000),
            (1, 0),
            (1, 30_001),
            (1000, 999),
        ] {
            assert!(MutationPolicy::new(lock, total).is_err());
        }
        for (lock, total) in [(1, 1), (1000, 5000), (10_000, 30_000)] {
            assert!(MutationPolicy::new(lock, total).is_ok());
        }
    }
}
