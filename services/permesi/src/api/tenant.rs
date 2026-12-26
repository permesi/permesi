//! Operator-bounded tenant mutations without changing tenant authority or lock order.
//!
//! Flow Overview: after HTTP input extraction, bound authentication, resolution and
//! persistence with one handler deadline. Each mutation transaction also installs
//! local PostgreSQL lock/statement deadlines before taking ancestry locks. Timeout
//! drops the owned future; shared transaction startup finishes tracking BEGIN before
//! rolling back abandoned work. Pool reuse cannot inherit transaction-local settings.
//! Existing row locks and authorization checks remain authoritative across replicas.
//! A lost response or deadline during commit can have an ambiguous outcome: callers
//! must reconcile state rather than automatically replay a mutation. These bounds
//! do not establish writer fairness, a body-read timeout or a production load SLO.
//!
//! Handlers check authority before opening a transaction, so unauthorized callers never
//! join a lock queue. `lock_roles` repeats that check inside the transaction: a role,
//! membership or account change that commits first wins over the waiting mutation.

use std::{future::Future, time::Duration};

use anyhow::{Result, ensure};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

pub(crate) const ORG_ROLE_OWNER: &str = "owner";
pub(crate) const ORG_ROLE_ADMIN: &str = "admin";

/// Returns `true` for roles that may create, edit and delete resources in a tenant.
pub(crate) fn can_manage(roles: &[String]) -> bool {
    roles
        .iter()
        .any(|role| role == ORG_ROLE_OWNER || role == ORG_ROLE_ADMIN)
}

/// Records who changed what, in the transaction that makes the change. It authorizes nothing.
///
/// `within` is the organization, project, environment or application the change belongs to.
/// Only IDs are kept, never names, addresses or secrets. Repeating the same change to the same
/// target within a minute adds no row, so a loop cannot fill the table.
pub(crate) async fn record_change(
    connection: &mut PgConnection,
    within: Uuid,
    actor: Uuid,
    action: &'static str,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO tenant_audit_log (organization_id, actor_id, action, target_id)
         SELECT COALESCE(
             (SELECT id FROM organizations WHERE id=$1),
             (SELECT org_id FROM projects WHERE id=$1),
             (SELECT p.org_id FROM environments e JOIN projects p ON p.id=e.project_id WHERE e.id=$1),
             (SELECT p.org_id FROM applications a JOIN environments e ON e.id=a.environment_id
              JOIN projects p ON p.id=e.project_id WHERE a.id=$1)), $2, $3, $4
         WHERE NOT EXISTS (SELECT 1 FROM tenant_audit_log WHERE target_id=$4 AND action=$3
             AND actor_id=$2 AND created_at > clock_timestamp() - INTERVAL '1 minute')",
    )
    .bind(within)
    .bind(actor)
    .bind(action)
    .bind(target)
    .execute(connection)
    .await?;
    Ok(())
}

/// Share-locks the active user, membership and roles until the caller's transaction ends.
/// Returns no roles when the user or membership is not active. Callers must already hold
/// the organization or client lock, so all writers take these rows in the same order.
pub(crate) async fn lock_roles(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    user: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    let member = sqlx::query_scalar::<_, Uuid>(
        "SELECT m.user_id FROM org_memberships m JOIN users u ON u.id=m.user_id WHERE m.org_id=$1 AND m.user_id=$2 AND m.status='active' AND u.status='active' FOR SHARE OF m,u",
    )
    .bind(org)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    if member.is_none() {
        return Ok(Vec::new());
    }
    sqlx::query_scalar("SELECT role_name FROM org_member_roles WHERE org_id=$1 AND user_id=$2 ORDER BY role_name FOR SHARE")
        .bind(org)
        .bind(user)
        .fetch_all(&mut **tx)
        .await
}

/// Validated policy for hierarchy creation, organization edits and bottom-up deletion.
#[derive(Clone, Copy, Debug)]
pub struct MutationPolicy {
    lock_timeout_ms: i64,
    timeout_ms: u32,
    slug_attempts: u16,
}

impl MutationPolicy {
    /// Validates operator budgets; the lock deadline cannot exceed the handler budget.
    ///
    /// # Errors
    /// Rejects zero/out-of-range budgets, attempt limits and inconsistent deadlines.
    pub fn new(lock_timeout_ms: i64, timeout_ms: u64, slug_attempts: u16) -> Result<Self> {
        ensure!(
            (1..=10_000).contains(&lock_timeout_ms),
            "--tenant-lock-timeout-ms must be between 1 and 10000"
        );
        ensure!(
            (1..=30_000).contains(&timeout_ms),
            "--tenant-mutation-timeout-ms must be between 1 and 30000"
        );
        ensure!(
            u64::try_from(lock_timeout_ms)? <= timeout_ms,
            "--tenant-lock-timeout-ms must not exceed --tenant-mutation-timeout-ms"
        );
        ensure!(
            (1..=128).contains(&slug_attempts),
            "--tenant-slug-attempts must be between 1 and 128"
        );
        Ok(Self {
            lock_timeout_ms,
            timeout_ms: u32::try_from(timeout_ms)?,
            slug_attempts,
        })
    }

    /// Bounds organization slug candidates, including the initially requested slug.
    pub(crate) const fn slug_attempts(self) -> u16 {
        self.slug_attempts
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

    /// Installs transaction-local deadlines before any mutation or ancestry lock.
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
            slug_attempts: 16,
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
            assert!(MutationPolicy::new(lock, total, 16).is_err());
        }
        for (lock, total) in [(1, 1), (1000, 5000), (10_000, 30_000)] {
            assert!(MutationPolicy::new(lock, total, 16).is_ok());
        }
        for attempts in [0, 129] {
            assert!(MutationPolicy::new(1000, 5000, attempts).is_err());
        }
        for attempts in [1, 16, 128] {
            assert!(MutationPolicy::new(1000, 5000, attempts).is_ok());
        }
    }
}
