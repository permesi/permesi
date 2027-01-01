//! Deleting an account for good, by its owner or by an operator.
//!
//! Flow Overview: the caller holds the locks of [`AuthorityGuard`] and has checked who asks and that
//! their proof is recent. [`erase`] checks the rules for platform operators, deletes the row in
//! `users`, and records who deleted which account, all on the caller's transaction. The database
//! removes what belongs to the account: sessions, factors, keys, connections, the profile, consents
//! with their tokens, the sign-in history and queued mail. A trigger queues the image files.
//!
//! What stays is history that others need, with IDs instead of names. An ID is random and never
//! given out again, so without the account it leads to nobody. `docs/account-deletion.md` lists it.
//!
//! [`AuthorityGuard`]: crate::api::handlers::auth::authority_guard::AuthorityGuard

use super::operator::DESIGNATION_LOCK_ID;
use sqlx::PgConnection;
use uuid::Uuid;

/// What became of a deletion. Anything but `Deleted` changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Erasure {
    Deleted,
    Missing,
    /// Nobody would be left to run this instance.
    LastOperator,
    /// Another person's operator role has to end first, which has rules and a history of its own.
    EnabledOperator,
}

/// Deletes `target` for `actor`, who may be the same person. It authorizes nobody: the caller holds
/// the locked identities and has checked the actor's right and recent proof.
pub(crate) async fn erase(
    connection: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
) -> Result<Erasure, sqlx::Error> {
    // User, then sessions, then profile, then image, like every other writer. The cascade alone follows
    // the order in which the foreign keys were created, which a dump and restore can change. Somebody
    // who signs in over one of the sessions holds it and then ends what belongs to it.
    for lock in [
        "SELECT 1 FROM users WHERE id=$1 FOR UPDATE",
        "SELECT 1 FROM user_sessions WHERE user_id=$1 ORDER BY id FOR UPDATE",
        "SELECT 1 FROM user_public_profiles WHERE user_id=$1 FOR UPDATE",
    ] {
        sqlx::query(lock)
            .bind(target)
            .execute(&mut *connection)
            .await?;
    }
    if let Some(refused) = operator_rules(connection, actor, target).await? {
        return Ok(refused);
    }
    let deleted = sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(target)
        .execute(&mut *connection)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Ok(Erasure::Missing);
    }
    sqlx::query("INSERT INTO user_deletion_audit_log (actor_id,target_id) VALUES ($1,$2)")
        .bind(actor)
        .bind(target)
        .execute(connection)
        .await?;
    Ok(Erasure::Deleted)
}

/// An enabled operator can only leave by their own hand, and only if another one can still sign in.
/// The lock makes two operators who leave at the same moment see each other.
async fn operator_rules(
    connection: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
) -> Result<Option<Erasure>, sqlx::Error> {
    let enabled = "SELECT EXISTS (SELECT FROM platform_operators WHERE user_id=$1 AND enabled)";
    let enabled: bool = sqlx::query_scalar(enabled)
        .bind(target)
        .fetch_one(&mut *connection)
        .await?;
    if !enabled {
        return Ok(None);
    }
    if actor != target {
        return Ok(Some(Erasure::EnabledOperator));
    }
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DESIGNATION_LOCK_ID)
        .execute(&mut *connection)
        .await?;
    let others: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM platform_operators o JOIN users u ON u.id=o.user_id
            WHERE o.enabled AND u.status='active' AND o.user_id<>$1)",
    )
    .bind(target)
    .fetch_one(connection)
    .await?;
    Ok((!others).then_some(Erasure::LastOperator))
}
