//! The operators' switch for registration with an email address.
//!
//! Flow Overview:
//! 1. An elevated operator turns it off in `admin_email_registration`, so that new people come in
//!    only through a sign-in provider. The newest row of `email_registration_events` is the state.
//! 2. Signup start reads it before any work. Everything that stores or activates such an account
//!    reads it again on its own transaction and keeps it until the commit.
//! 3. The mail worker reads it in the view `email_live_capability` and cancels confirmations that
//!    are still waiting.
//!
//! Security boundary: the switch narrows the signup options of the server and never widens them.
//! A state that cannot be read is an error, never "on". It concerns only new accounts: signing in,
//! password reset and people from a sign-in provider do not ask it.

use super::registration::{self, Policy};
use anyhow::Result;
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

/// Transaction lock between a change (exclusive) and accounts that are being stored (shared).
const LOCK_SHARED: &str =
    "SELECT pg_advisory_xact_lock_shared(hashtextextended('permesi:email-registration:v1',0))";
const LOCK: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('permesi:email-registration:v1',0))";

/// Whether the switch is on. The signup options of the server are not part of the answer.
pub(super) async fn enabled<'e>(db: impl PgExecutor<'e>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT email_registration_enabled()")
        .fetch_one(db)
        .await
}

/// Whether anybody can register with an email address right now, by the options and the switch.
pub(super) async fn open(pool: &PgPool, policy: &Policy) -> Result<bool> {
    if !policy.takes_signups() {
        return Ok(false);
    }
    registration::bounded(policy.timeout_ms, async { Ok(enabled(pool).await?) }).await
}

/// Reads the switch for an account that is about to be stored or activated and keeps it from
/// changing until this transaction ends: none can commit after an operator's "off" succeeded.
pub(super) async fn enabled_until_commit(tx: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query(LOCK_SHARED).execute(&mut *tx).await?;
    enabled(tx).await
}

/// Waits for accounts that are being stored and holds the switch for this transaction. Verify the
/// operator after this wait, because the elevation can expire meanwhile.
pub(super) async fn lock(tx: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(LOCK).execute(tx).await?;
    Ok(())
}

/// Appends the event that sets the switch. Authorizes nothing: the caller must hold [`lock`] and
/// have verified the operator's elevation since, on this transaction.
pub(super) async fn store(
    tx: &mut PgConnection,
    actor: Uuid,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO email_registration_events (actor_id, enabled) VALUES ($1, $2)")
        .bind(actor)
        .bind(enabled)
        .execute(tx)
        .await?;
    Ok(())
}
