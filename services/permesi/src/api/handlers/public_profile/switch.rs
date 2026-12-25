//! Platform-wide switch for user-uploaded images.
//!
//! Flow Overview:
//! 1. An elevated platform operator appends an event to `user_image_switch_events`; the
//!    newest event is the current state, so the switch and its history cannot disagree.
//! 2. Public delivery, the owner preview and uploads read that state on every request, on
//!    every replica. Nothing is cached in the process and nothing is deleted.
//!
//! With no event the switch is on. A state that cannot be read is an error, never "on",
//! so callers refuse the request instead of serving an image an operator turned off.

use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// Transaction lock between a switch change (exclusive) and upload commits (shared).
const SWITCH_LOCK_ID: i64 = 4_201_112;

/// Whether user images may be uploaded and served.
///
/// # Errors
/// Returns the database error; callers must treat it as a refusal.
pub(crate) async fn user_images_enabled<'e>(db: impl PgExecutor<'e>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT user_images_enabled()")
        .fetch_one(db)
        .await
}

/// Reads the switch for an upload about to commit and keeps it from changing until this
/// transaction ends, so no upload can commit after an operator's "off" has succeeded.
pub(crate) async fn enabled_until_commit(tx: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(SWITCH_LOCK_ID)
        .execute(&mut *tx)
        .await?;
    user_images_enabled(&mut *tx).await
}

/// Waits for upload commits in progress and holds the switch for this transaction. Taken
/// before the caller verifies the operator, so no authority can expire during the wait.
pub(crate) async fn lock(tx: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SWITCH_LOCK_ID)
        .execute(tx)
        .await?;
    Ok(())
}

/// Appends the event that turns user images on or off. Repeating the current state writes
/// nothing. Authorizes nothing: the caller must hold [`lock`] and then have verified the
/// operator's elevation on this same transaction.
pub(crate) async fn set_user_images(
    tx: &mut PgConnection,
    actor: Uuid,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO user_image_switch_events (actor_id, enabled)
         SELECT $1, $2 WHERE user_images_enabled() IS DISTINCT FROM $2",
    )
    .bind(actor)
    .bind(enabled)
    .execute(tx)
    .await?;
    Ok(())
}
