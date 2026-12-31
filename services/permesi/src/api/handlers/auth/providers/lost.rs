//! Ends in portions what people still hold whom nothing lets in any more.
//!
//! One change can take away the access of very many people. The nightly cleanup ends everything in one
//! transaction, but whatever does not fit into the deadline of the service would be undone as a whole.
//! The service therefore goes through the accounts in the order of their IDs and commits after every
//! [`PEOPLE`] of them.
//!
//! What happens to a portion, in which order and under which locks, is the function `end_lost_entry` of
//! the schema, which the cleanup uses too. So several replicas and the cleanup wait for each other but
//! never in a circle. Nothing depends on this for safety, because every session, sign-in and application
//! asks the rules itself.

use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

/// Accounts looked at in one transaction. It takes a fraction of a second, so the deadline leaves room
/// for a slow database, and a sign-in never waits long for its account.
pub(in crate::api::handlers::auth) const PEOPLE: i64 = 1000;

/// What one portion did.
pub(in crate::api::handlers::auth) struct Portion {
    /// The next portion starts after this account.
    pub(in crate::api::handlers::auth) last: Uuid,
    /// How many people were signed out.
    pub(in crate::api::handlers::auth) people: u64,
}

/// Ends what the next [`PEOPLE`] accounts after `after` lost, on the caller's transaction, which has to
/// commit it and must not hold any lock yet. Returns nothing when no account is left.
///
/// Every portion starts after the previous one, so a walk through all accounts always ends.
pub(in crate::api::handlers::auth) async fn end_next(
    connection: &mut PgConnection,
    after: Uuid,
) -> Result<Option<Portion>, sqlx::Error> {
    let row = sqlx::query("SELECT last,people FROM end_lost_entry($1,$2)")
        .bind(after)
        .bind(PEOPLE)
        .fetch_one(connection)
        .await?;
    let Some(last) = row.try_get("last")? else {
        return Ok(None);
    };
    Ok(Some(Portion {
        last,
        people: u64::try_from(row.try_get::<i64, _>("people")?).unwrap_or_default(),
    }))
}
