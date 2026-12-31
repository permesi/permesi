//! Who is connected to which application, for operators.
//!
//! A person is connected while consent for at least one client of the application is live. Every
//! way to end access revokes that consent, so the lists need no second rule: withdrawing it,
//! losing access, pausing or deleting the application or client, and suspending the account.
//! Connected says nothing about the last use, and nothing about who else may sign in.
//!
//! Neither function decides who may ask. The caller must have checked that the actor is an
//! operator, because both lists name people or what they use.

use super::{
    ValidationError,
    application::{self, limit, page},
    service::Error,
};
use jiff_sqlx::Timestamp;
use sqlx::{FromRow, PgPool, Row, postgres::PgRow};
use uuid::Uuid;

/// Somebody with live consent, and when the oldest of it was given.
#[derive(Debug)]
pub(crate) struct ConnectedPerson {
    pub user_id: Uuid,
    pub email: String,
    pub since: Timestamp,
}

impl FromRow<'_, PgRow> for ConnectedPerson {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            user_id: row.try_get("user_id")?,
            email: row.try_get("email")?,
            since: row.try_get("since")?,
        })
    }
}

/// An application that a person gave live consent to, and when the oldest of it was given.
#[derive(Debug)]
pub(crate) struct ConnectedApplication {
    pub application_id: Uuid,
    pub name: String,
    pub since: Timestamp,
}

impl FromRow<'_, PgRow> for ConnectedApplication {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            application_id: row.try_get("application_id")?,
            name: row.try_get("name")?,
            since: row.try_get("since")?,
        })
    }
}

/// One page of the people connected to an application, each once however many clients they use.
///
/// Ordered by account ID: that is the order of the index, so a page reads only its own entries,
/// and nobody moves within the list while it is read. `after` is the last account of the page
/// before; it may have been disconnected since. Whoever may no longer sign in is left out at once,
/// also while the consent that a changed rule ends is still being withdrawn.
pub(crate) async fn people(
    pool: &PgPool,
    application: Uuid,
    after: Option<Uuid>,
) -> Result<(Vec<ConnectedPerson>, Option<Uuid>), Error> {
    application::get(pool, application).await?;
    let rows = sqlx::query_as(
        "SELECT p.user_id, u.email::text AS email, p.since
         FROM (SELECT user_id, min(created_at) AS since FROM oauth_grants
               WHERE application_id = $1 AND revoked_at IS NULL AND user_id > $2
               GROUP BY user_id HAVING application_permits($1, user_id)
               ORDER BY user_id LIMIT $3) p
         JOIN users u ON u.id = p.user_id ORDER BY p.user_id",
    )
    .bind(application)
    // No account has the nil ID.
    .bind(after.unwrap_or_default())
    .bind(limit())
    .fetch_all(pool)
    .await?;
    Ok(page(rows, |row: &ConnectedPerson| row.user_id))
}

/// One page of the applications a person is connected to and may still use, by name. An account
/// that does not exist is `NotFound`.
pub(crate) async fn applications(
    pool: &PgPool,
    person: Uuid,
    after: Option<Uuid>,
) -> Result<(Vec<ConnectedApplication>, Option<Uuid>), Error> {
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE id = $1")
        .bind(person)
        .fetch_optional(pool)
        .await?
        .ok_or(Error::NotFound)?;
    let anchor: Option<String> = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_scalar("SELECT name FROM applications WHERE id = $1")
                .bind(after)
                .fetch_optional(pool)
                .await?
                .ok_or(ValidationError("Invalid cursor."))?,
        ),
    };
    let rows = sqlx::query_as(
        "SELECT a.id AS application_id, a.name, p.since
         FROM (SELECT application_id, min(created_at) AS since FROM oauth_grants
               WHERE user_id = $1 AND revoked_at IS NULL GROUP BY application_id
               HAVING application_permits(application_id, $1)) p
         JOIN applications a ON a.id = p.application_id
         WHERE $2::text IS NULL OR (a.name, a.id) > ($2, $3)
         ORDER BY a.name, a.id LIMIT $4",
    )
    .bind(person)
    .bind(anchor)
    .bind(after)
    .bind(limit())
    .fetch_all(pool)
    .await?;
    Ok(page(rows, |row: &ConnectedApplication| row.application_id))
}
