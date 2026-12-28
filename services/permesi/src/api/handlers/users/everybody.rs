//! An operator signs everybody out at once.
//!
//! It is for an emergency in which sessions or tokens leaked and nobody knows whose. Every session,
//! every sign-in that has begun and everything applications may do ends in one transaction, also for
//! the operator who asks. Accounts, passwords, factors and connected applications stay.
//!
//! Flow Overview:
//! 1. [`authorize`] checks session, designation and proof while it locks nobody else, so that only
//!    an operator can make sign-ins wait.
//! 2. [`end_everything`] locks all active accounts in the order of their IDs and checks the same
//!    again: whoever lost the session, the designation or the time meanwhile changes nothing.
//! 3. The database function `sign_everybody_out` makes the change and records it. An infrastructure
//!    operator can call it directly when no operator can sign in (`docs/ending-access.md`).
//!
//! The change runs in a task of its own: a browser that goes away does not stop it halfway.
//! It takes only access away, but interrupts everybody. The proof must therefore be much fresher
//! than for other changes, so a stolen operator session alone is not enough for long.

use crate::api::{
    email::payload::Purpose,
    handlers::auth::{
        AuthState,
        authority_guard::{AuthorityGuard, Policy},
        principal::{Permission, require_auth},
        session::clear_session_cookie,
    },
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use std::sync::Arc;
use tracing::{error, warn};
use uuid::Uuid;

/// Maximum age of the operator's own password or passkey proof.
const RECENT_AUTH_SECONDS: i64 = 2 * 60;
/// Attempts when the change and another one wait for each other and the database ends this one.
const ATTEMPTS: u32 = 3;

fn unavailable(error: &dyn std::fmt::Display) -> StatusCode {
    error!("Failed to sign everybody out: {error}");
    StatusCode::SERVICE_UNAVAILABLE
}

/// Signs everybody out of this instance and of what applications may do, also the caller.
/// Requires an enabled platform operator with a password or passkey proof of the last two minutes.
#[utoipa::path(delete, path = "/v1/sessions",
    responses((status = 204, description = "Everybody is signed out. The session cookie is cleared."),
        (status = 401, description = "Full session with a proof of the last two minutes required."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 503, description = "Database unavailable. Nothing changed unless only the answer was lost.")),
    tag = "users")]
pub(crate) async fn sign_everybody_out(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let actor = match authorize(&headers, &pool, &auth).await {
        Ok(actor) => actor,
        Err(status) => return status.into_response(),
    };
    let task = {
        let auth = auth.clone();
        tokio::spawn(async move { end_everything(&headers, &pool, &auth, actor).await })
    };
    match task.await {
        Ok(Ok(())) => {}
        Ok(Err(status)) => return status.into_response(),
        Err(error) => return unavailable(&error).into_response(),
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(cookie) = clear_session_cookie(auth.config()) {
        response.headers_mut().insert(SET_COOKIE, cookie);
    }
    response
}

/// Authorizes an enabled platform operator with the exact full session and a fresh proof. It holds
/// no lock afterwards, so the answer must be confirmed on the transaction that makes the change.
async fn authorize(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
) -> Result<Uuid, StatusCode> {
    let principal = require_auth(headers, pool).await?;
    if !principal.allows(Permission::ManageStatus) {
        return Err(StatusCode::FORBIDDEN);
    }
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let actor = principal.user_id;
    let mut guard = AuthorityGuard::acquire(pool, headers, actor, Policy::Full, timeout).await?;
    confirm(&mut guard, actor).await?;
    Ok(actor)
}

/// Checks designation and proof on the locked transaction.
async fn confirm(guard: &mut AuthorityGuard, actor: Uuid) -> Result<(), StatusCode> {
    let operator: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM platform_operators WHERE user_id=$1 AND enabled FOR SHARE",
    )
    .bind(actor)
    .fetch_optional(guard.connection())
    .await
    .map_err(|error| unavailable(&error))?;
    if operator.is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    guard.require_recent_auth(RECENT_AUTH_SECONDS).await
}

/// Makes the change, again when the database ended it to resolve a deadlock.
async fn end_everything(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
    actor: Uuid,
) -> Result<(), StatusCode> {
    let mut attempt = 1;
    loop {
        let mut guard = AuthorityGuard::acquire_for_everybody(pool, headers, actor).await?;
        confirm(&mut guard, actor).await?;
        let ended: Result<(i64, i64, i64), sqlx::Error> =
            sqlx::query_as("SELECT accounts,sessions,cancelled_mails FROM sign_everybody_out($1)")
                .bind(actor)
                .fetch_one(guard.connection())
                .await;
        match ended {
            Ok((accounts, sessions, mails)) => {
                guard.commit().await.map_err(|error| unavailable(&error))?;
                warn!(accounts, sessions, "An operator signed everybody out");
                auth.config()
                    .record_cancelled(Purpose::PasswordReset, u64::try_from(mails).unwrap_or(0));
                return Ok(());
            }
            Err(error) if attempt < ATTEMPTS && deadlocked(&error) => attempt += 1,
            Err(error) => return Err(unavailable(&error)),
        }
    }
}

fn deadlocked(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == "40P01")
}

#[cfg(test)]
mod tests;
