//! Applications, their clients and machines and who may sign in to them, for platform operators.
//!
//! Flow Overview:
//! 1) Require a full session of an enabled platform operator; everybody else gets `403`, so
//!    no answer tells an ordinary account which applications exist.
//! 2) Find the application. IDs in the path decide which one, never the body.
//! 3) Call the service, which checks the operator again after taking its locks.
//!
//! Creating and deleting applications, changing who may sign in, enabling, setting redirects and
//! issuing or rotating secrets also need a recent sign-in, so a stolen or unattended session is
//! not enough. Disabling and revoking only take access away and must work at once.
//! Global user roles never manage applications, and nothing here becomes a delegated scope.
//! Answers show the secret of a client or machine once, when it is created.

pub(crate) mod clients;
pub(crate) mod connections;
pub(crate) mod credentials;
pub(crate) mod machines;
pub(crate) mod people;
pub(crate) mod registry;
pub(crate) mod rules;
pub(crate) mod scopes;
pub(crate) mod types;

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use service_utils::api_error::ApiError;
use sqlx::PgPool;

use crate::{
    api::handlers::auth::{
        authority_guard::FACTOR_RECENT_AUTH_SECONDS,
        principal::{Permission, require_auth},
    },
    oauth::{
        application::{self, Actor},
        service::{ApplicationContext, Error},
    },
};
use types::ApplicationPath;

impl IntoResponse for Error {
    /// Maps domain failures to existing HTTP conventions without logging submitted values.
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND.into_response(),
            Self::Forbidden => StatusCode::FORBIDDEN.into_response(),
            Self::StaleSession => reauthentication_required(),
            Self::Invalid(error) => (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "This name or value is already in use.",
            )
                .into_response(),
            Self::ScopesChanged => ApiError::new(
                StatusCode::CONFLICT,
                "scopes_changed",
                "Somebody changed the allowed scopes meanwhile. Load the client again.",
            )
            .into_response(),
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Self::Database(error) => persistence_status(&error).into_response(),
        }
    }
}

/// Tells an operator to prove the password again; nothing was changed.
fn reauthentication_required() -> Response {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "reauthentication_required",
        "Recent authentication required. Verify your password before this change.",
    )
    .into_response()
}

/// Logs only a database error code and returns 500, excluding SQL details and values.
fn persistence_status(error: &sqlx::Error) -> StatusCode {
    tracing::error!(
        code = ?error.as_database_error().and_then(sqlx::error::DatabaseError::code),
        "OAuth database operation failed"
    );
    StatusCode::INTERNAL_SERVER_ERROR
}

/// The signed-in operator, and whether the session's sign-in is recent. Only an enabled platform
/// operator with a full session passes; global user roles do not count.
async fn require_operator(pool: &PgPool, headers: &HeaderMap) -> Result<(Actor, bool), StatusCode> {
    let principal = require_auth(headers, pool).await?;
    if !principal.allows(Permission::ManageApplications) {
        return Err(StatusCode::FORBIDDEN);
    }
    let actor = Actor {
        user: principal.user_id,
        recent_session: Some(principal.session_id),
    };
    Ok((actor, principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS)))
}

/// An operator who also signed in recently. The returned actor makes the write check the session
/// again, after its locks.
async fn require_recent_operator(pool: &PgPool, headers: &HeaderMap) -> Result<Actor, Response> {
    let (actor, recent) = require_operator(pool, headers)
        .await
        .map_err(IntoResponse::into_response)?;
    if !recent {
        return Err(reauthentication_required());
    }
    Ok(actor)
}

/// Resolves an existing application for an operator, for reading and for changes that do not
/// need a recent sign-in.
async fn resolve_application(
    pool: &PgPool,
    headers: &HeaderMap,
    path: &ApplicationPath,
) -> Result<ApplicationContext, Response> {
    let (actor, _) = require_operator(pool, headers)
        .await
        .map_err(IntoResponse::into_response)?;
    let actor = Actor {
        recent_session: None,
        ..actor
    };
    existing(pool, actor, path).await
}

/// As [`resolve_application`], for a change that decides who may sign in, who receives login
/// codes or who holds the client's credentials.
async fn resolve_sensitive_change(
    pool: &PgPool,
    headers: &HeaderMap,
    path: &ApplicationPath,
) -> Result<ApplicationContext, Response> {
    let actor = require_recent_operator(pool, headers).await?;
    existing(pool, actor, path).await
}

async fn existing(
    pool: &PgPool,
    actor: Actor,
    path: &ApplicationPath,
) -> Result<ApplicationContext, Response> {
    application::get(pool, path.app_id)
        .await
        .map_err(IntoResponse::into_response)?;
    Ok(actor.on(path.app_id))
}

#[cfg(test)]
mod tests;
