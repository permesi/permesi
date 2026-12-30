//! Operator control of the platform-wide switch for user-uploaded images.
//!
//! Flow Overview: an elevated operator reads the switch or sets it. The change rechecks
//! the exact session, the account, the designation and the elevation under the identity
//! and session locks, and commits with its audit event in that transaction. The switch
//! itself, and what it stops, is described in `public_profile::switch`.
//!
//! Security boundary: both routes need the same live elevation as the infrastructure
//! status. The request carries only the wanted state, never an identity or authority.

use super::{
    AuthState,
    admin::require_elevation,
    admin_elevation::{self, Access},
    authority_guard::{AuthorityGuard, Policy},
    principal::require_auth,
    session::extract_session_token,
    utils::hash_session_token,
};
use crate::api::handlers::public_profile::switch;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

/// State of the switch: `false` stops serving and accepting user images.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserImagesSwitch {
    pub enabled: bool,
}

/// Reads whether user images are on. Requires a live operator elevation.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/user-images",
    responses(
        (status = 200, description = "Current state of the switch.", body = UserImagesSwitch),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn get_user_images(headers: HeaderMap, State(pool): State<PgPool>) -> Response {
    if let Err(status) = require_elevation(&headers, &pool).await {
        return status.into_response();
    }
    match switch::user_images_enabled(&pool).await {
        Ok(enabled) => Json(UserImagesSwitch { enabled }).into_response(),
        Err(err) => {
            error!("Failed to read the user image switch: {err}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Turns user images on or off for the whole platform. Requires a live operator elevation.
///
/// Off stops serving stored images and refuses uploads on every replica from the next
/// request; stored images are kept and return when it is turned on again.
#[utoipa::path(
    put,
    path = "/v1/auth/admin/user-images",
    request_body = UserImagesSwitch,
    responses(
        (status = 200, description = "The switch is in the requested state.", body = UserImagesSwitch),
        (status = 400, description = "Malformed JSON."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable. The change was not made unless only the commit's acknowledgement was lost."),
    ),
    tag = "auth"
)]
pub async fn set_user_images(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(request): Json<UserImagesSwitch>,
) -> Response {
    match change(&headers, &pool, &auth, request.enabled).await {
        Ok(()) => Json(request).into_response(),
        Err(status) => status.into_response(),
    }
}

async fn change(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
    enabled: bool,
) -> Result<(), StatusCode> {
    let (mut guard, actor) = lock_images_as_operator(headers, pool, auth).await?;
    switch::set_user_images(guard.connection(), actor, enabled)
        .await
        .map_err(|err| unavailable("change the user image switch", &err))?;
    guard
        .commit()
        .await
        .map_err(|err| unavailable("commit the user image switch", &err))
}

/// Opens the transaction for an operator's change to user images and returns it with the
/// operator's ID. The change must commit on it, so a logout, suspension or lost designation
/// that commits first refuses the change. Requires a live elevation, checked again once no
/// upload can commit any more.
pub(super) async fn lock_images_as_operator(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
) -> Result<(AuthorityGuard, Uuid), StatusCode> {
    // Only an elevated operator may queue for the platform-wide lock. The check that
    // authorizes the change is the one below, made once that lock is held.
    require_elevation(headers, pool).await?;
    let principal = require_auth(headers, pool).await?;
    let mut guard = AuthorityGuard::acquire(
        pool,
        headers,
        principal.user_id,
        Policy::Full,
        auth.config().opaque_exchange_timeout_ms(),
    )
    .await?;
    switch::lock(guard.connection())
        .await
        .map_err(|err| unavailable("lock user images", &err))?;
    confirm_elevation(guard.connection(), headers).await?;
    Ok((guard, principal.user_id))
}

/// Refuses unless the caller's session is elevated at this moment, read on the transaction
/// that makes the change. Repeat it after any later wait for a lock.
pub(super) async fn confirm_elevation(
    connection: &mut PgConnection,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    let session_hash = extract_session_token(headers)
        .map(|token| hash_session_token(&token))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    match admin_elevation::authorize(connection, &session_hash)
        .await
        .map_err(|err| unavailable("look up operator elevation", &err))?
    {
        Access::Elevated => Ok(()),
        Access::Operator | Access::NotOperator => Err(StatusCode::FORBIDDEN),
        Access::NoSession => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Logs a failed step and refuses the request without telling the caller why.
pub(super) fn unavailable(step: &str, err: &dyn std::fmt::Display) -> StatusCode {
    error!("Failed to {step}: {err}");
    StatusCode::SERVICE_UNAVAILABLE
}
