//! Operator control of the human check on signup, resend and password reset.
//!
//! Flow Overview: an elevated operator reads the mode or sets it. The change rechecks the
//! session, the account, the designation and the elevation on the transaction that stores it.
//! Other replicas follow within seconds, see `human_check`.
//!
//! Security boundary: the provider with its keys or difficulty is deployment configuration and cannot be read or changed
//! here. The request carries only the wanted mode.

use super::{
    AuthState,
    admin::require_elevation,
    admin_user_images::{confirm_elevation, unavailable},
    authority_guard::{AuthorityGuard, Policy},
    human_check::{Mode, ProviderName},
    principal::require_auth,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;

/// The check as operators see it.
#[derive(Debug, Serialize, ToSchema)]
pub struct HumanCheckStatus {
    /// Whether this deployment set up a check. Without one the mode has no effect.
    configured: bool,
    /// Who checks, if anybody does.
    provider: Option<ProviderName>,
    mode: Mode,
    /// Requests a network may send per rate-limit window before automatic mode asks it.
    automatic_after: Option<i64>,
}

/// The mode an operator asks for.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HumanCheckChange {
    mode: Mode,
}

/// Reads the human check. Requires a live operator elevation.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/human-check",
    responses(
        (status = 200, description = "Current state of the check.", body = HumanCheckStatus),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn get_human_check(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    if let Err(status) = require_elevation(&headers, &pool).await {
        return status.into_response();
    }
    match Mode::read(&pool).await {
        Ok(mode) => status(&auth, mode).into_response(),
        Err(err) => unavailable("read the human check mode", &err).into_response(),
    }
}

/// Sets when the check is needed. Requires a live operator elevation.
#[utoipa::path(
    put,
    path = "/v1/auth/admin/human-check",
    request_body = HumanCheckChange,
    responses(
        (status = 200, description = "The check is in the requested mode.", body = HumanCheckStatus),
        (status = 400, description = "Malformed JSON."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 409, description = "This deployment has not set up a check."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable. The change was not made unless only the commit's acknowledgement was lost."),
    ),
    tag = "auth"
)]
pub async fn set_human_check(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(request): Json<HumanCheckChange>,
) -> Response {
    match change(&headers, &pool, &auth, request.mode).await {
        Ok(()) => status(&auth, request.mode).into_response(),
        Err(status) => status.into_response(),
    }
}

fn status(auth: &AuthState, mode: Mode) -> Json<HumanCheckStatus> {
    let check = auth.human_check();
    Json(HumanCheckStatus {
        configured: check.is_some(),
        provider: check.map(super::human_check::HumanCheck::provider),
        mode,
        automatic_after: check.map(super::human_check::HumanCheck::automatic_after),
    })
}

async fn change(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
    mode: Mode,
) -> Result<(), StatusCode> {
    require_elevation(headers, pool).await?;
    let check = auth.human_check().ok_or(StatusCode::CONFLICT)?;
    let principal = require_auth(headers, pool).await?;
    let mut guard = AuthorityGuard::acquire(
        pool,
        headers,
        principal.user_id,
        Policy::Full,
        auth.config().opaque_exchange_timeout_ms(),
    )
    .await?;
    Mode::lock(guard.connection())
        .await
        .map_err(|err| unavailable("lock the human check mode", &err))?;
    confirm_elevation(guard.connection(), headers).await?;
    mode.store(guard.connection(), principal.user_id)
        .await
        .map_err(|err| unavailable("change the human check mode", &err))?;
    guard
        .commit()
        .await
        .map_err(|err| unavailable("commit the human check mode", &err))?;
    if check.refresh(pool).await.is_err() {
        error!("Could not read the new human check mode; it follows within seconds");
    }
    Ok(())
}
