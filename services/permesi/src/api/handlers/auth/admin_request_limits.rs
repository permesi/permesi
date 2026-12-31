//! Elevated administration of the public and protocol request limits.
//!
//! ## Flow Overview
//! The full session and elevation authorize a read or the start of a change. A
//! writer takes the session and settings locks, verifies the elevation again,
//! refuses a decision about older numbers, appends one event, then publishes the committed revision to the local replica.
//! Errors carry no caller values or database details.

use super::{
    AuthState,
    admin::require_elevation,
    admin_user_images::{confirm_elevation, unavailable},
    authority_guard::{AuthorityGuard, Policy},
};
use crate::api::request_limits::{
    LimitsEvent, RequestLimits, RequestLimitsChange, RequestLimitsStatus,
};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use sqlx::PgPool;
use std::sync::Arc;

/// Read both rates. Requires a live full session and current elevation. The replica applies the
/// newest stored change first, so a form never starts from numbers that are already outdated.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/request-limits",
    responses(
        (status = 200, description = "Limits applied on this replica. Cache-Control: no-store.", body = RequestLimitsStatus),
        (status = 401, description = "Missing, expired or limited session, or inactive account."),
        (status = 403, description = "No current operator elevation."),
        (status = 503, description = "The stored limits or the authorization could not be read."),
    ),
    tag = "auth"
)]
pub(crate) async fn get_request_limits(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(limits): State<Arc<RequestLimits>>,
) -> Result<Json<RequestLimitsStatus>, StatusCode> {
    require_elevation(&headers, &pool).await?;
    limits
        .refresh(&pool)
        .await
        .map_err(|err| unavailable("read request limits", &err))?;
    Ok(Json(limits.status()))
}

/// Store a new policy. The authenticated actor is recorded server-side and is never in the
/// response. The full session and current operator elevation are rechecked on the transaction.
#[utoipa::path(
    put,
    path = "/v1/auth/admin/request-limits",
    request_body = RequestLimitsChange,
    responses(
        (status = 200, description = "Limits applied on this replica. Cache-Control: no-store.", body = RequestLimitsStatus),
        (status = 400, description = "Malformed JSON."),
        (status = 401, description = "Missing, expired or limited session, or inactive account."),
        (status = 403, description = "No current operator elevation or cross-site request refused."),
        (status = 409, description = "Somebody changed the limits since `revision`. Nothing changed; read them again."),
        (status = 413, description = "Request body exceeds the size limit."),
        (status = 415, description = "Expected application/json."),
        (status = 422, description = "Invalid request fields or rate outside the override bounds."),
        (status = 503, description = "Could not confirm the change. Read the settings before retrying."),
    ),
    tag = "auth"
)]
pub(crate) async fn set_request_limits(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    State(limits): State<Arc<RequestLimits>>,
    payload: Result<Json<RequestLimitsChange>, JsonRejection>,
) -> Result<Json<RequestLimitsStatus>, StatusCode> {
    let actor = super::admin::elevated_operator(&headers, &pool).await?;
    // The extractor may quote names and values in its message. Return just its status.
    let Json(change) = payload.map_err(|err| err.status())?;
    if !change.in_range() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let mut guard = AuthorityGuard::acquire(
        &pool,
        &headers,
        actor,
        Policy::Full,
        auth.config().opaque_exchange_timeout_ms(),
    )
    .await?;
    LimitsEvent::lock(guard.connection())
        .await
        .map_err(|err| unavailable("lock request limits", &err))?;
    confirm_elevation(guard.connection(), &headers).await?;
    let event = LimitsEvent::store(guard.connection(), actor, change)
        .await
        .map_err(|err| unavailable("append request limits", &err))?
        .ok_or(StatusCode::CONFLICT)?;
    guard
        .commit()
        .await
        .map_err(|err| unavailable("commit request limits", &err))?;
    limits.publish(event);
    Ok(Json(limits.status()))
}
