//! People delete their own account.
//!
//! Security boundary: it needs the exact full session with a password or passkey of the last ten
//! minutes, checked again under the locks of the transaction that deletes. A sign-in with an outside
//! provider is no such proof. Nothing asks the person twice here; the page does that.

use crate::api::handlers::{
    auth::{
        AuthState, RateLimitAction,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS},
        operations,
        principal::require_auth,
        session::clear_session_cookie,
    },
    users::deletion::{Erasure, erase},
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use service_utils::api_error::ApiError;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;

fn reauthenticate() -> Response {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "reauthentication_required",
        "Verify your password again to delete your account.",
    )
    .into_response()
}

fn unavailable(error: &dyn std::fmt::Display) -> Response {
    error!("Failed to delete an account: {error}");
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

/// Deletes the caller's account for good.
#[utoipa::path(delete, path = "/v1/me",
    responses((status = 204, description = "Deleted. The session cookie is cleared."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 409, description = "The last platform operator can't delete their account."),
        (status = 429, description = "Too many requests."),
        (status = 503, description = "Database unavailable.")),
    tag = "me")]
pub(crate) async fn delete_me(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    if !principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS) {
        return reauthenticate();
    }
    let action = RateLimitAction::WebauthnEnrollment;
    if let Err(refused) =
        operations::factor_admission(&auth, &headers, &principal.email, action).await
    {
        return refused.into_response();
    }
    let user = principal.user_id;
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let guard = AuthorityGuard::acquire_recent_full(
        &pool,
        &headers,
        user,
        timeout,
        FACTOR_RECENT_AUTH_SECONDS,
    );
    let mut guard = match guard.await {
        Ok(guard) => guard,
        Err(StatusCode::UNAUTHORIZED) => return reauthenticate(),
        Err(status) => return status.into_response(),
    };
    match erase(guard.connection(), user, user).await {
        Ok(Erasure::Deleted) => {}
        Ok(Erasure::LastOperator | Erasure::EnabledOperator) => {
            return ApiError::new(
                StatusCode::CONFLICT,
                "last_operator",
                "You are the last platform operator. Make somebody else an operator first.",
            )
            .into_response();
        }
        Ok(Erasure::Missing) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(error) => return unavailable(&error),
    }
    if let Err(error) = guard.commit().await {
        return unavailable(&error);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(cookie) = clear_session_cookie(auth.config()) {
        response.headers_mut().insert(SET_COOKIE, cookie);
    }
    response
}
