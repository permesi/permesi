//! People sign out everywhere at once, for example after losing a device.
//!
//! It ends every browser session, every sign-in that has begun, and everything applications may do
//! for the person until they sign in there again. Applications that registered an address for it are
//! told to end their own sessions too (`docs/ending-access.md`). It needs the exact full session but
//! no recent proof, because it only takes access away.

use crate::api::{
    email::payload::Purpose,
    handlers::auth::{
        AuthState, Client,
        activity::Cause,
        authority_guard::{AuthorityGuard, Policy},
        principal::require_auth,
        session::clear_session_cookie,
        storage::sign_out_everywhere,
    },
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;

fn unavailable(error: &dyn std::fmt::Display) -> Response {
    error!("Failed to sign out everywhere: {error}");
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

/// Ends all sessions of the caller, also this one, and the access of all applications. They stay
/// connected, so signing in to one again asks for no new consent.
#[utoipa::path(delete, path = "/v1/me/sessions",
    responses((status = 204, description = "Signed out everywhere. The session cookie is cleared."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 503, description = "Database unavailable.")),
    tag = "me")]
pub(crate) async fn sign_out_everywhere_me(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let user = match require_auth(&headers, &pool).await {
        Ok(principal) => principal.user_id,
        Err(status) => return status.into_response(),
    };
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let guard = AuthorityGuard::acquire(&pool, &headers, user, Policy::Full, timeout);
    let mut guard = match guard.await {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    let client = Client::of(&headers);
    let ended = sign_out_everywhere(guard.connection(), user, Cause::User, &client).await;
    let cancelled = match ended {
        Ok(cancelled) => cancelled,
        Err(error) => return unavailable(&error),
    };
    if let Err(error) = guard.commit().await {
        return unavailable(&error);
    }
    auth.config()
        .record_cancelled(Purpose::PasswordReset, cancelled);
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(cookie) = clear_session_cookie(auth.config()) {
        response.headers_mut().insert(SET_COOKIE, cookie);
    }
    response
}
