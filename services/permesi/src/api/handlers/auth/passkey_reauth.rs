//! Confirming a sensitive change with a passkey, in the session that already exists.
//!
//! Accounts that came in with a sign-in provider may have no password. Their passkey takes the
//! place of it: the answer renews the proof of the session, as the password does in
//! [`super::opaque::reauth`], and the person then repeats the change.
//!
//! ## Flow Overview
//! 1. `POST /v1/auth/passkey/reauth/start` gives the session a challenge for the account's passkeys.
//! 2. `POST /v1/auth/passkey/reauth/finish` consumes it, checks the answer and renews the proof.
//!
//! ## Security boundaries
//! It signs nobody in and makes no session, so it works for a company account too, whose passkey may
//! not sign in. The challenge belongs to one account, one session and this purpose, is consumed
//! before the answer is checked, and requires user verification. An answer to an operator's challenge
//! is refused here, and one from here opens no admin pages.

use super::{
    AuthState,
    admin::reject_large_body,
    admin_passkey::{begin, ceremony, unavailable},
    authority_guard::{AuthorityGuard, Policy},
    passkeys::record_passkey_use,
    principal::require_auth,
    rate_limit::RateLimitAction,
    storage::update_session_auth_time,
    types::{OperatorPasskeyRequest, OperatorPasskeyStartResponse},
    utils::Client,
};
use crate::webauthn::{PasskeyAuthenticationError, PasskeyService, exchange::Purpose};
use axum::{
    Json,
    extract::{Extension, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use service_utils::request_id::RequestId;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;
use uuid::Uuid;

#[utoipa::path(
    post,
    path = "/v1/auth/passkey/reauth/start",
    responses(
        (status = 200, description = "Passkey challenge for this session. Cache-Control: no-store.", body = OperatorPasskeyStartResponse),
        (status = 400, description = "Missing or foreign origin, or passkeys are only a preview here.", body = String),
        (status = 401, description = "Missing or invalid session."),
        (status = 409, description = "The account has no passkey.", body = String),
        (status = 429, description = "Rate limited, or too many unfinished challenges."),
        (status = 503, description = "Authentication storage unavailable."),
    ),
    tag = "auth"
)]
/// Starts to confirm the session with a passkey. The challenge grants nothing by itself.
pub async fn passkey_reauth_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth: State<Arc<AuthState>>,
    passkeys: State<Arc<PasskeyService>>,
) -> Response {
    let user = match require_auth(&headers, &pool).await {
        Ok(principal) => principal.user_id,
        Err(status) => return status.into_response(),
    };
    if let Some(refused) = auth
        .rate_limiter()
        .check_ip(Client::of(&headers).ip(), RateLimitAction::Reauthenticate)
        .await
        .refusal()
    {
        return refused.into_response();
    }
    let stored = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT passkey_data FROM passkeys WHERE user_id=$1 ORDER BY created_at DESC",
    )
    .bind(user)
    .fetch_all(&*pool)
    .await;
    match stored {
        Ok(stored) => begin(Purpose::PasskeyReauth, &headers, &passkeys, user, &stored).await,
        Err(err) => unavailable("read the account's passkeys")(err).into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/auth/passkey/reauth/finish",
    request_body = OperatorPasskeyRequest,
    responses(
        (status = 204, description = "The proof of the session is renewed."),
        (status = 400, description = "Invalid request.", body = String),
        (status = 401, description = "Missing or ended session, or a passkey answer that is not valid for it.", body = String),
        (status = 413, description = "Request body too large."),
        (status = 503, description = "Authentication storage unavailable; the proof is not renewed."),
    ),
    tag = "auth"
)]
/// Renews the proof of exactly this session with a passkey that the account still has.
pub async fn passkey_reauth_finish(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth: State<Arc<AuthState>>,
    passkeys: State<Arc<PasskeyService>>,
    payload: Result<Json<OperatorPasskeyRequest>, JsonRejection>,
) -> Response {
    if let Some(status) = reject_large_body(&headers) {
        return status.into_response();
    }
    let Ok(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Invalid payload").into_response();
    };
    let user = match require_auth(&headers, &pool).await {
        Ok(principal) => principal.user_id,
        Err(status) => return status.into_response(),
    };
    let (origin, session) = match ceremony(&headers, &passkeys) {
        Ok(ceremony) => ceremony,
        Err(response) => return *response,
    };
    let Ok(auth_id) = Uuid::parse_str(&request.auth_id) else {
        return (StatusCode::BAD_REQUEST, "Invalid authentication id").into_response();
    };
    let proof = passkeys
        .confirm_finish(
            Purpose::PasskeyReauth,
            auth_id,
            user,
            &origin,
            &session,
            &request.response,
        )
        .await;
    let proof = match proof {
        Ok(proof) => proof,
        Err(PasskeyAuthenticationError::Unavailable) => {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Err(_) => return (StatusCode::UNAUTHORIZED, "Passkey not accepted").into_response(),
    };
    let renewed = async {
        let timeout = auth.config().opaque_exchange_timeout_ms();
        let mut guard =
            AuthorityGuard::acquire(&pool, &headers, user, Policy::Full, timeout).await?;
        let stored: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM passkeys WHERE user_id=$1 AND credential_id=$2)",
        )
        .bind(user)
        .bind(proof.cred_id().as_slice())
        .fetch_one(guard.connection())
        .await
        .map_err(unavailable("read the passkey"))?;
        if !stored {
            // It was removed after the challenge was given out.
            return Err(StatusCode::UNAUTHORIZED);
        }
        let client = Client::of(&headers);
        record_passkey_use(
            guard.connection(),
            user,
            &proof,
            &request_id.to_string(),
            &client,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        match update_session_auth_time(guard.connection(), user, &session).await {
            Ok(true) => {}
            Ok(false) => return Err(StatusCode::UNAUTHORIZED),
            Err(err) => {
                error!("Failed to update session auth time: {err}");
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        guard
            .commit()
            .await
            .map_err(unavailable("commit the passkey proof"))
    };
    match renewed.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(status) => status.into_response(),
    }
}
