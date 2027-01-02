//! `WebAuthn` (Security Key) handlers for MFA registration and authentication.
//!
//! This module provides endpoints for users to register physical security keys
//! as an additional authentication factor and verify them during challenge sessions.

use crate::{
    api::handlers::auth::{
        AuthState,
        activity::{Attempt, Method},
        authority_guard::{AuthorityGuard, Policy},
        mfa::{MfaState, storage as mfa_storage},
        principal::{
            enrollment_needs_password, reauthentication_required, require_any_auth,
            require_mfa_challenge,
        },
        session::extract_session_token,
        storage::ProvedAt,
        types::{
            WebauthnAuthenticateFinishRequest, WebauthnAuthenticateStartResponse,
            WebauthnRegisterFinishRequest, WebauthnRegisterStartResponse,
        },
        utils::hash_session_token,
        utils::{Client, extract_client_ip},
    },
    api::handlers::webauthn_payload_status,
    webauthn::{SecurityKeyRepo, SecurityKeyService, VerifiedKey, exchange::challenge_json},
};
use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use sha2::Digest;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;
use uuid::Uuid;
use webauthn_rs::prelude::*;

type HandlerError = Box<axum::response::Response>;

/// Starts the registration of a new `WebAuthn` security key.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/webauthn/register/start",
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Authentication capacity or rate limit exceeded"),
        (status = 200, description = "Registration challenge generated", body = WebauthnRegisterStartResponse),
        (status = 409, description = "The account has the most security keys it can hold"),
        (status = 401, description = "Unauthorized or full session requires recent authentication")
    ),
    tag = "auth"
)]
pub async fn register_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    webauthn_service: State<Arc<SecurityKeyService>>,
) -> axum::response::Response {
    let principal = match require_any_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    if enrollment_needs_password(&principal, &headers) {
        return reauthentication_required();
    }

    if let Err(status) = super::super::operations::factor_admission(
        &auth_state,
        &headers,
        &principal.email,
        super::super::RateLimitAction::WebauthnEnrollment,
    )
    .await
    {
        return status.into_response();
    }

    let mut guard = match AuthorityGuard::acquire(
        &pool,
        &headers,
        principal.user_id,
        Policy::Enrollment,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    // Refused before the authenticator creates a credential that could not be saved.
    if let Err(response) = refuse_when_full(guard.connection(), principal.user_id).await {
        return response;
    }
    if guard.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    let Some(session_token) = extract_session_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let session_hash = hash_session_token(&session_token);
    let origin = match extract_origin(&headers, webauthn_service.0.as_ref()) {
        Ok(origin) => origin,
        Err(response) => return *response,
    };

    match webauthn_service
        .register_begin(principal.user_id, &principal.email, &origin, &session_hash)
        .await
        .and_then(|(challenge, id)| Ok((challenge_json(&challenge)?, id)))
    {
        Ok((challenge, reg_id)) => (
            StatusCode::OK,
            Json(WebauthnRegisterStartResponse {
                reg_id: reg_id.to_string(),
                challenge,
            }),
        )
            .into_response(),
        Err(err) => {
            error!("Failed to start WebAuthn registration");
            crate::webauthn::exchange::error_response(&err)
        }
    }
}

/// Finishes the registration of a new `WebAuthn` security key.
///
/// Side Effects:
/// - Enables MFA (`MfaState::Enabled`) for the user if not already enabled.
/// - Logs an audit event.
#[utoipa::path(
    post,
    operation_id = "mfa_webauthn_register_finish",
    path = "/v1/auth/mfa/webauthn/register/finish",
    request_body = WebauthnRegisterFinishRequest,
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 204, description = "Security key registered successfully"),
        (status = 409, description = "The account has the most security keys it can hold"),
        (status = 400, description = "Invalid registration response"),
        (status = 401, description = "Unauthorized or full session requires recent authentication"),
        (status = 413, description = "Payload too large")
    ),
    tag = "auth"
)]
pub async fn register_finish(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    webauthn_service: State<Arc<SecurityKeyService>>,
    payload: Result<Json<WebauthnRegisterFinishRequest>, JsonRejection>,
) -> axum::response::Response {
    let principal = match require_any_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let request = match payload {
        Ok(Json(request)) => request,
        Err(rejection) => {
            return (
                webauthn_payload_status(&rejection),
                "Invalid WebAuthn response",
            )
                .into_response();
        }
    };

    let Ok(reg_id) = Uuid::parse_str(&request.reg_id) else {
        return (StatusCode::BAD_REQUEST, "Invalid registration ID").into_response();
    };
    let Ok(label) = crate::oauth::client::validate_name(&request.label) else {
        return (StatusCode::BAD_REQUEST, "Invalid security key name").into_response();
    };

    let Some(session_token) = extract_session_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let session_hash = hash_session_token(&session_token);
    let origin = match extract_origin(&headers, webauthn_service.0.as_ref()) {
        Ok(origin) => origin,
        Err(response) => return *response,
    };

    let client = Client::of(&headers);

    match webauthn_service
        .verify_registration(
            reg_id,
            &origin,
            request.response,
            principal.user_id,
            &session_hash,
        )
        .await
    {
        Ok(key) => {
            let mut guard = match AuthorityGuard::acquire(
                &pool,
                &headers,
                principal.user_id,
                Policy::Enrollment,
                auth_state.config().opaque_exchange_timeout_ms(),
            )
            .await
            {
                Ok(guard) => guard,
                Err(status) => return status.into_response(),
            };

            if let Err(response) = refuse_when_full(guard.connection(), principal.user_id).await {
                return response;
            }
            if persist_registered_key(
                guard.connection(),
                principal.user_id,
                &key,
                &label,
                client.ip(),
            )
            .await
            .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            match guard
                .issue_enrolled(&auth_state, Attempt::new(Method::SecurityKey, &client))
                .await
            {
                Ok(cookies) => (StatusCode::NO_CONTENT, cookies).into_response(),
                Err(status) => status.into_response(),
            }
        }
        Err(err) => {
            error!("Failed to finish WebAuthn registration");
            crate::webauthn::exchange::error_response(&err)
        }
    }
}

/// Answers `409` once the account holds the most security keys it may.
async fn refuse_when_full(
    connection: &mut sqlx::PgConnection,
    user: Uuid,
) -> Result<(), axum::response::Response> {
    match SecurityKeyRepo::is_full(connection, user).await {
        Ok(false) => Ok(()),
        Ok(true) => Err((
            StatusCode::CONFLICT,
            "Your account has the most security keys it can hold. Remove one first.",
        )
            .into_response()),
        Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    }
}

/// Saves the verified key, preserved recovery batch and audit atomically with current session authority.
async fn persist_registered_key(
    connection: &mut sqlx::PgConnection,
    user: Uuid,
    key: &SecurityKey,
    label: &str,
    ip: Option<&str>,
) -> anyhow::Result<()> {
    SecurityKeyRepo::create_key(
        &mut *connection,
        user,
        key.cred_id().as_slice(),
        &serde_json::to_vec(key)?,
        label,
        0,
    )
    .await?;
    let batch = mfa_storage::load_mfa_state(&mut *connection, user)
        .await?
        .and_then(|r| r.recovery_batch_id);
    mfa_storage::upsert_mfa_state(&mut *connection, user, MfaState::Enabled, batch).await?;
    sqlx::query("INSERT INTO security_key_audit_log (user_id,credential_id,action,ip_address) VALUES ($1,$2,'register',$3::inet)")
        .bind(user).bind(key.cred_id().as_slice()).bind(ip).execute(&mut *connection).await?;
    Ok(())
}

/// Starts the authentication flow for a `WebAuthn` security key.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/webauthn/authenticate/start",
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Authentication capacity or rate limit exceeded"),
        (status = 200, description = "Authentication challenge generated", body = WebauthnAuthenticateStartResponse),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid authentication request or proof")
    ),
    tag = "auth"
)]
pub async fn authenticate_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    webauthn_service: State<Arc<SecurityKeyService>>,
) -> axum::response::Response {
    let principal = match require_mfa_challenge(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    if let Err(status) = super::super::operations::factor_admission(
        &auth_state,
        &headers,
        &principal.email,
        super::super::RateLimitAction::MfaVerification,
    )
    .await
    {
        return status.into_response();
    }

    let Some(session_token) = extract_session_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let session_hash = hash_session_token(&session_token);
    let origin = match extract_origin(&headers, webauthn_service.0.as_ref()) {
        Ok(origin) => origin,
        Err(response) => return *response,
    };

    match webauthn_service
        .auth_begin(principal.user_id, &origin, &session_hash)
        .await
        .and_then(|(challenge, id)| Ok((challenge_json(&challenge)?, id)))
    {
        Ok((challenge, auth_id)) => (
            StatusCode::OK,
            Json(WebauthnAuthenticateStartResponse {
                auth_id: auth_id.to_string(),
                challenge,
            }),
        )
            .into_response(),
        Err(error) => crate::webauthn::exchange::error_response(&error),
    }
}

/// Finishes the `WebAuthn` authentication flow and upgrades the session.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/webauthn/authenticate/finish",
    request_body = WebauthnAuthenticateFinishRequest,
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 204, description = "Authentication successful"),
        (status = 400, description = "Invalid authentication response"),
        (status = 401, description = "Unauthorized"),
        (status = 413, description = "Payload too large"),
        (status = 429, description = "Terminal MFA challenge exhaustion (mfa_challenge_exhausted)")
    ),
    tag = "auth"
)]
pub async fn authenticate_finish(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    webauthn_service: State<Arc<SecurityKeyService>>,
    payload: Result<Json<WebauthnAuthenticateFinishRequest>, JsonRejection>,
) -> axum::response::Response {
    let principal = match require_mfa_challenge(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let request = match payload {
        Ok(Json(request)) => request,
        Err(rejection) => {
            return super::reject_challenge(
                &pool,
                &headers,
                principal.user_id,
                &auth_state,
                Method::SecurityKey,
                webauthn_payload_status(&rejection),
            )
            .await;
        }
    };

    let Ok(auth_id) = Uuid::parse_str(&request.auth_id) else {
        return super::reject_challenge(
            &pool,
            &headers,
            principal.user_id,
            &auth_state,
            Method::SecurityKey,
            StatusCode::BAD_REQUEST,
        )
        .await;
    };

    let Some(session_token) = extract_session_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let session_hash = hash_session_token(&session_token);
    let Ok(origin) = extract_origin(&headers, webauthn_service.0.as_ref()) else {
        return super::reject_challenge(
            &pool,
            &headers,
            principal.user_id,
            &auth_state,
            Method::SecurityKey,
            StatusCode::BAD_REQUEST,
        )
        .await;
    };

    let client = Client::of(&headers);

    match webauthn_service
        .auth_finish(
            auth_id,
            &origin,
            request.response,
            principal.user_id,
            &session_hash,
        )
        .await
    {
        Ok(proof) => {
            issue_verified_security_key(&headers, &pool, &auth_state, principal.user_id, proof)
                .await
        }
        Err(err) => {
            error!("Failed to finish WebAuthn authentication");
            // Without the cause: a database error can repeat the client address.
            if SecurityKeyRepo::log_audit(
                &pool,
                principal.user_id,
                None,
                "verify_failure",
                client.ip(),
                None,
            )
            .await
            .is_err()
            {
                error!("Could not record a refused WebAuthn authentication");
            }
            let response = crate::webauthn::exchange::error_response(&err);
            if response.status() == StatusCode::BAD_REQUEST {
                super::reject_challenge(
                    &pool,
                    &headers,
                    principal.user_id,
                    &auth_state,
                    Method::SecurityKey,
                    StatusCode::BAD_REQUEST,
                )
                .await
            } else {
                response
            }
        }
    }
}

/// Rechecks the verified credential revision and exact challenge under lifecycle locks.
async fn issue_verified_security_key(
    headers: &HeaderMap,
    pool: &PgPool,
    auth_state: &AuthState,
    user_id: Uuid,
    proof: VerifiedKey,
) -> axum::response::Response {
    let mut guard = match AuthorityGuard::acquire(
        pool,
        headers,
        user_id,
        Policy::Challenge,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    let client = Client::of(headers);
    let attempt = Attempt::new(Method::SecurityKey, &client);

    let current = sqlx::query_as::<_, (Uuid, Vec<u8>)>(
        "SELECT user_id,public_key FROM security_keys WHERE credential_id=$1 FOR SHARE",
    )
    .bind(&proof.id)
    .fetch_optional(guard.connection())
    .await;
    match current {
        Ok(Some((owner, key)))
            if owner == user_id
                && owner == proof.user
                && <[u8; 32]>::from(sha2::Sha256::digest(&key)) == proof.fingerprint => {}
        Ok(_) => {
            return super::commit_challenge_rejection(guard, attempt, StatusCode::UNAUTHORIZED)
                .await;
        }
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    match guard
        .issue_full(auth_state, attempt, ProvedAt::Earlier(proof.before))
        .await
    {
        Ok(cookies) => (StatusCode::NO_CONTENT, cookies).into_response(),
        Err(status) => status.into_response(),
    }
}

/// Extract and normalize the browser `Origin` for `WebAuthn` MFA flows.
///
/// The origin must be explicitly configured for the security-key service and
/// is bound to the in-progress challenge state.
fn extract_origin(
    headers: &HeaderMap,
    webauthn_service: &SecurityKeyService,
) -> Result<String, HandlerError> {
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            Box::new((StatusCode::BAD_REQUEST, "Missing Origin header").into_response())
        })?;

    webauthn_service
        .match_origin(origin)
        .ok_or_else(|| Box::new((StatusCode::BAD_REQUEST, "Origin not allowed").into_response()))
}

/// Deletes a registered `WebAuthn` security key.
///
/// Side Effects:
/// - Disables MFA (`MfaState::Disabled`) if this was the last security key AND no TOTP is configured.
/// - Logs an audit event.
#[utoipa::path(
    delete,
    path = "/v1/me/mfa/webauthn/{credential_id}",
    params(
        ("credential_id" = String, Path, description = "Hex-encoded credential ID")
    ),
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 204, description = "Security key deleted successfully"),
        (status = 400, description = "Invalid credential id"),
        (status = 401, description = "Unauthorized or full session requires recent authentication"),
        (status = 404, description = "Security key not found")
    ),
    tag = "me"
)]
pub async fn delete_key(
    Path(credential_id_hex): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
) -> axum::response::Response {
    let principal = match require_any_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    // WebAuthn credential IDs have at most 1023 bytes.
    let credential_id_hex = credential_id_hex.trim();
    if credential_id_hex.len() > 2046 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(credential_id) = hex::decode(credential_id_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let mut guard = match AuthorityGuard::acquire(
        &pool,
        &headers,
        principal.user_id,
        Policy::Enrollment,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    let result = sqlx::query("DELETE FROM security_keys WHERE user_id=$1 AND credential_id=$2")
        .bind(principal.user_id)
        .bind(&credential_id)
        .execute(guard.connection())
        .await;
    match result {
        Ok(result) if result.rows_affected() == 1 => {}
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let remaining = sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM security_keys WHERE user_id=$1) OR EXISTS(SELECT 1 FROM totp_credentials WHERE user_id=$1 AND confirmed_at IS NOT NULL)").bind(principal.user_id).fetch_one(guard.connection()).await;
    match remaining {
        Ok(true) => {}
        Ok(false) => {
            if mfa_storage::upsert_mfa_state(
                guard.connection(),
                principal.user_id,
                MfaState::Disabled,
                None,
            )
            .await
            .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    if sqlx::query("INSERT INTO security_key_audit_log (user_id,action,ip_address) VALUES ($1,'delete',$2::inet)").bind(principal.user_id).bind(extract_client_ip(&headers)).execute(guard.connection()).await.is_err() || guard.commit().await.is_err() { return StatusCode::SERVICE_UNAVAILABLE.into_response(); }
    StatusCode::NO_CONTENT.into_response()
}
