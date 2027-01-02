//! Passkey (`WebAuthn`) handlers for authenticated user self-service.
//!
//! This module provides endpoints for users to register, list, and delete
//! passkeys. It integrates with the OPAQUE authentication system and
//! requires a fresh zero token for sensitive registration actions.

use crate::api::{email::notice::Notice, timestamp::rfc3339};
use admission_token::AdmissionPurpose;
use axum::{
    Json,
    extract::{Extension, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use service_utils::request_id::RequestId;
use sqlx::{PgConnection, PgPool, Row};
use std::sync::Arc;
use tracing::{error, info, warn};
use utoipa::ToSchema;
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, RegisterPublicKeyCredential};

use super::{
    AdmissionVerifier,
    auth::{
        AuthState, Client, RateLimitAction,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS},
        extract_client_ip, hash_session_token, operator_enabled,
        principal::{Principal, reauthentication_required, require_auth},
        providers::entry::first_credential_allowed,
        security_notice,
        session::extract_session_token,
    },
    verify_token, webauthn_payload_status,
};
use crate::webauthn::{
    PasskeyRegistrationError, PasskeyRepo, PasskeyService, exchange::challenge_json,
    serialize_passkey,
};

const ZERO_TOKEN_HEADER: &str = "x-permesi-zero-token";
type HandlerError = Box<axum::response::Response>;

struct RegisterFinishContext {
    user_id: Uuid,
    request_id: String,
    reg_id: Uuid,
    reg_response: RegisterPublicKeyCredential,
    origin: String,
    session_hash: Vec<u8>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyRegisterOptionsResponse {
    pub reg_id: String,
    pub challenge: serde_json::Value,
    pub preview_mode: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRegisterFinishRequest {
    pub reg_id: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.create()`.
    #[schema(value_type = Object)]
    pub response: RegisterPublicKeyCredential,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyRegisterFinishResponse {
    pub stored: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyCredentialSummary {
    pub id: String,
    pub label: Option<String>,
    pub created_at: Option<String>,
    pub last_used_at: Option<String>,
    /// Whether it opens the admin pages of this instance for the account.
    pub trusted: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyCredentialListResponse {
    pub preview_mode: bool,
    pub credentials: Vec<PasskeyCredentialSummary>,
}

#[utoipa::path(
    post,
    path = "/v1/me/webauthn/register/options",
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=account`.")
    ),
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Authentication capacity or rate limit exceeded"),
        (status = 200, description = "Passkey registration options", body = PasskeyRegisterOptionsResponse),
        (status = 409, description = "The account has the most passkeys it can hold"),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Unauthorized or recent authentication required"),
        (status = 429, description = "Rate limited")
    ),
    tag = "me"
)]
/// Generate passkey registration options for the current user.
///
/// Requires a full session and a valid zero token; binds the challenge to the
/// current session and validates the request Origin before issuing options.
pub async fn register_options(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    passkey_service: State<Arc<PasskeyService>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    if let Err(refused) = may_add_passkey(&headers, &pool, &principal).await {
        return *refused;
    }

    let request_id = request_id.to_string();
    info!(
        user_id = %principal.user_id,
        request_id = %request_id,
        "passkey register options requested"
    );

    if let Err(response) = enforce_rate_limits(&headers, &auth_state, &principal.email).await {
        warn!(
            user_id = %principal.user_id,
            request_id = %request_id,
            "passkey register options rate limited"
        );
        return *response;
    }

    if let Err(response) = require_zero_token(&headers, &admission).await {
        warn!(
            user_id = %principal.user_id,
            request_id = %request_id,
            "passkey register options rejected: zero token"
        );
        return *response;
    }

    let origin = match extract_origin(&headers, &passkey_service) {
        Ok(origin) => origin,
        Err(response) => return *response,
    };

    let Some(session_token) = extract_session_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let session_hash = hash_session_token(&session_token);

    // Refused before the authenticator creates a credential that could not be saved.
    if let Err(response) = refuse_when_full(&*pool, principal.user_id).await {
        return *response;
    }

    let display_name = match fetch_display_name(&pool, principal.user_id).await {
        Ok(name) => name.unwrap_or_else(|| principal.email.clone()),
        Err(err) => {
            error!(
                user_id = %principal.user_id,
                request_id = %request_id,
                "failed to load display name for passkey options: {err}"
            );
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    match passkey_service
        .register_begin(
            principal.user_id,
            &principal.email,
            &display_name,
            session_hash,
            &origin,
        )
        .await
        .and_then(|(id, challenge)| Ok((id, challenge_json(&challenge)?)))
    {
        Ok((reg_id, challenge)) => (
            StatusCode::OK,
            Json(PasskeyRegisterOptionsResponse {
                reg_id: reg_id.to_string(),
                challenge,
                preview_mode: passkey_service.config().preview_mode(),
            }),
        )
            .into_response(),
        Err(err) => {
            error!(
                user_id = %principal.user_id,
                request_id = %request_id,
                "failed to start passkey registration: {err}"
            );
            crate::webauthn::exchange::error_response(&err)
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/me/webauthn/register/finish",
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=account`.")
    ),
    request_body = PasskeyRegisterFinishRequest,
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Authentication capacity or rate limit exceeded"),
        (status = 200, description = "Passkey registration finished", body = PasskeyRegisterFinishResponse),
        (status = 409, description = "The account has the most passkeys it can hold"),
        (status = 400, description = "Invalid registration response"),
        (status = 401, description = "Unauthorized or recent authentication required"),
        (status = 413, description = "Payload too large"),
        (status = 429, description = "Rate limited")
    ),
    tag = "me"
)]
/// Verify and finalize passkey registration for the current user.
///
/// Requires a full session and a valid zero token; consumes the one-time
/// challenge and never persists credentials while preview mode is enabled.
pub async fn register_finish(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    passkey_service: State<Arc<PasskeyService>>,
    payload: Result<Json<PasskeyRegisterFinishRequest>, JsonRejection>,
) -> impl IntoResponse {
    let context = match load_register_finish_context(
        &headers,
        request_id,
        &pool,
        &auth_state,
        &admission,
        &passkey_service,
        payload,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return *response,
    };

    let finish_result = passkey_service
        .register_finish(
            context.reg_id,
            context.user_id,
            &context.session_hash,
            &context.origin,
            context.reg_response,
        )
        .await;

    match finish_result {
        Ok(passkey) => {
            let preview = passkey_service.config().preview_mode();
            if preview {
                return (
                    StatusCode::OK,
                    Json(PasskeyRegisterFinishResponse {
                        stored: false,
                        warning: Some(
                            "Preview mode: passkey was verified but not stored".to_string(),
                        ),
                    }),
                )
                    .into_response();
            }

            if let Err(response) = store(
                &pool,
                &auth_state,
                &headers,
                context.user_id,
                &context.request_id,
                &passkey,
            )
            .await
            {
                return *response;
            }
            (
                StatusCode::OK,
                Json(PasskeyRegisterFinishResponse {
                    stored: true,
                    warning: None,
                }),
            )
                .into_response()
        }
        Err(err) => {
            warn!(
                user_id = %context.user_id,
                request_id = %context.request_id,
                "passkey registration failed"
            );
            let response = match err {
                PasskeyRegistrationError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Authentication temporarily unavailable",
                ),
                PasskeyRegistrationError::NotFound
                | PasskeyRegistrationError::Expired
                | PasskeyRegistrationError::UserMismatch
                | PasskeyRegistrationError::SessionMismatch
                | PasskeyRegistrationError::OriginMismatch => {
                    (StatusCode::BAD_REQUEST, "Registration session invalid")
                }
                PasskeyRegistrationError::Webauthn(_) => {
                    (StatusCode::BAD_REQUEST, "Registration verification failed")
                }
            };
            response.into_response()
        }
    }
}

/// Stores a verified passkey, if the locked account and session may still add one. The mail about a
/// first passkey is part of the same transaction, because only the provider vouched for that person.
async fn store(
    pool: &PgPool,
    auth: &AuthState,
    headers: &HeaderMap,
    user: Uuid,
    request_id: &str,
    passkey: &Passkey,
) -> Result<(), HandlerError> {
    let unavailable = || Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response());
    let config = auth.config();
    let timeout = config.opaque_exchange_timeout_ms();
    let (mut guard, first) = AuthorityGuard::acquire_for_passkey(pool, headers, user, timeout)
        .await
        .map_err(|status| Box::new(status.into_response()))?;
    persist_passkey(
        guard.connection(),
        user,
        passkey,
        request_id,
        extract_client_ip(headers).as_deref(),
    )
    .await?;
    let queued = if first {
        let queued =
            security_notice::queue(guard.connection(), config, user, &Notice::PasskeyAdded).await;
        Some(queued.map_err(|err| {
            error!("Failed to queue the notice about a first passkey: {err}");
            unavailable()
        })?)
    } else {
        None
    };
    guard.commit().await.map_err(|_| unavailable())?;
    if let Some(queued) = queued {
        queued.committed(config);
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/v1/me/webauthn/credentials",
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 200, description = "Registered passkeys", body = PasskeyCredentialListResponse),
        (status = 401, description = "Unauthorized")
    ),
    tag = "me"
)]
/// List registered passkeys for the current user.
///
/// Returns an empty list in preview mode; requires a full session.
pub async fn list_credentials(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    passkey_service: State<Arc<PasskeyService>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let request_id = request_id.to_string();
    info!(
        user_id = %principal.user_id,
        request_id = %request_id,
        "passkey list requested"
    );

    if passkey_service.config().preview_mode() {
        return (
            StatusCode::OK,
            Json(PasskeyCredentialListResponse {
                preview_mode: true,
                credentials: Vec::new(),
            }),
        )
            .into_response();
    }

    let operator = match operator_enabled(&pool, principal.user_id).await {
        Ok(operator) => operator,
        Err(err) => {
            error!("Failed to read the operator role: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    match PasskeyRepo::list_user_passkeys(&pool, principal.user_id).await {
        Ok(rows) => {
            let credentials = rows
                .into_iter()
                .map(|row| PasskeyCredentialSummary {
                    id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(row.credential_id),
                    label: row.label,
                    created_at: Some(rfc3339(row.created_at)),
                    last_used_at: row.last_used_at.map(rfc3339),
                    trusted: operator && row.trusted_at.is_some(),
                })
                .collect::<Vec<_>>();
            (
                StatusCode::OK,
                Json(PasskeyCredentialListResponse {
                    preview_mode: false,
                    credentials,
                }),
            )
                .into_response()
        }
        Err(err) => {
            error!(
                user_id = %principal.user_id,
                request_id = %request_id,
                "passkey list failed: {err}"
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    delete,
    path = "/v1/me/webauthn/credentials/{credential_id}",
    params(("credential_id" = String, Path, description = "Base64url credential id")),
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=account`.")
    ),
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 204, description = "Passkey deleted"),
        (status = 400, description = "Invalid credential id or missing zero token"),
        (status = 401, description = "Unauthorized or recent authentication required"),
        (status = 404, description = "Not found"),
        (status = 409, description = "The only passkey that opens the admin pages for this operator, or the only way to sign in")
    ),
    tag = "me"
)]
/// Delete a registered passkey by credential id.
///
/// Requires a full session and a valid zero token; not supported in preview mode. An enabled
/// operator keeps the last passkey that opens the admin pages.
pub async fn delete_credential(
    Path(credential_id_b64): Path<String>,
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    passkey_service: State<Arc<PasskeyService>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let request_id = request_id.to_string();
    info!(
        user_id = %principal.user_id,
        request_id = %request_id,
        "passkey delete requested"
    );

    if let Err(response) = require_zero_token(&headers, &admission).await {
        warn!(
            user_id = %principal.user_id,
            request_id = %request_id,
            "passkey delete rejected: zero token"
        );
        return *response;
    }

    if passkey_service.config().preview_mode() {
        warn!(
            user_id = %principal.user_id,
            request_id = %request_id,
            "passkey delete not supported in preview mode"
        );
        return StatusCode::NOT_FOUND.into_response();
    }

    let credential_id = match decode_credential_id(&credential_id_b64) {
        Ok(id) => id,
        Err(response) => return *response,
    };

    let mut guard = match AuthorityGuard::acquire_recent_full(
        &pool,
        &headers,
        principal.user_id,
        auth_state.config().opaque_exchange_timeout_ms(),
        FACTOR_RECENT_AUTH_SECONDS,
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    match is_last_trusted(guard.connection(), principal.user_id, &credential_id).await {
        Ok(false) => {}
        Ok(true) => {
            return (
                StatusCode::CONFLICT,
                "This passkey opens the admin pages and is the only one that does",
            )
                .into_response();
        }
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    match is_only_way_in(guard.connection(), principal.user_id, &credential_id).await {
        Ok(false) => {}
        Ok(true) => {
            return (
                StatusCode::CONFLICT,
                "This passkey is the only way to sign in to this account",
            )
                .into_response();
        }
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let deleted = sqlx::query("DELETE FROM passkeys WHERE user_id=$1 AND credential_id=$2")
        .bind(principal.user_id)
        .bind(&credential_id)
        .execute(guard.connection())
        .await;
    match deleted {
        Ok(result) if result.rows_affected() == 1 => {}
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    if sqlx::query(
        "INSERT INTO passkey_audit_log (user_id,action,ip_address) VALUES ($1,'delete',$2::inet)",
    )
    .bind(principal.user_id)
    .bind(extract_client_ip(&headers))
    .execute(guard.connection())
    .await
    .is_err()
        || guard.commit().await.is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Refuses to start adding a passkey without a recent password or passkey, except for the first one
/// of an account that came in with a provider a moment ago. The locked session decides again
/// before anything is stored.
async fn may_add_passkey(
    headers: &HeaderMap,
    pool: &PgPool,
    principal: &Principal,
) -> Result<(), HandlerError> {
    if principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS) {
        return Ok(());
    }
    let session = extract_session_token(headers).map(|token| hash_session_token(&token));
    match first_credential_allowed(pool, principal.user_id, &session.unwrap_or_default()).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(Box::new(reauthentication_required())),
        Err(_) => Err(Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())),
    }
}

/// Whether the account would be left without any way to sign in now. A provider that operators turned
/// off is none. The caller holds its lock.
async fn is_only_way_in(
    connection: &mut PgConnection,
    user: Uuid,
    credential: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM users WHERE id=$1 AND opaque_registration_record IS NULL)
            AND NOT EXISTS (SELECT FROM user_identities i JOIN identity_providers p USING (provider)
                WHERE i.user_id=$1 AND p.enabled)
            AND NOT EXISTS (SELECT FROM passkeys WHERE user_id=$1 AND credential_id<>$2)",
    )
    .bind(user)
    .bind(credential)
    .fetch_one(connection)
    .await
}

/// Whether an enabled operator would lose the only passkey that opens the admin pages. The caller
/// holds the lock of the account, so that two removals cannot both find the other one left.
async fn is_last_trusted(
    connection: &mut PgConnection,
    user: Uuid,
    credential: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM platform_operators WHERE user_id=$1 AND enabled)
            AND EXISTS (SELECT FROM passkeys WHERE user_id=$1 AND credential_id=$2 AND trusted_at IS NOT NULL)
            AND NOT EXISTS (SELECT FROM passkeys WHERE user_id=$1 AND credential_id<>$2 AND trusted_at IS NOT NULL)",
    )
    .bind(user)
    .bind(credential)
    .fetch_one(connection)
    .await
}

fn extract_origin(
    headers: &HeaderMap,
    passkey_service: &PasskeyService,
) -> Result<String, HandlerError> {
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            Box::new((StatusCode::BAD_REQUEST, "Missing Origin header").into_response())
        })?;

    passkey_service
        .match_origin(origin)
        .ok_or_else(|| Box::new((StatusCode::BAD_REQUEST, "Origin not allowed").into_response()))
}

async fn load_register_finish_context(
    headers: &HeaderMap,
    request_id: RequestId,
    pool: &PgPool,
    auth_state: &AuthState,
    admission: &AdmissionVerifier,
    passkey_service: &PasskeyService,
    payload: Result<Json<PasskeyRegisterFinishRequest>, JsonRejection>,
) -> Result<RegisterFinishContext, HandlerError> {
    let principal = match require_auth(headers, pool).await {
        Ok(principal) => principal,
        Err(status) => return Err(Box::new(status.into_response())),
    };
    may_add_passkey(headers, pool, &principal).await?;

    let request_id = request_id.to_string();
    info!(
        user_id = %principal.user_id,
        request_id = %request_id,
        "passkey register finish requested"
    );

    let (reg_id, reg_response) = parse_register_finish(payload)?;

    if let Err(response) = enforce_rate_limits(headers, auth_state, &principal.email).await {
        warn!(
            user_id = %principal.user_id,
            request_id = %request_id,
            "passkey register finish rate limited"
        );
        return Err(response);
    }

    if let Err(response) = require_zero_token(headers, admission).await {
        warn!(
            user_id = %principal.user_id,
            request_id = %request_id,
            "passkey register finish rejected: zero token"
        );
        return Err(response);
    }

    let origin = extract_origin(headers, passkey_service)?;

    let Some(session_token) = extract_session_token(headers) else {
        return Err(Box::new(StatusCode::UNAUTHORIZED.into_response()));
    };
    let session_hash = hash_session_token(&session_token);

    Ok(RegisterFinishContext {
        user_id: principal.user_id,
        request_id,
        reg_id,
        reg_response,
        origin,
        session_hash,
    })
}

/// Unpacks the extracted finish body after the session and recent-auth checks, so an
/// unauthenticated caller still gets 401 before any 400 or 413 about the body.
fn parse_register_finish(
    payload: Result<Json<PasskeyRegisterFinishRequest>, JsonRejection>,
) -> Result<(Uuid, RegisterPublicKeyCredential), HandlerError> {
    let Json(request) = payload.map_err(|rejection| {
        Box::new((webauthn_payload_status(&rejection), "Invalid payload").into_response())
    })?;

    let reg_id = Uuid::parse_str(request.reg_id.trim()).map_err(|_| {
        Box::new((StatusCode::BAD_REQUEST, "Invalid registration ID").into_response())
    })?;

    Ok((reg_id, request.response))
}

/// Persists a verified credential and audit in the current-session lifecycle transaction.
async fn persist_passkey(
    connection: &mut PgConnection,
    user_id: Uuid,
    passkey: &Passkey,
    request_id: &str,
    ip: Option<&str>,
) -> Result<(), HandlerError> {
    refuse_when_full(&mut *connection, user_id).await?;
    let data = serialize_passkey(passkey)
        .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
    let result = sqlx::query("INSERT INTO passkeys (credential_id,user_id,passkey_data) VALUES ($1,$2,$3) ON CONFLICT (credential_id) DO NOTHING")
        .bind(passkey.cred_id().as_slice()).bind(user_id).bind(data).execute(&mut *connection).await.map_err(|_|Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
    if result.rows_affected() != 1 {
        warn!(
            request_id,
            "passkey registration rejected: credential already exists"
        );
        return Err(Box::new(
            (StatusCode::BAD_REQUEST, "Passkey already registered").into_response(),
        ));
    }
    sqlx::query("INSERT INTO passkey_audit_log (user_id,credential_id,action,ip_address) VALUES ($1,$2,'register',$3::inet)")
        .bind(user_id).bind(passkey.cred_id().as_slice()).bind(ip).execute(&mut *connection).await.map_err(|_|Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
    Ok(())
}

/// Answers `409` once the account holds the most passkeys it may.
async fn refuse_when_full<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> Result<(), HandlerError> {
    match PasskeyRepo::is_full(executor, user_id).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(Box::new(
            (
                StatusCode::CONFLICT,
                "Your account has the most passkeys it can hold. Remove one first.",
            )
                .into_response(),
        )),
        Err(_) => Err(Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())),
    }
}

fn decode_credential_id(encoded: &str) -> Result<Vec<u8>, HandlerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(Box::new(
            (StatusCode::BAD_REQUEST, "Invalid credential id").into_response(),
        ));
    }

    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| Box::new((StatusCode::BAD_REQUEST, "Invalid credential id").into_response()))
}

/// Requires a token that was requested for a change to the own account.
async fn require_zero_token(
    headers: &HeaderMap,
    admission: &AdmissionVerifier,
) -> Result<(), HandlerError> {
    let Some(zero_token) = headers
        .get(ZERO_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
    else {
        return Err(Box::new(
            (StatusCode::BAD_REQUEST, "Missing zero token").into_response(),
        ));
    };

    if verify_token(admission, &zero_token, AdmissionPurpose::Account).await {
        Ok(())
    } else {
        Err(Box::new(
            (StatusCode::BAD_REQUEST, "Invalid token").into_response(),
        ))
    }
}

async fn enforce_rate_limits(
    headers: &HeaderMap,
    auth_state: &AuthState,
    email: &str,
) -> Result<(), HandlerError> {
    let client = Client::of(headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_ip(client.ip(), RateLimitAction::WebauthnEnrollment)
        .await
        .refusal()
    {
        return Err(Box::new(refused.into_response()));
    }

    if let Some(refused) = auth_state
        .rate_limiter()
        .check_email(email, RateLimitAction::WebauthnEnrollment)
        .await
        .refusal()
    {
        return Err(Box::new(refused.into_response()));
    }

    Ok(())
}

async fn fetch_display_name(pool: &PgPool, user_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    let row = sqlx::query("SELECT display_name FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.and_then(|row| row.try_get("display_name").ok()))
}

#[cfg(test)]
mod tests;
