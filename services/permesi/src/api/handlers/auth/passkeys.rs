//! Passkey login endpoints.
//!
//! Flow Overview:
//! 1) Validate zero-token + rate limits, then generate a passkey authentication challenge.
//! 2) Store the authentication state with a short TTL.
//! 3) Verify the authenticator response and mint a session like password login.
//!
//! Security boundaries:
//! - Origin and RP ID validation are enforced on every request.
//! - Authentication challenges are single-use and expire quickly.
//! - Authenticated exchange time must follow the account containment cutoff, even
//!   when consumption preceded suspension and identity validation follows recovery.
//! - Passkey data and raw `WebAuthn` payloads are never logged.

use super::known_browser::remember;
use crate::api::handlers::{
    AdmissionVerifier,
    auth::{
        AuthState, RateLimitAction,
        activity::{self, Attempt, Method, Owed, Unsuccessful},
        mfa::{self, MfaState},
        session::session_cookie_with_ttl,
        storage::{
            FirstFactor, SignIn, insert_login_session_on, insert_mfa_bootstrap_session_on,
            insert_mfa_challenge_session_on,
        },
        utils::Client,
        zero_token::{require_zero_token, zero_token_error_response},
    },
    webauthn_payload_status,
};
use crate::webauthn::{
    PasskeyCredential, PasskeyService, deserialize_passkey, exchange::challenge_json,
    serialize_passkey,
};
use admission_token::AdmissionPurpose;
use axum::{
    Json,
    extract::{Extension, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::IntoResponse,
};
use serde::{Deserialize, Serialize};
use service_utils::request_id::RequestId;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::sync::Arc;
use tracing::{error, info, warn};
use utoipa::ToSchema;
use uuid::Uuid;
use webauthn_rs::prelude::{AuthenticationResult, Passkey, PublicKeyCredential};

type HandlerError = Box<axum::response::Response>;

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasskeyLoginStartRequest {}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyLoginStartResponse {
    pub auth_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyLoginFinishRequest {
    pub auth_id: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub response: PublicKeyCredential,
}

#[utoipa::path(
    post,
    path = "/v1/auth/passkey/login/start",
    request_body = PasskeyLoginStartRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=login`.")
    ),
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 200, description = "Passkey login started", body = PasskeyLoginStartResponse),
        (status = 400, description = "Invalid request"),
        (status = 429, description = "Rate limited")
    ),
    tag = "auth"
)]
/// Start passkey login by issuing an authentication challenge.
pub async fn passkey_login_start(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    passkey_service: State<Arc<PasskeyService>>,
    payload: Option<Json<PasskeyLoginStartRequest>>,
) -> impl IntoResponse {
    let request_id = request_id.to_string();
    let Some(Json(_request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response();
    };

    let client = Client::of(&headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::PasskeyLogin)
        .await
    {
        return refused.into_response();
    }
    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Login).await {
        let (status, message) = zero_token_error_response(&err);
        return (status, message).into_response();
    }

    if passkey_service.config().preview_mode() {
        return (
            StatusCode::BAD_REQUEST,
            "Passkey login is unavailable in preview mode".to_string(),
        )
            .into_response();
    }

    let origin = match extract_origin(&headers, &passkey_service) {
        Ok(origin) => origin,
        Err(response) => return *response,
    };

    info!(
        request_id = %request_id,
        "passkey login start requested"
    );

    match passkey_service
        .auth_begin_for_ip(&origin, client.ip())
        .await
        .and_then(|(id, challenge)| Ok((id, challenge_json(&challenge)?)))
    {
        Ok((auth_id, challenge)) => (
            StatusCode::OK,
            Json(PasskeyLoginStartResponse {
                auth_id: auth_id.to_string(),
                challenge,
            }),
        )
            .into_response(),
        Err(err) => {
            error!(
                request_id = %request_id,
                "failed to start passkey login: {err}"
            );
            crate::webauthn::exchange::error_response(&err)
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/auth/passkey/login/finish",
    request_body = PasskeyLoginFinishRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=login`.")
    ),
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 204, description = "Passkey login finished"),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Unauthorized"),
        (status = 413, description = "Payload too large"),
        (status = 429, description = "Rate limited")
    ),
    tag = "auth"
)]
/// Finish passkey login and issue a session cookie.
pub async fn passkey_login_finish(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    passkey_service: State<Arc<PasskeyService>>,
    payload: Result<Json<PasskeyLoginFinishRequest>, JsonRejection>,
) -> impl IntoResponse {
    let request_id = request_id.to_string();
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

    let client = Client::of(&headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::PasskeyLogin)
        .await
    {
        return refused.into_response();
    }

    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Login).await {
        let (status, message) = zero_token_error_response(&err);
        return (status, message).into_response();
    }

    let origin = match extract_origin(&headers, &passkey_service) {
        Ok(origin) => origin,
        Err(response) => return *response,
    };

    if passkey_service.config().preview_mode() {
        return (
            StatusCode::BAD_REQUEST,
            "Passkey login unavailable".to_string(),
        )
            .into_response();
    }

    let Ok(auth_id) = Uuid::parse_str(&request.auth_id) else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid authentication id".to_string(),
        )
            .into_response();
    };

    let mut attributed = None;
    let (user_id, auth_result, mut guard) = match verify_passkey_assertion(
        &pool,
        &passkey_service,
        &Ceremony {
            auth_id,
            origin: &origin,
            request_id: &request_id,
            timeout_ms: auth_state.config().opaque_exchange_timeout_ms(),
        },
        request.response,
        &mut attributed,
    )
    .await
    {
        Ok(verified) => verified,
        Err(response) => {
            if response.status() == StatusCode::UNAUTHORIZED {
                record_refusal(&pool, &auth_state, attributed, &client).await;
            }
            return *response;
        }
    };

    if let Err(response) =
        update_passkey_after_auth(&mut guard, user_id, &auth_result, &request_id, &client).await
    {
        return *response;
    }

    let Ok(sign_in) = SignIn::begun(FirstFactor::Local)
        .replacing(&mut guard, &headers)
        .await
    else {
        return login_storage_error();
    };
    let attempt = Attempt::new(Method::Passkey, &client);
    issue_session_for_user(&auth_state, &pool, user_id, guard, attempt, sign_in).await
}

/// One pending login ceremony and the limits it is verified under.
struct Ceremony<'a> {
    auth_id: Uuid,
    origin: &'a str,
    request_id: &'a str,
    timeout_ms: i64,
}

/// Resolve a discoverable credential and verify its proof before trusting its user handle.
///
/// Every pre-verification failure consumes the pending challenge. Account status is checked
/// only after `webauthn-rs` has authenticated the stored credential, so untrusted assertion
/// fields cannot select a session identity or disclose whether an account is active.
/// `attributed` names the account of a stored credential, for the record of a refused attempt.
async fn verify_passkey_assertion(
    pool: &PgPool,
    passkey_service: &PasskeyService,
    ceremony: &Ceremony<'_>,
    auth_response: PublicKeyCredential,
    attributed: &mut Option<Uuid>,
) -> Result<(Uuid, AuthenticationResult, Transaction<'static, Postgres>), HandlerError> {
    let Ceremony {
        auth_id,
        origin,
        request_id,
        timeout_ms,
    } = *ceremony;
    let (authentication, created_at) = passkey_service
        .consume_authentication(auth_id, origin)
        .await
        .map_err(|error| {
            Box::new(
                match error {
                    crate::webauthn::PasskeyAuthenticationError::Unavailable => {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                    _ => StatusCode::UNAUTHORIZED,
                }
                .into_response(),
            )
        })?;
    let (user_id, credential_id) =
        match passkey_service.identify_authentication(origin, &auth_response) {
            Ok(identifiers) => identifiers,
            Err(err) => {
                warn!(request_id = %request_id, "passkey identification failed: {err}");
                return Err(Box::new(
                    (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response(),
                ));
            }
        };

    let mut guard = super::operations::begin_issuance(pool, timeout_ms)
        .await
        .map_err(|_| Box::new(login_storage_error()))?;
    // Serialize identity writers before credential locks; login history must not upgrade shared locks.
    let status = sqlx::query_scalar::<_, String>(
        "SELECT status::text FROM users WHERE id=$1 AND authentication_not_before<$2
             AND own_sign_in_allowed(id) FOR NO KEY UPDATE",
    )
    .bind(user_id)
    .bind(created_at)
    .fetch_optional(&mut *guard)
    .await
    .map_err(|_| Box::new(login_storage_error()))?;
    let row = sqlx::query_as::<_, PasskeyCredential>(
        "SELECT * FROM passkeys WHERE user_id=$1 AND credential_id=$2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(&credential_id)
    .fetch_optional(&mut *guard)
    .await
    .map_err(|_| Box::new(login_storage_error()))?;
    let Some(passkey_row) = row else {
        return Err(Box::new(
            (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response(),
        ));
    };
    *attributed = Some(user_id);
    let passkey = match decode_stored_passkey(user_id, request_id, &passkey_row.passkey_data) {
        Ok(passkey) => passkey,
        Err(response) => {
            return Err(response);
        }
    };
    let auth_result = passkey_service
        .verify_consumed_authentication(origin, &auth_response, authentication, &passkey)
        .map_err(|err| {
            warn!(request_id = %request_id, "passkey login failed: {err:?}");
            Box::new((StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response())
        })?;

    if status.as_deref() != Some("active") {
        return Err(Box::new(
            (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response(),
        ));
    }
    Ok((user_id, auth_result, guard))
}

/// Counts a refused assertion after its transaction has ended. The login is refused whether or
/// not this succeeds, so a storage failure is only reported.
async fn record_refusal(
    pool: &PgPool,
    auth_state: &AuthState,
    user: Option<Uuid>,
    client: &Client,
) {
    let attempt = Attempt::new(Method::Passkey, client);
    let recorded = async {
        let timeout = auth_state.config().opaque_exchange_timeout_ms();
        let mut tx = super::operations::begin(pool, timeout).await?;
        activity::count_unsuccessful(&mut tx, user, attempt, Unsuccessful::Failed).await?;
        tx.commit().await?;
        anyhow::Ok(())
    };
    if recorded.await.is_err() {
        error!("failed to record a refused passkey login");
    }
}

/// Emits a value-free dependency error without retaining SQL or credential diagnostics.
fn login_storage_error() -> axum::response::Response {
    tracing::error!("passkey login storage unavailable");
    (StatusCode::SERVICE_UNAVAILABLE, "Login unavailable").into_response()
}

fn decode_stored_passkey(
    user_id: Uuid,
    request_id: &str,
    passkey_data: &[u8],
) -> Result<Passkey, HandlerError> {
    deserialize_passkey(passkey_data).map_err(|err| {
        error!(
            user_id = %user_id,
            request_id = %request_id,
            "failed to decode stored passkey: {err}"
        );
        Box::new(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed".to_string(),
            )
                .into_response(),
        )
    })
}

fn encode_updated_passkey(
    user_id: Uuid,
    request_id: &str,
    passkey: &Passkey,
) -> Result<Vec<u8>, HandlerError> {
    serialize_passkey(passkey).map_err(|err| {
        error!(
            user_id = %user_id,
            request_id = %request_id,
            "failed to serialize updated passkey: {err}"
        );
        Box::new(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed".to_string(),
            )
                .into_response(),
        )
    })
}

/// Updates the locked credential using the same transaction as subsequent session issuance.
async fn update_passkey_after_auth(
    connection: &mut PgConnection,
    user_id: Uuid,
    auth_result: &AuthenticationResult,
    request_id: &str,
    client: &Client,
) -> Result<(), HandlerError> {
    record_passkey_use(connection, user_id, auth_result, request_id, client).await?;
    info!(
        user_id = %user_id,
        request_id = %request_id,
        "passkey login verified"
    );
    Ok(())
}

/// Saves the counter of a verified passkey and records the use. The caller locked the account and
/// commits, so a refused operation leaves no trace of a successful proof.
pub(super) async fn record_passkey_use(
    connection: &mut PgConnection,
    user_id: Uuid,
    auth_result: &AuthenticationResult,
    request_id: &str,
    client: &Client,
) -> Result<(), HandlerError> {
    let credential_id = auth_result.cred_id().as_slice();
    let passkey_row = sqlx::query_as::<_, PasskeyCredential>(
        "SELECT * FROM passkeys WHERE user_id=$1 AND credential_id=$2",
    )
    .bind(user_id)
    .bind(credential_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(|_| Box::new(login_storage_error()))?;
    let mut passkey = decode_stored_passkey(user_id, request_id, &passkey_row.passkey_data)?;

    let updated = passkey.update_credential(auth_result).unwrap_or(false);

    if updated {
        let encoded = encode_updated_passkey(user_id, request_id, &passkey)?;
        sqlx::query(
            "UPDATE passkeys SET passkey_data=$1,last_used_at=NOW() WHERE credential_id=$2",
        )
        .bind(encoded)
        .bind(credential_id)
        .execute(&mut *connection)
        .await
        .map_err(|_| Box::new(login_storage_error()))?;
    } else {
        sqlx::query("UPDATE passkeys SET last_used_at=NOW() WHERE credential_id=$1")
            .bind(credential_id)
            .execute(&mut *connection)
            .await
            .map_err(|_| Box::new(login_storage_error()))?;
    }

    // The audit FK locks the credential too: use this connection to avoid waiting
    // on our own FOR UPDATE lock through a second pool connection.
    sqlx::query("INSERT INTO passkey_audit_log (user_id,credential_id,action,ip_address) VALUES ($1,$2,'verify_success',$3::inet)")
        .bind(user_id).bind(credential_id).bind(client.ip())
        .execute(&mut *connection).await.map_err(|_| Box::new(login_storage_error()))?;

    Ok(())
}

/// Creates full or limited authority inside the identity/credential transaction; failures roll back.
async fn create_session_token(
    connection: &mut PgConnection,
    auth_state: &AuthState,
    user_id: Uuid,
    mfa_state: MfaState,
    attempt: Attempt<'_>,
    sign_in: SignIn,
) -> Result<(String, i64, Owed), HandlerError> {
    let mut owed = Owed::default();
    if !matches!(mfa_state, MfaState::Disabled) {
        activity::second_factor_required(connection, user_id, attempt)
            .await
            .map_err(|_| Box::new(login_storage_error()))?;
    }
    let (token, ttl) = match mfa_state {
        MfaState::RequiredUnenrolled => {
            let ended = sqlx::query("DELETE FROM user_sessions WHERE user_id=$1")
                .bind(user_id)
                .execute(&mut *connection)
                .await
                .map_err(|_| Box::new(login_storage_error()))?
                .rows_affected();
            let cause = activity::Cause::System;
            activity::sessions_ended(connection, user_id, cause, ended, attempt.client()).await;
            let ttl = auth_state.mfa().bootstrap_session_ttl_seconds();
            (
                insert_mfa_bootstrap_session_on(connection, user_id, ttl, &sign_in).await,
                ttl,
            )
        }
        MfaState::Enabled => {
            let ttl = auth_state.mfa().challenge_session_ttl_seconds();
            (
                insert_mfa_challenge_session_on(
                    connection,
                    user_id,
                    ttl,
                    auth_state.config().mfa_challenge_max_attempts(),
                    &sign_in,
                )
                .await,
                ttl,
            )
        }
        MfaState::Disabled => {
            let ttl = auth_state.config().session_ttl_seconds();
            let issued =
                insert_login_session_on(connection, user_id, auth_state.config(), attempt, sign_in)
                    .await;
            let token = issued.map(|(token, still)| {
                owed = still;
                token
            });
            (token, ttl)
        }
    };
    let token = token.map_err(|_| Box::new(login_storage_error()))?;
    Ok((token, ttl, owed))
}

/// Commits credential usage and authority together while current user/credential locks remain held.
/// The caller proved the first factor of `sign_in` for exactly this user; a second factor is still
/// asked for. Answers 204 with the cookies, or an error without any.
pub(super) async fn issue_session_for_user(
    auth_state: &AuthState,
    pool: &PgPool,
    user_id: Uuid,
    mut guard: Transaction<'static, Postgres>,
    attempt: Attempt<'_>,
    sign_in: SignIn,
) -> axum::response::Response {
    let mfa_state =
        match mfa::resolve_login_mfa_state_on(&mut guard, user_id, auth_state.mfa()).await {
            Ok(state) => state,
            Err(err) => {
                error!(
                    user_id = %user_id,
                    "failed to resolve MFA state: {err}"
                );
                return login_storage_error();
            }
        };

    let (token, ttl_seconds, owed) =
        match create_session_token(&mut guard, auth_state, user_id, mfa_state, attempt, sign_in)
            .await
        {
            Ok(result) => result,
            Err(response) => return *response,
        };

    let known = if matches!(mfa_state, MfaState::Disabled) {
        match remember(&mut guard, auth_state, attempt.client(), user_id).await {
            Ok(cookie) => cookie,
            Err(_) => return login_storage_error(),
        }
    } else {
        None
    };
    if owed.commit(guard, pool).await.is_err() {
        return login_storage_error();
    }

    let mut response_headers = HeaderMap::new();
    match session_cookie_with_ttl(auth_state, &token, ttl_seconds) {
        Ok(cookie) => {
            response_headers.insert(SET_COOKIE, cookie);
            if let Some(known) = known {
                response_headers.append(SET_COOKIE, known);
            }
            (StatusCode::NO_CONTENT, response_headers).into_response()
        }
        Err(err) => {
            error!(
                user_id = %user_id,
                "failed to set session cookie: {err}"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed".to_string(),
            )
                .into_response()
        }
    }
}

fn extract_origin(
    headers: &HeaderMap,
    passkey_service: &PasskeyService,
) -> Result<String, Box<axum::response::Response>> {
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
