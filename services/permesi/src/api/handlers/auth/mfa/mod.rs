//! Multi-factor authentication (MFA) state and recovery handling.
//!
//! Flow Overview:
//! 1) After password auth, determine the user's MFA state.
//! 2) If MFA is required but not enrolled, issue a bootstrap session and block all
//!    other routes server-side.
//! 3) If MFA is enabled, issue a challenge session for factor verification.
//! 4) After MFA enrollment, generate recovery codes and transition to `enabled`.
//!
//! Security boundaries:
//! - Recovery codes are the only self-service recovery mechanism.
//! - Recovery codes are Argon2id-hashed with a server-side pepper.
//! - Sessions minted for bootstrap/challenge are short-lived and limited in scope.

#[cfg(test)]
mod integration_tests;
pub(crate) mod recovery;
pub(crate) mod storage;
pub(crate) mod webauthn;

use anyhow::{Context, Result};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use service_utils::api_error::ApiError;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::{error, info, warn};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    api::handlers::auth::{
        AuthState,
        activity::{self, Attempt, Method},
        authority_guard::{AuthorityGuard, Policy},
        principal::{
            enrollment_needs_password, reauthentication_required, require_any_auth,
            require_mfa_challenge,
        },
        rate_limit::RateLimitAction,
        session::session_cookie_with_ttl,
        storage::{ProvedAt, clock, insert_mfa_bootstrap_session_on},
        types::{
            MfaRecoveryRequest, MfaTotpEnrollFinishRequest, MfaTotpEnrollStartResponse,
            MfaTotpVerifyRequest,
        },
        utils::Client,
    },
    totp::TotpService,
};

const DEFAULT_MFA_BOOTSTRAP_TTL_SECONDS: i64 = 10 * 60;
const DEFAULT_MFA_CHALLENGE_TTL_SECONDS: i64 = 5 * 60;

/// Logical MFA state for a user.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MfaState {
    Disabled,
    RequiredUnenrolled,
    Enabled,
}

impl MfaState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::RequiredUnenrolled => "required_unenrolled",
            Self::Enabled => "enabled",
        }
    }

    pub(crate) fn from_str(value: &str) -> Option<Self> {
        match value.trim() {
            "disabled" => Some(Self::Disabled),
            "required_unenrolled" => Some(Self::RequiredUnenrolled),
            "enabled" => Some(Self::Enabled),
            _ => None,
        }
    }
}

/// Enforce required MFA by mapping non-enabled states to `required_unenrolled`.
pub(crate) fn enforce_required_state(required: bool, state: MfaState) -> MfaState {
    if required && state != MfaState::Enabled {
        MfaState::RequiredUnenrolled
    } else {
        state
    }
}

/// Resolve the MFA gate after a primary credential succeeds.
///
/// Database and state-decoding errors fail closed. When MFA is globally
/// required, the persisted state is advanced before any scoped session can be
/// issued, preventing login paths from silently bypassing the second factor.
#[cfg(test)]
pub(crate) async fn resolve_login_mfa_state(
    pool: &PgPool,
    user_id: Uuid,
    config: &MfaConfig,
) -> Result<MfaState> {
    let mut connection = pool.acquire().await?;
    resolve_login_mfa_state_on(&mut connection, user_id, config).await
}

/// Resolves/persists MFA policy through the caller's identity-guarded connection.
pub(crate) async fn resolve_login_mfa_state_on(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
    config: &MfaConfig,
) -> Result<MfaState> {
    let record = storage::load_mfa_state(&mut *connection, user_id)
        .await
        .context("failed to resolve login MFA state")?;
    let current = record.map_or(MfaState::Disabled, |record| record.state);
    let effective = enforce_required_state(config.required(), current);

    if effective == MfaState::RequiredUnenrolled && current != MfaState::RequiredUnenrolled {
        storage::upsert_mfa_state(
            &mut *connection,
            user_id,
            MfaState::RequiredUnenrolled,
            None,
        )
        .await
        .context("failed to persist required login MFA state")?;
    }

    Ok(effective)
}

/// MFA configuration loaded at startup.
#[derive(Clone)]
pub struct MfaConfig {
    required: bool,
    bootstrap_session_ttl_seconds: i64,
    challenge_session_ttl_seconds: i64,
    recovery_pepper: Option<Arc<[u8]>>,
}

/// Never prints the recovery pepper, only whether one is configured.
impl std::fmt::Debug for MfaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaConfig")
            .field("required", &self.required)
            .field(
                "bootstrap_session_ttl_seconds",
                &self.bootstrap_session_ttl_seconds,
            )
            .field(
                "challenge_session_ttl_seconds",
                &self.challenge_session_ttl_seconds,
            )
            .field("recovery_pepper_set", &self.recovery_pepper.is_some())
            .finish()
    }
}

impl MfaConfig {
    #[must_use]
    pub fn new() -> Self {
        Self {
            required: false,
            bootstrap_session_ttl_seconds: DEFAULT_MFA_BOOTSTRAP_TTL_SECONDS,
            challenge_session_ttl_seconds: DEFAULT_MFA_CHALLENGE_TTL_SECONDS,
            recovery_pepper: None,
        }
    }

    #[must_use]
    pub fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    #[must_use]
    pub fn with_recovery_pepper(mut self, pepper: Arc<[u8]>) -> Self {
        self.recovery_pepper = Some(pepper);
        self
    }

    #[must_use]
    pub fn required(&self) -> bool {
        self.required
    }

    #[must_use]
    pub fn bootstrap_session_ttl_seconds(&self) -> i64 {
        self.bootstrap_session_ttl_seconds
    }

    #[must_use]
    pub fn challenge_session_ttl_seconds(&self) -> i64 {
        self.challenge_session_ttl_seconds
    }

    pub(crate) fn recovery_pepper(&self) -> Option<&[u8]> {
        self.recovery_pepper.as_deref()
    }
}

/// Start TOTP enrollment. Requires bootstrap or full session.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/totp/enroll/start",
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Authentication capacity or rate limit exceeded"),
        (status = 200, description = "Enrollment started", body = MfaTotpEnrollStartResponse),
        (status = 401, description = "Unauthorized or full session requires recent authentication")
    ),
    tag = "auth"
)]
pub async fn totp_enroll_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    totp_service: State<TotpService>,
    auth_state: State<Arc<AuthState>>,
) -> axum::response::Response {
    let principal = match require_any_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    if enrollment_needs_password(&principal, &headers) {
        return reauthentication_required();
    }

    if let Err(status) = super::operations::factor_admission(
        &auth_state,
        &headers,
        &principal.email,
        super::RateLimitAction::WebauthnEnrollment,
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
    let label = Some("Permesi User".to_string()); // Could come from principal

    match totp_service
        .enroll_begin_on(
            guard.connection(),
            principal.user_id,
            &principal.email,
            label,
        )
        .await
    {
        Ok((secret_str, qr_code_url, credential_id)) => {
            if guard.commit().await.is_err() {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            (
                StatusCode::OK,
                Json(MfaTotpEnrollStartResponse {
                    secret: secret_str,
                    qr_code_url,
                    credential_id: credential_id.to_string(),
                }),
            )
                .into_response()
        }
        Err(err) => {
            error!("Failed to start TOTP enrollment: {err}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Finish TOTP enrollment. Requires bootstrap or full session.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/totp/enroll/finish",
    request_body = MfaTotpEnrollFinishRequest,
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Authentication capacity or rate limit exceeded"),
        (status = 200, description = "Enrollment finished with replacement cookie and recovery codes", body = crate::api::handlers::me::RecoveryCodesResponse),
        (status = 400, description = "Invalid code"),
        (status = 401, description = "Unauthorized or full session requires recent authentication")
    ),
    tag = "auth"
)]
pub async fn totp_enroll_finish(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    totp_service: State<TotpService>,
    payload: Option<Json<MfaTotpEnrollFinishRequest>>,
) -> axum::response::Response {
    let principal = match require_any_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    if let Err(status) = super::operations::factor_admission(
        &auth_state,
        &headers,
        &principal.email,
        super::RateLimitAction::WebauthnEnrollment,
    )
    .await
    {
        return status.into_response();
    }

    let Some(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Missing payload").into_response();
    };

    let Ok(credential_id) = Uuid::parse_str(&request.credential_id) else {
        return (StatusCode::BAD_REQUEST, "Invalid credential ID").into_response();
    };

    let Ok(place) = recovery::hashing_place().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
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
    let client = Client::of(&headers);
    let attempt = Attempt::new(Method::Totp, &client);

    // Verify code via TotpService
    match totp_service
        .enroll_confirm_on(
            guard.connection(),
            principal.user_id,
            credential_id,
            &request.code,
            client.ip(),
            None,
        )
        .await
    {
        Ok(true) => {} // Success
        Ok(false) => return commit_factor_rejection(guard).await,
        Err(e) => {
            error!("Error confirming TOTP: {e}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    // Generate recovery codes as part of enrollment
    let Some(pepper) = auth_state.mfa().recovery_pepper() else {
        error!("MFA enrollment finished without pepper configured");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    let batch = match recovery::generate_batch(pepper, place).await {
        Ok(batch) => batch,
        Err(err) => {
            error!("Failed to generate recovery codes: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    if let Err(err) = storage::insert_recovery_codes_on(
        guard.connection(),
        principal.user_id,
        batch.batch_id,
        &batch.code_hashes,
    )
    .await
    {
        error!("Failed to save recovery codes: {err}");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    // Enable MFA in user_mfa_state
    // We clear totp_secret (pass None) if we want to migrate away from it,
    // but upsert_mfa_state might expect it?
    // storage::upsert_mfa_state implementation only touches state and batch_id if secret is not passed?
    // Let's assume it handles NULL update.
    if let Err(err) = storage::upsert_mfa_state(
        guard.connection(),
        principal.user_id,
        MfaState::Enabled,
        Some(batch.batch_id),
    )
    .await
    {
        error!("Failed to enable MFA: {err}");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    match guard.issue_enrolled(&auth_state, attempt).await {
        Ok(cookies) => (
            StatusCode::OK,
            cookies,
            Json(crate::api::handlers::me::RecoveryCodesResponse { codes: batch.codes }),
        )
            .into_response(),
        Err(status) => status.into_response(),
    }
}

/// Verify TOTP during challenge. Requires challenge session.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/totp/verify",
    request_body = MfaTotpVerifyRequest,
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Shared limit, codes locked after too many wrong ones, or terminal MFA challenge exhaustion (mfa_challenge_exhausted)"),
        (status = 204, description = "Verification successful"),
        (status = 400, description = "Invalid code"),
        (status = 401, description = "Unauthorized")
    ),
    tag = "auth"
)]
pub async fn totp_verify(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    totp_service: State<TotpService>,
    payload: Result<Json<MfaTotpVerifyRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    let principal = match require_mfa_challenge(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    if let Err(status) = super::operations::factor_admission(
        &auth_state,
        &headers,
        &principal.email,
        super::RateLimitAction::MfaVerification,
    )
    .await
    {
        return status.into_response();
    }

    let Ok(Json(request)) = payload else {
        return reject_challenge(
            &pool,
            &headers,
            principal.user_id,
            &auth_state,
            Method::Totp,
            StatusCode::BAD_REQUEST,
        )
        .await;
    };

    let mut guard = match AuthorityGuard::acquire(
        &pool,
        &headers,
        principal.user_id,
        Policy::Challenge,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    // Check MFA state is Enabled (security check)
    let record = match storage::load_mfa_state(guard.connection(), principal.user_id).await {
        Ok(Some(record)) => record,
        Ok(None) => return (StatusCode::UNAUTHORIZED, "MFA state not found").into_response(),
        Err(err) => {
            error!("Failed to load MFA state: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    if record.state != MfaState::Enabled {
        return (StatusCode::UNAUTHORIZED, "MFA not enabled").into_response();
    }

    // Note: We don't use record.totp_secret anymore.

    let client = Client::of(&headers);

    // The guard holds the user's row, so no other attempt can slip in between.
    match totp_service
        .locked_for(guard.connection(), principal.user_id)
        .await
    {
        Ok(None) => {}
        Ok(Some(seconds)) => return super::rate_limit::Refusal::limited(seconds).into_response(),
        Err(err) => {
            error!("Error reading the TOTP lock: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    match totp_service
        .verify_on(
            guard.connection(),
            principal.user_id,
            &request.code,
            client.ip(),
            None,
        )
        .await
    {
        Ok(true) => {} // Success
        Ok(false) => {
            return commit_challenge_rejection(
                guard,
                Attempt::new(Method::Totp, &client),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => {
            error!("Error verifying TOTP: {e}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    match guard
        .issue_full(
            &auth_state,
            Attempt::new(Method::Totp, &client),
            ProvedAt::Now,
        )
        .await
    {
        Ok(cookies) => (StatusCode::NO_CONTENT, cookies).into_response(),
        Err(status) => status.into_response(),
    }
}

/// Commits only failure audit, leaving original authority intact and publishing no replacement.
async fn commit_factor_rejection(guard: AuthorityGuard) -> axum::response::Response {
    if guard.commit().await.is_ok() {
        (StatusCode::BAD_REQUEST, "Invalid TOTP code").into_response()
    } else {
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    }
}

/// Commits an invalid factor proof and atomically exhausts the exact challenge at its limit.
async fn commit_challenge_rejection(
    mut guard: AuthorityGuard,
    attempt: Attempt<'_>,
    invalid_status: StatusCode,
) -> axum::response::Response {
    let terminal = match guard.record_failed_challenge(attempt).await {
        Ok(terminal) => terminal,
        Err(status) => return status.into_response(),
    };
    if guard.commit().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if terminal {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "mfa_challenge_exhausted",
            "MFA challenge exhausted. Sign in again.",
        )
        .into_response()
    } else {
        invalid_status.into_response()
    }
}

/// Records a failed proof only against the current limited cookie, under lifecycle locks.
async fn reject_challenge(
    pool: &PgPool,
    headers: &HeaderMap,
    user: Uuid,
    auth_state: &AuthState,
    method: Method,
    invalid_status: StatusCode,
) -> axum::response::Response {
    let guard = match AuthorityGuard::acquire(
        pool,
        headers,
        user,
        Policy::Challenge,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    let client = Client::of(headers);
    let attempt = Attempt::new(method, &client);
    commit_challenge_rejection(guard, attempt, invalid_status).await
}

/// Refuses recovery after a sign-in with an outside provider. A recovery code leads to setting up a
/// new second factor, and only somebody with the account's own password or passkey may do that.
/// Checked before the code, so the answer says nothing about it.
async fn began_locally(
    pool: &PgPool,
    headers: &HeaderMap,
    user: Uuid,
    timeout_ms: i64,
) -> Result<(), Response> {
    let mut guard = AuthorityGuard::acquire(pool, headers, user, Policy::Challenge, timeout_ms)
        .await
        .map_err(IntoResponse::into_response)?;
    match guard.may_choose_second_factor().await {
        Ok(true) => Ok(()),
        Ok(false) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "password_needed",
            "Sign in with your passkey or password to use a recovery code.",
        )
        .into_response()),
        Err(status) => Err(status.into_response()),
    }
}

/// Verify a recovery code during MFA challenge and issue a bootstrap session.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/recovery",
    request_body = MfaRecoveryRequest,
    responses(
        (status = 503, description = "Authentication storage unavailable"),
        (status = 429, description = "Shared limit or terminal MFA challenge exhaustion (mfa_challenge_exhausted)"),
        (status = 204, description = "Recovery accepted"),
        (status = 400, description = "Validation error", body = String),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "The sign-in began with an outside provider; the code was not used (password_needed)"),
    ),
    tag = "auth"
)]
#[allow(clippy::too_many_lines)]
pub async fn mfa_recovery(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    payload: Result<Json<MfaRecoveryRequest>, axum::extract::rejection::JsonRejection>,
) -> impl IntoResponse {
    let principal = match require_mfa_challenge(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let client = Client::of(&headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::MfaRecovery)
        .await
    {
        return refused.into_response();
    }
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_email(&principal.email, RateLimitAction::MfaRecovery)
        .await
        .refusal()
    {
        return refused.into_response();
    }

    let timeout = auth_state.config().opaque_exchange_timeout_ms();
    if let Err(refused) = began_locally(&pool, &headers, principal.user_id, timeout).await {
        return refused;
    }

    let Ok(Json(request)) = payload else {
        return reject_challenge(
            &pool,
            &headers,
            principal.user_id,
            &auth_state,
            Method::RecoveryCode,
            StatusCode::BAD_REQUEST,
        )
        .await;
    };
    if recovery::normalize_recovery_code(&request.code).is_err() {
        return reject_challenge(
            &pool,
            &headers,
            principal.user_id,
            &auth_state,
            Method::RecoveryCode,
            StatusCode::UNAUTHORIZED,
        )
        .await;
    }

    let Some(pepper) = auth_state.mfa().recovery_pepper() else {
        error!("MFA recovery attempted without pepper configured");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Recovery unavailable".to_string(),
        )
            .into_response();
    };

    let record = match storage::load_mfa_state(&*pool, principal.user_id).await {
        Ok(Some(record)) => record,
        Ok(None) => return (StatusCode::UNAUTHORIZED, "MFA state not found").into_response(),
        Err(err) => {
            error!("Failed to load MFA state: {err}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Recovery failed".to_string(),
            )
                .into_response();
        }
    };

    if record.state != MfaState::Enabled {
        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response();
    }
    let Some(batch_id) = record.recovery_batch_id else {
        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response();
    };

    let hashes = match storage::list_recovery_code_hashes(&pool, principal.user_id, batch_id).await
    {
        Ok(hashes) => hashes,
        Err(err) => {
            error!("Failed to list recovery codes: {err}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Recovery failed".to_string(),
            )
                .into_response();
        }
    };

    let Ok(before) = clock(&pool).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(place) = recovery::hashing_place().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let matched_hash =
        match recovery::find_matching_hash(&request.code, &hashes, pepper, place).await {
            Ok(hash) => hash,
            Err(err) => {
                warn!(user_id = %principal.user_id, "MFA recovery attempt failed: {err}");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };

    let Some(matched_hash) = matched_hash else {
        warn!(user_id = %principal.user_id, "MFA recovery code invalid");
        return reject_challenge(
            &pool,
            &headers,
            principal.user_id,
            &auth_state,
            Method::RecoveryCode,
            StatusCode::UNAUTHORIZED,
        )
        .await;
    };

    let mut guard = match AuthorityGuard::acquire(
        &pool,
        &headers,
        principal.user_id,
        Policy::Challenge,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    let current = storage::load_mfa_state(guard.connection(), principal.user_id).await;
    match current {
        Ok(Some(record))
            if record.state == MfaState::Enabled && record.recovery_batch_id == Some(batch_id) => {}
        Ok(_) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let consumed = match storage::consume_recovery_code_hash(
        guard.connection(),
        principal.user_id,
        batch_id,
        &matched_hash,
    )
    .await
    {
        Ok(consumed) => consumed,
        Err(err) => {
            error!("Failed to consume recovery code: {err}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Recovery failed".to_string(),
            )
                .into_response();
        }
    };
    if !consumed {
        warn!(user_id = %principal.user_id, "MFA recovery code already used");
        return commit_challenge_rejection(
            guard,
            Attempt::new(Method::RecoveryCode, &client),
            StatusCode::UNAUTHORIZED,
        )
        .await;
    }

    if let Err(status) = guard.limit_issuance(&auth_state).await {
        return status.into_response();
    }
    // Read before the challenge is deleted: a recovery code proves no password or passkey, but it
    // proves the person, unless a password did before.
    let Ok(sign_in) = guard.sign_in(ProvedAt::Earlier(before)).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if let Err(err) = storage::upsert_mfa_state(
        guard.connection(),
        principal.user_id,
        MfaState::RequiredUnenrolled,
        None,
    )
    .await
    {
        error!("Failed to update MFA state: {err}");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Recovery failed".to_string(),
        )
            .into_response();
    }

    let Ok(replaced) = sqlx::query_scalar::<_, Uuid>(
        "UPDATE users SET authorization_revision=uuidv4() WHERE id=$1
         RETURNING OLD.authorization_revision",
    )
    .bind(principal.user_id)
    .fetch_one(guard.connection())
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(cancelled) = crate::oauth::tokens::revoke_user_authority(
        guard.connection(),
        principal.user_id,
        crate::oauth::tokens::UserRevocation::Recovery(replaced),
        &client,
    )
    .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let ended = match storage::delete_full_sessions(guard.connection(), principal.user_id).await {
        Ok(ended) => ended,
        Err(err) => {
            error!("Failed to revoke full sessions after recovery: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    activity::sessions_ended(
        guard.connection(),
        principal.user_id,
        activity::Cause::RecoveryCode,
        ended,
        &client,
    )
    .await;
    if sqlx::query("DELETE FROM user_mfa_bootstrap_sessions WHERE user_id=$1")
        .bind(principal.user_id)
        .execute(guard.connection())
        .await
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if let Err(err) =
        storage::delete_mfa_challenge_sessions(guard.connection(), principal.user_id).await
    {
        error!("Failed to revoke MFA challenge sessions: {err}");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let recovered = Attempt::new(Method::RecoveryCode, &client);
    if activity::second_factor_required(guard.connection(), principal.user_id, recovered)
        .await
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let token = match insert_mfa_bootstrap_session_on(
        guard.connection(),
        principal.user_id,
        auth_state.mfa().bootstrap_session_ttl_seconds(),
        &sign_in,
    )
    .await
    {
        Ok(token) => token,
        Err(err) => {
            error!("Failed to create MFA bootstrap session: {err}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Recovery failed".to_string(),
            )
                .into_response();
        }
    };

    let mut response_headers = HeaderMap::new();
    match session_cookie_with_ttl(
        &auth_state,
        &token,
        auth_state.mfa().bootstrap_session_ttl_seconds(),
    ) {
        Ok(cookie) => {
            if guard.consume_original().await.is_err() || guard.commit().await.is_err() {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            response_headers.insert(axum::http::header::SET_COOKIE, cookie);
            auth_state.config().record_cancelled(
                crate::api::email::payload::Purpose::PasswordReset,
                cancelled,
            );
            info!(user_id = %principal.user_id, "MFA recovery accepted");
            (StatusCode::NO_CONTENT, response_headers).into_response()
        }
        Err(err) => {
            error!("Failed to set MFA bootstrap cookie: {err}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Recovery failed".to_string(),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::recovery::{RecoveryCodeBatch, verify_recovery_code};
    use super::{MfaState, enforce_required_state};
    use crate::api::handlers::auth::session_kind::SessionKind;
    use std::collections::{HashMap, HashSet};
    use uuid::Uuid;

    #[test]
    fn mfa_state_round_trips() {
        assert_eq!(
            MfaState::from_str(MfaState::Disabled.as_str()),
            Some(MfaState::Disabled)
        );
        assert_eq!(
            MfaState::from_str(MfaState::RequiredUnenrolled.as_str()),
            Some(MfaState::RequiredUnenrolled)
        );
        assert_eq!(
            MfaState::from_str(MfaState::Enabled.as_str()),
            Some(MfaState::Enabled)
        );
    }

    #[test]
    fn mfa_config_debug_never_prints_the_recovery_pepper() {
        let config = super::MfaConfig::new()
            .with_recovery_pepper(std::sync::Arc::from(b"pepper-sentinel".to_vec()));
        let printed = format!("{config:?}");
        assert!(printed.contains("recovery_pepper_set: true"));
        // Neither the text nor its byte-list rendering may appear.
        assert!(!printed.contains("pepper-sentinel"));
        assert!(!printed.contains("112, 101, 112"));
    }

    #[test]
    fn required_unenrolled_bootstrap_flow() {
        let effective = enforce_required_state(true, MfaState::Disabled);
        assert_eq!(effective, MfaState::RequiredUnenrolled);
        let kind = match effective {
            MfaState::RequiredUnenrolled => SessionKind::MfaBootstrap,
            MfaState::Enabled => SessionKind::MfaChallenge,
            MfaState::Disabled => SessionKind::Full,
        };
        assert_eq!(kind, SessionKind::MfaBootstrap);
    }

    #[test]
    fn recovery_code_forces_reenroll() {
        let pepper = b"pepper";
        let mut store = InMemoryRecoveryStore::new();
        store.state = MfaState::Enabled;
        let codes = store.regenerate(pepper);
        assert!(store.consume(&codes[0], pepper));
        assert_eq!(store.state, MfaState::RequiredUnenrolled);
    }

    #[test]
    fn regeneration_invalidates_old_codes() {
        let pepper = b"pepper";
        let mut store = InMemoryRecoveryStore::new();
        store.state = MfaState::Enabled;
        let first_codes = store.regenerate(pepper);
        let old_code = first_codes[0].clone();
        let _second = store.regenerate(pepper);
        assert!(!store.verify_active(&old_code, pepper));
    }

    struct InMemoryRecoveryStore {
        state: MfaState,
        active_batch: Option<Uuid>,
        hashes: HashMap<Uuid, Vec<String>>,
        used: HashSet<String>,
    }

    impl InMemoryRecoveryStore {
        fn new() -> Self {
            Self {
                state: MfaState::Disabled,
                active_batch: None,
                hashes: HashMap::new(),
                used: HashSet::new(),
            }
        }

        fn regenerate(&mut self, pepper: &[u8]) -> Vec<String> {
            let batch = RecoveryCodeBatch::generate(pepper).unwrap();
            self.active_batch = Some(batch.batch_id);
            self.hashes.insert(batch.batch_id, batch.code_hashes);
            batch.codes
        }

        fn verify_active(&self, code: &str, pepper: &[u8]) -> bool {
            let Some(batch_id) = self.active_batch else {
                return false;
            };
            let Some(hashes) = self.hashes.get(&batch_id) else {
                return false;
            };
            hashes
                .iter()
                .any(|hash| verify_recovery_code(code, hash, pepper).unwrap_or(false))
        }

        fn consume(&mut self, code: &str, pepper: &[u8]) -> bool {
            let Some(batch_id) = self.active_batch else {
                return false;
            };
            let Some(hashes) = self.hashes.get(&batch_id) else {
                return false;
            };
            for hash in hashes {
                if self.used.contains(hash) {
                    continue;
                }
                if verify_recovery_code(code, hash, pepper).unwrap_or(false) {
                    self.used.insert(hash.clone());
                    self.state = MfaState::RequiredUnenrolled;
                    return true;
                }
            }
            false
        }
    }
}
