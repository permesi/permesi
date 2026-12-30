//! Platform operator bootstrap and admin elevation endpoints.
//!
//! Flow Overview:
//! 1) Authenticate via session cookie.
//! 2) Apply bootstrap gating + recent-auth checks + rate limits.
//! 3) Validate OpenBao step-up tokens on every elevation.
//! 4) Record the elevation in PostgreSQL against the exact session, under the
//!    identity and session locks. Settings require this grant. Infrastructure reads
//!    require a live full session and an enabled designation alone.
//!
//! Security boundaries:
//! - OpenBao tokens are never persisted or logged.
//! - The session and the operator designation in PostgreSQL authorize; the OpenBao
//!   policy is the additional factor an elevation or the first bootstrap requires.
//! - Instead of the token, a one-time link and a trusted passkey do the same; see
//!   `admin_passkey`.
//! - An elevation is short-lived, requires step-up for each issuance, belongs to one
//!   session and ends with it; see `admin_elevation` for the storage rules.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header::CONTENT_LENGTH},
    response::IntoResponse,
};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tracing::error;
use uuid::Uuid;

use super::{
    AuthState,
    admin_elevation::{self, Access},
    admin_flow_check::FlowChecks,
    admin_passkey::usable_passkeys,
    admin_passkey_trust::untrusted,
    admin_rate_limit::{AdminRateLimitError, AdminRateLimiter},
    admin_storage::{
        BootstrapOutcome, FirstOperator, become_first_operator, had_operator, operator_enabled,
        platform_operator_count,
    },
    authority_guard::{AuthorityGuard, Policy},
    principal::require_auth,
    session::extract_session_token,
    session_kind::SessionKind,
    types::{
        AdminBootstrapRequest, AdminBootstrapResponse, AdminElevateRequest, AdminElevateResponse,
        AdminInfraResponse, AdminStatusResponse, DatabaseStats, PlatformStats,
    },
    utils::{Client, hash_session_token},
};
use crate::{
    api::{handlers::AdmissionVerifier, traffic::Traffic},
    openbao::step_up::{LookupSelfError, StepUpClient},
};
use openbao_client::OpenBaoTransport;

const DEFAULT_ADMIN_TTL_SECONDS: i64 = 12 * 60 * 60; // 12 hours
const DEFAULT_RECENT_AUTH_SECONDS: i64 = 3600; // 1 hour
const DEFAULT_OPENBAO_POLICY: &str = "permesi-operators";
pub(crate) const MAX_BODY_BYTES: usize = 8 * 1024;

#[derive(Clone)]
pub struct AdminConfig {
    openbao_addr: String,
    openbao_policy: String,
    admin_ttl_seconds: i64,
    recent_auth_seconds: i64,
}

/// The address is the operator-supplied one when it could not be reduced to an origin,
/// so it is formatted without userinfo or query string. This type is nested in the
/// application state, whose `Debug` output would otherwise carry it.
impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field(
                "openbao_addr",
                &openbao_client::loggable_url(&self.openbao_addr),
            )
            .field("openbao_policy", &self.openbao_policy)
            .field("admin_ttl_seconds", &self.admin_ttl_seconds)
            .field("recent_auth_seconds", &self.recent_auth_seconds)
            .finish()
    }
}

impl AdminConfig {
    #[must_use]
    pub fn new(openbao_addr: String) -> Self {
        Self {
            openbao_addr,
            openbao_policy: DEFAULT_OPENBAO_POLICY.to_string(),
            admin_ttl_seconds: DEFAULT_ADMIN_TTL_SECONDS,
            recent_auth_seconds: DEFAULT_RECENT_AUTH_SECONDS,
        }
    }

    #[must_use]
    pub fn with_openbao_policy(mut self, policy: String) -> Self {
        self.openbao_policy = policy;
        self
    }

    #[must_use]
    pub fn with_admin_ttl_seconds(mut self, seconds: i64) -> Self {
        self.admin_ttl_seconds = seconds;
        self
    }

    #[must_use]
    pub fn with_recent_auth_seconds(mut self, seconds: i64) -> Self {
        self.recent_auth_seconds = seconds;
        self
    }

    #[must_use]
    pub fn openbao_addr(&self) -> &str {
        &self.openbao_addr
    }

    #[must_use]
    pub fn openbao_policy(&self) -> &str {
        &self.openbao_policy
    }

    #[must_use]
    pub fn admin_ttl_seconds(&self) -> i64 {
        self.admin_ttl_seconds
    }

    #[must_use]
    pub fn recent_auth_seconds(&self) -> i64 {
        self.recent_auth_seconds
    }
}

#[derive(Debug)]
pub struct AdminState {
    config: AdminConfig,
    rate_limiter: AdminRateLimiter,
    openbao_client: StepUpClient,
    pub(super) flow_checks: FlowChecks,
}

impl AdminState {
    /// # Errors
    /// Returns an error if the OpenBao client cannot be initialized.
    pub fn new(
        config: AdminConfig,
        pool: sqlx::PgPool,
        transport: OpenBaoTransport,
    ) -> anyhow::Result<Self> {
        let openbao_client = StepUpClient::new(transport)?;
        Ok(Self {
            config,
            rate_limiter: AdminRateLimiter::new(pool),
            openbao_client,
            flow_checks: FlowChecks::default(),
        })
    }

    #[must_use]
    pub fn config(&self) -> &AdminConfig {
        &self.config
    }

    #[must_use]
    pub fn rate_limiter(&self) -> &AdminRateLimiter {
        &self.rate_limiter
    }

    #[must_use]
    pub fn openbao_client(&self) -> &StepUpClient {
        &self.openbao_client
    }
}

#[utoipa::path(
    get,
    path = "/v1/auth/admin/status",
    responses(
        (status = 200, description = "Admin status for the current session.", body = AdminStatusResponse),
        (status = 401, description = "Missing or invalid session."),
    ),
    tag = "auth"
)]
pub async fn admin_status(
    headers: HeaderMap,
    pool: State<sqlx::PgPool>,
    admin_state: State<Arc<AdminState>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let had_operator = match had_operator(&*pool).await {
        Ok(had_operator) => had_operator,
        Err(err) => {
            error!("Failed to read the operator history: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let usable_passkeys = match usable_passkeys(&pool, principal.user_id).await {
        Ok(usable) => usable.map_or(0, |usable| usable.len()),
        Err(err) => {
            error!("Failed to read operator passkeys: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let untrusted_passkeys = match untrusted(&pool, principal.user_id).await {
        Ok(untrusted) => untrusted.len(),
        Err(err) => {
            error!("Failed to read operator passkeys: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let operator = match operator_enabled(&pool, principal.user_id).await {
        Ok(enabled) => enabled,
        Err(err) => {
            error!("Failed to lookup operator status: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let cooldown_seconds = admin_state
        .rate_limiter()
        .cooldown_seconds(principal.user_id)
        .await;

    let response = AdminStatusResponse {
        bootstrap_open: !had_operator,
        operator,
        usable_passkeys,
        untrusted_passkeys,
        cooldown_seconds,
    };
    (StatusCode::OK, Json(response)).into_response()
}

/// Read infrastructure status with an enabled operator's live full session.
/// No elevation is needed. Reading status neither updates session activity nor extends access.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/infra",
    responses(
        (status = 200, description = "Detailed infrastructure status. Cache-Control: no-store.", body = AdminInfraResponse),
        (status = 401, description = "Missing, expired or limited session, or inactive account."),
        (status = 403, description = "The account has no enabled platform operator designation."),
        (status = 503, description = "Authorization storage unavailable; the read is refused."),
    ),
    tag = "auth"
)]
pub async fn admin_infra(
    headers: HeaderMap,
    pool: State<sqlx::PgPool>,
    State(traffic): State<Arc<Traffic>>,
    admission: State<Arc<AdmissionVerifier>>,
) -> impl IntoResponse {
    if let Err(status) = require_operator(&headers, &pool).await {
        return status.into_response();
    }

    let (size, operators, attempts) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(1), database_size_bytes(&pool)),
        tokio::time::timeout(Duration::from_secs(1), platform_operator_count(&pool)),
        tokio::time::timeout(Duration::from_secs(1), attempt_counts(&pool)),
    );
    let database = DatabaseStats {
        status: if traffic.database_healthy() {
            "ok"
        } else {
            "unhealthy"
        }
        .to_owned(),
        pool_size: pool.size(),
        active_connections: pool
            .size()
            .saturating_sub(u32::try_from(pool.num_idle()).unwrap_or(0)),
        idle_connections: u32::try_from(pool.num_idle()).unwrap_or(0),
        permesi_size_bytes: size.ok().flatten(),
    };
    let attempts = attempts.ok().and_then(Result::ok);
    let platform = PlatformStats {
        operators: operators.ok().and_then(Result::ok),
        recent_attempts_count: attempts.map(|(recent, _)| recent),
        failed_attempts_count: attempts.map(|(_, failed)| failed),
    };
    let (history, openbao) = traffic.read();
    let response = AdminInfraResponse {
        database,
        openbao,
        platform,
        admission_key_ids: admission.accepted_key_ids().await,
        history: Some(history),
    };
    (StatusCode::OK, Json(response)).into_response()
}

/// Count attempts in one snapshot. Reservations start as failures and only a committed
/// bootstrap or elevation clears that flag.
async fn attempt_counts(pool: &PgPool) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE is_failure)
         FROM admin_attempts WHERE created_at > now() - interval '1 hour'",
    )
    .fetch_one(pool)
    .await
}

/// Returns the size in bytes of the database this instance uses, or `None` when unavailable.
async fn database_size_bytes(pool: &PgPool) -> Option<i64> {
    sqlx::query_scalar("SELECT pg_database_size(current_database())")
        .fetch_one(pool)
        .await
        .ok()?
}

/// Authorizes an elevated operator read from the session cookie alone: a full session of an
/// active account that holds a current elevation. A missing, limited or dead session is
/// `401`; a live session without a usable elevation is `403`. The decision is made by
/// `admin_elevation::authorize` from server data, and a failed lookup refuses the read
/// with `503`.
pub(super) async fn require_elevation(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<(), StatusCode> {
    elevated_operator(headers, pool).await.map(|_| ())
}

/// Return the server-side actor solely for a full session with current elevation.
/// This read does not update session activity or replace a transactional authority check.
pub(super) async fn elevated_operator(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<Uuid, StatusCode> {
    match operator_access(headers, pool).await? {
        (Access::Elevated, Some(user)) => Ok(user),
        (Access::Operator | Access::NotOperator, _) => Err(StatusCode::FORBIDDEN),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Read-only monitoring requires a live full session of an active, enabled operator.
/// The returned account ID is for internal throttling and is never returned by the API.
pub(super) async fn require_operator(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<Uuid, StatusCode> {
    match operator_access(headers, pool).await? {
        (Access::Elevated | Access::Operator, Some(user)) => Ok(user),
        (Access::NotOperator, _) => Err(StatusCode::FORBIDDEN),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Classify the full session cookie without recording activity. The database's live
/// session, account, designation and elevation records determine the result.
async fn operator_access(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<(Access, Option<Uuid>), StatusCode> {
    let token = extract_session_token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if SessionKind::from_token(&token) != SessionKind::Full {
        return Err(StatusCode::UNAUTHORIZED);
    }
    admin_elevation::identify(pool, &hash_session_token(&token))
        .await
        .map_err(|err| {
            error!("Failed to look up operator elevation: {err}");
            StatusCode::SERVICE_UNAVAILABLE
        })
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/bootstrap",
    request_body = AdminBootstrapRequest,
    responses(
        (status = 200, description = "Bootstrap succeeded.", body = AdminBootstrapResponse),
        (status = 400, description = "Invalid request.", body = String),
        (status = 401, description = "Missing or invalid session."),
        (status = 404, description = "Bootstrap closed."),
        (status = 429, description = "Rate limited."),
        (status = 503, description = "OpenBao unavailable."),
    ),
    tag = "auth"
)]
pub async fn admin_bootstrap(
    headers: HeaderMap,
    pool: State<sqlx::PgPool>,
    auth_state: State<Arc<AuthState>>,
    admin_state: State<Arc<AdminState>>,
    payload: Option<Json<AdminBootstrapRequest>>,
) -> impl IntoResponse {
    if let Some(status) = reject_large_body(&headers) {
        return status.into_response();
    }
    let Some(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response();
    };

    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match had_operator(&*pool).await {
        Ok(false) => {}
        Ok(true) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!("Failed to read the operator history: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    if !principal.recent_auth_ok(admin_state.config().recent_auth_seconds()) {
        return (
            StatusCode::UNAUTHORIZED,
            "Recent authentication required".to_string(),
        )
            .into_response();
    }

    let client = Client::of(&headers);
    let attempt_id = match admin_state
        .rate_limiter()
        .register_attempt(principal.user_id, client.ip(), client.country())
        .await
    {
        Ok(id) => id,
        Err(err) => return attempt_refused(err),
    };

    let token = match normalize_openbao_token(&request.openbao_token) {
        Ok(token) => token,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    let _openbao_info = match validate_openbao_token(admin_state.as_ref(), token).await {
        Ok(info) => info,
        Err(response) => return *response,
    };

    let note = request
        .note
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    // The answer of OpenBao can take long enough for the session to end or the account to be
    // suspended, so both are checked again under their locks.
    let mut guard = match AuthorityGuard::acquire_recent_full(
        &pool,
        &headers,
        principal.user_id,
        auth_state.config().opaque_exchange_timeout_ms(),
        admin_state.config().recent_auth_seconds(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    let user = principal.user_id;
    let named = become_first_operator(guard.connection(), user, FirstOperator::ByToken, note).await;
    match named {
        Ok(BootstrapOutcome::Inserted) => {
            // In the same transaction: a success that is not recorded would count as a failure.
            match AdminRateLimiter::record_success_on(guard.connection(), attempt_id).await {
                Ok(true) => {}
                Ok(false) => {
                    error!("The bootstrap attempt no longer exists");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                Err(err) => {
                    error!("Failed to record the bootstrap attempt: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }
            if let Err(err) = guard.commit().await {
                error!("Failed to commit the first operator: {err}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let response = AdminBootstrapResponse {
                ok: true,
                bootstrap_complete: true,
            };
            (StatusCode::OK, Json(response)).into_response()
        }
        Ok(BootstrapOutcome::Closed | BootstrapOutcome::LinkRefused) => {
            StatusCode::NOT_FOUND.into_response()
        }
        Err(err) => {
            error!("Failed to bootstrap operator: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/elevate",
    request_body = AdminElevateRequest,
    responses(
        (status = 200, description = "The session is elevated until `expires_at`. Cache-Control: no-store.", body = AdminElevateResponse),
        (status = 400, description = "Invalid request.", body = String),
        (status = 401, description = "Missing or invalid session, including one that ended during the request, or an OpenBao token that OpenBao rejects.", body = String),
        (status = 403, description = "Not an operator, the OpenBao token lacks the policy or has no remaining lifetime, or the session or designation stopped qualifying during the request.", body = String),
        (status = 413, description = "Request body too large."),
        (status = 429, description = "Rate limited or in cooldown; also answered when the attempt log cannot be read."),
        (status = 502, description = "OpenBao answered the token lookup with an invalid response.", body = String),
        (status = 503, description = "OpenBao or authentication storage unavailable. No elevation is recorded unless the failure was the loss of the commit's acknowledgement; the attempt reserved before the failure still counts toward the limits."),
    ),
    tag = "auth"
)]
pub async fn admin_elevate(
    headers: HeaderMap,
    pool: State<sqlx::PgPool>,
    auth_state: State<Arc<AuthState>>,
    admin_state: State<Arc<AdminState>>,
    payload: Option<Json<AdminElevateRequest>>,
) -> impl IntoResponse {
    if let Some(status) = reject_large_body(&headers) {
        return status.into_response();
    }
    let Some(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response();
    };

    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match operator_enabled(&pool, principal.user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(err) => {
            error!("Failed to lookup operator status: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    let client = Client::of(&headers);
    let attempt_id = match admin_state
        .rate_limiter()
        .register_attempt(principal.user_id, client.ip(), client.country())
        .await
    {
        Ok(id) => id,
        Err(err) => return attempt_refused(err),
    };

    let token = match normalize_openbao_token(&request.openbao_token) {
        Ok(token) => token,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    // Read before the lookup: the elevation's deadline is this instant plus the token's
    // remaining life, so time spent on OpenBao and on the locks below is never added.
    let anchor = match admin_elevation::clock(&pool).await {
        Ok(anchor) => anchor,
        Err(err) => {
            error!("Failed to read the database clock: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let openbao_info = match validate_openbao_token(admin_state.as_ref(), token).await {
        Ok(info) => info,
        Err(response) => return *response,
    };

    let step_up = StepUp {
        user_id: principal.user_id,
        attempt_id,
        anchor,
        openbao_ttl_seconds: openbao_info.ttl,
    };
    match record_elevation(&headers, &pool, &auth_state, &admin_state, step_up).await {
        Ok(expires_at) => {
            let expires_at = crate::api::timestamp::rfc3339(expires_at);
            (StatusCode::OK, Json(AdminElevateResponse { expires_at })).into_response()
        }
        Err(status) => status.into_response(),
    }
}

/// A validated OpenBao step-up waiting to be recorded.
struct StepUp {
    user_id: Uuid,
    /// The rate limiter's reservation for this request.
    attempt_id: Uuid,
    /// Database clock read before the OpenBao lookup.
    anchor: jiff_sqlx::Timestamp,
    /// Remaining life OpenBao reported for the token.
    openbao_ttl_seconds: i64,
}

/// Commits the elevation for the exact session that asked for it and returns its expiry.
///
/// The session was authenticated before the OpenBao call, which can take long enough for
/// a logout, password rotation or designation change to commit. So the account and the
/// exact session are locked again here, in the order every lifecycle mutation uses, and
/// the grant is written on that transaction: either the mutation committed first and
/// this request is refused (`401` for a dead session, `403` for a lost designation), or
/// the grant commits first and the mutation deletes or invalidates it. The lifetime is
/// bounded by the configured one and by the deadline fixed before the OpenBao lookup.
/// The rate limiter's reservation is marked successful in the same transaction, so a
/// grant and its success mark commit together or not at all. Storage failures answer
/// `503`; no elevation is recorded unless the failure was the loss of the commit's
/// acknowledgement. The reservation itself was committed earlier and, unmarked, counts
/// as a failed attempt.
async fn record_elevation(
    headers: &HeaderMap,
    pool: &PgPool,
    auth_state: &AuthState,
    admin_state: &AdminState,
    step_up: StepUp,
) -> Result<jiff_sqlx::Timestamp, StatusCode> {
    let configured = admin_state.config().admin_ttl_seconds();
    let deadline = admin_elevation::openbao_deadline(step_up.anchor, step_up.openbao_ttl_seconds)
        .ok_or(StatusCode::FORBIDDEN)?;
    let session_hash = extract_session_token(headers)
        .map(|token| hash_session_token(&token))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let mut guard = AuthorityGuard::acquire(
        pool,
        headers,
        step_up.user_id,
        Policy::Full,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await?;

    // `grant` writes nothing when the deadline has passed, or when the session, the
    // account or the designation stopped qualifying before the locks were taken.
    let unavailable = |step: &'static str| {
        move |err: &dyn std::fmt::Display| {
            error!("Failed to {step}: {err}");
            StatusCode::SERVICE_UNAVAILABLE
        }
    };
    let expires_at = admin_elevation::grant(
        guard.connection(),
        step_up.user_id,
        &session_hash,
        configured,
        deadline,
    )
    .await
    .map_err(|err| unavailable("record operator elevation")(&err))?
    .ok_or(StatusCode::FORBIDDEN)?;
    let recorded = AdminRateLimiter::record_success_on(guard.connection(), step_up.attempt_id)
        .await
        .map_err(|err| unavailable("record the elevation attempt's success")(&err))?;
    if !recorded {
        // The reservation is gone, so the elevation would have no audit record.
        return Err(unavailable("record the elevation attempt's success")(
            &"the attempt no longer exists",
        ));
    }
    guard
        .commit()
        .await
        .map_err(|err| unavailable("commit operator elevation")(&err))?;
    Ok(expires_at)
}

pub(super) fn reject_large_body(headers: &HeaderMap) -> Option<StatusCode> {
    let length = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())?;
    (length > MAX_BODY_BYTES).then_some(StatusCode::PAYLOAD_TOO_LARGE)
}

pub(super) fn normalize_openbao_token(token: &str) -> Result<&str, String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("Missing bao token".to_string());
    }
    if trimmed.len() > MAX_BODY_BYTES {
        return Err("Invalid bao token".to_string());
    }
    Ok(trimmed)
}

pub(super) fn attempt_refused(err: AdminRateLimitError) -> axum::response::Response {
    match err {
        AdminRateLimitError::Limited | AdminRateLimitError::Cooldown { .. } => {
            (StatusCode::TOO_MANY_REQUESTS, err.to_string()).into_response()
        }
    }
}

/// Verifies the submitted OpenBao token and requires the configured elevation policy.
///
/// Validation is performed through OpenBao with the authenticated user's server-side
/// identity. Unauthorized or under-scoped attempts are recorded by the rate limiter;
/// the token itself is never returned or logged. Error responses are boxed only to
/// keep the async result small and do not change the response sent to the client.
pub(super) async fn validate_openbao_token(
    admin_state: &AdminState,
    token: &str,
) -> Result<crate::openbao::step_up::OpenBaoTokenInfo, Box<axum::response::Response>> {
    let lookup = admin_state.openbao_client().lookup_self(token).await;
    let info = match lookup {
        Ok(info) => info,
        Err(err) => {
            return Err(Box::new(match err {
                LookupSelfError::Unauthorized => {
                    (StatusCode::UNAUTHORIZED, "Invalid bao token".to_string()).into_response()
                }
                LookupSelfError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "OpenBao unavailable".to_string(),
                )
                    .into_response(),
                LookupSelfError::InvalidResponse => (
                    StatusCode::BAD_GATEWAY,
                    "OpenBao response invalid".to_string(),
                )
                    .into_response(),
            }));
        }
    };

    if info
        .policies
        .iter()
        .any(|policy| policy == admin_state.config().openbao_policy())
    {
        Ok(info)
    } else {
        Err(Box::new(
            (StatusCode::FORBIDDEN, "OpenBao policy missing".to_string()).into_response(),
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{AdminConfig, AdminState, validate_openbao_token};
    use anyhow::{Context, Result};
    use openbao_client::{OpenBaoTarget, OpenBaoTransport};
    use serde_json::json;
    use sqlx::{PgPool, postgres::PgPoolOptions};
    use std::net::TcpListener;
    use test_support::{postgres::PostgresContainer, runtime};
    use uuid::Uuid;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SCHEMA_SQL: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../db/sql/02_permesi.sql"
    ));

    fn can_bind_localhost() -> bool {
        TcpListener::bind("127.0.0.1:0").is_ok()
    }

    fn create_transport(url: &str) -> OpenBaoTransport {
        let target = OpenBaoTarget::parse(url).unwrap();
        OpenBaoTransport::from_target("test", target).unwrap()
    }

    async fn get_test_pool() -> Result<(PgPool, PostgresContainer)> {
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect(&postgres.admin_dsn())
            .await?;

        sqlx::Executor::execute(
            &pool,
            sqlx::AssertSqlSafe(test_support::sql::strip_psql_meta_commands(SCHEMA_SQL)),
        )
        .await
        .context("failed to execute schema SQL")?;

        Ok((pool, postgres))
    }

    #[tokio::test]
    async fn validate_openbao_token_requires_policy() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }

        let (pool, _container) = get_test_pool().await?;
        sqlx::query("TRUNCATE users, platform_operators, admin_attempts CASCADE")
            .execute(&pool)
            .await?;

        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/auth/token/lookup-self"))
            .and(header("X-Vault-Token", "token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "policies": ["default"],
                    "ttl": 43200
                }
            })))
            .mount(&server)
            .await;

        let config = AdminConfig::new(server.uri());
        let state = AdminState::new(config, pool, create_transport(&server.uri()))?;
        let response = validate_openbao_token(&state, "token").await;
        assert!(response.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn validate_openbao_token_calls_openbao_each_time() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }

        let (pool, _container) = get_test_pool().await?;
        sqlx::query("TRUNCATE users, platform_operators, admin_attempts CASCADE")
            .execute(&pool)
            .await?;

        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/auth/token/lookup-self"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "policies": ["permesi-operators"],
                    "ttl": 43200
                }
            })))
            .expect(2)
            .mount(&server)
            .await;

        let config = AdminConfig::new(server.uri());
        let state = AdminState::new(config, pool, create_transport(&server.uri()))?;
        let _ = validate_openbao_token(&state, "token").await;
        let _ = validate_openbao_token(&state, "token").await;
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_happy_path() -> Result<()> {
        use crate::api::handlers::auth::{
            admin::admin_bootstrap,
            types::AdminBootstrapRequest,
            utils::{generate_session_token, hash_session_token},
        };
        use axum::{Json, extract::State, http::header::COOKIE, response::IntoResponse};
        use std::sync::Arc;

        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }

        let (pool, _container) = get_test_pool().await?;
        sqlx::query("TRUNCATE users, platform_operators, admin_attempts, user_sessions CASCADE")
            .execute(&pool)
            .await?;

        // 1. Setup User & Session
        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, email, status, opaque_registration_record) VALUES ($1, 'admin@example.com', 'active', $2)")
            .bind(user_id)
            .bind(vec![0u8; 16])
            .execute(&pool)
            .await?;

        let token = generate_session_token()?;
        let hash = hash_session_token(&token);

        sqlx::query("INSERT INTO user_sessions (user_id, session_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '1 hour')")
            .bind(user_id)
            .bind(hash)
            .execute(&pool)
            .await?;

        // 2. Setup Mock OpenBao
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/auth/token/lookup-self"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "policies": ["permesi-operators"],
                    "ttl": 43200
                }
            })))
            .mount(&server)
            .await;

        let config = AdminConfig::new(server.uri());
        let state = Arc::new(AdminState::new(
            config,
            pool.clone(),
            create_transport(&server.uri()),
        )?);

        let auth = crate::api::AppState::for_tests(pool.clone())?.auth;

        // 3. Prepare Request
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(COOKIE, format!("__Host-permesi_session={token}").parse()?);

        let payload = AdminBootstrapRequest {
            openbao_token: "s.validtoken".to_string(),
            note: Some("Initial bootstrap".to_string()),
        };

        // 4. Call Handler
        let response = admin_bootstrap(
            headers,
            State(pool.clone()),
            State(auth),
            State(state),
            Some(Json(payload)),
        )
        .await
        .into_response();

        // 5. Assertions
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        // Verify DB update
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM platform_operators")
            .fetch_one(&pool)
            .await?;
        assert_eq!(count, 1);

        let enabled: bool =
            sqlx::query_scalar("SELECT enabled FROM platform_operators WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await?;
        assert!(enabled);

        Ok(())
    }
}
