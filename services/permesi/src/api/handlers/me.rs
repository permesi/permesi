//! Self-service handlers for the authenticated user.
//!
//! This module provides endpoints for users to manage their own profile,
//! view active sessions, and configure multi-factor authentication (MFA).

pub(crate) mod deletion;
pub mod grants;
pub(crate) mod sign_out;

use crate::api::timestamp::rfc3339;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

use super::applications::types::{Page, PageQuery};
use super::auth::{
    AuthState, Client, RateLimitAction, Refusal, activity,
    authority_guard::{AuthorityGuard, Policy},
    extract_client_ip,
    mfa::{self, MfaState},
    operations::factor_admission,
    principal::require_auth,
};

const RECOVERY_RECENT_AUTH_SECONDS: i64 = super::auth::authority_guard::FACTOR_RECENT_AUTH_SECONDS;
const SESSION_PAGE_SIZE: usize = 50;
const MAX_DISPLAY_NAME_CHARS: usize = 120;
const MAX_LOCALE_LEN: usize = 32;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MeResponse {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
    pub mfa_enabled: bool,
    pub totp_enabled: bool,
    /// Recovery codes that are still unused.
    pub recovery_codes_left: i64,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MeUpdateRequest {
    pub display_name: Option<String>,
    pub locale: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionSummary {
    pub id: String,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub expires_at: String,
    /// `true` when this row matches the session cookie authenticating the request.
    pub current: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodesResponse {
    pub codes: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityKeySummary {
    pub credential_id: String,
    pub label: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[utoipa::path(
    get,
    path = "/v1/me",
    responses(
        (status = 200, description = "Return the authenticated user profile.", body = MeResponse),
        (status = 401, description = "Missing or invalid session cookie."),
    ),
    tag = "me"
)]
pub async fn get_me(headers: HeaderMap, pool: State<PgPool>) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match fetch_profile(&pool, principal.user_id).await {
        Ok(Some(profile)) => {
            let response = MeResponse {
                id: profile.id,
                email: principal.email,
                display_name: profile.display_name,
                locale: profile.locale,
                created_at: profile.created_at,
                updated_at: profile.updated_at,
                roles: Vec::new(),
                scopes: principal.scopes,
                mfa_enabled: profile.mfa_enabled,
                totp_enabled: profile.totp_enabled,
                recovery_codes_left: profile.recovery_codes_left,
            };
            (StatusCode::OK, Json(response)).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!("Failed to fetch /me profile: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    patch,
    path = "/v1/me",
    request_body = MeUpdateRequest,
    responses(
        (status = 200, description = "Profile updated.", body = MeResponse),
        (status = 400, description = "Invalid update payload."),
        (status = 401, description = "Missing or invalid session cookie."),
    ),
    tag = "me"
)]
pub async fn patch_me(
    headers: HeaderMap,
    pool: State<PgPool>,
    Json(payload): Json<MeUpdateRequest>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let update = match parse_profile_update(payload) {
        Ok(update) => update,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    match update_profile(&pool, principal.user_id, update).await {
        Ok(Some(profile)) => {
            let response = MeResponse {
                id: profile.id,
                email: principal.email,
                display_name: profile.display_name,
                locale: profile.locale,
                created_at: profile.created_at,
                updated_at: profile.updated_at,
                roles: Vec::new(),
                scopes: principal.scopes,
                mfa_enabled: profile.mfa_enabled,
                totp_enabled: profile.totp_enabled,
                recovery_codes_left: profile.recovery_codes_left,
            };
            (StatusCode::OK, Json(response)).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!("Failed to update /me profile: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/me/sessions",
    params(("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")),
    responses(
        (status = 200, description = "Up to 50 active sessions: the current one, then newest first.", body = Page<SessionSummary>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid session cookie."),
    ),
    tag = "me"
)]
/// Lists the signed-in user's own active sessions, one page at a time.
pub async fn list_sessions(
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    pool: State<PgPool>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match fetch_sessions(&pool, principal.user_id, principal.session_id, query.after).await {
        Ok(Some(page)) => (StatusCode::OK, Json(page)).into_response(),
        Ok(None) => (StatusCode::BAD_REQUEST, "Invalid cursor.").into_response(),
        Err(err) => {
            error!("Failed to list sessions: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/me/mfa/security-keys",
    responses(
        (status = 200, description = "List of registered security keys.", body = [SecurityKeySummary]),
        (status = 401, description = "Unauthorized")
    ),
    tag = "me"
)]
pub async fn list_security_keys(headers: HeaderMap, pool: State<PgPool>) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match crate::webauthn::SecurityKeyRepo::list_user_keys(&pool, principal.user_id).await {
        Ok(keys) => {
            let summaries: Vec<SecurityKeySummary> = keys
                .into_iter()
                .map(|k| SecurityKeySummary {
                    credential_id: hex::encode(k.credential_id),
                    label: k.label,
                    created_at: rfc3339(k.created_at),
                    last_used_at: k.last_used_at.map(rfc3339),
                })
                .collect();
            (StatusCode::OK, Json(summaries)).into_response()
        }
        Err(err) => {
            error!("Failed to list security keys: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    delete,
    path = "/v1/me/sessions/{sid}",
    params(("sid" = String, Path, description = "Session id")),
    responses(
        (status = 204, description = "Session revoked."),
        (status = 400, description = "Invalid session id."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Session not found."),
    ),
    tag = "me"
)]
pub async fn revoke_session(
    Path(sid): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let Ok(session_id) = Uuid::parse_str(sid.trim()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    match delete_session(&pool, principal.user_id, session_id, &Client::of(&headers)).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!("Failed to revoke session: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Counts the request for its account and address, then waits for a hashing place: each batch
/// costs ten password-strength hashes and ten rows. This authorizes nothing.
async fn admit_regeneration(
    auth: &AuthState,
    headers: &HeaderMap,
    email: &str,
) -> Result<tokio::sync::SemaphorePermit<'static>, Refusal> {
    factor_admission(auth, headers, email, RateLimitAction::WebauthnEnrollment).await?;
    mfa::recovery::hashing_place()
        .await
        .map_err(|_| Refusal::UNAVAILABLE)
}

/// Replaces recovery authority only after locking the exact current, recently authenticated session.
/// Code and batch writes commit together; dependency failures disclose no new recovery codes.
#[utoipa::path(
    post,
    path = "/v1/me/mfa/recovery-codes",
    responses(
        (status = 200, description = "Recovery codes regenerated.", body = RecoveryCodesResponse),
        (status = 503, description = "Authentication storage unavailable."),
        (status = 429, description = "Too many batches for this account or address."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 409, description = "MFA not enabled.")
    ),
    tag = "me"
)]
pub async fn regenerate_recovery_codes(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    if !principal.recent_auth_ok(RECOVERY_RECENT_AUTH_SECONDS) {
        return (
            StatusCode::UNAUTHORIZED,
            "Recent authentication required.".to_string(),
        )
            .into_response();
    }

    let Some(pepper) = auth_state.mfa().recovery_pepper() else {
        error!("MFA recovery codes requested without pepper configured");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Recovery unavailable.".to_string(),
        )
            .into_response();
    };
    let place = match admit_regeneration(&auth_state, &headers, &principal.email).await {
        Ok(place) => place,
        Err(status) => return status.into_response(),
    };

    let mut guard = match AuthorityGuard::acquire(
        &pool,
        &headers,
        principal.user_id,
        Policy::Full,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    if let Err(status) = guard
        .require_recent_auth(RECOVERY_RECENT_AUTH_SECONDS)
        .await
    {
        return status.into_response();
    }
    let state = match mfa::storage::load_mfa_state(guard.connection(), principal.user_id).await {
        Ok(state) => state,
        Err(err) => {
            error!("Failed to load MFA state: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    let Some(state) = state else {
        return (StatusCode::CONFLICT, "MFA not enabled.".to_string()).into_response();
    };
    if state.state != MfaState::Enabled {
        return (StatusCode::CONFLICT, "MFA not enabled.".to_string()).into_response();
    }

    let batch = match mfa::recovery::generate_batch(pepper, place).await {
        Ok(batch) => batch,
        Err(err) => {
            error!("Failed to generate recovery codes: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    if let Err(err) = mfa::storage::insert_recovery_codes_on(
        guard.connection(),
        principal.user_id,
        batch.batch_id,
        &batch.code_hashes,
    )
    .await
    {
        error!("Failed to insert recovery codes: {err}");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    if let Err(err) = mfa::storage::upsert_mfa_state(
        guard.connection(),
        principal.user_id,
        MfaState::Enabled,
        Some(batch.batch_id),
    )
    .await
    {
        error!("Failed to update recovery batch id: {err}");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    if record_factor_change(&mut guard, &headers, principal.user_id, "recovery_codes")
        .await
        .is_err()
        || guard.commit().await.is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    (
        StatusCode::OK,
        Json(RecoveryCodesResponse { codes: batch.codes }),
    )
        .into_response()
}

/// Removes TOTP under current identity/session locks and a fresh database recency check.
/// Storage failures roll back factor and MFA-state changes and return generic 503.
#[utoipa::path(
    delete,
    path = "/v1/me/mfa/totp",
    responses(
        (status = 204, description = "TOTP disabled."),
        (status = 503, description = "Authentication storage unavailable."),
        (status = 401, description = "Unauthorized or recent auth required."),
    ),
    tag = "me"
)]
pub async fn disable_totp(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    if !principal.recent_auth_ok(RECOVERY_RECENT_AUTH_SECONDS) {
        return (
            StatusCode::UNAUTHORIZED,
            "Recent authentication required.".to_string(),
        )
            .into_response();
    }

    let mut guard = match AuthorityGuard::acquire(
        &pool,
        &headers,
        principal.user_id,
        Policy::Full,
        auth_state.config().opaque_exchange_timeout_ms(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(status) => return status.into_response(),
    };
    if let Err(status) = guard
        .require_recent_auth(RECOVERY_RECENT_AUTH_SECONDS)
        .await
    {
        return status.into_response();
    }
    if sqlx::query("DELETE FROM totp_credentials WHERE user_id=$1")
        .bind(principal.user_id)
        .execute(guard.connection())
        .await
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // While a security key remains, the recovery codes stay: the person can still lose that key.
    let remaining = sqlx::query_as::<_, (bool, Option<Uuid>)>(
        "SELECT EXISTS(SELECT FROM security_keys WHERE user_id=$1),
                (SELECT recovery_batch_id FROM user_mfa_state WHERE user_id=$1)",
    )
    .bind(principal.user_id)
    .fetch_one(guard.connection())
    .await;
    let (state, recovery_batch) = match remaining {
        Ok((true, batch)) => (MfaState::Enabled, batch),
        Ok((false, _)) => (MfaState::Disabled, None),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if mfa::storage::upsert_mfa_state(guard.connection(), principal.user_id, state, recovery_batch)
        .await
        .is_err()
        || record_factor_change(&mut guard, &headers, principal.user_id, "disable")
            .await
            .is_err()
        || guard.commit().await.is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Adds the change to the account's factor history, in the transaction that makes it.
async fn record_factor_change(
    guard: &mut AuthorityGuard,
    headers: &HeaderMap,
    user_id: Uuid,
    action: &'static str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO totp_audit_log (user_id, action, ip_address) VALUES ($1, $2, $3::text::inet)",
    )
    .bind(user_id)
    .bind(action)
    .bind(extract_client_ip(headers))
    .execute(guard.connection())
    .await?;
    Ok(())
}

struct MeProfileRow {
    id: String,
    display_name: Option<String>,
    locale: Option<String>,
    created_at: String,
    updated_at: String,
    mfa_enabled: bool,
    totp_enabled: bool,
    recovery_codes_left: i64,
}

async fn fetch_profile(pool: &PgPool, user_id: Uuid) -> Result<Option<MeProfileRow>, sqlx::Error> {
    let query = r#"
        SELECT
            users.id::text AS id,
            users.display_name,
            users.locale,
            to_char(users.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
            to_char(users.updated_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
            COALESCE(user_mfa_state.state = 'enabled', FALSE) AS mfa_enabled,
            EXISTS(SELECT FROM totp_credentials WHERE user_id = users.id AND confirmed_at IS NOT NULL) AS totp_enabled,
            (SELECT count(*) FROM user_mfa_recovery_codes AS code WHERE code.user_id = users.id
                AND code.batch_id = user_mfa_state.recovery_batch_id AND code.used_at IS NULL) AS recovery_codes_left
        FROM users
        LEFT JOIN user_mfa_state ON user_mfa_state.user_id = users.id
        WHERE users.id = $1
        LIMIT 1
    "#;
    let row = sqlx::query(query)
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| MeProfileRow {
        id: row.get("id"),
        display_name: row.get("display_name"),
        locale: row.get("locale"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        mfa_enabled: row.get("mfa_enabled"),
        totp_enabled: row.get("totp_enabled"),
        recovery_codes_left: row.get("recovery_codes_left"),
    }))
}

async fn update_profile(
    pool: &PgPool,
    user_id: Uuid,
    update: ProfileUpdate,
) -> Result<Option<MeProfileRow>, sqlx::Error> {
    let (update_display_name, display_name) = update.display_name.into_sql();
    let (update_locale, locale) = update.locale.into_sql();
    let query = r#"
        WITH updated AS (
            UPDATE users
            SET
                display_name = CASE WHEN $1 THEN $2 ELSE display_name END,
                locale = CASE WHEN $3 THEN $4 ELSE locale END
            WHERE id = $5
            RETURNING
                id::text AS id,
                display_name,
                locale,
                to_char(created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                to_char(updated_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        )
        SELECT
            updated.*,
            COALESCE(user_mfa_state.state = 'enabled', FALSE) AS mfa_enabled,
            EXISTS(SELECT FROM totp_credentials WHERE user_id = (updated.id)::uuid AND confirmed_at IS NOT NULL) AS totp_enabled,
            (SELECT count(*) FROM user_mfa_recovery_codes AS code WHERE code.user_id = (updated.id)::uuid
                AND code.batch_id = user_mfa_state.recovery_batch_id AND code.used_at IS NULL) AS recovery_codes_left
        FROM updated
        LEFT JOIN user_mfa_state ON user_mfa_state.user_id = (updated.id)::uuid
    "#;
    let row = sqlx::query(query)
        .bind(update_display_name)
        .bind(display_name)
        .bind(update_locale)
        .bind(locale)
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| MeProfileRow {
        id: row.get("id"),
        display_name: row.get("display_name"),
        locale: row.get("locale"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        mfa_enabled: row.get("mfa_enabled"),
        totp_enabled: row.get("totp_enabled"),
        recovery_codes_left: row.get("recovery_codes_left"),
    }))
}

/// Reads one page of the user's active sessions, newest first. The requesting session leads
/// the first page wherever it sorts, so it can always be recognized. `None` means `after` is
/// not one of this user's active sessions.
async fn fetch_sessions(
    pool: &PgPool,
    user_id: Uuid,
    current_session_id: Uuid,
    after: Option<Uuid>,
) -> Result<Option<Page<SessionSummary>>, sqlx::Error> {
    let anchor: Option<jiff_sqlx::Timestamp> = match after {
        None => None,
        Some(after) => {
            let created = sqlx::query_scalar(
                "SELECT created_at FROM user_sessions WHERE id = $1 AND user_id = $2 AND expires_at > NOW()",
            )
            .bind(after)
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
            if created.is_none() {
                return Ok(None);
            }
            created
        }
    };
    let query = r#"
        SELECT
            id::text AS id,
            to_char(created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
            to_char(last_seen_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_seen_at,
            to_char(expires_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
            (id = $2) AS current
        FROM user_sessions s
        WHERE user_id = $1 AND expires_at > NOW()
          AND CASE WHEN $4::uuid IS NULL THEN TRUE
              ELSE id <> $2 AND (s.created_at, s.id) < ($3, $4) END
        ORDER BY (id = $2) DESC, s.created_at DESC, s.id DESC
        LIMIT $5
    "#;
    let rows = sqlx::query(query)
        .bind(user_id)
        .bind(current_session_id)
        .bind(anchor)
        .bind(after)
        .bind(i64::try_from(SESSION_PAGE_SIZE + 1).unwrap_or(i64::MAX))
        .fetch_all(pool)
        .await?;
    let items = rows
        .iter()
        .take(SESSION_PAGE_SIZE)
        .map(|row| SessionSummary {
            id: row.get("id"),
            created_at: row.get("created_at"),
            last_seen_at: row.get("last_seen_at"),
            expires_at: row.get("expires_at"),
            current: row.get("current"),
        })
        .collect::<Vec<_>>();
    let next_cursor = items
        .last()
        .filter(|_| rows.len() > SESSION_PAGE_SIZE)
        .map(|item| item.id.clone());
    Ok(Some(Page { items, next_cursor }))
}

async fn delete_session(
    pool: &PgPool,
    user_id: Uuid,
    session_id: Uuid,
    client: &Client,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let query = "DELETE FROM user_sessions WHERE id = $1 AND user_id = $2";
    let result = sqlx::query(query)
        .bind(session_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    let ended = result.rows_affected();
    activity::sessions_ended(&mut tx, user_id, activity::Cause::User, ended, client).await;
    tx.commit().await?;
    Ok(ended > 0)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FieldUpdate {
    Unchanged,
    Clear,
    Set(String),
}

impl FieldUpdate {
    pub(super) fn into_sql(self) -> (bool, Option<String>) {
        match self {
            Self::Unchanged => (false, None),
            Self::Clear => (true, None),
            Self::Set(value) => (true, Some(value)),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProfileUpdate {
    pub(super) display_name: FieldUpdate,
    pub(super) locale: FieldUpdate,
}

/// Validates and normalizes `PATCH /v1/me` fields.
///
/// Omitted fields remain unchanged; explicit empty/whitespace strings clear the stored value.
fn parse_profile_update(payload: MeUpdateRequest) -> Result<ProfileUpdate, &'static str> {
    parse_profile_fields(payload.display_name, payload.locale)
}

/// Validates and normalizes editable user profile fields shared by `/v1/me` and `/v1/users/{id}`.
pub(super) fn parse_profile_fields(
    display_name: Option<String>,
    locale: Option<String>,
) -> Result<ProfileUpdate, &'static str> {
    let display_name = match display_name {
        None => FieldUpdate::Unchanged,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                FieldUpdate::Clear
            } else if trimmed.chars().count() > MAX_DISPLAY_NAME_CHARS {
                return Err("Display name must be 120 characters or fewer.");
            } else if trimmed.chars().any(char::is_control) {
                return Err("Display name cannot contain control characters.");
            } else {
                FieldUpdate::Set(trimmed.to_owned())
            }
        }
    };

    let locale = match locale {
        None => FieldUpdate::Unchanged,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                FieldUpdate::Clear
            } else if !is_valid_locale_tag(trimmed) {
                return Err(
                    "Locale must be a valid BCP 47 language tag (letters, digits, and hyphens, up to 32 characters).",
                );
            } else {
                FieldUpdate::Set(trimmed.to_owned())
            }
        }
    };

    if display_name == FieldUpdate::Unchanged && locale == FieldUpdate::Unchanged {
        return Err("No updates provided.");
    }

    Ok(ProfileUpdate {
        display_name,
        locale,
    })
}

/// Validates a bounded ASCII BCP 47 language tag (RFC 5646 `langtag`) such as
/// `en`, `en-US`, `es-419`, `zh-Hant-TW`, or `en-US-x-custom`.
fn is_valid_locale_tag(tag: &str) -> bool {
    if tag.len() < 2 || tag.len() > MAX_LOCALE_LEN {
        return false;
    }
    let mut parts = tag.split('-').peekable();
    // Primary language subtag: 2-3 ASCII letters (ISO 639) or 5-8 ASCII letters.
    let Some(primary) = parts.next() else {
        return false;
    };
    if !matches!(primary.len(), 2..=3 | 5..=8)
        || !primary.bytes().all(|byte| byte.is_ascii_alphabetic())
    {
        return false;
    }

    // Optional extended language subtags (up to 3, each 3 ASCII letters, only after 2-3 char primary).
    if primary.len() <= 3 {
        let mut extlang_count = 0;
        while extlang_count < 3
            && parts
                .next_if(|part| {
                    part.len() == 3 && part.bytes().all(|byte| byte.is_ascii_alphabetic())
                })
                .is_some()
        {
            extlang_count += 1;
        }
    }
    // Optional script subtag: 4 ASCII letters.
    let _ = parts
        .next_if(|part| part.len() == 4 && part.bytes().all(|byte| byte.is_ascii_alphabetic()));
    // Optional region subtag: 2 ASCII letters or 3 ASCII digits.
    let _ = parts.next_if(|part| {
        (part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_alphabetic()))
            || (part.len() == 3 && part.bytes().all(|byte| byte.is_ascii_digit()))
    });
    // Optional variant subtags: 5-8 alphanum, or 4 alphanum starting with a digit.
    while parts.next_if(|part| is_bcp47_variant(part)).is_some() {}
    // Optional extension subtags: singleton ([0-9A-Za-z] except 'x'/'X') followed by 1+ subtags of 2-8 alphanum.
    let mut seen_singletons: Vec<u8> = Vec::new();
    while let Some(singleton_str) = parts.next_if(|part| {
        part.len() == 1
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && !part.eq_ignore_ascii_case("x")
    }) {
        let Some(singleton) = singleton_str
            .bytes()
            .next()
            .map(|byte| byte.to_ascii_lowercase())
        else {
            return false;
        };
        if seen_singletons.contains(&singleton) {
            return false;
        }
        seen_singletons.push(singleton);
        let mut count = 0;
        while parts
            .next_if(|part| {
                matches!(part.len(), 2..=8) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
            .is_some()
        {
            count += 1;
        }
        if count == 0 {
            return false;
        }
    }
    // Optional private-use subtag: 'x'/'X' followed by 1+ subtags of 1-8 alphanum.
    if parts
        .next_if(|part| part.eq_ignore_ascii_case("x"))
        .is_some()
    {
        let mut count = 0;
        while parts
            .next_if(|part| {
                matches!(part.len(), 1..=8) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
            .is_some()
        {
            count += 1;
        }
        if count == 0 {
            return false;
        }
    }
    parts.peek().is_none()
}

fn is_bcp47_variant(subtag: &str) -> bool {
    let bytes = subtag.as_bytes();
    if !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    match bytes.len() {
        5..=8 => true,
        4 => bytes.first().is_some_and(u8::is_ascii_digit),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{FieldUpdate, MeUpdateRequest, ProfileUpdate, parse_profile_update};

    #[test]
    fn parse_profile_update_rejects_empty_payload() {
        let result = parse_profile_update(MeUpdateRequest {
            display_name: None,
            locale: None,
        });
        assert_eq!(result, Err("No updates provided."));
    }

    #[test]
    fn parse_profile_update_trims_valid_values_and_preserves_omitted_fields()
    -> Result<(), &'static str> {
        let update = parse_profile_update(MeUpdateRequest {
            display_name: Some("  Ada Lovelace  ".to_owned()),
            locale: None,
        })?;
        assert_eq!(
            update,
            ProfileUpdate {
                display_name: FieldUpdate::Set("Ada Lovelace".to_owned()),
                locale: FieldUpdate::Unchanged,
            }
        );
        Ok(())
    }

    #[test]
    fn parse_profile_update_allows_clearing_existing_values() -> Result<(), &'static str> {
        let update = parse_profile_update(MeUpdateRequest {
            display_name: Some("   ".to_owned()),
            locale: Some(String::new()),
        })?;
        assert_eq!(
            update,
            ProfileUpdate {
                display_name: FieldUpdate::Clear,
                locale: FieldUpdate::Clear,
            }
        );
        Ok(())
    }

    #[test]
    fn parse_profile_update_rejects_oversized_or_control_display_name() {
        assert!(
            parse_profile_update(MeUpdateRequest {
                display_name: Some("a".repeat(121)),
                locale: None,
            })
            .is_err()
        );
        assert!(
            parse_profile_update(MeUpdateRequest {
                display_name: Some("Ada\nLovelace".to_owned()),
                locale: None,
            })
            .is_err()
        );
    }

    #[test]
    fn parse_profile_update_validates_locale_tag() -> Result<(), &'static str> {
        for valid in [
            "en",
            "en-US",
            "zh-Hant-TW",
            "es-419",
            "sr-Cyrl-RS",
            "de-1996",
            "sl-rozaj",
            "en-US-x-twain",
        ] {
            let parsed = parse_profile_update(MeUpdateRequest {
                display_name: None,
                locale: Some(valid.to_owned()),
            })?;
            assert_eq!(parsed.locale, FieldUpdate::Set(valid.to_owned()));
        }
        for invalid in [
            "e",
            "-en",
            "en-",
            "en--US",
            "en_US",
            "en US",
            "123",
            "123-en",
            "en-abcdefghi",
            "en-a123",
            "en-12",
            "en-US-GB",
            "en-x",
            "en-u-ca-u-tz",
            "a".repeat(33).as_str(),
        ] {
            assert!(
                parse_profile_update(MeUpdateRequest {
                    display_name: None,
                    locale: Some(invalid.to_owned()),
                })
                .is_err(),
                "expected invalid locale {invalid}"
            );
        }
        Ok(())
    }
}
