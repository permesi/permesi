//! Self-service and public endpoints for optional public identity profiles and
//! the universal avatar service.
//!
//! Flow Overview:
//! 1. Authenticated users manage their optional public handle, profile fields,
//!    per-attribute visibility flags, and avatar via `/v1/me/public-profile` and
//!    `/v1/me/avatar`. Privacy is always the default (`profile_public = false`,
//!    `avatar_public = false`).
//! 2. Unauthenticated public consumers read explicitly published data via
//!    `/u/{username}`, `/u/{username}/profile.json`, `/u/{username}/vcard`,
//!    `/u/{username}/avatar`, and stable immutable `/p/{public_id}` / `/a/{public_id}`
//!    endpoints without requiring OAuth registration or API keys.

pub mod delivery;
#[cfg(test)]
mod tests;

use crate::{
    api::handlers::auth::principal::require_auth,
    public_identity::{
        AvatarStore, PublicIdentityConfig,
        avatar::{AVATAR_SIZES, DEFAULT_AVATAR_SIZE, process_uploaded_png},
        username::{
            PublicProfileLink, normalize_username, validate_links, validate_public_url,
            validate_text_field,
        },
    },
};
use axum::{
    Json,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};
use utoipa::ToSchema;
use uuid::Uuid;

/// Hard route-level body ceiling for `PUT /v1/me/avatar` (5 MiB, matching max CLI bound).
pub(crate) const MAX_AVATAR_ROUTE_BYTES: usize = 5 * 1024 * 1024;
/// Bounded concurrent image decode/resize permits per replica, held inside `spawn_blocking`.
const MAX_CONCURRENT_AVATAR_DECODES: usize = 4;
/// Maximum simultaneously quarantined handles held by a single user to prevent handle squatting.
const MAX_ACTIVE_USER_RESERVATIONS: i64 = 5;
static AVATAR_DECODE_SEMAPHORE: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_AVATAR_DECODES)));

fn no_store_json<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Explicit visibility state for a single public profile attribute (privacy by default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FieldVisibility {
    #[default]
    Private,
    Public,
}

impl FieldVisibility {
    #[must_use]
    const fn from_bool(visible: bool) -> Self {
        if visible { Self::Public } else { Self::Private }
    }

    #[must_use]
    const fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }
}

/// Visibility settings for individual public profile attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicProfileVisibility {
    pub display_name: FieldVisibility,
    pub avatar: FieldVisibility,
    pub headline: FieldVisibility,
    pub bio: FieldVisibility,
    pub location: FieldVisibility,
    pub website: FieldVisibility,
    pub links: FieldVisibility,
}

/// Resolved public shareable URLs derived from validated server configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PublicIdentityUrls {
    pub profile: Option<String>,
    pub profile_json: Option<String>,
    pub vcard: Option<String>,
    pub username_avatar: Option<String>,
    pub stable_avatar: String,
    pub stable_profile_json: String,
}

/// Lifecycle state of an authenticated user's optional public identity record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PublicProfileState {
    /// User has never initialized a public profile or uploaded an avatar (privacy default).
    Uninitialized,
    /// User has a persisted public identity record (`public_id` assigned).
    Initialized,
}

/// Authenticated user's full editable public identity configuration (`GET`/`PUT /v1/me/public-profile`).
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct MePublicProfileResponse {
    pub state: PublicProfileState,
    pub public_id: Option<String>,
    pub username: Option<String>,
    pub profile_public: bool,
    pub avatar_public: bool,
    pub has_avatar: bool,
    pub avatar_version: Option<String>,
    pub display_name: Option<String>,
    pub headline: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website_url: Option<String>,
    pub links: Vec<PublicProfileLink>,
    pub visibility: PublicProfileVisibility,
    pub profile_version: i64,
    pub username_quarantine_days: i64,
    pub username_changed_at: Option<String>,
    pub updated_at: String,
    pub urls: Option<PublicIdentityUrls>,
}

/// Authenticated update request for `PUT /v1/me/public-profile`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MePublicProfileUpdateRequest {
    pub username: Option<String>,
    pub profile_public: bool,
    pub avatar_public: bool,
    pub headline: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website_url: Option<String>,
    #[serde(default)]
    pub links: Vec<PublicProfileLink>,
    pub visibility: PublicProfileVisibility,
    /// Optional optimistic-concurrency precondition matching `MePublicProfileResponse.profile_version`.
    #[serde(default)]
    pub expected_version: Option<i64>,
}

/// Query parameters for `GET /v1/me/public-profile/username-available`.
#[derive(Debug, Deserialize)]
pub struct UsernameCheckQuery {
    pub username: String,
}

/// Response payload for `GET /v1/me/public-profile/username-available`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UsernameAvailabilityResponse {
    pub normalized: Option<String>,
    pub available: bool,
    pub reason: Option<String>,
}

/// Response returned after uploading an avatar via `PUT /v1/me/avatar`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AvatarUploadResponse {
    pub public_id: String,
    pub avatar_version: String,
    pub sha256_etag: String,
    pub stable_avatar_url: String,
    pub avatar_public: bool,
    /// Committed public profile revision after persisting the avatar, for optimistic concurrency.
    pub profile_version: i64,
}

/// Dedicated public-only profile representation returned by `/u/{username}/profile.json`
/// and `/p/{public_id}/profile.json`. Never embeds internal user records or private fields.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PublicProfileResponse {
    pub version: String,
    pub public_id: String,
    pub username: String,
    pub profile_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bio: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub links: Vec<PublicProfileLink>,
    pub updated_at: String,
}

/// Returns the authenticated user's public identity settings without mutating database state.
///
/// Accounts created before public profiles existed (or users who never opted in) return
/// `state: "uninitialized"` with `public_id: null` and `profile_version: 0`.
#[utoipa::path(
    get,
    path = "/v1/me/public-profile",
    responses(
        (status = 200, description = "Authenticated user's public identity configuration.", body = MePublicProfileResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 503, description = "Public profile schema or database dependency is unavailable."),
    ),
    tag = "public-identity"
)]
pub async fn get_my_public_profile(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match fetch_my_profile(&pool, principal.user_id, &config).await {
        Ok(Some(profile)) => no_store_json(StatusCode::OK, profile),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => db_error_response(&err, "fetch public profile"),
    }
}

/// Updates the authenticated user's username, public attributes, and independent visibility controls.
#[utoipa::path(
    put,
    path = "/v1/me/public-profile",
    request_body = MePublicProfileUpdateRequest,
    responses(
        (status = 200, description = "Public profile updated.", body = MePublicProfileResponse),
        (status = 400, description = "Invalid username, field, or URL."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 409, description = "Username is already claimed/reserved or profile version is stale."),
        (status = 429, description = "Username rename cooldown or reservation cap reached."),
        (status = 503, description = "Public profile schema or database dependency is unavailable."),
    ),
    tag = "public-identity"
)]
pub async fn update_my_public_profile(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
    Json(payload): Json<MePublicProfileUpdateRequest>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let validated = match validate_update_request(payload) {
        Ok(valid) => valid,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    match apply_profile_update(&pool, principal.user_id, validated, &config).await {
        Ok(UpdateOutcome::Updated) => {
            match fetch_my_profile(&pool, principal.user_id, &config).await {
                Ok(Some(profile)) => no_store_json(StatusCode::OK, profile),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(err) => db_error_response(&err, "reload public profile"),
            }
        }
        Ok(UpdateOutcome::UsernameRequired) => (
            StatusCode::BAD_REQUEST,
            "Claim a public username before enabling your public profile page.",
        )
            .into_response(),
        Ok(UpdateOutcome::UsernameTaken) => (
            StatusCode::CONFLICT,
            "That username is unavailable. Choose another handle.",
        )
            .into_response(),
        Ok(UpdateOutcome::VersionConflict) => (
            StatusCode::CONFLICT,
            "Your public profile changed in another tab or session. Reload before saving.",
        )
            .into_response(),
        Ok(UpdateOutcome::RenameCooldown) => (
            StatusCode::TOO_MANY_REQUESTS,
            "You recently changed your public username. Wait 24 hours before renaming again.",
        )
            .into_response(),
        Ok(UpdateOutcome::ReservationCapReached) => (
            StatusCode::TOO_MANY_REQUESTS,
            "You have reached the maximum number of recently changed handles reserved by one account. Wait for an earlier reservation to expire before renaming again.",
        )
            .into_response(),
        Err(err) => db_error_response(&err, "update public profile"),
    }
}

/// Checks whether a candidate username passes format, reserved, and availability checks.
#[utoipa::path(
    get,
    path = "/v1/me/public-profile/username-available",
    params(("username" = String, Query, description = "Candidate public username")),
    responses(
        (status = 200, description = "Username availability check result.", body = UsernameAvailabilityResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 503, description = "Public identity storage is unavailable."),
    ),
    tag = "public-identity"
)]
pub async fn check_username_available(
    headers: HeaderMap,
    Query(query): Query<UsernameCheckQuery>,
    pool: State<PgPool>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let normalized = match normalize_username(&query.username) {
        Ok(value) => value,
        Err(err) => {
            return no_store_json(
                StatusCode::OK,
                UsernameAvailabilityResponse {
                    normalized: None,
                    available: false,
                    reason: Some(err.message().to_owned()),
                },
            );
        }
    };

    match is_username_available_for_user(&pool, principal.user_id, &normalized).await {
        Ok(true) => no_store_json(
            StatusCode::OK,
            UsernameAvailabilityResponse {
                normalized: Some(normalized),
                available: true,
                reason: None,
            },
        ),
        Ok(false) => no_store_json(
            StatusCode::OK,
            UsernameAvailabilityResponse {
                normalized: Some(normalized),
                available: false,
                reason: Some("That username is already taken or recently reserved.".to_owned()),
            },
        ),
        Err(err) => db_error_response(&err, "check username availability"),
    }
}

/// Uploads or replaces the authenticated user's avatar image (PNG, cropped and resized into 4 variants).
#[utoipa::path(
    put,
    path = "/v1/me/avatar",
    request_body(content = Vec<u8>, content_type = "image/png"),
    responses(
        (status = 200, description = "Avatar processed and stored.", body = AvatarUploadResponse),
        (status = 400, description = "Unsupported, malformed, or oversized image."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 413, description = "Avatar payload exceeds size limit."),
        (status = 429, description = "Avatar processing concurrency limit reached."),
        (status = 503, description = "Avatar storage backend unavailable."),
    ),
    tag = "public-identity"
)]
pub async fn upload_my_avatar(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
    body: Bytes,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let max_bytes = config.avatar_max_upload_bytes;
    if body.len() > max_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Avatar image exceeds maximum allowed size of {max_bytes} bytes."),
        )
            .into_response();
    }

    let Ok(decode_permit) = Arc::clone(&AVATAR_DECODE_SEMAPHORE).try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Avatar processing is busy. Try again in a moment.",
        )
            .into_response();
    };

    let raw = body.to_vec();
    let processed = match tokio::task::spawn_blocking(move || {
        let _permit = decode_permit;
        process_uploaded_png(&raw, max_bytes)
    })
    .await
    {
        Ok(Ok(avatar)) => avatar,
        Ok(Err(err)) => return (StatusCode::BAD_REQUEST, err.message()).into_response(),
        Err(err) => {
            error!("Avatar processing task failed: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let Some((public_id, avatar_public)) =
        (match ensure_profile_row_locked(&pool, principal.user_id).await {
            Ok(row) => row,
            Err(err) => {
                return db_error_response(&err, "ensure public profile row for avatar upload");
            }
        })
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let avatar_version = Uuid::new_v4();
    let key_prefix = format!("avatars/{public_id}/{avatar_version}");

    if let AvatarStore::S3(s3) = config.avatar_store.as_ref()
        && let Err(status) = upload_s3_variants(&pool, s3, &key_prefix, &processed).await
    {
        return status.into_response();
    }

    let (old_s3_prefix, profile_version) = match persist_avatar_metadata(
        &pool,
        principal.user_id,
        avatar_version,
        config.avatar_store.backend_name(),
        &key_prefix,
        &processed,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            // Do not inline-delete staged S3 keys on an ambiguous DB error (e.g. connection
            // drop after server commit); the 5-minute cleanup worker reclaims rolled-back keys.
            return db_error_response(&err, "persist avatar metadata");
        }
    };

    if let (AvatarStore::S3(s3), Some(old_prefix)) = (config.avatar_store.as_ref(), old_s3_prefix) {
        cleanup_s3_prefix(&pool, s3, &old_prefix).await;
    }

    no_store_json(
        StatusCode::OK,
        AvatarUploadResponse {
            public_id: public_id.to_string(),
            avatar_version: avatar_version.to_string(),
            sha256_etag: processed.sha256_etag,
            stable_avatar_url: config.stable_avatar_url(public_id, DEFAULT_AVATAR_SIZE),
            avatar_public,
            profile_version,
        },
    )
}

/// Deletes the authenticated user's uploaded avatar and disables public avatar delivery.
#[utoipa::path(
    delete,
    path = "/v1/me/avatar",
    responses(
        (status = 204, description = "Avatar removed."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 503, description = "Public identity storage is unavailable."),
    ),
    tag = "public-identity"
)]
pub async fn delete_my_avatar(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(err) => return db_error_response(&err, "begin avatar delete transaction"),
    };

    // Match the global lock order (users -> user_public_profiles -> user_avatars)
    // so concurrent profile saves, avatar uploads, and avatar deletes never deadlock.
    if let Err(err) =
        sqlx::query("SELECT id FROM users WHERE id = $1 AND status = 'active' FOR UPDATE")
            .bind(principal.user_id)
            .fetch_optional(&mut *tx)
            .await
    {
        return db_error_response(&err, "lock user row for avatar delete");
    }

    if let Err(err) =
        sqlx::query("SELECT user_id FROM user_public_profiles WHERE user_id = $1 FOR UPDATE")
            .bind(principal.user_id)
            .fetch_optional(&mut *tx)
            .await
    {
        return db_error_response(&err, "lock public profile row for avatar delete");
    }

    let deleted: Option<(String, String)> = match sqlx::query_as(
        "DELETE FROM user_avatars WHERE user_id = $1 RETURNING storage_backend, storage_key_prefix",
    )
    .bind(principal.user_id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) => return db_error_response(&err, "delete user avatar row"),
    };

    if let Err(err) = sqlx::query(
        "UPDATE user_public_profiles SET avatar_public = FALSE, profile_version = profile_version + 1 WHERE user_id = $1",
    )
    .bind(principal.user_id)
    .execute(&mut *tx)
    .await
    {
        return db_error_response(&err, "disable avatar_public after delete");
    }

    if let Err(err) = tx.commit().await {
        return db_error_response(&err, "commit avatar delete");
    }

    if let (AvatarStore::S3(s3), Some((backend, prefix))) = (config.avatar_store.as_ref(), deleted)
        && backend == "s3"
    {
        cleanup_s3_prefix(&pool, s3, &prefix).await;
    }

    StatusCode::NO_CONTENT.into_response()
}

struct ValidatedProfileUpdate {
    username: Option<String>,
    profile_public: bool,
    avatar_public: bool,
    headline: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    website_url: Option<String>,
    links: Vec<PublicProfileLink>,
    visibility: PublicProfileVisibility,
    expected_version: Option<i64>,
}

fn validate_update_request(
    payload: MePublicProfileUpdateRequest,
) -> Result<ValidatedProfileUpdate, String> {
    let username = match payload.username {
        None => None,
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(normalize_username(&raw).map_err(|err| err.message().to_owned())?),
    };
    let headline = validate_text_field(payload.headline, "Headline", 120, false)?;
    let bio = validate_text_field(payload.bio, "Bio", 500, true)?;
    let location = validate_text_field(payload.location, "Location", 100, false)?;
    let website_url = match payload.website_url {
        None => None,
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(validate_public_url(&raw, "Website")?),
    };
    let links = validate_links(payload.links)?;

    Ok(ValidatedProfileUpdate {
        username,
        profile_public: payload.profile_public,
        avatar_public: payload.avatar_public,
        headline,
        bio,
        location,
        website_url,
        links,
        visibility: payload.visibility,
        expected_version: payload.expected_version,
    })
}

enum UpdateOutcome {
    Updated,
    UsernameRequired,
    UsernameTaken,
    VersionConflict,
    RenameCooldown,
    ReservationCapReached,
}

/// Ensures a `user_public_profiles` row exists using the global `users -> user_public_profiles`
/// lock order so concurrent first-time avatar uploads and profile saves serialize without deadlocks.
async fn ensure_profile_row_locked(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Option<(Uuid, bool)>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let active: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND status = 'active' FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if active.is_none() {
        return Ok(None);
    }
    sqlx::query(
        "INSERT INTO user_public_profiles (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let row: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT public_id, avatar_public FROM user_public_profiles WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row)
}

async fn is_username_available_for_user(
    pool: &PgPool,
    user_id: Uuid,
    normalized: &str,
) -> Result<bool, sqlx::Error> {
    let claimed_by_other: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_public_profiles WHERE username = $1 AND user_id <> $2)",
    )
    .bind(normalized)
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    if claimed_by_other {
        return Ok(false);
    }

    let quarantined_for_other: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM username_reservations
            WHERE username = $1
              AND reserved_until > NOW()
              AND (previous_user_id IS NULL OR previous_user_id <> $2)
        )",
    )
    .bind(normalized)
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(!quarantined_for_other)
}

async fn apply_profile_update(
    pool: &PgPool,
    user_id: Uuid,
    update: ValidatedProfileUpdate,
    config: &PublicIdentityConfig,
) -> Result<UpdateOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Serialize concurrent first-time initialization on the user row so expected_version=0
    // cannot race with a parallel save from another tab.
    sqlx::query("SELECT id FROM users WHERE id = $1 AND status = 'active' FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

    let existing = sqlx::query(
        "SELECT username, profile_version,
                (username_changed_at IS NOT NULL AND username_changed_at > NOW() - INTERVAL '24 hours') AS in_rename_cooldown
         FROM user_public_profiles
         WHERE user_id = $1
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let (current_username, current_version, in_rename_cooldown, was_created) = match existing {
        Some(row) => (
            row.get::<Option<String>, _>("username"),
            row.get::<i64, _>("profile_version"),
            row.get::<bool, _>("in_rename_cooldown"),
            false,
        ),
        None => (None, 0_i64, false, true),
    };

    if let Some(expected) = update.expected_version
        && expected != current_version
    {
        return Ok(UpdateOutcome::VersionConflict);
    }

    if update.profile_public && update.username.is_none() {
        return Ok(UpdateOutcome::UsernameRequired);
    }

    let username_changed = current_username != update.username;
    let is_rename = username_changed && current_username.is_some();
    if is_rename && in_rename_cooldown {
        return Ok(UpdateOutcome::RenameCooldown);
    }
    if username_changed {
        match transition_username(
            &mut tx,
            user_id,
            current_username.as_deref(),
            update.username.as_deref(),
            config.username_quarantine_days,
        )
        .await?
        {
            UsernameTransition::Ok => {}
            UsernameTransition::Taken => return Ok(UpdateOutcome::UsernameTaken),
            UsernameTransition::ReservationCap => return Ok(UpdateOutcome::ReservationCapReached),
        }
    }

    if was_created {
        sqlx::query(
            "INSERT INTO user_public_profiles (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }

    let result = exec_profile_update_row(&mut tx, user_id, update, is_rename, was_created).await;

    match result {
        Ok(()) => {
            tx.commit().await?;
            Ok(UpdateOutcome::Updated)
        }
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
            Ok(UpdateOutcome::UsernameTaken)
        }
        Err(err) => Err(err),
    }
}

async fn exec_profile_update_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    update: ValidatedProfileUpdate,
    is_rename: bool,
    was_created: bool,
) -> Result<(), sqlx::Error> {
    let links_json = serde_json::to_string(&update.links).unwrap_or_else(|_| "[]".to_owned());
    sqlx::query(
        "UPDATE user_public_profiles
         SET username = $1,
             profile_public = $2,
             avatar_public = $3,
             headline = $4,
             bio = $5,
             location = $6,
             website_url = $7,
             links = $8::jsonb,
             show_display_name = $9,
             show_avatar = $10,
             show_headline = $11,
             show_bio = $12,
             show_location = $13,
             show_website = $14,
             show_links = $15,
             username_changed_at = CASE WHEN $16 THEN NOW() ELSE username_changed_at END,
             profile_version = CASE WHEN $17 THEN 1 ELSE profile_version + 1 END
         WHERE user_id = $18",
    )
    .bind(update.username)
    .bind(update.profile_public)
    .bind(update.avatar_public)
    .bind(update.headline)
    .bind(update.bio)
    .bind(update.location)
    .bind(update.website_url)
    .bind(links_json)
    .bind(update.visibility.display_name.is_public())
    .bind(update.visibility.avatar.is_public())
    .bind(update.visibility.headline.is_public())
    .bind(update.visibility.bio.is_public())
    .bind(update.visibility.location.is_public())
    .bind(update.visibility.website.is_public())
    .bind(update.visibility.links.is_public())
    .bind(is_rename)
    .bind(was_created)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

enum UsernameTransition {
    Ok,
    Taken,
    ReservationCap,
}

/// Checks claim availability, enforces per-user reservation caps, clears a user's own
/// reservation, and quarantines a released handle.
async fn transition_username(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    current_username: Option<&str>,
    next_username: Option<&str>,
    quarantine_days: i64,
) -> Result<UsernameTransition, sqlx::Error> {
    if let Some(next_handle) = next_username {
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_public_profiles WHERE username = $1 AND user_id <> $2)
             OR EXISTS(
                 SELECT 1 FROM username_reservations
                 WHERE username = $1
                   AND reserved_until > NOW()
                   AND (previous_user_id IS NULL OR previous_user_id <> $2)
             )",
        )
        .bind(next_handle)
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await?;
        if taken {
            return Ok(UsernameTransition::Taken);
        }
    }

    if quarantine_days > 0
        && let Some(old_handle) = current_username
    {
        let active_reservations: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM username_reservations
             WHERE previous_user_id = $1 AND reserved_until > NOW() AND username <> $2",
        )
        .bind(user_id)
        .bind(old_handle)
        .fetch_one(&mut **tx)
        .await?;
        if active_reservations >= MAX_ACTIVE_USER_RESERVATIONS {
            return Ok(UsernameTransition::ReservationCap);
        }
        sqlx::query(
            "INSERT INTO username_reservations (username, previous_user_id, reserved_at, reserved_until)
             VALUES ($1, $2, NOW(), NOW() + ($3 * INTERVAL '1 day'))
             ON CONFLICT (username) DO UPDATE
             SET previous_user_id = EXCLUDED.previous_user_id,
                 reserved_at = EXCLUDED.reserved_at,
                 reserved_until = EXCLUDED.reserved_until",
        )
        .bind(old_handle)
        .bind(user_id)
        .bind(quarantine_days)
        .execute(&mut **tx)
        .await?;
    }

    if let Some(next_handle) = next_username {
        sqlx::query("DELETE FROM username_reservations WHERE username = $1")
            .bind(next_handle)
            .execute(&mut **tx)
            .await?;
    }
    Ok(UsernameTransition::Ok)
}

/// Verifies at startup that all public identity tables exist in `public` and that
/// the connected runtime role holds the required privileges on them.
///
/// Prevents silent boot against an unmigrated database or missing runtime grants that
/// would otherwise fail with SQLSTATE `42P01` or `42501` when users open `/account/public`.
pub(crate) async fn verify_schema(pool: &PgPool) -> anyhow::Result<()> {
    let required: [(&str, &[&str]); 5] = [
        ("user_public_profiles", &["SELECT", "INSERT", "UPDATE"]),
        (
            "username_reservations",
            &["SELECT", "INSERT", "UPDATE", "DELETE"],
        ),
        ("user_avatars", &["SELECT", "INSERT", "UPDATE", "DELETE"]),
        (
            "user_avatar_blobs",
            &["SELECT", "INSERT", "UPDATE", "DELETE"],
        ),
        (
            "avatar_storage_deletions",
            &["SELECT", "INSERT", "UPDATE", "DELETE"],
        ),
    ];
    let mut missing_tables = Vec::new();
    let mut missing_grants = Vec::new();
    for (table, privileges) in required {
        let qualified = format!("public.{table}");
        let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(&qualified)
            .fetch_one(pool)
            .await
            .map_err(|err| anyhow::anyhow!("Failed checking public identity schema: {err}"))?;
        if !present {
            missing_tables.push(table);
            continue;
        }
        for priv_name in privileges {
            let allowed: bool =
                sqlx::query_scalar("SELECT has_table_privilege(current_user, $1, $2)")
                    .bind(&qualified)
                    .bind(priv_name)
                    .fetch_one(pool)
                    .await
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "Failed checking {priv_name} privilege on {qualified}: {err}"
                        )
                    })?;
            if !allowed {
                missing_grants.push(format!("{priv_name} ON {table}"));
            }
        }
    }
    if !missing_tables.is_empty() {
        anyhow::bail!(
            "Missing required public identity database table(s): {}. Reapply db/sql/02_permesi.sql as openbao_permesi (or run `just db-bootstrap` in local dev) before starting permesi.",
            missing_tables.join(", ")
        );
    }
    if !missing_grants.is_empty() {
        anyhow::bail!(
            "Missing required runtime privilege(s) on public identity tables: {}. Reapply db/sql/02_permesi.sql as openbao_permesi (or run `just db-bootstrap` in local dev) before starting permesi.",
            missing_grants.join(", ")
        );
    }
    Ok(())
}

/// Maps database errors into safe HTTP responses while logging actionable diagnostics.
///
/// Missing schema/grants (`42P01`, `42703`, `42501`) return `503 Service Unavailable` with
/// a stable error code instead of an opaque `500`, and log exact migration guidance.
pub(super) fn db_error_response(err: &sqlx::Error, operation: &str) -> Response {
    let sqlstate = match err {
        sqlx::Error::Database(db_err) => db_err.code(),
        _ => None,
    };
    db_error_response_for_sqlstate(sqlstate.as_deref(), err, operation)
}

fn db_error_response_for_sqlstate(
    sqlstate: Option<&str>,
    err: &dyn std::fmt::Display,
    operation: &str,
) -> Response {
    if let Some(code) = sqlstate
        && matches!(code, "42P01" | "42703" | "42501")
    {
        error!(
            sqlstate = %code,
            operation,
            "Public identity database schema or runtime privileges are incomplete ({err}). Reapply db/sql/02_permesi.sql as openbao_permesi (or run `just db-bootstrap`)."
        );
        return no_store_json(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": {
                    "code": "public_profile_unavailable",
                    "message": "Public profile service is temporarily unavailable."
                }
            }),
        );
    }
    error!(operation, "Public identity database error: {err}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

async fn fetch_my_profile(
    pool: &PgPool,
    user_id: Uuid,
    config: &PublicIdentityConfig,
) -> Result<Option<MePublicProfileResponse>, sqlx::Error> {
    let query = r#"
        SELECT
            p.public_id,
            p.username,
            COALESCE(p.profile_public, FALSE) AS profile_public,
            COALESCE(p.avatar_public, FALSE) AS avatar_public,
            u.display_name,
            p.headline,
            p.bio,
            p.location,
            p.website_url,
            COALESCE(p.links::text, '[]') AS links,
            COALESCE(p.show_display_name, TRUE) AS show_display_name,
            COALESCE(p.show_avatar, TRUE) AS show_avatar,
            COALESCE(p.show_headline, FALSE) AS show_headline,
            COALESCE(p.show_bio, FALSE) AS show_bio,
            COALESCE(p.show_location, FALSE) AS show_location,
            COALESCE(p.show_website, FALSE) AS show_website,
            COALESCE(p.show_links, FALSE) AS show_links,
            COALESCE(p.profile_version, 0) AS profile_version,
            CASE WHEN p.username_changed_at IS NULL THEN NULL
                 ELSE to_char(p.username_changed_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
            END AS username_changed_at,
            to_char(COALESCE(p.updated_at, u.updated_at) AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
            a.avatar_version::text AS avatar_version
        FROM users u
        LEFT JOIN user_public_profiles p ON p.user_id = u.id
        LEFT JOIN user_avatars a ON a.user_id = u.id
        WHERE u.id = $1 AND u.status = 'active'
        LIMIT 1
    "#;
    let Some(row) = sqlx::query(query)
        .bind(user_id)
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };

    let public_id: Option<Uuid> = row.get("public_id");
    let username: Option<String> = row.get("username");
    let avatar_version: Option<String> = row.get("avatar_version");
    let links_text: String = row.get("links");
    let links: Vec<PublicProfileLink> = serde_json::from_str(&links_text).unwrap_or_default();

    let (state, urls) = if let Some(pid) = public_id {
        (
            PublicProfileState::Initialized,
            Some(PublicIdentityUrls {
                profile: username.as_deref().map(|u| config.profile_url(u)),
                profile_json: username.as_deref().map(|u| config.profile_json_url(u)),
                vcard: username.as_deref().map(|u| config.vcard_url(u)),
                username_avatar: username
                    .as_deref()
                    .map(|u| config.username_avatar_url(u, DEFAULT_AVATAR_SIZE)),
                stable_avatar: config.stable_avatar_url(pid, DEFAULT_AVATAR_SIZE),
                stable_profile_json: format!("{}/p/{pid}/profile.json", config.public_base_url),
            }),
        )
    } else {
        (PublicProfileState::Uninitialized, None)
    };

    Ok(Some(MePublicProfileResponse {
        state,
        public_id: public_id.map(|id| id.to_string()),
        username,
        profile_public: row.get("profile_public"),
        avatar_public: row.get("avatar_public"),
        has_avatar: avatar_version.is_some(),
        avatar_version,
        display_name: row.get("display_name"),
        headline: row.get("headline"),
        bio: row.get("bio"),
        location: row.get("location"),
        website_url: row.get("website_url"),
        links,
        visibility: PublicProfileVisibility {
            display_name: FieldVisibility::from_bool(row.get("show_display_name")),
            avatar: FieldVisibility::from_bool(row.get("show_avatar")),
            headline: FieldVisibility::from_bool(row.get("show_headline")),
            bio: FieldVisibility::from_bool(row.get("show_bio")),
            location: FieldVisibility::from_bool(row.get("show_location")),
            website: FieldVisibility::from_bool(row.get("show_website")),
            links: FieldVisibility::from_bool(row.get("show_links")),
        },
        profile_version: row.get("profile_version"),
        username_quarantine_days: config.username_quarantine_days,
        username_changed_at: row.get("username_changed_at"),
        updated_at: row.get("updated_at"),
        urls,
    }))
}

async fn upload_s3_variants(
    pool: &PgPool,
    s3: &crate::public_identity::s3::S3AvatarClient,
    key_prefix: &str,
    processed: &crate::public_identity::avatar::ProcessedAvatar,
) -> Result<(), StatusCode> {
    if let Err(err) = stage_s3_prefix_for_cleanup(pool, key_prefix).await {
        error!("Failed to stage S3 avatar keys for cleanup: {err}");
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    for (size, data) in processed.variants() {
        let key = format!("{key_prefix}/{size}.png");
        if let Err(err) = s3.put_png(&key, data.to_vec()).await {
            error!("Failed to upload avatar variant {size} to S3: {err}");
            cleanup_s3_prefix(pool, s3, key_prefix).await;
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    Ok(())
}

async fn stage_s3_prefix_for_cleanup(pool: &PgPool, prefix: &str) -> Result<(), sqlx::Error> {
    for size in AVATAR_SIZES {
        let key = format!("{prefix}/{size}.png");
        sqlx::query(
            "INSERT INTO avatar_storage_deletions (object_key) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(key)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn persist_avatar_metadata(
    pool: &PgPool,
    user_id: Uuid,
    avatar_version: Uuid,
    backend_name: &str,
    key_prefix: &str,
    processed: &crate::public_identity::avatar::ProcessedAvatar,
) -> Result<(Option<String>, i64), sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Follow the global lock order (users -> user_public_profiles -> user_avatars) so
    // concurrent profile saves and first-time avatar uploads never deadlock on FK locks.
    let _: Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND status = 'active' FOR UPDATE")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
    let _: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM user_public_profiles WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    let previous: Option<(String, String)> = sqlx::query_as(
        "SELECT storage_backend, storage_key_prefix FROM user_avatars WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let b64 = i32::try_from(processed.png_64.len()).unwrap_or(i32::MAX);
    let b128 = i32::try_from(processed.png_128.len()).unwrap_or(i32::MAX);
    let b256 = i32::try_from(processed.png_256.len()).unwrap_or(i32::MAX);
    let b512 = i32::try_from(processed.png_512.len()).unwrap_or(i32::MAX);

    sqlx::query(
        "INSERT INTO user_avatars (
            user_id, avatar_version, storage_backend, storage_key_prefix, content_type,
            byte_size_64, byte_size_128, byte_size_256, byte_size_512, sha256_etag
        ) VALUES ($1, $2, $3, $4, 'image/png', $5, $6, $7, $8, $9)
        ON CONFLICT (user_id) DO UPDATE SET
            avatar_version = EXCLUDED.avatar_version,
            storage_backend = EXCLUDED.storage_backend,
            storage_key_prefix = EXCLUDED.storage_key_prefix,
            content_type = EXCLUDED.content_type,
            byte_size_64 = EXCLUDED.byte_size_64,
            byte_size_128 = EXCLUDED.byte_size_128,
            byte_size_256 = EXCLUDED.byte_size_256,
            byte_size_512 = EXCLUDED.byte_size_512,
            sha256_etag = EXCLUDED.sha256_etag",
    )
    .bind(user_id)
    .bind(avatar_version)
    .bind(backend_name)
    .bind(key_prefix)
    .bind(b64)
    .bind(b128)
    .bind(b256)
    .bind(b512)
    .bind(&processed.sha256_etag)
    .execute(&mut *tx)
    .await?;

    sync_avatar_blobs(&mut tx, user_id, backend_name, processed).await?;

    let profile_version: i64 = sqlx::query_scalar(
        "UPDATE user_public_profiles SET profile_version = profile_version + 1 WHERE user_id = $1 RETURNING profile_version",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;

    // Unmark the newly active S3 keys from the staging deletion queue atomically with commit.
    if backend_name == "s3" {
        for size in AVATAR_SIZES {
            let key = format!("{key_prefix}/{size}.png");
            sqlx::query("DELETE FROM avatar_storage_deletions WHERE object_key = $1")
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }
    }

    let old_s3_prefix = previous.and_then(
        |(backend, prefix)| {
            if backend == "s3" { Some(prefix) } else { None }
        },
    );
    if let Some(ref old_prefix) = old_s3_prefix {
        for size in AVATAR_SIZES {
            let key = format!("{old_prefix}/{size}.png");
            sqlx::query(
                "INSERT INTO avatar_storage_deletions (object_key) VALUES ($1) ON CONFLICT DO NOTHING",
            )
            .bind(key)
            .execute(&mut *tx)
            .await?;
        }
    }

    tx.commit().await?;
    Ok((old_s3_prefix, profile_version))
}

async fn sync_avatar_blobs(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    backend_name: &str,
    processed: &crate::public_identity::avatar::ProcessedAvatar,
) -> Result<(), sqlx::Error> {
    if backend_name == "postgres" {
        for (size, data) in processed.variants() {
            let size_i16 = i16::try_from(size).unwrap_or(128);
            sqlx::query(
                "INSERT INTO user_avatar_blobs (user_id, size, data)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (user_id, size) DO UPDATE SET data = EXCLUDED.data",
            )
            .bind(user_id)
            .bind(size_i16)
            .bind(data)
            .execute(&mut **tx)
            .await?;
        }
    } else {
        sqlx::query("DELETE FROM user_avatar_blobs WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn cleanup_s3_prefix(
    pool: &PgPool,
    s3: &crate::public_identity::s3::S3AvatarClient,
    prefix: &str,
) {
    for size in AVATAR_SIZES {
        let key = format!("{prefix}/{size}.png");
        match s3.delete_object(&key).await {
            Ok(()) => {
                let _ = sqlx::query("DELETE FROM avatar_storage_deletions WHERE object_key = $1")
                    .bind(&key)
                    .execute(pool)
                    .await;
            }
            Err(err) => {
                warn!("Deferred S3 avatar cleanup for {key}: {err}");
            }
        }
    }
}

/// Spawns a bounded background drainer for `avatar_storage_deletions` when S3 storage is enabled.
///
/// Only keys older than 5 minutes are drained so in-flight staged uploads are never raced;
/// account-deletion cascades and failed inline deletes are retried until S3 confirms removal.
pub(crate) fn spawn_avatar_cleanup_worker(
    pool: PgPool,
    config: Arc<PublicIdentityConfig>,
    cancel: CancellationToken,
) {
    if !matches!(config.avatar_store.as_ref(), AvatarStore::S3(_)) {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = interval.tick() => {
                    if let AvatarStore::S3(s3) = config.avatar_store.as_ref() {
                        drain_avatar_deletions_batch(&pool, s3).await;
                    }
                }
            }
        }
    });
}

async fn drain_avatar_deletions_batch(
    pool: &PgPool,
    s3: &crate::public_identity::s3::S3AvatarClient,
) {
    let keys: Vec<String> = match sqlx::query_scalar(
        "SELECT object_key FROM avatar_storage_deletions
         WHERE created_at < NOW() - INTERVAL '5 minutes'
         ORDER BY created_at ASC
         LIMIT 32",
    )
    .fetch_all(pool)
    .await
    {
        Ok(keys) => keys,
        Err(err) => {
            warn!("Failed to read avatar_storage_deletions batch: {err}");
            return;
        }
    };
    for key in keys {
        match s3.delete_object(&key).await {
            Ok(()) => {
                let _ = sqlx::query("DELETE FROM avatar_storage_deletions WHERE object_key = $1")
                    .bind(&key)
                    .execute(pool)
                    .await;
            }
            Err(err) => {
                warn!("S3 avatar cleanup worker deferred {key}: {err}");
            }
        }
    }
}
