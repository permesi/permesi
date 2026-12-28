//! Self-service and public endpoints for optional public identity profiles and
//! the universal avatar service.
//!
//! Flow Overview:
//! 1. Authenticated users manage their optional public handle, profile fields,
//!    per-attribute visibility flags, and avatar via `/v1/me/public-profile` and
//!    `/v1/me/avatar`. Privacy is always the default (`profile_public = false`,
//!    `avatar_public = false`).
//! 2. Unauthenticated public consumers read explicitly published data via
//!    `/{public_id}/profile.json`, `/{public_id}/vcard` and `/a/{public_id}` without
//!    requiring OAuth registration or API keys.
//!
//! The immutable `public_id` is the address of every profile. A username is an optional
//! alias that can later belong to someone else, so it resolves the profile documents but
//! never an image, and generated documents always link to the ID.

pub mod delivery;
pub mod keys;
pub(crate) mod moderation;
pub(crate) mod storage;
pub(crate) mod switch;
#[cfg(test)]
mod tests;
pub(crate) mod withdrawal;

use crate::api::handlers::auth::{AuthState, RateLimitAction, RateLimitConfig};
use crate::{
    api::handlers::auth::principal::require_auth,
    public_identity::{
        PublicIdentityConfig,
        avatar::{DEFAULT_AVATAR_SIZE, process_uploaded_png},
        username::{
            PublicProfileLink, normalize_username, validate_links, validate_public_url,
            validate_text_field,
        },
    },
};
use axum::{
    Json,
    body::Bytes,
    extract::{FromRequest, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

pub(crate) use storage::spawn_avatar_cleanup_worker;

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
    /// Profile page by username, only while one is claimed. The link can later lead to
    /// another account; the addresses below never do.
    pub profile: Option<String>,
    pub stable_profile: String,
    pub stable_profile_json: String,
    pub stable_vcard: String,
    pub stable_avatar: String,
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

/// Whether an operator currently allows user-uploaded images on this platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserImagesState {
    /// Images are served and can be uploaded.
    On,
    /// Stored images are kept, but none is served and none can be uploaded.
    Off,
}

impl UserImagesState {
    const fn from_enabled(enabled: bool) -> Self {
        if enabled { Self::On } else { Self::Off }
    }
}

/// Whether this account may upload an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AvatarUploadsState {
    Allowed,
    /// An operator removed this account's image and has not allowed another one.
    Blocked,
}

impl AvatarUploadsState {
    const fn from_allowed(allowed: bool) -> Self {
        if allowed {
            Self::Allowed
        } else {
            Self::Blocked
        }
    }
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
    pub user_images: UserImagesState,
    pub avatar_uploads: AvatarUploadsState,
    /// When an operator last removed an image of this account; absent while it has one. It
    /// stays after the owner uploads and deletes a later image, so show it with its date.
    pub avatar_removed_at: Option<String>,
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
    /// The username an operator last withdrew from this account, and when; absent while it
    /// has one.
    pub username_withdrawn: Option<String>,
    pub username_withdrawn_at: Option<String>,
    pub updated_at: String,
    pub urls: Option<PublicIdentityUrls>,
}

/// Authenticated update request for `PUT /v1/me/public-profile`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MePublicProfileUpdateRequest {
    /// New username: 5 to 32 lowercase letters, digits or single hyphens, and not reserved.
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
    /// Fingerprint of the picture, not of a stored file: SHA-256 of its 512px PNG form.
    pub sha256_etag: String,
    pub stable_avatar_url: String,
    pub avatar_public: bool,
    /// Committed public profile revision after persisting the avatar, for optimistic concurrency.
    pub profile_version: i64,
}

/// Dedicated public-only profile representation returned by `/{public_id}/profile.json`
/// and by its username alias. Never embeds internal user records or private fields.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct PublicProfileResponse {
    pub version: String,
    pub public_id: String,
    /// Alias the account holds now; it can later belong to another account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Permanent profile page on the web origin (`/{public_id}`).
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

/// Uploads or replaces the authenticated user's avatar image (PNG upload, cropped and stored as 4 WebP sizes).
#[utoipa::path(
    put,
    path = "/v1/me/avatar",
    request_body(content = Vec<u8>, content_type = "image/png"),
    responses(
        (status = 200, description = "Avatar processed and stored.", body = AvatarUploadResponse),
        (status = 400, description = "Unsupported, malformed, or oversized image."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "An operator blocked uploads by this account (`avatar_uploads_blocked`) or this exact image (`avatar_image_blocked`)."),
        (status = 408, description = "The image did not arrive within 20 seconds."),
        (status = 413, description = "Avatar payload exceeds size limit."),
        (status = 429, description = "Avatar processing concurrency limit reached, another upload by this account still running, or more than 10 uploads by this account in 10 minutes."),
        (status = 503, description = "Avatar storage backend unavailable, or user images are turned off (`user_images_disabled`)."),
    ),
    tag = "public-identity"
)]
///
/// The image is read only after the session, storage and account checks, so an anonymous
/// caller cannot make the server buffer it.
pub async fn upload_my_avatar(
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
    auth: State<Arc<AuthState>>,
    request: Request,
) -> impl IntoResponse {
    let principal = match require_auth(request.headers(), &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let s3 = match upload_store(&config) {
        Ok(s3) => s3,
        Err(refusal) => return refusal,
    };
    let _turn = match admit_upload(&config, &auth, &pool, principal.user_id).await {
        Ok(turn) => turn,
        Err(refusal) => return refusal,
    };

    let processed = match decode_uploaded_avatar(request, config.avatar_max_upload_bytes).await {
        Ok(avatar) => avatar,
        Err(response) => return response,
    };

    // Acquire the upload-only S3 permit after decode so CPU decoding never holds an
    // S3 slot and anonymous avatar reads cannot block authenticated uploads.
    let Some(_s3_upload_permit) = config.try_acquire_s3_upload_permit() else {
        return avatar_storage_unavailable_response(
            "Avatar storage is currently busy. Please try again in a moment.",
        );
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
    let upload_id = Uuid::new_v4();
    let key_prefix = format!("avatars/{public_id}/{avatar_version}");

    if let Err(err) = storage::stage_and_upload_variants(
        &pool,
        s3,
        upload_id,
        &key_prefix,
        &processed,
        config.timing,
    )
    .await
    {
        return match err {
            storage::UploadVariantsError::Database(db_err) => {
                db_error_response(&db_err, "stage S3 avatar keys for upload")
            }
            storage::UploadVariantsError::Storage => avatar_storage_unavailable_response(
                "Avatar storage is temporarily unavailable. Please try again in a moment.",
            ),
        };
    }

    let profile_version = match storage::persist_avatar_metadata(
        &pool,
        principal.user_id,
        avatar_version,
        upload_id,
        &key_prefix,
        &processed,
        config.timing,
    )
    .await
    {
        Ok(version) => version,
        Err(storage::PersistAvatarError::Database(db_err)) => {
            // Never inline-delete staged S3 keys on an ambiguous DB error (e.g. connection
            // drop after server commit); the cleanup worker reclaims rolled-back keys after lease expiry.
            return db_error_response(&db_err, "persist avatar metadata");
        }
        Err(storage::PersistAvatarError::LeaseLost) => {
            return avatar_storage_unavailable_response(
                "Avatar upload timed out before completing. Please try again.",
            );
        }
        Err(storage::PersistAvatarError::ImagesDisabled) => {
            return user_images_disabled_response();
        }
        Err(storage::PersistAvatarError::UploadsBlocked) => return uploads_blocked_response(),
        Err(storage::PersistAvatarError::ImageBlocked) => return image_blocked_response(),
        Err(storage::PersistAvatarError::UserInactive) => {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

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

/// Answers early when an operator stopped uploads for everyone or for this account, before
/// any work on the image. The commit checks again, under the lock that operators take.
async fn refuse_stopped_upload(pool: &PgPool, user_id: Uuid) -> Option<Response> {
    match switch::user_images_enabled(pool).await {
        Ok(true) => {}
        Ok(false) => return Some(user_images_disabled_response()),
        Err(err) => return Some(db_error_response(&err, "read the user image switch")),
    }
    match moderation::uploads_allowed(pool, user_id).await {
        Ok(true) => None,
        Ok(false) => Some(uploads_blocked_response()),
        Err(err) => Some(db_error_response(&err, "read whether uploads are blocked")),
    }
}

/// Fails fast before image decode, profile creation or database writes when S3 is not configured
/// or the startup probe found that the bucket keeps old versions.
fn upload_store(
    config: &PublicIdentityConfig,
) -> Result<&crate::public_identity::s3::S3AvatarClient, Response> {
    let Some(s3) = config.avatar_store.s3() else {
        return Err(avatar_storage_unavailable_response(
            "Avatar uploads are unavailable because object storage is not configured.",
        ));
    };
    if config.is_bucket_versioning_blocked() {
        return Err(avatar_storage_unavailable_response(
            "Avatar uploads are disabled because the configured object storage bucket has versioning enabled.",
        ));
    }
    Ok(s3)
}

/// Admits one upload at a time for an account, unless an operator stopped it or it uploaded too
/// often lately.
async fn admit_upload(
    config: &PublicIdentityConfig,
    auth: &AuthState,
    pool: &PgPool,
    user: Uuid,
) -> Result<crate::public_identity::UploadTurn, Response> {
    let too_many = |message: &'static str| (StatusCode::TOO_MANY_REQUESTS, message).into_response();
    let turn = config
        .begin_upload(user)
        .ok_or_else(|| too_many("Another image of yours is still uploading."))?;
    if let Some(refusal) = refuse_stopped_upload(pool, user).await {
        return Err(refusal);
    }
    let decision = auth
        .rate_limiter()
        .configured(AVATAR_UPLOADS)
        .check_email(&format!("avatar/{user}"), RateLimitAction::AvatarUpload)
        .await;
    match decision.denial_status() {
        None => Ok(turn),
        Some(StatusCode::TOO_MANY_REQUESTS) => {
            Err(too_many("Too many avatar uploads. Try again later."))
        }
        Some(status) => Err(status.into_response()),
    }
}

/// The upload holds a work slot while the image arrives; 2 MiB in this time is a slow uplink.
const AVATAR_BODY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// Ten uploads per account in ten minutes. Each one can leave four objects for the cleanup
/// worker, so one account must not be able to outrun it. The address limit is unused here.
const AVATAR_UPLOADS: RateLimitConfig = RateLimitConfig::new(600, 10, 10);

async fn decode_uploaded_avatar(
    request: Request,
    max_bytes: usize,
) -> Result<crate::public_identity::avatar::ProcessedAvatar, Response> {
    let body = tokio::time::timeout(AVATAR_BODY_DEADLINE, Bytes::from_request(request, &()))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT.into_response())?
        .map_err(IntoResponse::into_response)?;
    if body.len() > max_bytes {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Avatar image exceeds maximum allowed size of {max_bytes} bytes."),
        )
            .into_response());
    }

    let Ok(decode_permit) = Arc::clone(&AVATAR_DECODE_SEMAPHORE).try_acquire_owned() else {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Avatar processing is busy. Try again in a moment.",
        )
            .into_response());
    };

    let raw = body.to_vec();
    match tokio::task::spawn_blocking(move || {
        let _permit = decode_permit;
        process_uploaded_png(&raw, max_bytes)
    })
    .await
    {
        Ok(Ok(avatar)) => Ok(avatar),
        Ok(Err(err)) => Err((StatusCode::BAD_REQUEST, err.message()).into_response()),
        Err(err) => {
            error!("Avatar processing task failed: {err}");
            Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

/// Deletes the authenticated user's uploaded avatar metadata and disables public avatar delivery.
///
/// The `BEFORE DELETE ON user_avatars` trigger durably enqueues all four S3 variant keys
/// into `avatar_storage_deletions` for the background cleanup worker (even if S3 is temporarily
/// unreachable or disabled).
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
pub async fn delete_my_avatar(headers: HeaderMap, pool: State<PgPool>) -> impl IntoResponse {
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

    if let Err(err) = sqlx::query("DELETE FROM user_avatars WHERE user_id = $1")
        .bind(principal.user_id)
        .execute(&mut *tx)
        .await
    {
        return db_error_response(&err, "delete user avatar row");
    }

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
///
/// Claims of one name run one after the other until the transaction ends. Without that, somebody
/// could claim and release the name between the check and the write, and this claim would delete
/// their quarantine. Releasing needs no lock: a name can only be released by whoever claimed it.
async fn transition_username(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    current_username: Option<&str>,
    next_username: Option<&str>,
    quarantine_days: i64,
) -> Result<UsernameTransition, sqlx::Error> {
    if let Some(next_handle) = next_username {
        // A statement of its own, so the check below sees what the previous claim committed.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('permesi:username/' || $1, 0))")
            .bind(next_handle)
            .execute(&mut **tx)
            .await?;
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

/// Refuses to start when the connected role cannot read the switch or the blocks: every image
/// and upload depends on it, and a table check alone misses a lost function or grant.
async fn verify_image_switch(pool: &PgPool) -> anyhow::Result<()> {
    let readable = async {
        switch::user_images_enabled(pool).await?;
        moderation::uploads_allowed(pool, Uuid::nil()).await?;
        moderation::image_blocked(pool, "").await
    };
    readable.await.map_err(|err| {
        anyhow::anyhow!(
            "Cannot read the user image switch or image blocks: {err}. Reapply db/sql/02_permesi.sql as openbao_permesi before starting permesi."
        )
    })?;
    Ok(())
}

/// Tables, privileges of the runtime role and later columns this version needs.
const REQUIRED_TABLES: [(&str, &[&str], &[&str]); 9] = [
    (
        "user_public_profiles",
        &["SELECT", "INSERT", "UPDATE"],
        &["ssh_keys_public", "gpg_keys_public"],
    ),
    (
        "username_reservations",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
        &[],
    ),
    (
        "user_avatars",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
        &["storage_key_prefix", "width", "height"],
    ),
    (
        "avatar_storage_deletions",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
        &[
            "storage_key_prefix",
            "next_attempt_at",
            "claim_id",
            "claim_expires_at",
            "attempts",
        ],
    ),
    (
        "user_image_switch_events",
        &["SELECT", "INSERT"],
        &["actor_id", "enabled"],
    ),
    (
        "avatar_moderation_events",
        &["SELECT", "INSERT"],
        &[
            "actor_id",
            "target_id",
            "action",
            "reason",
            "image_sha256",
            "storage_key_prefix",
            "block_image",
            "created_at",
        ],
    ),
    ("user_public_keys", &["SELECT", "INSERT", "DELETE"], &[]),
    (
        "public_key_audit_log",
        &["SELECT", "INSERT"],
        &["action", "kind", "fingerprint", "ip_address"],
    ),
    (
        "username_withdrawal_events",
        &["SELECT", "INSERT"],
        &[
            "actor_id",
            "target_id",
            "username",
            "reason",
            "hold_days",
            "previous_holder_may_reclaim",
            "created_at",
        ],
    ),
];

/// Verifies at startup that the clean-slate S3-only public identity schema is present,
/// no legacy PostgreSQL blob tables/columns remain, and the connected runtime role holds
/// the required privileges.
pub(crate) async fn verify_schema(pool: &PgPool) -> anyhow::Result<()> {
    verify_no_legacy_avatar_schema(pool).await?;

    let mut missing_tables = Vec::new();
    let mut missing_columns = Vec::new();
    let mut missing_grants = Vec::new();
    for (table, privileges, columns) in REQUIRED_TABLES {
        verify_table_schema(
            pool,
            table,
            privileges,
            columns,
            &mut missing_tables,
            &mut missing_columns,
            &mut missing_grants,
        )
        .await?;
    }
    if !missing_tables.is_empty() {
        anyhow::bail!(
            "Missing required public identity database table(s): {}. Initialize the database from db/sql/02_permesi.sql before starting permesi.",
            missing_tables.join(", ")
        );
    }
    if !missing_columns.is_empty() {
        anyhow::bail!(
            "Outdated public identity schema; missing column(s): {}. Recreate the database from db/sql/02_permesi.sql before starting permesi.",
            missing_columns.join(", ")
        );
    }
    if !missing_grants.is_empty() {
        anyhow::bail!(
            "Missing required runtime privilege(s) on public identity tables: {}. Reapply db/sql/02_permesi.sql as openbao_permesi before starting permesi.",
            missing_grants.join(", ")
        );
    }
    verify_image_switch(pool).await?;
    verify_deletion_trigger(pool).await
}

/// Without this trigger, replaced and deleted images would stay in the bucket.
async fn verify_deletion_trigger(pool: &PgPool) -> anyhow::Result<()> {
    let trigger_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_trigger
            WHERE tgrelid = to_regclass('public.user_avatars')
              AND tgname = 'trg_enqueue_s3_avatar_deletions'
              AND NOT tgisinternal
              AND CASE current_setting('session_replication_role')
                  WHEN 'replica' THEN tgenabled IN ('R', 'A')
                  WHEN 'local' THEN FALSE
                  ELSE tgenabled IN ('O', 'A')
              END
        )",
    )
    .fetch_one(pool)
    .await
    .map_err(|err| anyhow::anyhow!("Failed checking avatar deletion trigger: {err}"))?;
    if !trigger_enabled {
        anyhow::bail!(
            "Missing or inactive trigger trg_enqueue_s3_avatar_deletions on public.user_avatars for the current session replication role. Recreate the database from db/sql/02_permesi.sql before starting permesi."
        );
    }
    Ok(())
}

async fn verify_no_legacy_avatar_schema(pool: &PgPool) -> anyhow::Result<()> {
    let legacy_blobs: bool =
        sqlx::query_scalar("SELECT to_regclass('public.user_avatar_blobs') IS NOT NULL")
            .fetch_one(pool)
            .await
            .map_err(|err| anyhow::anyhow!("Failed checking legacy avatar schema: {err}"))?;
    if legacy_blobs {
        anyhow::bail!(
            "Legacy table public.user_avatar_blobs still exists. Permesi now stores avatar binaries exclusively in S3 via s3m-core; reset and rebootstrap the database from db/sql/02_permesi.sql (in local dev run `just reset` or recreate PostgreSQL) before starting permesi."
        );
    }
    let legacy_backend_col: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute
            WHERE attrelid = to_regclass('public.user_avatars')
              AND attname = 'storage_backend'
              AND attnum > 0
              AND NOT attisdropped
        )",
    )
    .fetch_one(pool)
    .await
    .map_err(|err| anyhow::anyhow!("Failed checking user_avatars columns: {err}"))?;
    if legacy_backend_col {
        anyhow::bail!(
            "Legacy column user_avatars.storage_backend still exists. Reset and rebootstrap the database from db/sql/02_permesi.sql before starting permesi."
        );
    }
    Ok(())
}

async fn verify_table_schema(
    pool: &PgPool,
    table: &'static str,
    privileges: &[&str],
    columns: &[&str],
    missing_tables: &mut Vec<&'static str>,
    missing_columns: &mut Vec<String>,
    missing_grants: &mut Vec<String>,
) -> anyhow::Result<()> {
    let qualified = format!("public.{table}");
    let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(&qualified)
        .fetch_one(pool)
        .await
        .map_err(|err| anyhow::anyhow!("Failed checking public identity schema: {err}"))?;
    if !present {
        missing_tables.push(table);
        return Ok(());
    }
    for column in columns {
        let has_col: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_attribute
                WHERE attrelid = to_regclass($1)
                  AND attname = $2
                  AND attnum > 0
                  AND NOT attisdropped
            )",
        )
        .bind(&qualified)
        .bind(column)
        .fetch_one(pool)
        .await
        .map_err(|err| anyhow::anyhow!("Failed checking {table}.{column}: {err}"))?;
        if !has_col {
            missing_columns.push(format!("{table}.{column}"));
        }
    }
    for priv_name in privileges {
        let allowed: bool = sqlx::query_scalar("SELECT has_table_privilege(current_user, $1, $2)")
            .bind(&qualified)
            .bind(priv_name)
            .fetch_one(pool)
            .await
            .map_err(|err| {
                anyhow::anyhow!("Failed checking {priv_name} privilege on {qualified}: {err}")
            })?;
        if !allowed {
            missing_grants.push(format!("{priv_name} ON {table}"));
        }
    }
    Ok(())
}

pub(super) fn avatar_storage_unavailable_response(message: &str) -> Response {
    avatar_refusal("avatar_storage_unavailable", message)
}

/// Answers an upload or owner preview while an operator has user images turned off.
pub(super) fn user_images_disabled_response() -> Response {
    avatar_refusal(
        "user_images_disabled",
        "User images are temporarily turned off.",
    )
}

/// Answers an upload by an account whose uploads an operator blocked.
fn uploads_blocked_response() -> Response {
    refusal(
        StatusCode::FORBIDDEN,
        "avatar_uploads_blocked",
        "Picture uploads are blocked for this account.",
    )
}

/// Answers an upload of an image that an operator blocked for every account.
fn image_blocked_response() -> Response {
    refusal(
        StatusCode::FORBIDDEN,
        "avatar_image_blocked",
        "This picture can't be used here.",
    )
}

fn avatar_refusal(code: &str, message: &str) -> Response {
    refusal(StatusCode::SERVICE_UNAVAILABLE, code, message)
}

fn refusal(status: StatusCode, code: &str, message: &str) -> Response {
    no_store_json(
        status,
        serde_json::json!({
            "error": {
                "code": code,
                "message": message
            }
        }),
    )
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
        && matches!(code, "42P01" | "42703" | "42883" | "42501")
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

/// Every public address of the owner's profile; the one by name only once a name is claimed.
fn owner_urls(
    config: &PublicIdentityConfig,
    public_id: Uuid,
    username: Option<&str>,
) -> PublicIdentityUrls {
    PublicIdentityUrls {
        profile: username.map(|name| config.profile_url(name)),
        stable_profile: config.profile_url(&public_id.to_string()),
        stable_profile_json: config.profile_json_url(public_id),
        stable_vcard: config.vcard_url(public_id),
        stable_avatar: config.stable_avatar_url(public_id, DEFAULT_AVATAR_SIZE),
    }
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
            a.avatar_version::text AS avatar_version,
            user_images_enabled() AS user_images_enabled,
            avatar_uploads_allowed(u.id) AS avatar_uploads_allowed,
            CASE WHEN a.user_id IS NULL THEN (
                SELECT to_char(MAX(created_at) AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
                FROM avatar_moderation_events
                WHERE target_id = u.id AND storage_key_prefix IS NOT NULL
            ) END AS avatar_removed_at,
            w.username AS username_withdrawn,
            to_char(w.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS username_withdrawn_at
        FROM users u
        LEFT JOIN user_public_profiles p ON p.user_id = u.id
        LEFT JOIN user_avatars a ON a.user_id = u.id
        LEFT JOIN LATERAL (
            SELECT username, created_at FROM username_withdrawal_events
            WHERE target_id = u.id AND p.username IS NULL
            ORDER BY id DESC LIMIT 1
        ) w ON TRUE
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

    let state = if public_id.is_some() {
        PublicProfileState::Initialized
    } else {
        PublicProfileState::Uninitialized
    };
    let urls = public_id.map(|id| owner_urls(config, id, username.as_deref()));

    Ok(Some(MePublicProfileResponse {
        state,
        public_id: public_id.map(|id| id.to_string()),
        username,
        profile_public: row.get("profile_public"),
        avatar_public: row.get("avatar_public"),
        has_avatar: avatar_version.is_some(),
        user_images: UserImagesState::from_enabled(row.get("user_images_enabled")),
        avatar_uploads: AvatarUploadsState::from_allowed(row.get("avatar_uploads_allowed")),
        avatar_removed_at: row.get("avatar_removed_at"),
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
        username_withdrawn: row.get("username_withdrawn"),
        username_withdrawn_at: row.get("username_withdrawn_at"),
        updated_at: row.get("updated_at"),
        urls,
    }))
}
