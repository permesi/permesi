//! Public unauthenticated delivery of profiles (JSON, vCard) and universal avatars.
//!
//! The profile page itself is `/{username}` in the web application, which reads the JSON.
//!
//! Security & privacy invariants:
//! - Nonexistent, suspended, and private profiles all return identical `404 Not Found`
//!   responses so private accounts cannot be enumerated.
//! - Avatars return uploaded PNG bytes ONLY when `users.status = 'active'` AND
//!   `avatar_public = TRUE`. Otherwise `?d=404` returns 404 or a deterministic SVG
//!   computed solely from the requested URL path identifier (never private account data).
//! - Cache lifetimes are bounded (`max-age=60` for profiles, `max-age=300` for avatars,
//!   never `immutable`) with ETag/If-None-Match validation so privacy revocation takes
//!   effect promptly.

use super::PublicProfileResponse;
use crate::public_identity::{
    PublicIdentityConfig,
    avatar::{AvatarFallbackMode, quantize_size, render_fallback_svg},
    s3::S3AvatarError,
    username::{PublicProfileLink, VCardInput, normalize_lookup_username, render_vcard},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_DISPOSITION,
            CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH, X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::sync::Arc;
use tracing::error;
use uuid::Uuid;

const PROFILE_CACHE_CONTROL: &str = "public, max-age=60, must-revalidate";
const AVATAR_CACHE_CONTROL: &str = "public, max-age=300, stale-while-revalidate=60";

/// Optional query parameters accepted by public avatar endpoints.
#[derive(Debug, Deserialize)]
pub struct AvatarQuery {
    /// Requested pixel width (quantized to 64, 128, 256, or 512; default 128).
    pub s: Option<String>,
    /// Fallback mode when no public avatar exists: `initials` (default), `identicon`, or `404`.
    pub d: Option<String>,
    /// Exact image an operator was shown (`/a/{public_id}` only). Any other answers `404`.
    pub v: Option<String>,
}

impl AvatarQuery {
    fn quantized_size(&self) -> u16 {
        let parsed = self.s.as_deref().and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            trimmed
                .parse::<u32>()
                .ok()
                .map(|val| u16::try_from(val.min(512)).unwrap_or(512))
        });
        quantize_size(parsed)
    }
}

struct PublishedProfile {
    dto: PublicProfileResponse,
    profile_version: i64,
}

/// Serves machine-readable public profile JSON (`GET /{username}/profile.json`).
#[utoipa::path(
    get,
    path = "/{username}/profile.json",
    params(("username" = String, Path, description = "Public username")),
    responses(
        (status = 200, description = "Published public profile JSON.", body = PublicProfileResponse),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private."),
    ),
    tag = "public-identity"
)]
pub async fn get_public_profile_json(
    Path(username): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let Some(normalized) = normalize_lookup_username(&username) else {
        return public_not_found();
    };
    serve_profile_json(
        load_published_by_username(&pool, &normalized, &config).await,
        &headers,
    )
}

/// Serves machine-readable public profile JSON via stable `public_id` (`GET /p/{public_id}/profile.json`).
#[utoipa::path(
    get,
    path = "/p/{public_id}/profile.json",
    params(("public_id" = String, Path, description = "Immutable opaque public profile ID")),
    responses(
        (status = 200, description = "Published public profile JSON.", body = PublicProfileResponse),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private."),
    ),
    tag = "public-identity"
)]
pub async fn get_public_profile_json_by_id(
    Path(public_id): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let Ok(id) = Uuid::parse_str(public_id.trim()) else {
        return public_not_found();
    };
    serve_profile_json(load_published_by_id(&pool, id, &config).await, &headers)
}

/// Serves an RFC 6350 vCard 4.0 for a published public profile (`GET /{username}/vcard`).
#[utoipa::path(
    get,
    path = "/{username}/vcard",
    params(("username" = String, Path, description = "Public username")),
    responses(
        (status = 200, description = "Published public profile vCard."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private."),
    ),
    tag = "public-identity"
)]
pub async fn get_public_profile_vcard(
    Path(username): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let Some(normalized) = normalize_lookup_username(&username) else {
        return public_not_found();
    };
    serve_profile_vcard(
        load_published_by_username(&pool, &normalized, &config).await,
        &headers,
    )
}

/// Serves an RFC 6350 vCard 4.0 via stable `public_id` (`GET /p/{public_id}/vcard`).
#[utoipa::path(
    get,
    path = "/p/{public_id}/vcard",
    params(("public_id" = String, Path, description = "Immutable opaque public profile ID")),
    responses(
        (status = 200, description = "Published public profile vCard."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private."),
    ),
    tag = "public-identity"
)]
pub async fn get_public_profile_vcard_by_id(
    Path(public_id): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let Ok(id) = Uuid::parse_str(public_id.trim()) else {
        return public_not_found();
    };
    serve_profile_vcard(load_published_by_id(&pool, id, &config).await, &headers)
}

/// Universal avatar lookup by username (`GET /{username}/avatar`).
#[utoipa::path(
    get,
    path = "/{username}/avatar",
    params(
        ("username" = String, Path, description = "Public username"),
        ("s" = Option<u16>, Query, description = "Requested size in pixels (64, 128, 256, 512)"),
        ("d" = Option<String>, Query, description = "Fallback mode: initials, identicon, or 404"),
    ),
    responses(
        (status = 200, description = "Published PNG avatar or deterministic SVG fallback."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "No public avatar (only when d=404)."),
        (status = 503, description = "The image or its state cannot be read right now."),
    ),
    tag = "public-identity"
)]
pub async fn get_avatar_by_username(
    Path(username): Path<String>,
    Query(query): Query<AvatarQuery>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let size = query.quantized_size();
    let fallback = AvatarFallbackMode::parse(query.d.as_deref());
    let Some(normalized) = normalize_lookup_username(&username) else {
        return fallback_avatar_response("permesi", fallback, size, &headers, false);
    };
    let lookup = AvatarLookup::Username(normalized.clone());
    serve_public_avatar(
        &lookup,
        &normalized,
        fallback,
        size,
        &headers,
        &pool,
        &config,
    )
    .await
}

/// Universal avatar lookup by immutable `public_id` (`GET /a/{public_id}`).
#[utoipa::path(
    get,
    path = "/a/{public_id}",
    params(
        ("public_id" = String, Path, description = "Immutable opaque public ID"),
        ("s" = Option<u16>, Query, description = "Requested size in pixels (64, 128, 256, 512)"),
        ("d" = Option<String>, Query, description = "Fallback mode: initials, identicon, or 404"),
        ("v" = Option<String>, Query, description = "Only this exact image version: any other answers 404, and the answer is never cached."),
    ),
    responses(
        (status = 200, description = "Published PNG avatar or deterministic SVG fallback."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "No public avatar (only when d=404 or v is given)."),
        (status = 503, description = "The image or its state cannot be read right now."),
    ),
    tag = "public-identity"
)]
pub async fn get_avatar_by_public_id(
    Path(public_id): Path<String>,
    Query(query): Query<AvatarQuery>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    serve_avatar_by_id(&public_id, query, &headers, &pool, &config).await
}

/// Alias for `/a/{public_id}/avatar`.
#[utoipa::path(
    get,
    path = "/a/{public_id}/avatar",
    params(
        ("public_id" = String, Path, description = "Immutable opaque public ID"),
        ("s" = Option<u16>, Query, description = "Requested size in pixels (64, 128, 256, 512)"),
        ("d" = Option<String>, Query, description = "Fallback mode: initials, identicon, or 404"),
        ("v" = Option<String>, Query, description = "Only this exact image version: any other answers 404, and the answer is never cached."),
    ),
    responses(
        (status = 200, description = "Published PNG avatar or deterministic SVG fallback."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "No public avatar (only when d=404 or v is given)."),
        (status = 503, description = "The image or its state cannot be read right now."),
    ),
    tag = "public-identity"
)]
pub async fn get_avatar_by_public_id_alias(
    Path(public_id): Path<String>,
    Query(query): Query<AvatarQuery>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    serve_avatar_by_id(&public_id, query, &headers, &pool, &config).await
}

async fn serve_avatar_by_id(
    raw_id: &str,
    query: AvatarQuery,
    headers: &HeaderMap,
    pool: &PgPool,
    config: &PublicIdentityConfig,
) -> Response {
    let size = query.quantized_size();
    let fallback = AvatarFallbackMode::parse(query.d.as_deref());
    // A link to one exact image shows it or nothing: a placeholder or a later image would
    // mislead whoever judges this one.
    let exact = query.v.is_some();
    let fallback = if exact {
        AvatarFallbackMode::NotFound
    } else {
        fallback
    };
    let version = query.v.as_deref().map(Uuid::parse_str).transpose();
    let (Ok(id), Ok(version)) = (Uuid::parse_str(raw_id.trim()), version) else {
        return fallback_avatar_response("permesi", fallback, size, headers, exact);
    };
    let lookup = match version {
        Some(version) => AvatarLookup::Version(id, version),
        None => AvatarLookup::PublicId(id),
    };
    serve_public_avatar(
        &lookup,
        &id.to_string(),
        fallback,
        size,
        headers,
        pool,
        config,
    )
    .await
}

enum AvatarLookup {
    Username(String),
    PublicId(Uuid),
    /// One exact image of an account; never cached, and gone once it was replaced or removed.
    Version(Uuid, Uuid),
}

struct AvatarRecord {
    storage_key_prefix: String,
    sha256_etag: String,
    expected_len: Option<usize>,
}

fn expected_size_column(row: &sqlx::postgres::PgRow, size: u16) -> Option<usize> {
    let raw: i32 = match size {
        64 => row.get("byte_size_64"),
        256 => row.get("byte_size_256"),
        512 => row.get("byte_size_512"),
        _ => row.get("byte_size_128"),
    };
    usize::try_from(raw).ok()
}

/// What one statement found, so the image and the switch come from the same snapshot.
enum PublicAvatar {
    Published(AvatarRecord),
    Missing,
    /// User images are turned off platform-wide; says nothing about this user.
    SwitchedOff,
}

/// Finds a published image unless user images are turned off platform-wide.
async fn load_public_avatar_record(
    pool: &PgPool,
    lookup: &AvatarLookup,
    size: u16,
) -> Result<PublicAvatar, sqlx::Error> {
    let (username, public_id, version) = match lookup {
        AvatarLookup::Username(username) => (Some(username.as_str()), None, None),
        AvatarLookup::PublicId(public_id) => (None, Some(*public_id), None),
        AvatarLookup::Version(public_id, version) => (None, Some(*public_id), Some(*version)),
    };
    let row = sqlx::query(
        "SELECT s.images_on, a.storage_key_prefix, a.sha256_etag,
                a.byte_size_64, a.byte_size_128, a.byte_size_256, a.byte_size_512
         FROM (SELECT user_images_enabled() AS images_on) s
         LEFT JOIN (
             user_public_profiles p
             JOIN users u ON u.id = p.user_id AND u.status = 'active'
             JOIN user_avatars a ON a.user_id = p.user_id
         ) ON s.images_on AND p.avatar_public AND (p.username = $1 OR p.public_id = $2)
              AND ($3::uuid IS NULL OR a.avatar_version = $3)
         LIMIT 1",
    )
    .bind(username)
    .bind(public_id)
    .bind(version)
    .fetch_one(pool)
    .await?;
    if !row.get::<bool, _>("images_on") {
        return Ok(PublicAvatar::SwitchedOff);
    }
    let Some(storage_key_prefix) = row.get("storage_key_prefix") else {
        return Ok(PublicAvatar::Missing);
    };
    Ok(PublicAvatar::Published(AvatarRecord {
        storage_key_prefix,
        sha256_etag: row.get("sha256_etag"),
        expected_len: expected_size_column(&row, size),
    }))
}

async fn serve_public_avatar(
    lookup: &AvatarLookup,
    seed: &str,
    fallback: AvatarFallbackMode,
    size: u16,
    headers: &HeaderMap,
    pool: &PgPool,
    config: &PublicIdentityConfig,
) -> Response {
    let Some(s3) = config.avatar_store.s3() else {
        // Storage disabled: never take the PNG 304 shortcut and never long-cache a fallback.
        return fallback_avatar_response(seed, fallback, size, headers, true);
    };

    let exact = matches!(lookup, AvatarLookup::Version(..));
    // An image replaced while it was read gets one more try.
    for retried in [false, true] {
        let record = match load_public_avatar_record(pool, lookup, size).await {
            Ok(PublicAvatar::Published(record)) => record,
            Ok(PublicAvatar::Missing) => {
                return fallback_avatar_response(seed, fallback, size, headers, retried || exact);
            }
            // A cached fallback would outlive turning images on again.
            Ok(PublicAvatar::SwitchedOff) => {
                return fallback_avatar_response(seed, fallback, size, headers, true);
            }
            Err(err) => {
                error!("Failed to lookup public avatar metadata: {err}");
                return transient_avatar_unavailable();
            }
        };

        let etag = format!("\"a-{}-{size}\"", record.sha256_etag);
        if !exact && if_none_match_hit(headers, &etag) {
            return not_modified_avatar(&etag);
        }

        let Some(permit) = config.acquire_s3_read_permit().await else {
            return transient_avatar_unavailable();
        };
        let fetched = fetch_s3_variant(s3, &record, size).await;
        drop(permit);
        let bytes = match fetched {
            Ok(bytes) => Some(bytes),
            Err(S3AvatarError::MissingObject) => None,
            Err(err) => {
                error!(error = %err, "Failed to fetch public avatar from S3");
                return transient_avatar_unavailable();
            }
        };
        // Reading takes time in which the image may have been removed: decide again before
        // sending it, and never let a cache store one that is already gone.
        match load_public_avatar_record(pool, lookup, size).await {
            Ok(PublicAvatar::Published(current))
                if current.storage_key_prefix == record.storage_key_prefix =>
            {
                let Some(bytes) = bytes else { break };
                let mut response = (StatusCode::OK, bytes).into_response();
                apply_avatar_headers(response.headers_mut(), "image/png", &etag);
                if exact {
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                }
                return response;
            }
            Ok(_) => {}
            Err(err) => {
                error!("Failed to re-read public avatar metadata: {err}");
                return transient_avatar_unavailable();
            }
        }
    }
    fallback_avatar_response(seed, fallback, size, headers, true)
}

async fn fetch_s3_variant(
    s3: &crate::public_identity::s3::S3AvatarClient,
    record: &AvatarRecord,
    size: u16,
) -> Result<Vec<u8>, S3AvatarError> {
    let key = format!("{}/{size}.png", record.storage_key_prefix);
    s3.get_png(&key, record.expected_len).await
}

fn transient_avatar_unavailable() -> Response {
    let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Authenticated owner preview (`GET /v1/me/avatar`) returning the owner's uploaded
/// avatar regardless of `avatar_public`, strictly marked `Cache-Control: no-store`.
#[utoipa::path(
    get,
    path = "/v1/me/avatar",
    responses(
        (status = 200, description = "Owner's uploaded PNG avatar (256px)."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "No avatar uploaded."),
        (status = 503, description = "Public identity storage is unavailable, or user images are turned off (`user_images_disabled`)."),
    ),
    tag = "public-identity"
)]
pub async fn get_my_avatar(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let principal = match crate::api::handlers::auth::principal::require_auth(&headers, &pool).await
    {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    let Some(s3) = config.avatar_store.s3() else {
        return super::avatar_storage_unavailable_response("Avatar storage is not configured.");
    };
    match super::switch::user_images_enabled(&*pool).await {
        Ok(true) => {}
        Ok(false) => return super::user_images_disabled_response(),
        Err(err) => return super::db_error_response(&err, "read the user image switch"),
    }
    let size: u16 = 256;
    let load_owner = || async {
        let row = sqlx::query(
            "SELECT storage_key_prefix, sha256_etag,
                    byte_size_64, byte_size_128, byte_size_256, byte_size_512
             FROM user_avatars
             WHERE user_id = $1 AND user_images_enabled()
             LIMIT 1",
        )
        .bind(principal.user_id)
        .fetch_optional(&*pool)
        .await?;
        Ok::<_, sqlx::Error>(row.map(|row| AvatarRecord {
            storage_key_prefix: row.get("storage_key_prefix"),
            sha256_etag: row.get("sha256_etag"),
            expected_len: expected_size_column(&row, size),
        }))
    };
    let mut found = None;
    // An image replaced while it was read gets one more try; a removed one is never sent.
    for _ in 0..2 {
        let record = match load_owner().await {
            Ok(Some(record)) => record,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(err) => return super::db_error_response(&err, "load owner avatar preview"),
        };
        let Some(permit) = config.acquire_s3_read_permit().await else {
            return transient_avatar_unavailable();
        };
        let fetched = fetch_s3_variant(s3, &record, size).await;
        drop(permit);
        let bytes = match fetched {
            Ok(bytes) => Some(bytes),
            Err(S3AvatarError::MissingObject) => None,
            Err(err) => {
                error!(error = %err, "Failed to read owner avatar from S3");
                return transient_avatar_unavailable();
            }
        };
        match load_owner().await {
            Ok(Some(current)) if current.storage_key_prefix == record.storage_key_prefix => {
                found = bytes;
                break;
            }
            Ok(_) => {}
            Err(err) => return super::db_error_response(&err, "reload owner avatar preview"),
        }
    }
    let Some(bytes) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = (StatusCode::OK, bytes).into_response();
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("image/png"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    response
}

fn fallback_avatar_response(
    seed: &str,
    mode: AvatarFallbackMode,
    size: u16,
    headers: &HeaderMap,
    no_store: bool,
) -> Response {
    if mode == AvatarFallbackMode::NotFound {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        resp.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static(if no_store {
                "no-store"
            } else {
                PROFILE_CACHE_CONTROL
            }),
        );
        resp.headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        return resp;
    }
    let mode_tag = match mode {
        AvatarFallbackMode::Identicon => "identicon",
        AvatarFallbackMode::Initials | AvatarFallbackMode::NotFound => "initials",
    };
    let etag = format!("\"f-{mode_tag}-{size}-{}\"", short_seed_hash(seed));
    if !no_store && if_none_match_hit(headers, &etag) {
        return not_modified_avatar(&etag);
    }
    let svg = render_fallback_svg(seed, mode, size);
    let mut response = (StatusCode::OK, svg).into_response();
    apply_avatar_headers(
        response.headers_mut(),
        "image/svg+xml; charset=utf-8",
        &etag,
    );
    if no_store {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn short_seed_hash(seed: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(seed.as_bytes());
    hex::encode(digest.get(..8).unwrap_or(&[]))
}

fn not_modified_avatar(etag: &str) -> Response {
    let mut response = StatusCode::NOT_MODIFIED.into_response();
    apply_avatar_headers(response.headers_mut(), "image/png", etag);
    response.headers_mut().remove(CONTENT_TYPE);
    response
}

fn apply_avatar_headers(headers: &mut HeaderMap, content_type: &'static str, etag: &str) {
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(AVATAR_CACHE_CONTROL),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    if let Ok(value) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, value);
    }
}

const PUBLISHED_PROFILE_BY_USERNAME_SQL: &str = r#"
    SELECT
        p.public_id,
        p.username,
        p.profile_version,
        p.avatar_public,
        u.display_name,
        p.headline,
        p.bio,
        p.location,
        p.website_url,
        p.links::text AS links,
        p.show_display_name,
        p.show_avatar,
        p.show_headline,
        p.show_bio,
        p.show_location,
        p.show_website,
        p.show_links,
        to_char(p.updated_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
        (a.user_id IS NOT NULL) AS has_avatar
    FROM user_public_profiles p
    JOIN users u ON u.id = p.user_id AND u.status = 'active'
    LEFT JOIN user_avatars a ON a.user_id = p.user_id
    WHERE p.username = $1
      AND p.profile_public = TRUE
      AND p.username IS NOT NULL
    LIMIT 1
"#;

const PUBLISHED_PROFILE_BY_ID_SQL: &str = r#"
    SELECT
        p.public_id,
        p.username,
        p.profile_version,
        p.avatar_public,
        u.display_name,
        p.headline,
        p.bio,
        p.location,
        p.website_url,
        p.links::text AS links,
        p.show_display_name,
        p.show_avatar,
        p.show_headline,
        p.show_bio,
        p.show_location,
        p.show_website,
        p.show_links,
        to_char(p.updated_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
        (a.user_id IS NOT NULL) AS has_avatar
    FROM user_public_profiles p
    JOIN users u ON u.id = p.user_id AND u.status = 'active'
    LEFT JOIN user_avatars a ON a.user_id = p.user_id
    WHERE p.public_id = $1
      AND p.profile_public = TRUE
      AND p.username IS NOT NULL
    LIMIT 1
"#;

async fn load_published_by_username(
    pool: &PgPool,
    username: &str,
    config: &PublicIdentityConfig,
) -> Result<Option<PublishedProfile>, sqlx::Error> {
    let row = sqlx::query(PUBLISHED_PROFILE_BY_USERNAME_SQL)
        .bind(username)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| map_published_profile_row(&r, config)))
}

async fn load_published_by_id(
    pool: &PgPool,
    public_id: Uuid,
    config: &PublicIdentityConfig,
) -> Result<Option<PublishedProfile>, sqlx::Error> {
    let row = sqlx::query(PUBLISHED_PROFILE_BY_ID_SQL)
        .bind(public_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| map_published_profile_row(&r, config)))
}

fn map_published_profile_row(
    row: &sqlx::postgres::PgRow,
    config: &PublicIdentityConfig,
) -> PublishedProfile {
    let pub_id: Uuid = row.get("public_id");
    let handle: String = row.get("username");
    let show_display_name: bool = row.get("show_display_name");
    let show_avatar: bool = row.get("show_avatar");
    let avatar_public: bool = row.get("avatar_public");
    let has_avatar: bool = row.get("has_avatar");
    let show_headline: bool = row.get("show_headline");
    let show_bio: bool = row.get("show_bio");
    let show_location: bool = row.get("show_location");
    let show_website: bool = row.get("show_website");
    let show_links: bool = row.get("show_links");

    let display_name: Option<String> = if show_display_name {
        row.get("display_name")
    } else {
        None
    };
    let avatar_url = if show_avatar && avatar_public && has_avatar {
        Some(config.stable_avatar_url(pub_id, 256))
    } else {
        None
    };
    let headline: Option<String> = if show_headline {
        row.get("headline")
    } else {
        None
    };
    let bio: Option<String> = if show_bio { row.get("bio") } else { None };
    let location: Option<String> = if show_location {
        row.get("location")
    } else {
        None
    };
    let website: Option<String> = if show_website {
        row.get("website_url")
    } else {
        None
    };
    let links: Vec<PublicProfileLink> = if show_links {
        let links_text: String = row.get("links");
        serde_json::from_str(&links_text).unwrap_or_default()
    } else {
        Vec::new()
    };

    let dto = PublicProfileResponse {
        version: "1".to_owned(),
        public_id: pub_id.to_string(),
        profile_url: config.profile_url(&handle),
        username: handle,
        display_name,
        avatar_url,
        headline,
        bio,
        location,
        website,
        links,
        updated_at: row.get("updated_at"),
    };

    PublishedProfile {
        dto,
        profile_version: row.get("profile_version"),
    }
}

/// Computes a representation-bound `ETag` from version and rendered public data so
/// edits to `users.display_name` always invalidate JSON and vCard caches.
fn profile_etag(kind: char, profile: &PublishedProfile) -> String {
    use sha2::{Digest as _, Sha256};
    let payload = serde_json::to_vec(&profile.dto).unwrap_or_default();
    let digest = Sha256::digest(&payload);
    let short_hash = hex::encode(digest.get(..8).unwrap_or(&[]));
    format!("W/\"{kind}-{}-{short_hash}\"", profile.profile_version)
}

fn serve_profile_json(
    result: Result<Option<PublishedProfile>, sqlx::Error>,
    headers: &HeaderMap,
) -> Response {
    let profile = match result {
        Ok(Some(profile)) => profile,
        Ok(None) => return public_not_found(),
        Err(err) => {
            error!("Failed to load public profile JSON: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let etag = profile_etag('p', &profile);
    if if_none_match_hit(headers, &etag) {
        return not_modified_profile(&etag);
    }
    let mut response = (StatusCode::OK, Json(profile.dto)).into_response();
    apply_public_profile_headers(response.headers_mut(), &etag);
    response
}

fn serve_profile_vcard(
    result: Result<Option<PublishedProfile>, sqlx::Error>,
    headers: &HeaderMap,
) -> Response {
    let profile = match result {
        Ok(Some(profile)) => profile,
        Ok(None) => return public_not_found(),
        Err(err) => {
            error!("Failed to load public profile vCard: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let etag = profile_etag('v', &profile);
    if if_none_match_hit(headers, &etag) {
        return not_modified_profile(&etag);
    }
    let card = render_vcard(&VCardInput {
        username: &profile.dto.username,
        profile_url: &profile.dto.profile_url,
        display_name: profile.dto.display_name.as_deref(),
        headline: profile.dto.headline.as_deref(),
        bio: profile.dto.bio.as_deref(),
        location: profile.dto.location.as_deref(),
        website: profile.dto.website.as_deref(),
        avatar_url: profile.dto.avatar_url.as_deref(),
    });
    let mut response = (StatusCode::OK, card).into_response();
    let h = response.headers_mut();
    apply_public_profile_headers(h, &etag);
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/vcard; charset=utf-8"),
    );
    if let Ok(disposition) = HeaderValue::from_str(&format!(
        "inline; filename=\"{}.vcf\"",
        profile.dto.username
    )) {
        h.insert(CONTENT_DISPOSITION, disposition);
    }
    response
}

fn public_not_found() -> Response {
    let mut response = StatusCode::NOT_FOUND.into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static(PROFILE_CACHE_CONTROL),
    );
    response
        .headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    response
}

fn not_modified_profile(etag: &str) -> Response {
    let mut response = StatusCode::NOT_MODIFIED.into_response();
    apply_public_profile_headers(response.headers_mut(), etag);
    response
}

fn apply_public_profile_headers(headers: &mut HeaderMap, etag: &str) {
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(PROFILE_CACHE_CONTROL),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    if let Ok(value) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, value);
    }
}

fn if_none_match_hit(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|raw| {
            raw.split(',')
                .map(str::trim)
                .any(|candidate| candidate == "*" || candidate == etag)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_none_match_matches_exact_etag_and_comma_lists() {
        let mut headers = HeaderMap::new();
        headers.insert(
            IF_NONE_MATCH,
            HeaderValue::from_static(r#"W/"p-1-1", W/"p-1-2""#),
        );
        assert!(if_none_match_hit(&headers, r#"W/"p-1-2""#));
        assert!(!if_none_match_hit(&headers, r#"W/"p-1-3""#));
    }
}
