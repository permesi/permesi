//! Public unauthenticated delivery of profiles (HTML, JSON, vCard) and universal avatars.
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
use crate::{
    api::handlers::authorize::BRAND_MARK_SVG,
    public_identity::{
        PublicIdentityConfig,
        avatar::{AvatarFallbackMode, quantize_size, render_fallback_svg},
        s3::S3AvatarError,
        username::{PublicProfileLink, VCardInput, normalize_lookup_username, render_vcard},
    },
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_DISPOSITION,
            CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH, REFERRER_POLICY,
            X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{Html, IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::{fmt::Write as _, sync::Arc};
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

/// Serves a clean, shareable HTML public identity card with Open Graph and Twitter metadata
/// populated exclusively from explicitly published attributes (`GET /u/{username}`).
#[utoipa::path(
    get,
    path = "/u/{username}",
    params(("username" = String, Path, description = "Public username")),
    responses(
        (status = 200, description = "Public identity HTML page."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private."),
    ),
    tag = "public-identity"
)]
pub async fn get_public_profile_html(
    Path(username): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let Some(normalized) = normalize_lookup_username(&username) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_profile_html(
        load_published_by_username(&pool, &normalized, &config).await,
        &headers,
    )
}

/// Serves the HTML public identity card via stable `public_id` (`GET /p/{public_id}`).
#[utoipa::path(
    get,
    path = "/p/{public_id}",
    params(("public_id" = String, Path, description = "Immutable opaque public profile ID")),
    responses(
        (status = 200, description = "Public identity HTML page."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private."),
    ),
    tag = "public-identity"
)]
pub async fn get_public_profile_html_by_id(
    Path(public_id): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let Ok(id) = Uuid::parse_str(public_id.trim()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_profile_html(load_published_by_id(&pool, id, &config).await, &headers)
}

/// Serves machine-readable public profile JSON (`GET /u/{username}/profile.json`).
#[utoipa::path(
    get,
    path = "/u/{username}/profile.json",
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

/// Serves an RFC 6350 vCard 4.0 for a published public profile (`GET /u/{username}/vcard`).
#[utoipa::path(
    get,
    path = "/u/{username}/vcard",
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

/// Universal avatar lookup by username (`GET /u/{username}/avatar`).
#[utoipa::path(
    get,
    path = "/u/{username}/avatar",
    params(
        ("username" = String, Path, description = "Public username"),
        ("s" = Option<u16>, Query, description = "Requested size in pixels (64, 128, 256, 512)"),
        ("d" = Option<String>, Query, description = "Fallback mode: initials, identicon, or 404"),
    ),
    responses(
        (status = 200, description = "Published PNG avatar or deterministic SVG fallback."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "No public avatar (only when d=404)."),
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
    ),
    responses(
        (status = 200, description = "Published PNG avatar or deterministic SVG fallback."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "No public avatar (only when d=404)."),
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
    ),
    responses(
        (status = 200, description = "Published PNG avatar or deterministic SVG fallback."),
        (status = 304, description = "Not modified."),
        (status = 404, description = "No public avatar (only when d=404)."),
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
    let Ok(id) = Uuid::parse_str(raw_id.trim()) else {
        return fallback_avatar_response("permesi", fallback, size, headers, false);
    };
    let lookup = AvatarLookup::PublicId(id);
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

async fn load_public_avatar_record(
    pool: &PgPool,
    lookup: &AvatarLookup,
    size: u16,
) -> Result<Option<AvatarRecord>, sqlx::Error> {
    let row = match lookup {
        AvatarLookup::Username(username) => {
            sqlx::query(
                "SELECT a.storage_key_prefix, a.sha256_etag,
                        a.byte_size_64, a.byte_size_128, a.byte_size_256, a.byte_size_512
                 FROM user_public_profiles p
                 JOIN users u ON u.id = p.user_id AND u.status = 'active'
                 JOIN user_avatars a ON a.user_id = p.user_id
                 WHERE p.username = $1 AND p.avatar_public = TRUE
                 LIMIT 1",
            )
            .bind(username)
            .fetch_optional(pool)
            .await?
        }
        AvatarLookup::PublicId(public_id) => {
            sqlx::query(
                "SELECT a.storage_key_prefix, a.sha256_etag,
                        a.byte_size_64, a.byte_size_128, a.byte_size_256, a.byte_size_512
                 FROM user_public_profiles p
                 JOIN users u ON u.id = p.user_id AND u.status = 'active'
                 JOIN user_avatars a ON a.user_id = p.user_id
                 WHERE p.public_id = $1 AND p.avatar_public = TRUE
                 LIMIT 1",
            )
            .bind(public_id)
            .fetch_optional(pool)
            .await?
        }
    };
    Ok(row.map(|r| AvatarRecord {
        storage_key_prefix: r.get("storage_key_prefix"),
        sha256_etag: r.get("sha256_etag"),
        expected_len: expected_size_column(&r, size),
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

    let record = match load_public_avatar_record(pool, lookup, size).await {
        Ok(Some(record)) => record,
        Ok(None) => return fallback_avatar_response(seed, fallback, size, headers, false),
        Err(err) => {
            error!("Failed to lookup public avatar metadata: {err}");
            return transient_avatar_unavailable();
        }
    };

    let etag = format!("\"a-{}-{size}\"", record.sha256_etag);
    if if_none_match_hit(headers, &etag) {
        return not_modified_avatar(&etag);
    }

    let Some(_permit) = config.acquire_s3_read_permit().await else {
        return transient_avatar_unavailable();
    };

    match fetch_s3_variant(s3, &record, size).await {
        Ok(bytes) => {
            let mut response = (StatusCode::OK, bytes).into_response();
            apply_avatar_headers(response.headers_mut(), "image/png", &etag);
            response
        }
        Err(S3AvatarError::MissingObject) => {
            // Re-read metadata once in case this GET raced an avatar replacement or deletion.
            match load_public_avatar_record(pool, lookup, size).await {
                Ok(Some(fresh)) if fresh.storage_key_prefix != record.storage_key_prefix => {
                    let fresh_etag = format!("\"a-{}-{size}\"", fresh.sha256_etag);
                    match fetch_s3_variant(s3, &fresh, size).await {
                        Ok(bytes) => {
                            let mut response = (StatusCode::OK, bytes).into_response();
                            apply_avatar_headers(response.headers_mut(), "image/png", &fresh_etag);
                            response
                        }
                        Err(S3AvatarError::MissingObject) => {
                            fallback_avatar_response(seed, fallback, size, headers, true)
                        }
                        Err(err) => {
                            error!(error = %err, "Failed to fetch refreshed public avatar from S3");
                            transient_avatar_unavailable()
                        }
                    }
                }
                Ok(_) => fallback_avatar_response(seed, fallback, size, headers, true),
                Err(err) => {
                    error!("Failed to re-read public avatar metadata: {err}");
                    transient_avatar_unavailable()
                }
            }
        }
        Err(err) => {
            error!(error = %err, "Failed to fetch public avatar from S3");
            transient_avatar_unavailable()
        }
    }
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
        (status = 503, description = "Public identity storage is unavailable."),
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
    let size: u16 = 256;
    let load_owner = || async {
        sqlx::query(
            "SELECT storage_key_prefix, sha256_etag,
                    byte_size_64, byte_size_128, byte_size_256, byte_size_512
             FROM user_avatars
             WHERE user_id = $1
             LIMIT 1",
        )
        .bind(principal.user_id)
        .fetch_optional(&*pool)
        .await
    };
    let row = match load_owner().await {
        Ok(Some(row)) => row,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => return super::db_error_response(&err, "load owner avatar preview"),
    };
    let record = AvatarRecord {
        storage_key_prefix: row.get("storage_key_prefix"),
        sha256_etag: row.get("sha256_etag"),
        expected_len: expected_size_column(&row, size),
    };
    let Some(_permit) = config.acquire_s3_read_permit().await else {
        return transient_avatar_unavailable();
    };
    let bytes = match fetch_s3_variant(s3, &record, size).await {
        Ok(bytes) => bytes,
        Err(S3AvatarError::MissingObject) => match load_owner().await {
            Ok(Some(fresh_row)) => {
                let fresh = AvatarRecord {
                    storage_key_prefix: fresh_row.get("storage_key_prefix"),
                    sha256_etag: fresh_row.get("sha256_etag"),
                    expected_len: expected_size_column(&fresh_row, size),
                };
                if fresh.storage_key_prefix == record.storage_key_prefix {
                    return StatusCode::NOT_FOUND.into_response();
                }
                match fetch_s3_variant(s3, &fresh, size).await {
                    Ok(bytes) => bytes,
                    Err(S3AvatarError::MissingObject) => {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    Err(err) => {
                        error!(error = %err, "Failed to read refreshed owner avatar from S3");
                        return transient_avatar_unavailable();
                    }
                }
            }
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(err) => return super::db_error_response(&err, "reload owner avatar preview"),
        },
        Err(err) => {
            error!(error = %err, "Failed to read owner avatar from S3");
            return transient_avatar_unavailable();
        }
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
/// edits to `users.display_name` always invalidate HTML, JSON, and vCard caches.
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

fn serve_profile_html(
    result: Result<Option<PublishedProfile>, sqlx::Error>,
    headers: &HeaderMap,
) -> Response {
    let profile = match result {
        Ok(Some(profile)) => profile,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!("Failed to load public profile HTML: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let etag = profile_etag('h', &profile);
    if if_none_match_hit(headers, &etag) {
        return not_modified_profile(&etag);
    }
    let html = render_public_profile_html(&profile.dto);
    let mut response = (StatusCode::OK, Html(html)).into_response();
    let h = response.headers_mut();
    h.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(PROFILE_CACHE_CONTROL),
    );
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(
        REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    h.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self' https:; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if let Ok(value) = HeaderValue::from_str(&etag) {
        h.insert(ETAG, value);
    }
    response
}

fn render_public_profile_html(profile: &PublicProfileResponse) -> String {
    let title_name = profile
        .display_name
        .as_deref()
        .unwrap_or(profile.username.as_str());
    let description = profile
        .headline
        .as_deref()
        .or(profile.bio.as_deref())
        .unwrap_or("Public identity on Permesi.");
    let esc_title = escape_html(title_name);
    let esc_user = escape_html(&profile.username);
    let esc_desc = escape_html(description);
    let esc_url = escape_html(&profile.profile_url);

    let mut og_image = String::new();
    let mut avatar_block = String::new();
    if let Some(ref avatar) = profile.avatar_url {
        let esc_avatar = escape_html(avatar);
        let _ = write!(
            og_image,
            r#"<meta property="og:image" content="{esc_avatar}"><meta name="twitter:image" content="{esc_avatar}">"#
        );
        let _ = write!(
            avatar_block,
            r#"<img class="avatar" src="{esc_avatar}" alt="{esc_title}" width="96" height="96">"#
        );
    }

    let mut meta_blocks = String::new();
    if let Some(ref headline) = profile.headline {
        let _ = write!(
            meta_blocks,
            "<p class=\"headline\">{}</p>",
            escape_html(headline)
        );
    }
    if let Some(ref bio) = profile.bio {
        let _ = write!(meta_blocks, "<p class=\"bio\">{}</p>", escape_html(bio));
    }
    if let Some(ref location) = profile.location {
        let _ = write!(
            meta_blocks,
            "<p class=\"meta\">{}</p>",
            escape_html(location)
        );
    }
    if let Some(ref website) = profile.website {
        let esc_site = escape_html(website);
        let _ = write!(
            meta_blocks,
            r#"<p class="meta"><a href="{esc_site}" rel="noopener noreferrer">{esc_site}</a></p>"#
        );
    }
    if !profile.links.is_empty() {
        meta_blocks.push_str("<ul class=\"links\">");
        for link in &profile.links {
            let _ = write!(
                meta_blocks,
                r#"<li><a href="{}" rel="noopener noreferrer">{}</a></li>"#,
                escape_html(&link.url),
                escape_html(&link.label)
            );
        }
        meta_blocks.push_str("</ul>");
    }

    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc_title} (@{esc_user}) · Permesi</title><meta name="description" content="{esc_desc}"><link rel="canonical" href="{esc_url}"><meta property="og:type" content="profile"><meta property="og:site_name" content="Permesi"><meta property="og:title" content="{esc_title} (@{esc_user})"><meta property="og:description" content="{esc_desc}"><meta property="og:url" content="{esc_url}">{og_image}<meta name="twitter:card" content="summary"><meta name="twitter:title" content="{esc_title} (@{esc_user})"><meta name="twitter:description" content="{esc_desc}"><style>body{{margin:0;font:16px/1.6 system-ui,-apple-system,sans-serif;color:#0f172a;background:#f8fafc;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1.5rem}}main{{width:100%;max-width:34rem;background:#fff;border:1px solid #e2e8f0;border-radius:1rem;padding:2rem;box-sizing:border-box}}.avatar{{width:96px;height:96px;border-radius:9999px;object-fit:cover;border:1px solid #e2e8f0;margin-bottom:1rem}}h1{{margin:0;font-size:1.5rem}}.handle{{margin:.15rem 0 0;color:#64748b;font-size:.95rem}}.headline{{margin:1rem 0 .5rem;font-weight:500}}.bio{{margin:.5rem 0 1rem;white-space:pre-line;color:#334155}}.meta{{margin:.35rem 0;color:#475569;font-size:.9rem}}.links{{list-style:none;padding:0;margin:1.25rem 0 0;display:flex;flex-wrap:wrap;gap:.5rem}}.links a{{display:inline-block;padding:.4rem .85rem;border:1px solid #cbd5e1;border-radius:.5rem;text-decoration:none;color:inherit;font-size:.9rem}}.links a:hover{{background:#f1f5f9}}footer{{margin-top:1.75rem;padding-top:1rem;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.75rem;font-size:.82rem;color:#64748b}}.brand{{display:inline-flex;align-items:center;gap:.4rem;color:inherit;text-decoration:none;font-weight:500}}.formats a{{color:inherit;margin-left:.75rem}}@media(prefers-color-scheme:dark){{body{{color:#f8fafc;background:#0f172a}}main{{background:#1e293b;border-color:#334155}}.bio{{color:#cbd5e1}}.meta,.handle,footer{{color:#94a3b8}}.links a{{border-color:#475569}}.links a:hover{{background:#334155}}footer{{border-color:#334155}}}}</style></head><body><main>{avatar_block}<h1>{esc_title}</h1><p class="handle">@{esc_user}</p>{meta_blocks}<footer><span class="brand">{BRAND_MARK_SVG}<span>Permesi — Your identity, everywhere.</span></span><span class="formats"><a href="{esc_url}/profile.json">JSON</a><a href="{esc_url}/vcard">vCard</a></span></footer></main></body></html>"#
    )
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

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_profile_html_escapes_script_injection_and_emits_canonical_meta() {
        let profile = PublicProfileResponse {
            version: "1".to_owned(),
            public_id: "00000000-0000-0000-0000-000000000001".to_owned(),
            username: "alice".to_owned(),
            profile_url: "https://permesi.com/u/alice".to_owned(),
            display_name: Some("<script>alert(1)</script>".to_owned()),
            avatar_url: Some(
                "https://permesi.com/a/00000000-0000-0000-0000-000000000001?s=256".to_owned(),
            ),
            headline: Some("Builder & \"Architect\"".to_owned()),
            bio: Some("Hello <world>".to_owned()),
            location: None,
            website: Some("https://alice.example".to_owned()),
            links: vec![PublicProfileLink {
                label: "GitHub <3".to_owned(),
                url: "https://github.com/alice".to_owned(),
            }],
            updated_at: "2026-12-24T10:00:00Z".to_owned(),
        };
        let html = render_public_profile_html(&profile);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains(r#"<link rel="canonical" href="https://permesi.com/u/alice">"#));
        assert!(html.contains(r#"<meta property="og:image" content="https://permesi.com/a/00000000-0000-0000-0000-000000000001?s=256">"#));
        assert!(html.contains("M13 4.562v16.157"));
    }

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
