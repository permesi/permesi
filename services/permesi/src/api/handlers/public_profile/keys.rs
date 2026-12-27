//! SSH and PGP public keys that people show on their profile.
//!
//! Flow Overview:
//! 1. The owner adds and removes keys under `/v1/me/public-keys`. Adding a key, or making keys
//!    public, needs a recent sign-in: servers may import the published list, so a stolen session
//!    must not be able to put a key on it.
//! 2. Each kind has its own switch, off by default. Keys are readable only while that switch and
//!    the profile page are on.
//! 3. Anyone reads `/{profile}.keys` and `/{profile}.gpg`.
//!
//! Permesi itself trusts none of these keys. A username can later belong to someone else, so
//! the owner is always shown the address by public ID, which never changes hands.

use super::{
    FieldVisibility, db_error_response,
    delivery::{
        ProfileLookup, apply_public_profile_headers, if_none_match_hit, not_modified_profile,
        public_not_found,
    },
    no_store_json,
};
use crate::{
    api::handlers::auth::{
        AuthState,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS, Policy},
        extract_client_ip,
        principal::require_auth,
    },
    public_identity::{
        PublicIdentityConfig,
        public_keys::{KeyKind, PublicKey, parse},
    },
};
use axum::{
    Json,
    extract::{Path, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE},
    },
    response::{IntoResponse, Response},
    routing::{MethodRouter, get},
};
use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};
use service_utils::api_error::ApiError;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

/// The router matches whole path segments only, so this takes every one-segment path that no
/// other route has.
pub(crate) const KEY_FILE_ROUTE: &str = "/{profile_file}";
/// Most keys of one kind per account.
const MAX_SSH_KEYS: i64 = 20;
const MAX_GPG_KEYS: i64 = 5;
/// Most additions and publications of one account per day. Each leaves a line in the history.
const MAX_CHANGES_PER_DAY: i64 = 100;

/// One published or stored key, as its owner sees it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PublicKeyItem {
    pub id: String,
    pub kind: KeyKind,
    pub algorithm: String,
    pub fingerprint: String,
    /// Names inside a PGP key. They usually contain an e-mail address and are published with it.
    pub identities: Vec<String>,
    pub created_at: String,
}

/// Whether one kind of key is public, and where.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PublicKeyFile {
    pub visibility: FieldVisibility,
    /// Permanent address by public ID.
    pub url: String,
    /// Address by username, which can later belong to another account.
    pub username_url: Option<String>,
}

/// Every key of the signed-in account.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MePublicKeysResponse {
    /// Keys are readable only while the profile page is public too.
    pub profile_public: bool,
    /// Absent until the public profile was saved once.
    pub ssh: Option<PublicKeyFile>,
    pub gpg: Option<PublicKeyFile>,
    pub keys: Vec<PublicKeyItem>,
}

/// One public key to add; its format tells which kind it is.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddPublicKeyRequest {
    /// One line in OpenSSH format, or one armored PGP public key block, up to 32 KiB.
    pub key: String,
}

/// Which kinds of key are public from now on.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishKeysRequest {
    pub ssh: FieldVisibility,
    pub gpg: FieldVisibility,
}

/// Lists the signed-in account's own keys, public or not.
#[utoipa::path(
    get,
    path = "/v1/me/public-keys",
    responses(
        (status = 200, description = "The account's public keys.", body = MePublicKeysResponse),
        (status = 401, description = "Missing or invalid session cookie."),
    ),
    tag = "public-identity"
)]
pub async fn list_my_public_keys(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    own_keys_response(&pool, principal.user_id, &config, StatusCode::OK).await
}

/// Adds one public key. Requires a full session with a recent sign-in.
#[utoipa::path(
    post,
    path = "/v1/me/public-keys",
    request_body = AddPublicKeyRequest,
    responses(
        (status = 201, description = "Key added; it is public only if that kind of key is.", body = MePublicKeysResponse),
        (status = 400, description = "Not one acceptable public key, or a private key."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 409, description = "The key is already there, there are too many, or the public profile was never saved."),
        (status = 429, description = "Too many key changes today."),
    ),
    tag = "public-identity"
)]
pub async fn add_my_public_key(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
    auth: State<Arc<AuthState>>,
    Json(payload): Json<AddPublicKeyRequest>,
) -> Response {
    let (user, mut guard) = match authorize(&headers, &pool, &auth, Freshness::Recent).await {
        Ok(authorized) => authorized,
        Err(refusal) => return refusal,
    };
    // Checking signatures takes a while on a processor, so it must not hold up other requests.
    let key = match tokio::task::spawn_blocking(move || parse(&payload.key)).await {
        Ok(Ok(key)) => key,
        Ok(Err(message)) => return (StatusCode::BAD_REQUEST, message).into_response(),
        Err(_) => return (StatusCode::BAD_REQUEST, "That key cannot be read.").into_response(),
    };
    match add(guard.connection(), user, &key, &headers).await {
        Ok(Ok(())) => {}
        Ok(Err(refusal)) => return refusal.into_response(),
        Err(err) => return db_error_response(&err, "add public key"),
    }
    if let Err(err) = guard.commit().await {
        return db_error_response(&err, "add public key");
    }
    own_keys_response(&pool, user, &config, StatusCode::CREATED).await
}

/// Removes one of the account's own keys.
#[utoipa::path(
    delete,
    path = "/v1/me/public-keys/{id}",
    params(("id" = String, Path, description = "Key ID")),
    responses(
        (status = 204, description = "Key removed. Copies in caches disappear within a minute."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 404, description = "The account has no such key."),
    ),
    tag = "public-identity"
)]
pub async fn remove_my_public_key(
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    pool: State<PgPool>,
    auth: State<Arc<AuthState>>,
) -> Response {
    let (user, mut guard) = match authorize(&headers, &pool, &auth, Freshness::Any).await {
        Ok(authorized) => authorized,
        Err(refusal) => return refusal,
    };
    match remove(guard.connection(), user, id, &headers).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => return db_error_response(&err, "remove public key"),
    }
    match guard.commit().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => db_error_response(&err, "remove public key"),
    }
}

/// Publishes or hides the account's keys, per kind. Publishing requires a recent sign-in,
/// hiding does not.
#[utoipa::path(
    put,
    path = "/v1/me/public-keys/visibility",
    request_body = PublishKeysRequest,
    responses(
        (status = 200, description = "Visibility changed.", body = MePublicKeysResponse),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old to publish."),
        (status = 409, description = "The public profile was never saved."),
        (status = 429, description = "Too many key changes today."),
    ),
    tag = "public-identity"
)]
pub async fn publish_my_public_keys(
    headers: HeaderMap,
    pool: State<PgPool>,
    config: State<Arc<PublicIdentityConfig>>,
    auth: State<Arc<AuthState>>,
    Json(payload): Json<PublishKeysRequest>,
) -> Response {
    let (user, mut guard) = match authorize(&headers, &pool, &auth, Freshness::Any).await {
        Ok(authorized) => authorized,
        Err(refusal) => return refusal,
    };
    match publish(&mut guard, user, &payload, &headers).await {
        Ok(Ok(())) => {}
        Ok(Err(refusal)) => return refusal.into_response(),
        Err(err) => return db_error_response(&err, "publish public keys"),
    }
    if let Err(err) = guard.commit().await {
        return db_error_response(&err, "publish public keys");
    }
    own_keys_response(&pool, user, &config, StatusCode::OK).await
}

/// How recent the sign-in must be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Freshness {
    Recent,
    Any,
}

/// Requires a full session of an active account and locks the account, so that its limits hold
/// for parallel requests.
async fn authorize(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
    freshness: Freshness,
) -> Result<(Uuid, AuthorityGuard), Response> {
    let principal = require_auth(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    let user = principal.user_id;
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let mut guard = AuthorityGuard::acquire(pool, headers, user, Policy::Full, timeout)
        .await
        .map_err(IntoResponse::into_response)?;
    if freshness == Freshness::Recent {
        require_recent(&mut guard)
            .await
            .map_err(IntoResponse::into_response)?;
    }
    Ok((user, guard))
}

async fn require_recent(guard: &mut AuthorityGuard) -> Result<(), ApiError> {
    guard
        .require_recent_auth(FACTOR_RECENT_AUTH_SECONDS)
        .await
        .map_err(|status| {
            if status == StatusCode::UNAUTHORIZED {
                ApiError::new(
                    status,
                    "reauthentication_required",
                    "Verify your password again to change your public keys.",
                )
            } else {
                ApiError::from_status(status)
            }
        })
}

fn conflict(message: &str) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "conflict", message)
}

fn no_profile() -> ApiError {
    conflict("Save your public profile first.")
}

/// Whether the account may add or publish once more today; the caller holds its row lock.
async fn change_allowed(connection: &mut PgConnection, user: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*)<$2 FROM public_key_audit_log
         WHERE user_id=$1 AND action IN ('add','publish')
             AND created_at>clock_timestamp()-INTERVAL '1 day'",
    )
    .bind(user)
    .bind(MAX_CHANGES_PER_DAY)
    .fetch_one(connection)
    .await
}

fn too_many_changes() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "You changed your public keys very often today. Try again tomorrow.",
    )
}

async fn add(
    connection: &mut PgConnection,
    user: Uuid,
    key: &PublicKey,
    headers: &HeaderMap,
) -> Result<Result<(), ApiError>, sqlx::Error> {
    let (has_profile, stored): (bool, i64) = sqlx::query_as(
        "SELECT EXISTS(SELECT FROM user_public_profiles WHERE user_id=$1),
                (SELECT COUNT(*) FROM user_public_keys WHERE user_id=$1 AND kind=$2)",
    )
    .bind(user)
    .bind(key.kind.as_str())
    .fetch_one(&mut *connection)
    .await?;
    if !has_profile {
        return Ok(Err(no_profile()));
    }
    let most = match key.kind {
        KeyKind::Ssh => MAX_SSH_KEYS,
        KeyKind::Gpg => MAX_GPG_KEYS,
    };
    if stored >= most {
        return Ok(Err(conflict(
            "You have the most keys of this kind already. Remove one first.",
        )));
    }
    if !change_allowed(connection, user).await? {
        return Ok(Err(too_many_changes()));
    }
    let added = sqlx::query(
        "INSERT INTO user_public_keys (user_id,kind,algorithm,fingerprint,body,identities)
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (user_id,kind,fingerprint) DO NOTHING",
    )
    .bind(user)
    .bind(key.kind.as_str())
    .bind(&key.algorithm)
    .bind(&key.fingerprint)
    .bind(&key.body)
    .bind(&key.identities)
    .execute(&mut *connection)
    .await?;
    if added.rows_affected() == 0 {
        return Ok(Err(conflict(
            "You added this key already. Remove it first to replace it.",
        )));
    }
    record(
        connection,
        user,
        "add",
        key.kind.as_str(),
        Some(&key.fingerprint),
        headers,
    )
    .await?;
    Ok(Ok(()))
}

async fn remove(
    connection: &mut PgConnection,
    user: Uuid,
    id: Uuid,
    headers: &HeaderMap,
) -> Result<bool, sqlx::Error> {
    let removed: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM user_public_keys WHERE user_id=$1 AND id=$2 RETURNING kind,fingerprint",
    )
    .bind(user)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((kind, fingerprint)) = removed else {
        return Ok(false);
    };
    record(
        connection,
        user,
        "remove",
        &kind,
        Some(&fingerprint),
        headers,
    )
    .await?;
    Ok(true)
}

/// Changes the switches. Only turning one on needs a recent sign-in and counts for the day.
async fn publish(
    guard: &mut AuthorityGuard,
    user: Uuid,
    wanted: &PublishKeysRequest,
    headers: &HeaderMap,
) -> Result<Result<(), ApiError>, sqlx::Error> {
    let current: Option<(bool, bool)> = sqlx::query_as(
        "SELECT ssh_keys_public,gpg_keys_public FROM user_public_profiles
         WHERE user_id=$1 FOR UPDATE",
    )
    .bind(user)
    .fetch_optional(guard.connection())
    .await?;
    let Some((ssh, gpg)) = current else {
        return Ok(Err(no_profile()));
    };
    let changes: Vec<(KeyKind, bool)> = [
        (KeyKind::Ssh, ssh, wanted.ssh.is_public()),
        (KeyKind::Gpg, gpg, wanted.gpg.is_public()),
    ]
    .into_iter()
    .filter(|(_, before, after)| before != after)
    .map(|(kind, _, after)| (kind, after))
    .collect();
    if changes.iter().any(|(_, shown)| *shown) {
        if let Err(refusal) = require_recent(guard).await {
            return Ok(Err(refusal));
        }
        if !change_allowed(guard.connection(), user).await? {
            return Ok(Err(too_many_changes()));
        }
    }
    sqlx::query(
        "UPDATE user_public_profiles SET ssh_keys_public=$2,gpg_keys_public=$3 WHERE user_id=$1",
    )
    .bind(user)
    .bind(wanted.ssh.is_public())
    .bind(wanted.gpg.is_public())
    .execute(guard.connection())
    .await?;
    for (kind, shown) in changes {
        let action = if shown { "publish" } else { "hide" };
        record(
            guard.connection(),
            user,
            action,
            kind.as_str(),
            None,
            headers,
        )
        .await?;
    }
    Ok(Ok(()))
}

async fn record(
    connection: &mut PgConnection,
    user: Uuid,
    action: &str,
    kind: &str,
    fingerprint: Option<&str>,
    headers: &HeaderMap,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO public_key_audit_log (user_id,action,kind,fingerprint,ip_address)
         VALUES ($1,$2,$3,$4,$5::inet)",
    )
    .bind(user)
    .bind(action)
    .bind(kind)
    .bind(fingerprint)
    .bind(extract_client_ip(headers))
    .execute(connection)
    .await?;
    Ok(())
}

async fn own_keys_response(
    pool: &PgPool,
    user: Uuid,
    config: &PublicIdentityConfig,
    status: StatusCode,
) -> Response {
    match own_keys(pool, user, config).await {
        Ok(keys) => no_store_json(status, keys),
        Err(err) => db_error_response(&err, "list public keys"),
    }
}

async fn own_keys(
    pool: &PgPool,
    user: Uuid,
    config: &PublicIdentityConfig,
) -> Result<MePublicKeysResponse, sqlx::Error> {
    let profile = sqlx::query(
        "SELECT public_id,username,profile_public,ssh_keys_public,gpg_keys_public
         FROM user_public_profiles WHERE user_id=$1",
    )
    .bind(user)
    .fetch_optional(pool)
    .await?;
    let rows = sqlx::query(
        r#"SELECT id,kind,algorithm,fingerprint,identities,
                  to_char(created_at AT TIME ZONE 'utc','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
           FROM user_public_keys WHERE user_id=$1 ORDER BY user_public_keys.created_at,id"#,
    )
    .bind(user)
    .fetch_all(pool)
    .await?;
    let keys = rows
        .iter()
        .map(|row| PublicKeyItem {
            id: row.get::<Uuid, _>("id").to_string(),
            kind: if row.get::<&str, _>("kind") == KeyKind::Gpg.as_str() {
                KeyKind::Gpg
            } else {
                KeyKind::Ssh
            },
            algorithm: row.get("algorithm"),
            fingerprint: row.get("fingerprint"),
            identities: row.get("identities"),
            created_at: row.get("created_at"),
        })
        .collect();
    let file = |kind, switch: &str| {
        profile.as_ref().map(|row| PublicKeyFile {
            visibility: FieldVisibility::from_bool(row.get(switch)),
            url: config.keys_url(&row.get::<Uuid, _>("public_id").to_string(), kind),
            username_url: row
                .get::<Option<&str>, _>("username")
                .map(|name| config.keys_url(name, kind)),
        })
    };
    Ok(MePublicKeysResponse {
        profile_public: profile
            .as_ref()
            .is_some_and(|row| row.get("profile_public")),
        ssh: file(KeyKind::Ssh, "ssh_keys_public"),
        gpg: file(KeyKind::Gpg, "gpg_keys_public"),
        keys,
    })
}

/// Serves `/{profile}.keys` and `/{profile}.gpg`; every other one-segment path stays a `404`
/// for every method, as if this route did not exist.
pub(crate) fn key_file_route<S>() -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
    PgPool: axum::extract::FromRef<S>,
{
    get(get_key_file).fallback(|| async { StatusCode::NOT_FOUND })
}

async fn get_key_file(
    Path(file): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> Response {
    if let Some(profile) = file.strip_suffix(KeyKind::Ssh.suffix()) {
        get_ssh_keys(profile, &headers, &pool).await
    } else if let Some(profile) = file.strip_suffix(KeyKind::Gpg.suffix()) {
        get_gpg_keys(profile, &headers, &pool).await
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// Published SSH keys of a profile, one per line (`GET /{profile}.keys`).
///
/// Lines have no options and no comment. Import them by public ID: a username can later belong
/// to another account, whose keys this address then lists.
#[utoipa::path(
    get,
    path = "/{profile}.keys",
    params(("profile" = String, Path, description = "Public ID, or a username that currently points to it")),
    responses(
        (status = 200, description = "SSH public keys, one per line.", body = String, content_type = "text/plain"),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private, or it publishes no SSH keys."),
    ),
    tag = "public-identity"
)]
pub async fn get_ssh_keys(profile: &str, headers: &HeaderMap, pool: &PgPool) -> Response {
    serve_keys(profile, KeyKind::Ssh, headers, pool).await
}

/// Published PGP keys of a profile, one armored block each (`GET /{profile}.gpg`).
#[utoipa::path(
    get,
    path = "/{profile}.gpg",
    params(("profile" = String, Path, description = "Public ID, or a username that currently points to it")),
    responses(
        (status = 200, description = "Armored PGP public keys.", body = String, content_type = "text/plain"),
        (status = 304, description = "Not modified."),
        (status = 404, description = "Profile not found or private, or it publishes no PGP keys."),
    ),
    tag = "public-identity"
)]
pub async fn get_gpg_keys(profile: &str, headers: &HeaderMap, pool: &PgPool) -> Response {
    serve_keys(profile, KeyKind::Gpg, headers, pool).await
}

async fn serve_keys(profile: &str, kind: KeyKind, headers: &HeaderMap, pool: &PgPool) -> Response {
    let Some(lookup) = ProfileLookup::parse(profile) else {
        return public_not_found();
    };
    let body = match published_keys(pool, &lookup, kind).await {
        Ok(Some(body)) => body,
        Ok(None) => return public_not_found(),
        Err(err) => {
            error!("Failed to load published keys: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let etag = format!(
        "W/\"k-{}\"",
        general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&body))
    );
    if if_none_match_hit(headers, &etag) {
        return not_modified_profile(&etag);
    }
    let mut response = (StatusCode::OK, body).into_response();
    let answer = response.headers_mut();
    apply_public_profile_headers(answer, &etag);
    answer.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    answer.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    response
}

/// Reads what an active account with a public profile publishes of one kind. Nothing tells a
/// missing, suspended or private account from one without keys.
async fn published_keys(
    pool: &PgPool,
    lookup: &ProfileLookup,
    kind: KeyKind,
) -> Result<Option<String>, sqlx::Error> {
    let (public_id, username) = match lookup {
        ProfileLookup::PublicId(public_id) => (Some(*public_id), None),
        ProfileLookup::Username(username) => (None, Some(username.as_str())),
    };
    sqlx::query_scalar(
        "SELECT string_agg(k.body || E'\\n', '' ORDER BY k.created_at,k.id)
         FROM user_public_profiles p
         JOIN users u ON u.id=p.user_id AND u.status='active'
         JOIN user_public_keys k ON k.user_id=p.user_id AND k.kind=$3
         WHERE (p.public_id=$1 OR p.username=$2) AND p.profile_public
             AND CASE $3 WHEN 'ssh' THEN p.ssh_keys_public ELSE p.gpg_keys_public END",
    )
    .bind(public_id)
    .bind(username)
    .bind(kind.as_str())
    .fetch_one(pool)
    .await
}
