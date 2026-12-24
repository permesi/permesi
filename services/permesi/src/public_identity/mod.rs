//! Optional public identity profiles and universal avatar service.
//!
//! Permesi separates three visibility tiers for every user:
//! 1. Private account records (`users`, credentials, sessions).
//! 2. Delegated OAuth/OIDC claims released only to explicitly authorized clients.
//! 3. Explicitly published public identity attributes and avatars served without auth.
//!
//! Public lookups use either a normalized lowercase ASCII username (`/u/{username}`)
//! or an immutable opaque `public_id` (`/p/{public_id}`, `/a/{public_id}`) that is
//! strictly independent of `users.id` and OIDC `sub`.

pub mod avatar;
pub mod s3;
pub mod username;

use anyhow::{Result, anyhow};
use secrecy::SecretString;
use std::sync::Arc;
use url::Url;

/// Default maximum avatar upload payload (2 MiB).
pub const DEFAULT_AVATAR_MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Default quarantine duration (days) after a username is changed before reuse.
pub const DEFAULT_USERNAME_QUARANTINE_DAYS: i64 = 90;

/// Validated runtime configuration for public profiles and universal avatar delivery.
#[derive(Clone)]
pub struct PublicIdentityConfig {
    /// Base origin used to build shareable public profile and avatar URLs (no trailing slash).
    pub public_base_url: String,
    /// Maximum accepted raw upload size in bytes for `PUT /v1/me/avatar`.
    pub avatar_max_upload_bytes: usize,
    /// Days a changed username stays quarantined from being claimed by another account.
    pub username_quarantine_days: i64,
    /// Configured avatar binary storage backend (`postgres` or S3-compatible object store).
    pub avatar_store: Arc<AvatarStore>,
}

impl std::fmt::Debug for PublicIdentityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicIdentityConfig")
            .field("public_base_url", &self.public_base_url)
            .field("avatar_max_upload_bytes", &self.avatar_max_upload_bytes)
            .field("username_quarantine_days", &self.username_quarantine_days)
            .field("storage_backend", &self.avatar_store.backend_name())
            .finish()
    }
}

impl PublicIdentityConfig {
    /// Builds validated configuration using PostgreSQL variant storage (self-hosted default).
    ///
    /// # Errors
    /// Returns an error if `public_base_url` is not a valid HTTP(S) origin or limits are out of range.
    pub fn postgres(
        public_base_url: &str,
        avatar_max_upload_bytes: usize,
        username_quarantine_days: i64,
    ) -> Result<Self> {
        let base = normalize_public_base_url(public_base_url)?;
        validate_limits(avatar_max_upload_bytes, username_quarantine_days)?;
        Ok(Self {
            public_base_url: base,
            avatar_max_upload_bytes,
            username_quarantine_days,
            avatar_store: Arc::new(AvatarStore::Postgres),
        })
    }

    /// Builds validated configuration using S3-compatible object storage.
    ///
    /// # Errors
    /// Returns an error if URLs, limits, or S3 settings are invalid.
    pub fn s3(
        public_base_url: &str,
        avatar_max_upload_bytes: usize,
        username_quarantine_days: i64,
        s3_config: s3::S3Config,
    ) -> Result<Self> {
        let base = normalize_public_base_url(public_base_url)?;
        validate_limits(avatar_max_upload_bytes, username_quarantine_days)?;
        let client = s3::S3AvatarClient::new(s3_config)?;
        Ok(Self {
            public_base_url: base,
            avatar_max_upload_bytes,
            username_quarantine_days,
            avatar_store: Arc::new(AvatarStore::S3(client)),
        })
    }

    /// Builds a clean test configuration without network or external storage.
    #[cfg(test)]
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            public_base_url: "https://permesi.dev".to_owned(),
            avatar_max_upload_bytes: DEFAULT_AVATAR_MAX_UPLOAD_BYTES,
            username_quarantine_days: DEFAULT_USERNAME_QUARANTINE_DAYS,
            avatar_store: Arc::new(AvatarStore::Postgres),
        }
    }

    /// Canonical public profile URL for a username.
    #[must_use]
    pub fn profile_url(&self, username: &str) -> String {
        format!("{}/u/{username}", self.public_base_url)
    }

    /// Canonical public avatar URL for a username at a given size.
    #[must_use]
    pub fn username_avatar_url(&self, username: &str, size: u16) -> String {
        format!("{}/u/{username}/avatar?s={size}", self.public_base_url)
    }

    /// Immutable public avatar URL bound to `public_id` (survives username changes).
    #[must_use]
    pub fn stable_avatar_url(&self, public_id: uuid::Uuid, size: u16) -> String {
        format!("{}/a/{public_id}?s={size}", self.public_base_url)
    }

    /// Canonical machine-readable profile JSON URL for a username.
    #[must_use]
    pub fn profile_json_url(&self, username: &str) -> String {
        format!("{}/u/{username}/profile.json", self.public_base_url)
    }

    /// Canonical vCard URL for a username.
    #[must_use]
    pub fn vcard_url(&self, username: &str) -> String {
        format!("{}/u/{username}/vcard", self.public_base_url)
    }
}

/// Configured binary storage backend for bounded pre-rendered avatar variants.
pub enum AvatarStore {
    /// Stores bounded PNG variants inside `user_avatar_blobs` in PostgreSQL.
    Postgres,
    /// Stores bounded PNG variants in an S3-compatible object store (`MinIO`, R2, Garage, AWS S3).
    S3(s3::S3AvatarClient),
}

impl AvatarStore {
    /// Stable SQL storage backend identifier stored in `user_avatars.storage_backend`.
    #[must_use]
    pub const fn backend_name(&self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::S3(_) => "s3",
        }
    }
}

/// Validates and normalizes an HTTPS (or loopback HTTP) public base origin without trailing slash.
///
/// # Errors
/// Rejects malformed URLs, credentials, query/fragment components, or non-loopback plain HTTP.
pub fn normalize_public_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|_| anyhow!("invalid --public-base-url"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!("--public-base-url must not include credentials"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(anyhow!(
            "--public-base-url must not include a query or fragment"
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("--public-base-url must include a host"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        _ => {
            return Err(anyhow!(
                "--public-base-url must use https (or http only for loopback hosts)"
            ));
        }
    }
    let port = parsed
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(anyhow!(
            "--public-base-url must be an origin without a path"
        ));
    }
    Ok(format!("{}://{}{}", parsed.scheme(), host, port))
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn validate_limits(avatar_max_upload_bytes: usize, username_quarantine_days: i64) -> Result<()> {
    if !(65_536..=5 * 1024 * 1024).contains(&avatar_max_upload_bytes) {
        return Err(anyhow!(
            "--avatar-max-upload-bytes must be between 65536 and 5242880"
        ));
    }
    if !(0..=365).contains(&username_quarantine_days) {
        return Err(anyhow!(
            "--username-quarantine-days must be between 0 and 365"
        ));
    }
    Ok(())
}

/// Helper to construct S3 credentials cleanly from dispatch without exposing secrets in logs.
#[must_use]
pub fn s3_config(
    endpoint: String,
    bucket: String,
    region: String,
    access_key_id: SecretString,
    secret_access_key: SecretString,
    force_path_style: bool,
) -> s3::S3Config {
    s3::S3Config {
        endpoint,
        bucket,
        region,
        access_key_id,
        secret_access_key,
        force_path_style,
    }
}
