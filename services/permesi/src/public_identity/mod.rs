//! Optional public identity profiles and universal avatar service.
//!
//! Permesi separates three visibility tiers for every user:
//! 1. Private account records (`users`, credentials, sessions).
//! 2. Delegated OAuth/OIDC claims released only to explicitly authorized clients.
//! 3. Explicitly published public identity attributes and avatars served without auth.
//!
//! Every profile lives at its immutable opaque `public_id` (`/{public_id}` on the web origin,
//! `/{public_id}/...` and `/a/{public_id}` for machines), which is strictly independent of
//! `users.id` and OIDC `sub`. A normalized lowercase ASCII username is an optional alias for
//! the page and its documents. It can change hands, so images and OIDC claims never use it.

pub mod avatar;
pub mod avatar_origin;
pub mod public_keys;
pub mod s3;
pub mod username;

use anyhow::{Result, anyhow};
use secrecy::SecretString;
use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use url::Url;
use uuid::Uuid;

/// Default maximum avatar upload payload (2 MiB).
pub const DEFAULT_AVATAR_MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Default quarantine duration (days) after a username is changed before reuse.
pub const DEFAULT_USERNAME_QUARANTINE_DAYS: i64 = 90;
/// Default days the files of an image removed by an operator are kept before deletion.
pub const DEFAULT_REMOVED_AVATAR_RETENTION_DAYS: i64 = 30;

/// Tunable lifecycle timings for staged upload leases and background deletion cleanup.
///
/// Production uses [`AvatarLifecycleTiming::default`]; tests can inject short durations
/// to exercise lease expiry, claim recovery, and backoff deterministically.
#[derive(Clone, Copy, Debug)]
pub struct AvatarLifecycleTiming {
    /// How long a staged upload holds its claim before a cleanup worker may reclaim it.
    pub upload_lease: std::time::Duration,
    /// How long a cleanup worker holds a claim while deleting a batch of S3 objects.
    pub cleanup_claim_ttl: std::time::Duration,
    /// Grace delay before deleting replaced avatar keys so concurrent readers finish cleanly.
    pub replacement_grace: std::time::Duration,
    /// Base backoff interval after a failed S3 deletion attempt.
    pub retry_base_backoff: std::time::Duration,
    /// Maximum backoff interval for repeatedly failing deletion rows.
    pub retry_max_backoff: std::time::Duration,
    /// Overall deadline across uploading all four variants during a single PUT.
    pub upload_deadline: std::time::Duration,
}

impl Default for AvatarLifecycleTiming {
    fn default() -> Self {
        Self {
            upload_lease: std::time::Duration::from_secs(300),
            cleanup_claim_ttl: std::time::Duration::from_secs(180),
            replacement_grace: std::time::Duration::from_secs(5),
            retry_base_backoff: std::time::Duration::from_secs(30),
            retry_max_backoff: std::time::Duration::from_secs(3600),
            upload_deadline: std::time::Duration::from_secs(20),
        }
    }
}

/// Default number of concurrent S3 read operations (public and owner avatar GETs) per instance.
const DEFAULT_AVATAR_S3_READ_CONCURRENCY: usize = 16;
/// Default number of concurrent S3 avatar upload operations (`PUT /v1/me/avatar`) per instance.
const DEFAULT_AVATAR_S3_UPLOAD_CONCURRENCY: usize = 4;
/// Bounded wait when acquiring an S3 read permit so bursty multi-avatar pages absorb brief spikes.
const AVATAR_S3_READ_WAIT: std::time::Duration = std::time::Duration::from_millis(250);
/// Number of deletion queue rows claimed per cleanup worker batch.
pub const AVATAR_CLEANUP_BATCH_LIMIT: u32 = 8;

/// Validated runtime configuration for public profiles and universal avatar delivery.
#[derive(Clone)]
pub struct PublicIdentityConfig {
    /// Base origin used to build avatar, `profile.json` and vCard URLs (no trailing slash).
    pub public_base_url: String,
    /// Web origin that serves the shareable profile page at `/{public_id}` (no trailing slash).
    ///
    /// Kept apart from `public_base_url`, which defaults to the API host: root-level
    /// usernames must never share a namespace with protocol endpoints.
    pub profile_origin: String,
    /// Dedicated origin for public avatar images; `None` serves them from `public_base_url`.
    avatar_origin: Option<avatar_origin::AvatarOrigin>,
    /// Maximum accepted raw upload size in bytes for `PUT /v1/me/avatar`.
    pub avatar_max_upload_bytes: usize,
    /// Days a changed username stays quarantined from being claimed by another account.
    pub username_quarantine_days: i64,
    /// Days the files of an image removed by an operator are kept, unserved, for review.
    pub removed_avatar_retention_days: i64,
    /// Configured S3-compatible avatar object store (`Disabled` when omitted).
    pub avatar_store: Arc<AvatarStore>,
    /// Bucket settings still waiting for credentials from OpenBao.
    pending_s3: Option<s3::S3Config>,
    /// Lifecycle durations for upload staging leases and deletion worker backoff.
    pub timing: AvatarLifecycleTiming,
    /// Dedicated concurrency pool for S3 avatar reads (isolated from uploads and core IAM).
    avatar_s3_read_permits: Arc<tokio::sync::Semaphore>,
    /// Dedicated concurrency pool for S3 avatar uploads (isolated from reads and core IAM).
    avatar_s3_upload_permits: Arc<tokio::sync::Semaphore>,
    /// Accounts with an upload in progress on this replica.
    uploading: Arc<Mutex<HashSet<Uuid>>>,
    /// Set to `true` when the startup probe detects S3 bucket versioning (`Enabled`/`Suspended`),
    /// disabling new avatar uploads without affecting core IAM or existing reads/deletes.
    bucket_versioning_blocked: Arc<AtomicBool>,
}

/// The one upload of an account; dropping it, also on cancellation, allows the next.
pub(crate) struct UploadTurn {
    uploading: Arc<Mutex<HashSet<Uuid>>>,
    user: Uuid,
}

impl Drop for UploadTurn {
    fn drop(&mut self) {
        self.uploading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.user);
    }
}

impl std::fmt::Debug for PublicIdentityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicIdentityConfig")
            .field("public_base_url", &self.public_base_url)
            .field("profile_origin", &self.profile_origin)
            .field("avatar_origin", &self.avatar_origin)
            .field("avatar_max_upload_bytes", &self.avatar_max_upload_bytes)
            .field("username_quarantine_days", &self.username_quarantine_days)
            .field("uploading", &self.uploading)
            .field(
                "removed_avatar_retention_days",
                &self.removed_avatar_retention_days,
            )
            .field("storage_backend", &self.avatar_store.backend_name())
            .field("credentials_pending", &self.pending_s3.is_some())
            .field("timing", &self.timing)
            .field(
                "avatar_s3_read_permits_available",
                &self.avatar_s3_read_permits.available_permits(),
            )
            .field(
                "avatar_s3_upload_permits_available",
                &self.avatar_s3_upload_permits.available_permits(),
            )
            .field(
                "bucket_versioning_blocked",
                &self.bucket_versioning_blocked.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl PublicIdentityConfig {
    /// Builds validated configuration with avatar binary uploads disabled.
    ///
    /// Core IAM, personal account settings, public profile metadata, and deterministic SVG
    /// fallback avatars remain fully operational without an S3 object store.
    ///
    /// # Errors
    /// Returns an error if either URL is not a valid HTTP(S) origin or limits are out of range.
    pub fn disabled(
        public_base_url: &str,
        profile_origin: &str,
        avatar_max_upload_bytes: usize,
        username_quarantine_days: i64,
    ) -> Result<Self> {
        let base = normalize_public_base_url(public_base_url)?;
        let profile_origin = normalize_public_base_url(profile_origin)?;
        validate_limits(avatar_max_upload_bytes, username_quarantine_days)?;
        Ok(Self {
            public_base_url: base,
            profile_origin,
            avatar_origin: None,
            avatar_max_upload_bytes,
            username_quarantine_days,
            removed_avatar_retention_days: DEFAULT_REMOVED_AVATAR_RETENTION_DAYS,
            avatar_store: Arc::new(AvatarStore::Disabled),
            pending_s3: None,
            timing: AvatarLifecycleTiming::default(),
            avatar_s3_read_permits: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_AVATAR_S3_READ_CONCURRENCY,
            )),
            uploading: Arc::default(),
            avatar_s3_upload_permits: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_AVATAR_S3_UPLOAD_CONCURRENCY,
            )),
            bucket_versioning_blocked: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Builds validated configuration using S3-compatible object storage via `s3m-core`.
    ///
    /// # Errors
    /// Returns an error if URLs, limits, or S3 settings are invalid.
    pub fn s3(
        public_base_url: &str,
        profile_origin: &str,
        avatar_max_upload_bytes: usize,
        username_quarantine_days: i64,
        s3_config: &s3::S3Config,
    ) -> Result<Self> {
        Self::disabled(
            public_base_url,
            profile_origin,
            avatar_max_upload_bytes,
            username_quarantine_days,
        )?
        .with_s3(s3_config)
    }

    /// Sets how long the files of an image removed by an operator are kept.
    ///
    /// # Errors
    /// Returns an error outside 0 to 365 days; 0 deletes them right away.
    pub fn with_removed_avatar_retention(mut self, days: i64) -> Result<Self> {
        if !(0..=365).contains(&days) {
            return Err(anyhow!(
                "--removed-avatar-retention-days must be between 0 and 365"
            ));
        }
        self.removed_avatar_retention_days = days;
        Ok(self)
    }

    /// Enables avatar uploads on this configuration's object store.
    ///
    /// # Errors
    /// Returns an error if a bucket setting or credential is invalid.
    pub fn with_s3(mut self, s3_config: &s3::S3Config) -> Result<Self> {
        let client = s3::S3AvatarClient::new(s3_config)?;
        let req_timeout = client.request_timeout();
        let upload_deadline = req_timeout.saturating_mul(2).clamp(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(30),
        );
        // Derive cleanup claim TTL from the configured per-request S3 timeout so a
        // worst-case full batch of sequential timeouts cannot expire its own claim.
        let cleanup_claim_ttl = req_timeout
            .saturating_mul(AVATAR_CLEANUP_BATCH_LIMIT)
            .saturating_add(std::time::Duration::from_secs(30))
            .max(std::time::Duration::from_secs(180));
        self.timing = AvatarLifecycleTiming {
            cleanup_claim_ttl,
            upload_deadline,
            ..AvatarLifecycleTiming::default()
        };
        self.avatar_store = Arc::new(AvatarStore::S3(Box::new(client)));
        // The flag describes one bucket, so a new client starts with its own.
        self.bucket_versioning_blocked = Arc::new(AtomicBool::new(false));
        self.pending_s3 = None;
        Ok(self)
    }

    /// Records a bucket whose credentials come from OpenBao at startup.
    ///
    /// Storage stays disabled until [`Self::load_avatar_credentials`] succeeds.
    ///
    /// # Errors
    /// Returns an error if any other bucket setting is invalid.
    pub fn with_pending_s3(mut self, s3_config: s3::S3Config) -> Result<Self> {
        s3_config.validate_settings()?;
        self.avatar_store = Arc::new(AvatarStore::Disabled);
        self.pending_s3 = Some(s3_config);
        Ok(self)
    }

    /// Reads the bucket credentials from OpenBao when the configuration asks for them.
    ///
    /// Runs once before serving. A missing or malformed record is an error, so a deployment
    /// that expects uploads never starts without them.
    pub(crate) async fn load_avatar_credentials(
        &self,
        globals: &crate::cli::globals::GlobalArgs,
        kv_mount: &str,
    ) -> Result<Self> {
        let Some(mut s3_config) = self.pending_s3.clone() else {
            return Ok(self.clone());
        };
        let [access_key_id, secret_access_key] =
            crate::openbao::kv::read_avatar_s3_credentials(globals, kv_mount).await?;
        s3_config.access_key_id = access_key_id;
        s3_config.secret_access_key = secret_access_key;
        self.clone().with_s3(&s3_config)
    }

    /// Serves public avatars only from a dedicated origin.
    ///
    /// # Errors
    /// Returns an error if the avatar host also serves profile pages or public documents:
    /// the split would hide those routes and put user images on the same browser origin.
    pub fn with_avatar_origin(mut self, origin: avatar_origin::AvatarOrigin) -> Result<Self> {
        for other in [&self.public_base_url, &self.profile_origin] {
            if origin.shares_host_with(other) {
                return Err(anyhow!(
                    "--avatar-base-url needs its own hostname, but {other} uses it too"
                ));
            }
        }
        self.avatar_origin = Some(origin);
        Ok(self)
    }

    /// The dedicated avatar origin, when configured.
    #[must_use]
    pub const fn avatar_origin(&self) -> Option<&avatar_origin::AvatarOrigin> {
        self.avatar_origin.as_ref()
    }

    /// Base of every public avatar URL.
    fn avatar_base_url(&self) -> &str {
        self.avatar_origin
            .as_ref()
            .map_or(&self.public_base_url, |origin| origin.as_str())
    }

    /// Marks the configured bucket as versioned so new avatar uploads fail closed
    /// instead of writing objects that cannot be permanently deleted by key.
    pub fn mark_bucket_versioning_blocked(&self) {
        self.bucket_versioning_blocked
            .store(true, Ordering::Release);
    }

    /// Returns `true` when the bucket versioning probe confirmed versioning is active.
    #[must_use]
    pub fn is_bucket_versioning_blocked(&self) -> bool {
        self.bucket_versioning_blocked.load(Ordering::Acquire)
    }

    /// Acquires an S3 read permit with a short bounded wait so multi-avatar pages absorb
    /// brief bursts while hung S3 reads still fail fast.
    pub async fn acquire_s3_read_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        tokio::time::timeout(
            AVATAR_S3_READ_WAIT,
            Arc::clone(&self.avatar_s3_read_permits).acquire_owned(),
        )
        .await
        .ok()
        .and_then(std::result::Result::ok)
    }

    /// Lets an account upload one image at a time. An upload holds a work slot for as long as
    /// the image takes to arrive, and one account with a slow connection, real or pretended,
    /// could otherwise hold them all.
    pub(crate) fn begin_upload(&self, user: Uuid) -> Option<UploadTurn> {
        let mut uploading = self
            .uploading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        uploading.insert(user).then(|| UploadTurn {
            uploading: Arc::clone(&self.uploading),
            user,
        })
    }

    /// Non-blocking S3 upload permit acquisition isolated from anonymous avatar reads.
    #[must_use]
    pub fn try_acquire_s3_upload_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.avatar_s3_upload_permits)
            .try_acquire_owned()
            .ok()
    }

    /// Builds a clean test configuration with avatar storage disabled.
    #[cfg(test)]
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            public_base_url: "https://permesi.dev".to_owned(),
            profile_origin: "https://permesi.dev".to_owned(),
            avatar_origin: None,
            avatar_max_upload_bytes: DEFAULT_AVATAR_MAX_UPLOAD_BYTES,
            username_quarantine_days: DEFAULT_USERNAME_QUARANTINE_DAYS,
            removed_avatar_retention_days: DEFAULT_REMOVED_AVATAR_RETENTION_DAYS,
            avatar_store: Arc::new(AvatarStore::Disabled),
            pending_s3: None,
            timing: AvatarLifecycleTiming::default(),
            avatar_s3_read_permits: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_AVATAR_S3_READ_CONCURRENCY,
            )),
            uploading: Arc::default(),
            avatar_s3_upload_permits: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_AVATAR_S3_UPLOAD_CONCURRENCY,
            )),
            bucket_versioning_blocked: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Profile page on the web origin, by `public_id` or by its username alias.
    #[must_use]
    pub fn profile_url(&self, profile: &str) -> String {
        format!("{}/{profile}", self.profile_origin)
    }

    /// Immutable public avatar URL bound to `public_id` (survives username changes).
    #[must_use]
    pub fn stable_avatar_url(&self, public_id: uuid::Uuid, size: u16) -> String {
        format!("{}/a/{public_id}?s={size}", self.avatar_base_url())
    }

    /// [`Self::stable_avatar_url`] with the version in the query, so that no cache can answer
    /// it with an earlier image of the account.
    #[must_use]
    pub fn versioned_avatar_url(
        &self,
        public_id: uuid::Uuid,
        size: u16,
        version: uuid::Uuid,
    ) -> String {
        format!("{}&v={version}", self.stable_avatar_url(public_id, size))
    }

    /// Canonical machine-readable profile JSON URL.
    #[must_use]
    pub fn profile_json_url(&self, public_id: uuid::Uuid) -> String {
        format!("{}/{public_id}/profile.json", self.public_base_url)
    }

    /// Address of the published keys of one kind, by public ID or username.
    #[must_use]
    pub fn keys_url(&self, profile: &str, kind: public_keys::KeyKind) -> String {
        format!("{}/{profile}{}", self.public_base_url, kind.suffix())
    }

    /// Canonical vCard URL.
    #[must_use]
    pub fn vcard_url(&self, public_id: uuid::Uuid) -> String {
        format!("{}/{public_id}/vcard", self.public_base_url)
    }
}

/// Configured binary storage for bounded pre-rendered avatar variants.
///
/// S3-compatible object storage (via `s3m-core`) is the sole binary storage backend;
/// when omitted, avatar uploads are disabled while core IAM and public profiles remain active.
pub enum AvatarStore {
    /// Object storage is not configured; avatar uploads return 503 and public endpoints serve SVG fallbacks.
    Disabled,
    /// Stores bounded image variants in an S3-compatible object store (`RustFS`, AWS S3, R2, etc.).
    S3(Box<s3::S3AvatarClient>),
}

impl AvatarStore {
    /// Human-readable storage mode label for diagnostics.
    #[must_use]
    pub const fn backend_name(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::S3(_) => "s3",
        }
    }

    /// Returns the configured S3 client when object storage is enabled.
    #[must_use]
    pub fn s3(&self) -> Option<&s3::S3AvatarClient> {
        match self {
            Self::Disabled => None,
            Self::S3(client) => Some(client.as_ref()),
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
    timeout: std::time::Duration,
) -> s3::S3Config {
    s3::S3Config {
        endpoint,
        bucket,
        region,
        access_key_id,
        secret_access_key,
        force_path_style,
        timeout,
    }
}
