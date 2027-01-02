//! Durable S3 avatar upload staging, atomic metadata switch, and claim-fenced cleanup worker.
//!
//! Coordinates PostgreSQL metadata (`user_avatars`) and S3 object storage (`s3m-core`)
//! without assuming a shared distributed transaction:
//! - Reads and uploads use separate concurrency pools on [`PublicIdentityConfig`] and a
//!   dedicated router `avatar_storage_budget` so S3 traffic never starves core IAM or
//!   non-avatar profile endpoints.
//! - All four variant keys are staged atomically with a unique `claim_id = upload_id`
//!   and bounded lease before any S3 `PUT` begins.
//! - Finalizing `user_avatars` verifies that all four staged rows still hold `upload_id`
//!   and an unexpired lease; if a cleanup worker already claimed an expired lease, the
//!   commit aborts so deleted/reclaimed objects can never become active.
//! - Background cleanup drains bounded batches (`LIMIT 8`, up to 16 batches per tick)
//!   with `FOR UPDATE SKIP LOCKED`, prioritizes first attempts ahead of failing retries,
//!   protects active `user_avatars` prefixes by indexed equality, checks cancellation
//!   between and during S3 deletes, and uses capped exponential backoff.

use crate::public_identity::{
    AVATAR_CLEANUP_BATCH_LIMIT, AvatarLifecycleTiming, AvatarStore, PublicIdentityConfig,
    avatar::{AVATAR_SIZES, ProcessedAvatar},
    s3::{S3AvatarClient, S3AvatarError},
};
use sqlx::{PgPool, Row};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, warn};
use uuid::Uuid;

/// Bounded batch size per cleanup claim query.
const CLEANUP_BATCH_LIMIT: i64 = AVATAR_CLEANUP_BATCH_LIMIT as i64;
/// Maximum consecutive full batches drained in a single tick when the queue is backlogged.
const MAX_BATCHES_PER_TICK: usize = 16;
/// Wall-clock cap for draining consecutive batches within a single worker tick.
const MAX_TICK_DRAIN_DURATION: Duration = Duration::from_secs(30);
/// Background worker tick interval.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Errors produced while staging or uploading the four variants to S3.
#[derive(Debug)]
pub(super) enum UploadVariantsError {
    Database(sqlx::Error),
    Storage,
}

/// Errors produced while atomically switching `user_avatars` metadata.
#[derive(Debug)]
pub(super) enum PersistAvatarError {
    Database(sqlx::Error),
    /// The upload staging lease expired or was claimed by a cleanup worker before commit.
    LeaseLost,
    /// An operator turned user images off while the upload was in flight.
    ImagesDisabled,
    /// An operator blocked uploads by this account.
    UploadsBlocked,
    /// An operator blocked this exact image for every account.
    ImageBlocked,
    /// The user was deactivated or deleted while the upload was in flight.
    UserInactive,
}

/// Builds the four versioned S3 object keys for a prefix.
#[must_use]
pub(super) fn variant_keys(prefix: &str) -> [String; 4] {
    AVATAR_SIZES.map(|size| format!("{prefix}/{size}.webp"))
}

/// Atomically stages all four variant keys under `upload_id` and uploads them within
/// a single bounded overall deadline.
pub(super) async fn stage_and_upload_variants(
    pool: &PgPool,
    s3: &S3AvatarClient,
    upload_id: Uuid,
    key_prefix: &str,
    processed: &ProcessedAvatar,
    timing: AvatarLifecycleTiming,
) -> Result<(), UploadVariantsError> {
    stage_upload_keys(pool, upload_id, key_prefix, timing.upload_lease)
        .await
        .map_err(UploadVariantsError::Database)?;

    let upload_all = async {
        for (size, data) in processed.variants() {
            let key = format!("{key_prefix}/{size}.webp");
            s3.put_image(&key, data.to_vec()).await?;
        }
        Ok::<(), S3AvatarError>(())
    };

    match tokio::time::timeout(timing.upload_deadline, upload_all).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            error!(
                key_prefix,
                error = %err,
                "Failed to upload avatar variants to S3"
            );
            // Release staged rows for immediate cleanup ONLY on definitive server rejections
            // (never on ambiguous timeouts/transport drops where a late PUT could still land,
            // and never on 412 PreconditionFailed where a pre-existing object owns the key).
            if !err.is_ambiguous() && !matches!(err, S3AvatarError::PreconditionFailed) {
                release_staged_upload_for_cleanup(pool, upload_id, key_prefix).await;
            }
            Err(UploadVariantsError::Storage)
        }
        Err(_) => {
            error!(
                key_prefix,
                "Overall avatar upload deadline expired; leaving staged lease for delayed cleanup"
            );
            Err(UploadVariantsError::Storage)
        }
    }
}

async fn stage_upload_keys(
    pool: &PgPool,
    upload_id: Uuid,
    prefix: &str,
    lease: Duration,
) -> Result<(), sqlx::Error> {
    let lease_secs = duration_secs_f64(lease);
    let keys = variant_keys(prefix);
    let mut tx = pool.begin().await?;
    for key in &keys {
        sqlx::query(
            "INSERT INTO avatar_storage_deletions (
                object_key, storage_key_prefix, next_attempt_at, claim_id, claim_expires_at
            ) VALUES (
                $1, $2, NOW() + make_interval(secs => $3), $4, NOW() + make_interval(secs => $3)
            )",
        )
        .bind(key)
        .bind(prefix)
        .bind(lease_secs)
        .bind(upload_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

async fn release_staged_upload_for_cleanup(pool: &PgPool, upload_id: Uuid, prefix: &str) {
    let keys = variant_keys(prefix);
    if let Err(err) = sqlx::query(
        "UPDATE avatar_storage_deletions
         SET claim_id = NULL, claim_expires_at = NULL, next_attempt_at = NOW()
         WHERE object_key = ANY($1) AND claim_id = $2",
    )
    .bind(&keys[..])
    .bind(upload_id)
    .execute(pool)
    .await
    {
        warn!(
            prefix,
            "Failed to release staged avatar keys for immediate cleanup: {err}"
        );
    }
}

/// Atomically verifies the upload lease, switches `user_avatars` to the new S3 prefix,
/// increments `profile_version`, and queues replaced avatar keys after a short grace period.
pub(super) async fn persist_avatar_metadata(
    pool: &PgPool,
    user_id: Uuid,
    avatar_version: Uuid,
    upload_id: Uuid,
    key_prefix: &str,
    processed: &ProcessedAvatar,
    timing: AvatarLifecycleTiming,
) -> Result<i64, PersistAvatarError> {
    let mut tx = pool.begin().await.map_err(PersistAvatarError::Database)?;

    // Global lock order: users -> user_public_profiles -> user_avatars.
    let active_user: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND status = 'active' FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(PersistAvatarError::Database)?;
    if active_user.is_none() {
        return Err(PersistAvatarError::UserInactive);
    }
    ensure_upload_permitted(&mut tx, user_id, &processed.sha256_etag).await?;

    let _: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM user_public_profiles WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(PersistAvatarError::Database)?;

    let previous: Option<String> = sqlx::query_scalar(
        "SELECT storage_key_prefix FROM user_avatars WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(PersistAvatarError::Database)?;

    // Fencing check: all four staged rows must still be owned by this upload_id and unexpired.
    let new_keys = variant_keys(key_prefix);
    let unclaimed: Vec<String> = sqlx::query_scalar(
        "DELETE FROM avatar_storage_deletions
         WHERE object_key = ANY($1)
           AND claim_id = $2
           AND claim_expires_at > NOW()
         RETURNING object_key",
    )
    .bind(&new_keys[..])
    .bind(upload_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(PersistAvatarError::Database)?;
    if unclaimed.len() != AVATAR_SIZES.len() {
        return Err(PersistAvatarError::LeaseLost);
    }

    let b64 = i32::try_from(processed.webp_64.len()).unwrap_or(i32::MAX);
    let b128 = i32::try_from(processed.webp_128.len()).unwrap_or(i32::MAX);
    let b256 = i32::try_from(processed.webp_256.len()).unwrap_or(i32::MAX);
    let b512 = i32::try_from(processed.webp_512.len()).unwrap_or(i32::MAX);

    sqlx::query(
        "INSERT INTO user_avatars (
            user_id, avatar_version, storage_key_prefix, content_type, width, height,
            byte_size_64, byte_size_128, byte_size_256, byte_size_512, sha256_etag
        ) VALUES ($1, $2, $3, 'image/webp', 512, 512, $4, $5, $6, $7, $8)
        ON CONFLICT (user_id) DO UPDATE SET
            avatar_version = EXCLUDED.avatar_version,
            storage_key_prefix = EXCLUDED.storage_key_prefix,
            content_type = EXCLUDED.content_type,
            width = EXCLUDED.width,
            height = EXCLUDED.height,
            byte_size_64 = EXCLUDED.byte_size_64,
            byte_size_128 = EXCLUDED.byte_size_128,
            byte_size_256 = EXCLUDED.byte_size_256,
            byte_size_512 = EXCLUDED.byte_size_512,
            sha256_etag = EXCLUDED.sha256_etag",
    )
    .bind(user_id)
    .bind(avatar_version)
    .bind(key_prefix)
    .bind(b64)
    .bind(b128)
    .bind(b256)
    .bind(b512)
    .bind(&processed.sha256_etag)
    .execute(&mut *tx)
    .await
    .map_err(PersistAvatarError::Database)?;

    let profile_version: i64 = sqlx::query_scalar(
        "UPDATE user_public_profiles SET profile_version = profile_version + 1 WHERE user_id = $1 RETURNING profile_version",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(PersistAvatarError::Database)?;

    // Queue replaced avatar keys for asynchronous worker deletion after a brief grace window
    // so in-flight GET readers finishing against the previous prefix do not race cleanup.
    if let Some(old_prefix) = previous
        && old_prefix != key_prefix
    {
        enqueue_replaced_avatar_keys(&mut tx, &old_prefix, timing.replacement_grace)
            .await
            .map_err(PersistAvatarError::Database)?;
    }

    tx.commit().await.map_err(PersistAvatarError::Database)?;
    Ok(profile_version)
}

/// Refuses an upload that an operator has stopped for everyone, for this account or for this
/// exact image. The lock taken here keeps that decision from changing until the commit.
async fn ensure_upload_permitted(
    tx: &mut sqlx::PgConnection,
    user_id: Uuid,
    sha256: &str,
) -> Result<(), PersistAvatarError> {
    let database = PersistAvatarError::Database;
    if !super::switch::enabled_until_commit(tx)
        .await
        .map_err(database)?
    {
        return Err(PersistAvatarError::ImagesDisabled);
    }
    if !super::moderation::uploads_allowed(&mut *tx, user_id)
        .await
        .map_err(database)?
    {
        return Err(PersistAvatarError::UploadsBlocked);
    }
    if super::moderation::image_blocked(tx, sha256)
        .await
        .map_err(database)?
    {
        return Err(PersistAvatarError::ImageBlocked);
    }
    Ok(())
}

async fn enqueue_replaced_avatar_keys(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    old_prefix: &str,
    grace: Duration,
) -> Result<(), sqlx::Error> {
    let grace_secs = duration_secs_f64(grace);
    for key in variant_keys(old_prefix) {
        sqlx::query(
            "INSERT INTO avatar_storage_deletions (
                object_key, storage_key_prefix, next_attempt_at, claim_id, claim_expires_at
            ) VALUES ($1, $2, NOW() + make_interval(secs => $3), NULL, NULL)
            ON CONFLICT (object_key) DO UPDATE SET
                next_attempt_at = LEAST(avatar_storage_deletions.next_attempt_at, NOW() + make_interval(secs => $3)),
                claim_id = NULL,
                claim_expires_at = NULL",
        )
        .bind(key)
        .bind(old_prefix)
        .bind(grace_secs)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Spawns the bounded, cancellable background drainer for `avatar_storage_deletions`.
///
/// Returns `None` when S3 object storage is disabled. Performs a non-blocking,
/// best-effort bucket versioning advisory check on startup (never blocking core IAM)
/// and drains backlogged deletions in bounded batches while honoring cancellation.
#[must_use]
pub(crate) fn spawn_avatar_cleanup_worker(
    pool: PgPool,
    config: Arc<PublicIdentityConfig>,
    cancel: CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    if !matches!(config.avatar_store.as_ref(), AvatarStore::S3(_)) {
        return None;
    }
    Some(tokio::spawn(async move {
        if let AvatarStore::S3(s3) = config.avatar_store.as_ref() {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = probe_bucket(&config, s3) => {}
            }
        }
        let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = interval.tick() => {
                    if let AvatarStore::S3(s3) = config.avatar_store.as_ref() {
                        drain_due_batches(&pool, s3, &config, &cancel).await;
                    }
                }
            }
        }
    }))
}

/// Runs both advisory checks at once: a slow access check must not delay the versioning
/// check, which blocks uploads to an unsuitable bucket.
async fn probe_bucket(config: &PublicIdentityConfig, s3: &S3AvatarClient) {
    tokio::join!(probe_bucket_versioning(config, s3), probe_bucket_access(s3));
}

/// Reports a bucket that refuses signed reads, which would otherwise surface only as failed
/// uploads. It never stops the service: login must not depend on image storage.
///
/// Reading a missing object needs list permission on AWS S3, so `AccessDenied` can also mean
/// that only that permission is absent. Write access is not checked.
async fn probe_bucket_access(s3: &S3AvatarClient) {
    match s3.check_access().await {
        Ok(()) => debug!("Avatar S3 bucket accepted the configured credentials"),
        Err(err @ S3AvatarError::Operational { .. }) => error!(
            error = %err,
            "Avatar S3 bucket refused a signed read; check the credentials, the bucket name, and the s3:GetObject and s3:ListBucket permissions"
        ),
        Err(err) => warn!(error = %err, "Could not verify access to the avatar S3 bucket"),
    }
}

async fn probe_bucket_versioning(config: &PublicIdentityConfig, s3: &S3AvatarClient) {
    match s3.bucket_versioning_status().await {
        Ok(None) => debug!("Verified avatar S3 bucket versioning is unconfigured"),
        Ok(Some(status)) => {
            config.mark_bucket_versioning_blocked();
            error!(
                versioning = ?status,
                "Avatar S3 bucket has versioning {:?}; blocking new avatar uploads because Permesi requires an unversioned bucket so deletions permanently purge objects",
                status
            );
        }
        Err(err) => debug!(
            error = %err,
            "Skipped avatar bucket versioning check (missing GetBucketVersioning permission or S3 temporarily unreachable)"
        ),
    }
}

async fn drain_due_batches(
    pool: &PgPool,
    s3: &S3AvatarClient,
    config: &PublicIdentityConfig,
    cancel: &CancellationToken,
) {
    let deadline = Instant::now() + MAX_TICK_DRAIN_DURATION;
    for _ in 0..MAX_BATCHES_PER_TICK {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        let Drained {
            claimed,
            deleted,
            versioned,
        } = drain_avatar_deletions_batch(pool, s3, config.timing, cancel).await;
        // The check at the start needs a permission that many credentials lack. This is the proof.
        if versioned && !config.is_bucket_versioning_blocked() {
            config.mark_bucket_versioning_blocked();
            error!(
                "The avatar S3 bucket keeps old versions, so deleted images stay in it; blocking new avatar uploads. Permesi needs a bucket without versioning"
            );
        }
        if claimed < usize::try_from(CLEANUP_BATCH_LIMIT).unwrap_or(8) || deleted == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
}

/// Claims up to [`CLEANUP_BATCH_LIMIT`] due deletion rows and attempts S3 removal once.
///
/// Returns the number of objects confirmed deleted (or explicitly `NoSuchKey`). Exposed
/// to crate tests for deterministic crash-recovery, cancellation, and backoff verification.
#[cfg(test)]
pub(crate) async fn drain_avatar_deletions_once(
    pool: &PgPool,
    s3: &S3AvatarClient,
    timing: AvatarLifecycleTiming,
    cancel: &CancellationToken,
) -> usize {
    drain_avatar_deletions_batch(pool, s3, timing, cancel)
        .await
        .deleted
}

/// What one batch of [`drain_avatar_deletions_batch`] did.
#[derive(Default)]
struct Drained {
    claimed: usize,
    deleted: usize,
    /// The bucket only hid an object and kept its content as an old version.
    versioned: bool,
}

async fn drain_avatar_deletions_batch(
    pool: &PgPool,
    s3: &S3AvatarClient,
    timing: AvatarLifecycleTiming,
    cancel: &CancellationToken,
) -> Drained {
    let mut drained = Drained::default();
    if cancel.is_cancelled() {
        return drained;
    }
    let claim_id = Uuid::new_v4();
    let claimed = claim_due_deletions(pool, claim_id, timing.cleanup_claim_ttl).await;
    drained.claimed = claimed.len();
    for (key, attempts) in claimed {
        if cancel.is_cancelled() {
            break;
        }
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = s3.delete_object(&key) => res,
        };
        match outcome {
            Ok(()) => {
                if clear_completed_deletion(pool, &key, claim_id).await {
                    drained.deleted += 1;
                }
            }
            Err(err) => {
                drained.versioned |= matches!(err, S3AvatarError::VersionedDeleteMarker);
                let backoff = compute_backoff(timing, attempts);
                warn!(
                    key,
                    attempts,
                    backoff_secs = backoff.as_secs_f64(),
                    error = %err,
                    "Deferred S3 avatar deletion with backoff"
                );
                release_failed_deletion(pool, &key, claim_id, backoff).await;
            }
        }
    }
    drained
}

async fn claim_due_deletions(
    pool: &PgPool,
    claim_id: Uuid,
    claim_ttl: Duration,
) -> Vec<(String, i32)> {
    let claim_ttl_secs = duration_secs_f64(claim_ttl);
    // Prioritize fresh deletions (attempts = 0) ahead of newly retried rows, while aging
    // overdue retries (> 2m past next_attempt_at) into tier 0 so retries never starve
    // indefinitely under sustained churn.
    match sqlx::query(
        "WITH candidates AS (
             SELECT d.object_key
             FROM avatar_storage_deletions d
             WHERE d.next_attempt_at <= NOW()
               AND (d.claim_id IS NULL OR d.claim_expires_at <= NOW())
               AND NOT EXISTS (
                   SELECT 1 FROM user_avatars a
                   WHERE a.storage_key_prefix = d.storage_key_prefix
               )
             ORDER BY (CASE
                          WHEN d.attempts = 0
                            OR d.next_attempt_at <= NOW() - INTERVAL '2 minutes'
                          THEN 0 ELSE 1
                      END) ASC,
                      d.next_attempt_at ASC,
                      d.object_key ASC
             LIMIT $1
             FOR UPDATE SKIP LOCKED
         )
         UPDATE avatar_storage_deletions target
         SET claim_id = $2,
             claim_expires_at = NOW() + make_interval(secs => $3),
             attempts = target.attempts + 1
         FROM candidates
         WHERE target.object_key = candidates.object_key
         RETURNING target.object_key, target.attempts",
    )
    .bind(CLEANUP_BATCH_LIMIT)
    .bind(claim_id)
    .bind(claim_ttl_secs)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|r| {
                (
                    r.get::<String, _>("object_key"),
                    r.get::<i32, _>("attempts"),
                )
            })
            .collect(),
        Err(err) => {
            warn!("Failed to claim avatar_storage_deletions batch: {err}");
            Vec::new()
        }
    }
}

async fn clear_completed_deletion(pool: &PgPool, key: &str, claim_id: Uuid) -> bool {
    match sqlx::query(
        "DELETE FROM avatar_storage_deletions WHERE object_key = $1 AND claim_id = $2",
    )
    .bind(key)
    .bind(claim_id)
    .execute(pool)
    .await
    {
        Ok(_) => true,
        Err(err) => {
            warn!(
                key,
                "Failed to clear completed avatar deletion queue row: {err}"
            );
            false
        }
    }
}

async fn release_failed_deletion(pool: &PgPool, key: &str, claim_id: Uuid, backoff: Duration) {
    if let Err(err) = sqlx::query(
        "UPDATE avatar_storage_deletions
         SET claim_id = NULL,
             claim_expires_at = NULL,
             next_attempt_at = NOW() + make_interval(secs => $3)
         WHERE object_key = $1 AND claim_id = $2",
    )
    .bind(key)
    .bind(claim_id)
    .bind(duration_secs_f64(backoff))
    .execute(pool)
    .await
    {
        warn!(
            key,
            "Failed to release the claim of a deferred avatar deletion: {err}"
        );
    }
}

fn compute_backoff(timing: AvatarLifecycleTiming, attempts: i32) -> Duration {
    let shift = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or(0)
        .min(7);
    let factor = 1_u32.checked_shl(shift).unwrap_or(128);
    timing
        .retry_base_backoff
        .saturating_mul(factor)
        .min(timing.retry_max_backoff)
}

fn duration_secs_f64(duration: Duration) -> f64 {
    duration.as_secs_f64().max(0.001)
}
