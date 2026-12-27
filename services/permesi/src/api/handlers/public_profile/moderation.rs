//! Removal of one account's image by an operator, and what stays blocked afterwards.
//!
//! Flow Overview:
//! 1. An elevated operator removes the image they looked at, named by its version. The
//!    metadata row goes away at once, so every route answers as if no image existed, and
//!    the stored files stay in the deletion queue for the configured retention.
//! 2. The same event blocks uploads by that account until an operator allows them again.
//! 3. Optionally the exact image is blocked for everyone: copies on other accounts are
//!    removed too, and nobody can upload it again. Only identical images match, because
//!    the comparison is the SHA-256 of the image Permesi stores.
//!
//! `avatar_moderation_events` is append-only and the newest event is the state, so state and
//! history cannot disagree. Login, tokens, account status and the rest of the profile are
//! never touched.
//!
//! Every change here requires the exclusive [`super::switch::lock`]. Upload commits hold the
//! same lock shared while they read this state, so none can commit past a removal.

use super::storage::variant_keys;
use crate::public_identity::avatar::AvatarFormat;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgExecutor, Row};
use utoipa::ToSchema;
use uuid::Uuid;

/// Fixed classification kept with a removal; never free text about a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RemovalReason {
    Illegal,
    Sexual,
    ViolentOrHateful,
    Impersonation,
    Copyright,
    Other,
}

impl RemovalReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Illegal => "illegal",
            Self::Sexual => "sexual",
            Self::ViolentOrHateful => "violent_or_hateful",
            Self::Impersonation => "impersonation",
            Self::Copyright => "copyright",
            Self::Other => "other",
        }
    }
}

/// One removal, already authorized by the caller.
pub(crate) struct Removal {
    pub(crate) actor: Uuid,
    pub(crate) target: Uuid,
    /// Version the operator looked at; `None` when the account had no image.
    pub(crate) seen_version: Option<Uuid>,
    pub(crate) reason: RemovalReason,
    pub(crate) block_image: bool,
    pub(crate) retention_days: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemovalOutcome {
    Removed,
    /// The account's image is no longer the one the operator looked at.
    ImageChanged,
    /// Blocking an image needs an image.
    NothingToBlock,
    /// There is no image and uploads are blocked already, perhaps for another reason.
    AlreadyBlocked,
}

/// Whether this account may upload an image. An error must be treated as a refusal.
pub(crate) async fn uploads_allowed<'e>(
    db: impl PgExecutor<'e>,
    account: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT avatar_uploads_allowed($1)")
        .bind(account)
        .fetch_one(db)
        .await
}

/// Whether an operator blocked exactly this processed image for every account. An error
/// must be treated as a refusal.
pub(crate) async fn image_blocked<'e>(
    db: impl PgExecutor<'e>,
    sha256: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT avatar_image_blocked($1)")
        .bind(sha256)
        .fetch_one(db)
        .await
}

/// Removes the image, blocks uploads by the account and records both. Authorizes nothing:
/// the caller must hold the exclusive switch lock and then have verified the operator on
/// this same transaction.
pub(crate) async fn remove(
    tx: &mut PgConnection,
    removal: &Removal,
) -> Result<RemovalOutcome, sqlx::Error> {
    // Profiles before images, as in the owner's own writes, so the two cannot deadlock.
    lock_profiles(tx, &[removal.target]).await?;
    let current: Option<(Uuid, String)> =
        sqlx::query_as("SELECT avatar_version, sha256_etag FROM user_avatars WHERE user_id = $1")
            .bind(removal.target)
            .fetch_optional(&mut *tx)
            .await?;
    if current.as_ref().map(|(version, _)| *version) != removal.seen_version {
        return Ok(RemovalOutcome::ImageChanged);
    }
    let Some((_, sha256)) = current else {
        if removal.block_image {
            return Ok(RemovalOutcome::NothingToBlock);
        }
        // Nothing to take down: only stop uploads, once.
        if !uploads_allowed(&mut *tx, removal.target).await? {
            return Ok(RemovalOutcome::AlreadyBlocked);
        }
        record(tx, removal, removal.target, "remove", None).await?;
        return Ok(RemovalOutcome::Removed);
    };

    let mut accounts = vec![removal.target];
    if removal.block_image {
        let copies: Vec<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM user_avatars
             WHERE sha256_etag = $1 AND user_id <> $2 ORDER BY user_id",
        )
        .bind(&sha256)
        .bind(removal.target)
        .fetch_all(&mut *tx)
        .await?;
        lock_profiles(tx, &copies).await?;
        accounts.extend(copies);
    }
    // An owner may have deleted a copy while this waited, so only deleted rows count.
    let removed: Vec<(Uuid, String, String)> = sqlx::query_as(
        "DELETE FROM user_avatars WHERE user_id = ANY($1) AND sha256_etag = $2
         RETURNING user_id, storage_key_prefix, content_type",
    )
    .bind(&accounts)
    .bind(&sha256)
    .fetch_all(&mut *tx)
    .await?;
    for (account, prefix, content_type) in &removed {
        let action = if *account == removal.target {
            "remove"
        } else {
            "remove_copy"
        };
        record(tx, removal, *account, action, Some((&sha256, prefix))).await?;
        let format = AvatarFormat::from_content_type(content_type);
        keep_files(tx, prefix, format, removal.retention_days).await?;
    }
    let owners: Vec<Uuid> = removed.into_iter().map(|(account, ..)| account).collect();
    // As when owners delete their image: a later one is published only by their choice.
    sqlx::query(
        "UPDATE user_public_profiles
         SET avatar_public = FALSE, profile_version = profile_version + 1
         WHERE user_id = ANY($1)",
    )
    .bind(&owners)
    .execute(tx)
    .await?;
    Ok(RemovalOutcome::Removed)
}

/// Lets the account upload again; the removed image does not return. Returns `false`,
/// writing nothing, unless `block` is what blocks its uploads right now, so an old page can
/// never undo a newer removal. Same caller duties as [`remove`].
pub(crate) async fn allow_uploads(
    tx: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
    block: i64,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO avatar_moderation_events (actor_id, target_id, action)
         SELECT $1, target_id, 'allow_uploads' FROM avatar_moderation_events b
         WHERE id = $3 AND target_id = $2 AND action = 'remove'
           AND NOT EXISTS (SELECT 1 FROM avatar_moderation_events newer
                           WHERE newer.target_id = b.target_id AND newer.id > b.id
                             AND newer.action IN ('remove','allow_uploads'))",
    )
    .bind(actor)
    .bind(target)
    .bind(block)
    .execute(tx)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Lifts one block that a removal from this account put on an exact image for everyone.
/// Returns `false`, writing nothing, unless `block` is what blocks that image right now, so
/// an old block can never undo a newer decision about the same image. The account may have
/// been deleted since. Same caller duties as [`remove`].
pub(crate) async fn unblock_image(
    tx: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
    block: i64,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO avatar_moderation_events (actor_id, target_id, action, image_sha256)
         SELECT $1, target_id, 'unblock_image', image_sha256
         FROM avatar_moderation_events b
         WHERE id = $3 AND target_id = $2 AND block_image
           AND NOT EXISTS (SELECT 1 FROM avatar_moderation_events newer
                           WHERE newer.image_sha256 = b.image_sha256 AND newer.id > b.id
                             AND (newer.block_image OR newer.action = 'unblock_image'))",
    )
    .bind(actor)
    .bind(target)
    .bind(block)
    .execute(tx)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// One image currently blocked for everyone.
#[derive(Debug, Serialize, ToSchema)]
pub struct BlockedImage {
    /// Names this block when lifting it.
    pub id: i64,
    pub blocked_at: String,
    pub reason: String,
}

/// The blocks in force that removals from this account created, newest first.
async fn blocks(tx: &mut PgConnection, account: Uuid) -> Result<Vec<BlockedImage>, sqlx::Error> {
    let rows = sqlx::query(
        r#"SELECT id, reason,
                  to_char(created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS blocked_at
           FROM avatar_moderation_events b
           WHERE target_id = $1 AND block_image
             AND NOT EXISTS (SELECT 1 FROM avatar_moderation_events newer
                             WHERE newer.image_sha256 = b.image_sha256 AND newer.id > b.id
                               AND (newer.block_image OR newer.action = 'unblock_image'))
           ORDER BY id DESC"#,
    )
    .bind(account)
    .fetch_all(tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| BlockedImage {
            id: row.get("id"),
            blocked_at: row.get("blocked_at"),
            reason: row.get("reason"),
        })
        .collect())
}

/// What an operator needs to decide about one account's image.
pub(crate) struct AvatarState {
    /// False when the account was deleted or never existed.
    pub(crate) account_exists: bool,
    pub(crate) avatar_version: Option<Uuid>,
    /// Set only when anyone can see the image right now.
    pub(crate) published_id: Option<Uuid>,
    /// The event that blocks uploads right now.
    pub(crate) upload_block: Option<i64>,
    pub(crate) blocked_images: Vec<BlockedImage>,
    pub(crate) last_removed_at: Option<String>,
    pub(crate) last_reason: Option<String>,
}

/// Reads the state of one account. A deleted account can still have blocks to lift.
pub(crate) async fn state(
    tx: &mut PgConnection,
    account: Uuid,
) -> Result<AvatarState, sqlx::Error> {
    let row = sqlx::query(
        r#"SELECT u.id IS NOT NULL AS account_exists, a.avatar_version,
                  CASE WHEN a.user_id IS NOT NULL AND p.avatar_public
                            AND u.status = 'active' AND user_images_enabled()
                       THEN p.public_id END AS published_id,
                  CASE WHEN held.action = 'remove' THEN held.id END AS upload_block,
                  to_char(e.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS removed_at,
                  e.reason
           FROM (SELECT $1::uuid AS id) asked
           LEFT JOIN users u ON u.id = asked.id
           LEFT JOIN user_public_profiles p ON p.user_id = u.id
           LEFT JOIN user_avatars a ON a.user_id = u.id
           LEFT JOIN LATERAL (
               SELECT created_at, reason FROM avatar_moderation_events
               WHERE target_id = asked.id AND action IN ('remove','remove_copy')
               ORDER BY id DESC LIMIT 1
           ) e ON TRUE
           LEFT JOIN LATERAL (
               SELECT id, action FROM avatar_moderation_events
               WHERE target_id = asked.id AND action IN ('remove','allow_uploads')
               ORDER BY id DESC LIMIT 1
           ) held ON TRUE"#,
    )
    .bind(account)
    .fetch_one(&mut *tx)
    .await?;
    let blocked_images = blocks(tx, account).await?;
    Ok(AvatarState {
        account_exists: row.get("account_exists"),
        avatar_version: row.get("avatar_version"),
        published_id: row.get("published_id"),
        upload_block: row.get("upload_block"),
        blocked_images,
        last_removed_at: row.get("removed_at"),
        last_reason: row.get("reason"),
    })
}

async fn lock_profiles(tx: &mut PgConnection, accounts: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT user_id FROM user_public_profiles WHERE user_id = ANY($1)
         ORDER BY user_id FOR UPDATE",
    )
    .bind(accounts)
    .execute(tx)
    .await?;
    Ok(())
}

async fn record(
    tx: &mut PgConnection,
    removal: &Removal,
    account: Uuid,
    action: &str,
    image: Option<(&str, &str)>,
) -> Result<(), sqlx::Error> {
    let (sha256, prefix) = image.unzip();
    sqlx::query(
        "INSERT INTO avatar_moderation_events
            (actor_id, target_id, action, reason, image_sha256, storage_key_prefix, block_image)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(removal.actor)
    .bind(account)
    .bind(action)
    .bind(removal.reason.as_str())
    .bind(sha256)
    .bind(prefix)
    .bind(removal.block_image && action == "remove")
    .execute(tx)
    .await?;
    Ok(())
}

/// Schedules the deletion of the files for the end of the retention, counted from now rather
/// than from before any lock wait. Overrides the immediate deletion that the `user_avatars`
/// trigger just queued, and does not rely on it. Nothing serves these files meanwhile.
pub(super) async fn keep_files(
    tx: &mut PgConnection,
    prefix: &str,
    format: AvatarFormat,
    days: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO avatar_storage_deletions (object_key, storage_key_prefix, next_attempt_at)
         SELECT key, $2, clock_timestamp() + $3 * INTERVAL '1 day' FROM unnest($1::text[]) AS key
         ON CONFLICT (object_key) DO UPDATE
         SET next_attempt_at = EXCLUDED.next_attempt_at, claim_id = NULL, claim_expires_at = NULL",
    )
    .bind(&variant_keys(prefix, format)[..])
    .bind(prefix)
    .bind(days)
    .execute(tx)
    .await?;
    Ok(())
}
