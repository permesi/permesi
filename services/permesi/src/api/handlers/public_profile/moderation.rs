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
        if uploads_allowed(&mut *tx, removal.target).await? {
            record(tx, removal, removal.target, "remove", None).await?;
        }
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
    let removed: Vec<(Uuid, String)> = sqlx::query_as(
        "DELETE FROM user_avatars WHERE user_id = ANY($1) AND sha256_etag = $2
         RETURNING user_id, storage_key_prefix",
    )
    .bind(&accounts)
    .bind(&sha256)
    .fetch_all(&mut *tx)
    .await?;
    for (account, prefix) in &removed {
        let action = if *account == removal.target {
            "remove"
        } else {
            "remove_copy"
        };
        record(tx, removal, *account, action, Some((&sha256, prefix))).await?;
        keep_files(tx, prefix, removal.retention_days).await?;
    }
    let owners: Vec<Uuid> = removed.into_iter().map(|(account, _)| account).collect();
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

/// Lets the account upload again; the removed image does not return. Writes nothing when
/// uploads are already allowed. Same caller duties as [`remove`].
pub(crate) async fn allow_uploads(
    tx: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO avatar_moderation_events (actor_id, target_id, action)
         SELECT $1, $2, 'allow_uploads' WHERE NOT avatar_uploads_allowed($2)",
    )
    .bind(actor)
    .bind(target)
    .execute(tx)
    .await?;
    Ok(())
}

/// Lifts the blocks for everyone that removals from this account put on exact images. Same
/// caller duties as [`remove`].
pub(crate) async fn unblock_images(
    tx: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO avatar_moderation_events (actor_id, target_id, action, image_sha256)
         SELECT $1, $2, 'unblock_image', image_sha256
         FROM (SELECT DISTINCT image_sha256 FROM avatar_moderation_events
               WHERE target_id = $2 AND block_image) blocked
         WHERE avatar_image_blocked(image_sha256)",
    )
    .bind(actor)
    .bind(target)
    .execute(tx)
    .await?;
    Ok(())
}

/// What an operator needs to decide about one account's image.
pub(crate) struct AvatarState {
    pub(crate) avatar_version: Option<Uuid>,
    /// Set only when anyone can see the image right now.
    pub(crate) published_id: Option<Uuid>,
    pub(crate) uploads_allowed: bool,
    pub(crate) image_blocked: bool,
    pub(crate) last_removed_at: Option<String>,
    pub(crate) last_reason: Option<String>,
}

/// Reads the state of one account, or `None` when it does not exist.
pub(crate) async fn state(
    tx: &mut PgConnection,
    account: Uuid,
) -> Result<Option<AvatarState>, sqlx::Error> {
    let row = sqlx::query(
        r#"SELECT a.avatar_version,
                  CASE WHEN a.user_id IS NOT NULL AND p.avatar_public
                            AND u.status = 'active' AND user_images_enabled()
                       THEN p.public_id END AS published_id,
                  avatar_uploads_allowed(u.id) AS uploads_allowed,
                  EXISTS (SELECT 1 FROM avatar_moderation_events b
                          WHERE b.target_id = u.id AND b.block_image
                            AND avatar_image_blocked(b.image_sha256)) AS image_blocked,
                  to_char(e.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS removed_at,
                  e.reason
           FROM users u
           LEFT JOIN user_public_profiles p ON p.user_id = u.id
           LEFT JOIN user_avatars a ON a.user_id = u.id
           LEFT JOIN LATERAL (
               SELECT created_at, reason FROM avatar_moderation_events
               WHERE target_id = u.id AND action IN ('remove','remove_copy')
               ORDER BY id DESC LIMIT 1
           ) e ON TRUE
           WHERE u.id = $1"#,
    )
    .bind(account)
    .fetch_optional(tx)
    .await?;
    Ok(row.map(|row| AvatarState {
        avatar_version: row.get("avatar_version"),
        published_id: row.get("published_id"),
        uploads_allowed: row.get("uploads_allowed"),
        image_blocked: row.get("image_blocked"),
        last_removed_at: row.get("removed_at"),
        last_reason: row.get("reason"),
    }))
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

/// Moves the deletion that the `user_avatars` trigger just queued to the end of the
/// retention. Nothing serves these files meanwhile.
async fn keep_files(tx: &mut PgConnection, prefix: &str, days: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE avatar_storage_deletions
         SET next_attempt_at = NOW() + $2 * INTERVAL '1 day'
         WHERE object_key = ANY($1)",
    )
    .bind(&variant_keys(prefix)[..])
    .bind(days)
    .execute(tx)
    .await?;
    Ok(())
}
