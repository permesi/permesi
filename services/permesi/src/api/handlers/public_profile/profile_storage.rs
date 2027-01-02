//! What PostgreSQL stores about the profile of an account: its row, its name and the names it gave up.
//!
//! Every change locks the account first and its profile after it, as uploads and deletions of an
//! image do, so that none of them can wait for each other in a circle. A name that is given up stays
//! reserved for a while, and two claims of one name run one after the other.
//!
//! Only the owner's own settings are read here. What others may see is read in `delivery`.

use super::{
    AvatarUploadsState, FieldVisibility, MePublicProfileResponse, PublicIdentityUrls,
    PublicProfileState, PublicProfileVisibility, UserImagesState,
};
use crate::public_identity::{
    PublicIdentityConfig,
    avatar::DEFAULT_AVATAR_SIZE,
    username::{PublicProfileLink, UsernameError, normalize_username},
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Maximum simultaneously quarantined handles held by a single user to prevent handle squatting.
const MAX_ACTIVE_USER_RESERVATIONS: i64 = 5;

pub(super) struct ValidatedProfileUpdate {
    pub(super) username: Option<String>,
    pub(super) profile_public: bool,
    pub(super) avatar_public: bool,
    pub(super) headline: Option<String>,
    pub(super) bio: Option<String>,
    pub(super) location: Option<String>,
    pub(super) website_url: Option<String>,
    pub(super) links: Vec<PublicProfileLink>,
    pub(super) visibility: PublicProfileVisibility,
    pub(super) expected_version: Option<i64>,
}

pub(super) enum UpdateOutcome {
    Updated,
    UsernameRefused(UsernameError),
    UsernameTaken,
    VersionConflict,
    RenameCooldown,
    ReservationCapReached,
}

/// Ensures a `user_public_profiles` row exists using the global `users -> user_public_profiles`
/// lock order so concurrent first-time avatar uploads and profile saves serialize without deadlocks.
pub(super) async fn ensure_profile_row_locked(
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

pub(super) async fn is_username_available_for_user(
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

pub(super) async fn apply_profile_update(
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
    // Only a new name has to follow the rules of today. Somebody whose name is older than a rule
    // keeps it, and can still save everything else.
    if username_changed
        && let Some(next) = &update.username
        && let Err(refusal) = normalize_username(next)
    {
        return Ok(UpdateOutcome::UsernameRefused(refusal));
    }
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

pub(super) enum UsernameTransition {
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
pub(super) async fn transition_username(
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

pub(super) async fn fetch_my_profile(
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
