//! Withdrawal of one account's username by an operator.
//!
//! Flow Overview:
//! 1. An elevated operator withdraws the username they looked at, named together with the
//!    profile version, so a repeated or outdated request changes nothing.
//! 2. The profile loses the name at once and stays reachable by its public ID. For the
//!    chosen number of days the name is held in `username_reservations`, either against
//!    everyone or against everyone except the previous holder.
//! 3. Afterwards the name follows the ordinary rules again.
//!
//! A username is only an alias, so login, sessions, grants, organizations and the rest of
//! the profile are never touched. `username_withdrawal_events` is append-only and records
//! who withdrew what; the hold itself lives only in `username_reservations`.

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};
use utoipa::ToSchema;
use uuid::Uuid;

/// Longest hold; the same limit as the quarantine after a rename.
pub(crate) const MAX_HOLD_DAYS: i32 = 365;

/// Fixed classification kept with a withdrawal; never free text about a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WithdrawalReason {
    Impersonation,
    Trademark,
    Offensive,
    /// The account may not use this name under the rules of this installation.
    Policy,
    Other,
}

impl WithdrawalReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Impersonation => "impersonation",
            Self::Trademark => "trademark",
            Self::Offensive => "offensive",
            Self::Policy => "policy",
            Self::Other => "other",
        }
    }
}

/// Who may claim a withdrawn username while it is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeldFor {
    /// Nobody, the previous holder included.
    Nobody,
    /// Only the account it was withdrawn from.
    PreviousHolder,
}

/// One withdrawal, already authorized by the caller.
pub(crate) struct Withdrawal<'a> {
    pub(crate) actor: Uuid,
    pub(crate) target: Uuid,
    /// Username and profile version the operator looked at.
    pub(crate) seen_username: &'a str,
    pub(crate) seen_version: i64,
    pub(crate) reason: WithdrawalReason,
    /// Zero releases the name at once; at most [`MAX_HOLD_DAYS`].
    pub(crate) hold_days: i32,
    pub(crate) held_for: HeldFor,
}

/// Locks the account and then its profile, in the order the owner's own save uses. Returns
/// `false` when the account does not exist. Holding a name references the account, so
/// locking only the profile first could deadlock with a save or a deletion.
pub(crate) async fn lock_account(
    tx: &mut PgConnection,
    account: Uuid,
) -> Result<bool, sqlx::Error> {
    let found = sqlx::query("SELECT id FROM users WHERE id = $1 FOR KEY SHARE")
        .bind(account)
        .fetch_optional(&mut *tx)
        .await?;
    if found.is_none() {
        return Ok(false);
    }
    sqlx::query("SELECT user_id FROM user_public_profiles WHERE user_id = $1 FOR UPDATE")
        .bind(account)
        .execute(tx)
        .await?;
    Ok(true)
}

/// Withdraws the username, holds it and records both. Returns `false`, writing nothing,
/// unless the account still has exactly the username and profile version that were seen.
/// Authorizes nothing: the caller must hold [`lock_account`] and verify the operator on this
/// same transaction.
pub(crate) async fn withdraw(
    tx: &mut PgConnection,
    withdrawal: &Withdrawal<'_>,
) -> Result<bool, sqlx::Error> {
    // The rename cooldown keeps its own clock: it limits owners, not operators.
    let cleared = sqlx::query(
        "UPDATE user_public_profiles
         SET username = NULL, profile_version = profile_version + 1
         WHERE user_id = $1 AND username = $2 AND profile_version = $3",
    )
    .bind(withdrawal.target)
    .bind(withdrawal.seen_username)
    .bind(withdrawal.seen_version)
    .execute(&mut *tx)
    .await?;
    if cleared.rows_affected() != 1 {
        return Ok(false);
    }
    if withdrawal.hold_days > 0 {
        let may_reclaim =
            (withdrawal.held_for == HeldFor::PreviousHolder).then_some(withdrawal.target);
        sqlx::query(
            "INSERT INTO username_reservations (username, previous_user_id, reserved_at, reserved_until)
             VALUES ($1, $2, NOW(), NOW() + $3 * INTERVAL '1 day')
             ON CONFLICT (username) DO UPDATE
             SET previous_user_id = EXCLUDED.previous_user_id,
                 reserved_at = EXCLUDED.reserved_at,
                 reserved_until = EXCLUDED.reserved_until",
        )
        .bind(withdrawal.seen_username)
        .bind(may_reclaim)
        .bind(withdrawal.hold_days)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "INSERT INTO username_withdrawal_events
            (actor_id, target_id, username, reason, hold_days, previous_holder_may_reclaim)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(withdrawal.actor)
    .bind(withdrawal.target)
    .bind(withdrawal.seen_username)
    .bind(withdrawal.reason.as_str())
    .bind(withdrawal.hold_days)
    .bind(withdrawal.held_for == HeldFor::PreviousHolder)
    .execute(tx)
    .await?;
    Ok(true)
}

/// What an operator needs to decide about one account's username.
pub(crate) struct UsernameState {
    pub(crate) username: Option<String>,
    pub(crate) profile_version: Option<i64>,
    pub(crate) last_username: Option<String>,
    pub(crate) last_withdrawn_at: Option<String>,
    pub(crate) last_reason: Option<String>,
    /// End of the hold on `last_username`; absent once it ended or the name was claimed.
    pub(crate) held_until: Option<String>,
    pub(crate) previous_holder_may_reclaim: Option<bool>,
}

/// Reads the state of one account; `None` when it does not exist.
pub(crate) async fn state(
    tx: &mut PgConnection,
    account: Uuid,
) -> Result<Option<UsernameState>, sqlx::Error> {
    let row = sqlx::query(
        r#"SELECT p.username, p.profile_version,
                  e.username AS last_username,
                  to_char(e.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_withdrawn_at,
                  e.reason AS last_reason,
                  to_char(r.reserved_until AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS held_until,
                  CASE WHEN r.username IS NOT NULL
                       THEN r.previous_user_id IS NOT DISTINCT FROM u.id END AS previous_holder_may_reclaim
           FROM users u
           LEFT JOIN user_public_profiles p ON p.user_id = u.id
           LEFT JOIN LATERAL (
               SELECT username, created_at, reason FROM username_withdrawal_events
               WHERE target_id = u.id ORDER BY id DESC LIMIT 1
           ) e ON TRUE
           LEFT JOIN username_reservations r
               ON r.username = e.username AND r.reserved_until > NOW()
               -- Not a later hold that belongs to somebody else's rename.
               AND (r.previous_user_id = u.id OR r.previous_user_id IS NULL)
           WHERE u.id = $1"#,
    )
    .bind(account)
    .fetch_optional(tx)
    .await?;
    Ok(row.map(|row| UsernameState {
        username: row.get("username"),
        profile_version: row.get("profile_version"),
        last_username: row.get("last_username"),
        last_withdrawn_at: row.get("last_withdrawn_at"),
        last_reason: row.get("last_reason"),
        held_until: row.get("held_until"),
        previous_holder_may_reclaim: row.get("previous_holder_may_reclaim"),
    }))
}
