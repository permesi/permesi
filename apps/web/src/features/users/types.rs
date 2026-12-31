//! User data types consumed by frontend routes and API clients.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
/// Summary representation returned by the users list endpoint.
pub struct UserSummary {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
}

/// One page of the platform user list (`GET /v1/users`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserPage {
    pub users: Vec<UserSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// Detailed representation returned by the user detail endpoint.
pub struct UserDetail {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub role: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_login_at: Option<String>,
    pub login_tracking_complete: Option<bool>,
    /// The provider whose first sign-in made the account.
    pub came_with: Option<String>,
    /// The company that decides whether this person may sign in.
    pub company: Option<String>,
}

/// Server-issued operator designation state; browser controls are only UX hints.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperatorStatus {
    pub designation: String,
    pub pending_enable: bool,
    pub requested_by_me: bool,
    pub requested_by_email: Option<String>,
    pub requested_reason: Option<String>,
    pub requested_at: Option<String>,
    pub can_approve: bool,
}

/// Why an operator removed a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalReason {
    Illegal,
    Sexual,
    ViolentOrHateful,
    Impersonation,
    Copyright,
    Other,
}

/// State of one account's picture (`/v1/auth/admin/users/{id}/avatar`).
#[derive(Clone, Debug, Deserialize)]
pub struct AvatarModeration {
    /// Sent back with a removal, so it cannot hit a newer picture.
    pub avatar_version: Option<String>,
    pub public_url: Option<String>,
    pub uploads_blocked: bool,
    /// Names the block on uploads when lifting it.
    pub upload_block_id: Option<i64>,
    pub blocked_images: Vec<BlockedImage>,
    pub last_removed_at: Option<String>,
    pub last_reason: Option<String>,
}

/// A picture blocked for everyone; `id` names the block when lifting it.
#[derive(Clone, Debug, Deserialize)]
pub struct BlockedImage {
    pub id: i64,
    pub blocked_at: String,
    pub reason: String,
}

/// One operator action on a picture; the server authorizes it.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AvatarModerationRequest {
    Remove {
        avatar_version: Option<String>,
        reason: RemovalReason,
        block_image: bool,
    },
    AllowUploads {
        block_id: i64,
    },
    UnblockImage {
        block_id: i64,
    },
}

/// Why an operator withdrew a username.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WithdrawalReason {
    Impersonation,
    Trademark,
    Offensive,
    Policy,
    Other,
}

/// Who may claim a withdrawn username while it is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldFor {
    Nobody,
    PreviousHolder,
}

/// State of one account's username (`/v1/auth/admin/users/{id}/username`).
#[derive(Clone, Debug, Deserialize)]
pub struct UsernameModeration {
    pub username: Option<String>,
    /// Sent back with a withdrawal, so it cannot hit a newer state.
    pub profile_version: Option<i64>,
    pub last_withdrawal: Option<UsernameWithdrawal>,
}

/// The newest withdrawal; `held_until` is absent once the name is no longer held.
#[derive(Clone, Debug, Deserialize)]
pub struct UsernameWithdrawal {
    pub username: String,
    pub withdrawn_at: String,
    pub reason: String,
    pub held_until: Option<String>,
    pub held_for: Option<HeldFor>,
}

/// Withdraws the username the operator looked at; the server authorizes it.
#[derive(Clone, Debug, Serialize)]
pub struct WithdrawUsernameRequest {
    pub username: String,
    pub profile_version: i64,
    pub reason: WithdrawalReason,
    pub hold_days: u16,
    pub held_for: HeldFor,
}

/// An application that a person's consent is valid for.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ConnectedApplication {
    pub application_id: String,
    pub name: String,
    /// When the oldest valid consent was given, not the last use.
    pub connected_at: String,
}
