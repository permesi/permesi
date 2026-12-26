//! Operator withdrawal of one account's username.
//!
//! Flow Overview: an elevated operator reads the account's username, then withdraws the one
//! they saw and chooses how long it stays held and for whom. The change and its history
//! commit in one transaction. What a withdrawal does is described in
//! `public_profile::withdrawal`.
//!
//! Security boundary: both routes need a live elevation, checked again on the transaction
//! that makes the change, after its last wait for a lock. The body names a username, never
//! an operator, and nothing here can affect login, tokens or account status. Operators
//! cannot act on their own account.

use super::{
    AuthState,
    admin::require_elevation,
    admin_user_images::{confirm_elevation, unavailable},
    authority_guard::{AuthorityGuard, Policy},
    principal::require_auth,
};
use crate::api::handlers::public_profile::withdrawal::{
    self, HeldFor, MAX_HOLD_DAYS, UsernameState, Withdrawal, WithdrawalReason,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// State of one account's username.
#[derive(Debug, Serialize, ToSchema)]
pub struct UsernameModerationResponse {
    pub username: Option<String>,
    /// Sent back with a withdrawal; absent when the account has no profile.
    pub profile_version: Option<i64>,
    /// The newest withdrawal from this account.
    pub last_withdrawal: Option<UsernameWithdrawal>,
}

/// One past withdrawal and what is left of its hold.
#[derive(Debug, Serialize, ToSchema)]
pub struct UsernameWithdrawal {
    pub username: String,
    pub withdrawn_at: String,
    pub reason: String,
    /// Absent once the hold ended or the name was claimed again.
    pub held_until: Option<String>,
    pub held_for: Option<HeldFor>,
}

/// Withdraws the username the operator looked at.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawUsernameRequest {
    pub username: String,
    pub profile_version: i64,
    pub reason: WithdrawalReason,
    /// Days the name stays held; 0 lets anyone claim it at once.
    #[schema(minimum = 0, maximum = 365)]
    pub hold_days: i32,
    /// Who may claim the name while it is held.
    pub held_for: HeldFor,
}

/// Reads the state of one account's username. Requires a live operator elevation.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/users/{id}/username",
    params(("id" = String, Path, description = "Account UUID")),
    responses(
        (status = 200, description = "State of the account's username.", body = UsernameModerationResponse),
        (status = 400, description = "Invalid account ID."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 404, description = "Account not found, disclosed only to an elevated operator."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn get_username_moderation(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(pool): State<PgPool>,
) -> Response {
    async {
        require_elevation(&headers, &pool).await?;
        let target = parse_account(&id)?;
        let mut connection = pool
            .acquire()
            .await
            .map_err(|err| unavailable("read an account's username state", &err))?;
        let state = load(&mut connection, target).await;
        // Checked after the read, so nothing written after the authority ended is disclosed.
        confirm_elevation(&mut connection, &headers).await?;
        Ok::<_, StatusCode>(Json(describe(state?)))
    }
    .await
    .into_response()
}

/// Withdraws an account's username and holds it. Requires a live operator elevation;
/// operators cannot act on themselves.
#[utoipa::path(
    post,
    path = "/v1/auth/admin/users/{id}/username",
    params(("id" = String, Path, description = "Account UUID")),
    request_body = WithdrawUsernameRequest,
    responses(
        (status = 200, description = "Withdrawn. Returns the new state.", body = UsernameModerationResponse),
        (status = 400, description = "Invalid account ID or malformed JSON."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 404, description = "Account not found, disclosed only to an elevated operator."),
        (status = 409, description = "The username or profile changed since it was read, which includes repeating a finished request, or the account is the operator's own. Nothing changed."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable. The change was not made unless only the commit's acknowledgement was lost."),
    ),
    tag = "auth"
)]
pub async fn withdraw_username(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(request): Json<WithdrawUsernameRequest>,
) -> Response {
    async {
        require_elevation(&headers, &pool).await?;
        let target = parse_account(&id)?;
        if !(0..=MAX_HOLD_DAYS).contains(&request.hold_days) {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let actor = require_auth(&headers, &pool).await?.user_id;
        if actor == target {
            return Err(StatusCode::CONFLICT);
        }
        let mut guard = AuthorityGuard::acquire(
            &pool,
            &headers,
            actor,
            Policy::Full,
            auth.config().opaque_exchange_timeout_ms(),
        )
        .await?;
        let exists = withdrawal::lock_account(guard.connection(), target)
            .await
            .map_err(|err| unavailable("lock an account's username", &err))?;
        // The locks may have been waited for; the elevation must have outlived that.
        confirm_elevation(guard.connection(), &headers).await?;
        if !exists {
            return Err(StatusCode::NOT_FOUND);
        }
        let withdrawn = withdrawal::withdraw(
            guard.connection(),
            &Withdrawal {
                actor,
                target,
                seen_username: &request.username,
                seen_version: request.profile_version,
                reason: request.reason,
                hold_days: request.hold_days,
                held_for: request.held_for,
            },
        )
        .await
        .map_err(|err| unavailable("withdraw a username", &err))?;
        if !withdrawn {
            return Err(StatusCode::CONFLICT);
        }
        let state = load(guard.connection(), target).await?;
        guard
            .commit()
            .await
            .map_err(|err| unavailable("commit a username withdrawal", &err))?;
        Ok(Json(describe(state)))
    }
    .await
    .into_response()
}

fn parse_account(id: &str) -> Result<Uuid, StatusCode> {
    Uuid::parse_str(id).map_err(|_| StatusCode::BAD_REQUEST)
}

async fn load(connection: &mut PgConnection, target: Uuid) -> Result<UsernameState, StatusCode> {
    withdrawal::state(connection, target)
        .await
        .map_err(|err| unavailable("read an account's username state", &err))?
        .ok_or(StatusCode::NOT_FOUND)
}

fn describe(state: UsernameState) -> UsernameModerationResponse {
    let held_for = state.previous_holder_may_reclaim.map(|may_reclaim| {
        if may_reclaim {
            HeldFor::PreviousHolder
        } else {
            HeldFor::Nobody
        }
    });
    let last_withdrawal = state
        .last_username
        .zip(state.last_withdrawn_at)
        .zip(state.last_reason)
        .map(|((username, withdrawn_at), reason)| UsernameWithdrawal {
            username,
            withdrawn_at,
            reason,
            held_until: state.held_until,
            held_for,
        });
    UsernameModerationResponse {
        username: state.username,
        profile_version: state.profile_version,
        last_withdrawal,
    }
}
