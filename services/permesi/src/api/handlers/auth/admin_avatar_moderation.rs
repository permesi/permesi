//! Operator removal of one account's image, and the reversal of what it blocks.
//!
//! Flow Overview: an elevated operator reads the state of an account's image, then removes
//! the version they saw, allows uploads again, or unblocks the exact image. A change is
//! authorized and committed exactly like the platform-wide switch, with its history in the
//! same transaction. What a removal does is described in `public_profile::moderation`.
//!
//! Security boundary: both routes need a live elevation. The body names an action, never
//! an operator, and nothing here can affect login, tokens or account status. Operators
//! cannot act on their own account, so nobody lifts a block placed on them.

use super::{
    AuthState,
    admin::require_elevation,
    admin_user_images::{confirm_elevation, lock_images_as_operator, unavailable},
};
use crate::{
    api::handlers::public_profile::moderation::{
        self, AvatarState, BlockedImage, Removal, RemovalOutcome, RemovalReason,
    },
    public_identity::PublicIdentityConfig,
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

/// Pixel size of the image an operator opens to judge it.
const REVIEW_SIZE: u16 = 512;

/// State of one account's image.
#[derive(Debug, Serialize, ToSchema)]
pub struct AvatarModerationResponse {
    /// Version to send back with a removal; absent when the account has no image.
    #[schema(value_type = Option<String>)]
    pub avatar_version: Option<Uuid>,
    /// Address of exactly this version, only while anyone can see it.
    pub public_url: Option<String>,
    pub uploads_blocked: bool,
    /// Names the block on uploads when lifting it; absent while uploads are allowed.
    pub upload_block_id: Option<i64>,
    /// Images removed from this account that are blocked for every account right now.
    pub blocked_images: Vec<BlockedImage>,
    /// When an operator last removed an image or blocked uploads, and why.
    pub last_removed_at: Option<String>,
    pub last_reason: Option<String>,
}

/// One operator action.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AvatarModerationRequest {
    /// Removes the image and blocks uploads by this account.
    Remove {
        /// The version the operator looked at; null when there was no image.
        #[schema(value_type = Option<String>)]
        avatar_version: Option<Uuid>,
        reason: RemovalReason,
        /// Also remove this exact image from other accounts and refuse it from everyone.
        block_image: bool,
    },
    /// Lets the account upload again. The removed image does not return.
    AllowUploads {
        /// `upload_block_id`; refused once another decision replaced that block.
        block_id: i64,
    },
    /// Lets everyone upload one exact image again, also after the account was deleted.
    UnblockImage {
        /// `id` from `blocked_images`; refused once another decision replaced that block.
        block_id: i64,
    },
}

/// Reads the state of one account's image. Requires a live operator elevation.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/users/{id}/avatar",
    params(("id" = String, Path, description = "Account UUID")),
    responses(
        (status = 200, description = "State of the account's image.", body = AvatarModerationResponse),
        (status = 400, description = "Invalid account ID."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 404, description = "Account not found, disclosed only to an elevated operator."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn get_avatar_moderation(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(pool): State<PgPool>,
    State(config): State<Arc<PublicIdentityConfig>>,
) -> Response {
    async {
        require_elevation(&headers, &pool).await?;
        let target = parse_account(&id)?;
        let mut connection = pool
            .acquire()
            .await
            .map_err(|err| unavailable("read an account's image state", &err))?;
        let state = load(&mut connection, target).await?;
        // Checked after the read, so nothing written after the authority ended is disclosed.
        confirm_elevation(&mut connection, &headers).await?;
        if !state.account_exists && state.blocked_images.is_empty() {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(Json(describe(state, &config)))
    }
    .await
    .into_response()
}

/// Removes an account's image, or lifts what a removal blocked. Requires a live operator
/// elevation; operators cannot act on themselves.
#[utoipa::path(
    post,
    path = "/v1/auth/admin/users/{id}/avatar",
    params(("id" = String, Path, description = "Account UUID")),
    request_body = AvatarModerationRequest,
    responses(
        (status = 200, description = "Done. Returns the new state.", body = AvatarModerationResponse),
        (status = 400, description = "Invalid account ID or malformed JSON."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 404, description = "Account not found, disclosed only to an elevated operator."),
        (status = 409, description = "The image or the block changed since it was read, which includes repeating a finished request, there is no image to block, uploads are already blocked, or the account is the operator's own. Nothing changed."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable. The change was not made unless only the commit's acknowledgement was lost."),
    ),
    tag = "auth"
)]
pub async fn moderate_avatar(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    State(config): State<Arc<PublicIdentityConfig>>,
    Json(request): Json<AvatarModerationRequest>,
) -> Response {
    async {
        require_elevation(&headers, &pool).await?;
        let target = parse_account(&id)?;
        let (mut guard, actor) = lock_images_as_operator(&headers, &pool, &auth).await?;
        if actor == target {
            return Err(StatusCode::CONFLICT);
        }
        // A deleted account answers 404 before anything is written, but its blocks can be lifted.
        let before = load(guard.connection(), target).await?;
        if !before.account_exists
            && !matches!(request, AvatarModerationRequest::UnblockImage { .. })
        {
            return Err(StatusCode::NOT_FOUND);
        }
        apply(guard.connection(), actor, target, &request, &config).await?;
        // The change may have waited for locks on profiles; the elevation must have outlived it.
        confirm_elevation(guard.connection(), &headers).await?;
        let state = load(guard.connection(), target).await?;
        // The account may have been deleted while this waited; returning rolls the change back.
        if before.account_exists && !state.account_exists {
            return Err(StatusCode::NOT_FOUND);
        }
        guard
            .commit()
            .await
            .map_err(|err| unavailable("commit an image moderation change", &err))?;
        Ok(Json(describe(state, &config)))
    }
    .await
    .into_response()
}

fn parse_account(id: &str) -> Result<Uuid, StatusCode> {
    Uuid::parse_str(id).map_err(|_| StatusCode::BAD_REQUEST)
}

async fn load(connection: &mut PgConnection, target: Uuid) -> Result<AvatarState, StatusCode> {
    moderation::state(connection, target)
        .await
        .map_err(|err| unavailable("read an account's image state", &err))
}

fn describe(state: AvatarState, config: &PublicIdentityConfig) -> AvatarModerationResponse {
    AvatarModerationResponse {
        avatar_version: state.avatar_version,
        // Without storage the address would show a placeholder, not the image to judge.
        public_url: state
            .published_id
            .zip(state.avatar_version)
            .filter(|_| config.avatar_store.s3().is_some())
            .map(|(id, version)| config.versioned_avatar_url(id, REVIEW_SIZE, version)),
        uploads_blocked: state.upload_block.is_some(),
        upload_block_id: state.upload_block,
        blocked_images: state.blocked_images,
        last_removed_at: state.last_removed_at,
        last_reason: state.last_reason,
    }
}

/// Runs only on the transaction that locked user images and verified the operator.
async fn apply(
    connection: &mut PgConnection,
    actor: Uuid,
    target: Uuid,
    request: &AvatarModerationRequest,
    config: &PublicIdentityConfig,
) -> Result<(), StatusCode> {
    let result = match *request {
        AvatarModerationRequest::Remove {
            avatar_version,
            reason,
            block_image,
        } => {
            let removal = Removal {
                actor,
                target,
                seen_version: avatar_version,
                reason,
                block_image,
                retention_days: config.removed_avatar_retention_days,
            };
            match moderation::remove(connection, &removal).await {
                Ok(RemovalOutcome::Removed) => Ok(()),
                Ok(
                    RemovalOutcome::ImageChanged
                    | RemovalOutcome::NothingToBlock
                    | RemovalOutcome::AlreadyBlocked,
                ) => {
                    return Err(StatusCode::CONFLICT);
                }
                Err(err) => Err(err),
            }
        }
        AvatarModerationRequest::AllowUploads { block_id } => {
            match moderation::allow_uploads(connection, actor, target, block_id).await {
                Ok(true) => Ok(()),
                Ok(false) => return Err(StatusCode::CONFLICT),
                Err(err) => Err(err),
            }
        }
        AvatarModerationRequest::UnblockImage { block_id } => {
            match moderation::unblock_image(connection, actor, target, block_id).await {
                Ok(true) => Ok(()),
                Ok(false) => return Err(StatusCode::CONFLICT),
                Err(err) => Err(err),
            }
        }
    };
    result.map_err(|err| unavailable("change an account's image state", &err))
}
