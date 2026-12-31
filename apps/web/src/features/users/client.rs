//! Client helpers for user-related API endpoints. These functions keep endpoint
//! paths centralized and assume the backend enforces authorization.

use crate::{
    app_lib::{AppError, Page, get_json_with_credentials},
    features::users::types::{
        AvatarModeration, AvatarModerationRequest, ConnectedApplication, OperatorStatus,
        UserDetail, UserPage, UsernameModeration, WithdrawUsernameRequest,
    },
};

/// Fetches one page of users, newest first; `after` is the previous page's `next_cursor`.
pub async fn list_users(after: Option<&str>) -> Result<UserPage, AppError> {
    let path = after.map_or_else(
        || "/v1/users".to_owned(),
        |after| {
            let after = crate::features::oauth::paths::segment(after);
            format!("/v1/users?after={after}")
        },
    );
    get_json_with_credentials(&path).await
}

/// Ends every session of everybody and what applications may do. Needs a proof of two minutes.
pub async fn sign_everybody_out() -> Result<(), AppError> {
    crate::app_lib::delete_json_with_headers_with_credentials("/v1/sessions", &[]).await
}

/// Ends every session of one person and what applications may do for them.
pub async fn sign_out_person(id: &str) -> Result<(), AppError> {
    let id = crate::features::oauth::paths::segment(id);
    let path = format!("/v1/users/{id}/sessions");
    crate::app_lib::delete_json_with_headers_with_credentials(&path, &[]).await
}

/// Reads designation state through the operator-only API.
pub async fn get_operator(id: &str) -> Result<OperatorStatus, AppError> {
    get_json_with_credentials(&format!("/v1/users/{id}/operator")).await
}

/// Sends one fixed, recently authenticated designation operation.
pub async fn operator_action(id: &str, action: &str, reason: &str) -> Result<(), AppError> {
    if !matches!(action, "request-enable" | "enable" | "disable") {
        return Err(AppError::Config("Unsupported operator action.".to_owned()));
    }
    crate::app_lib::post_json_with_headers_with_credentials(
        &format!("/v1/users/{id}/operator/{action}"),
        &serde_json::json!({"reason":reason}),
        &[],
    )
    .await
}

/// Fetches user details by id after basic input validation.
pub async fn get_user(id: &str) -> Result<UserDetail, AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(AppError::Config("User id is required.".to_string()));
    }

    get_json_with_credentials(&format!("/v1/users/{trimmed}")).await
}

/// Fetches one page of the applications a person is connected to; only operators get it.
pub async fn list_applications(
    id: &str,
    after: Option<&str>,
) -> Result<Page<ConnectedApplication>, AppError> {
    let id = crate::features::oauth::paths::segment(id);
    let path = format!("/v1/users/{id}/applications");
    get_json_with_credentials(&crate::features::oauth::paths::page_path(&path, after)).await
}

/// Updates a user's platform role.
pub async fn set_user_role(id: &str, role: &str) -> Result<(), AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(AppError::Config("User id is required.".to_string()));
    }

    crate::app_lib::post_json_with_headers_with_credentials(
        &format!("/v1/users/{trimmed}/role"),
        &serde_json::json!({ "role": role }),
        &[],
    )
    .await
}

/// Reads the state of an account's picture; the server requires an elevated operator.
pub async fn avatar_moderation(id: &str) -> Result<AvatarModeration, AppError> {
    get_json_with_credentials(&avatar_moderation_path(id)).await
}

/// Removes a picture or lifts a block; the server requires an elevated operator.
pub async fn moderate_avatar(
    id: &str,
    request: &AvatarModerationRequest,
) -> Result<AvatarModeration, AppError> {
    crate::app_lib::post_json_with_headers_with_credentials_response(
        &avatar_moderation_path(id),
        request,
        &[],
    )
    .await
}

fn avatar_moderation_path(id: &str) -> String {
    let id = crate::features::oauth::paths::segment(id);
    format!("/v1/auth/admin/users/{id}/avatar")
}

/// Reads the state of an account's username; the server requires an elevated operator.
pub async fn username_moderation(id: &str) -> Result<UsernameModeration, AppError> {
    get_json_with_credentials(&username_moderation_path(id)).await
}

/// Withdraws a username; the server requires an elevated operator.
pub async fn withdraw_username(
    id: &str,
    request: &WithdrawUsernameRequest,
) -> Result<UsernameModeration, AppError> {
    crate::app_lib::post_json_with_headers_with_credentials_response(
        &username_moderation_path(id),
        request,
        &[],
    )
    .await
}

fn username_moderation_path(id: &str) -> String {
    let id = crate::features::oauth::paths::segment(id);
    format!("/v1/auth/admin/users/{id}/username")
}
