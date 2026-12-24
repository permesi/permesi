//! Client helpers for current-user endpoints.

use crate::{
    app_lib::{
        AppError, api::patch_json_with_credentials, delete_json_with_headers_with_credentials,
        get_json_with_credentials,
    },
    features::me::types::{
        MeProfile, MeUpdateRequest, SavedGrantPage, SecurityKeySummary, SessionSummary,
    },
};

/// Fetch the authenticated user's profile.
pub async fn fetch_me() -> Result<MeProfile, AppError> {
    get_json_with_credentials("/v1/me").await
}

/// Update editable profile attributes (display name and/or locale) for the current user.
pub async fn update_me(request: &MeUpdateRequest) -> Result<MeProfile, AppError> {
    patch_json_with_credentials("/v1/me", request).await
}

/// List active sessions belonging to the authenticated user.
pub async fn list_sessions() -> Result<Vec<SessionSummary>, AppError> {
    get_json_with_credentials("/v1/me/sessions").await
}

/// Revoke one active session owned by the authenticated user.
pub async fn revoke_session(session_id: &str) -> Result<(), AppError> {
    let encoded = crate::features::oauth::paths::segment(session_id);
    delete_json_with_headers_with_credentials(&format!("/v1/me/sessions/{encoded}"), &[]).await
}

/// List the user's registered security keys.
pub async fn list_security_keys() -> Result<Vec<SecurityKeySummary>, AppError> {
    get_json_with_credentials("/v1/me/mfa/security-keys").await
}

/// Delete a security key by credential ID.
pub async fn delete_security_key(credential_id: &str) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&format!("/v1/me/mfa/webauthn/{credential_id}"), &[])
        .await
}

/// Lists a bounded page of saved delegated consent for the current full session.
pub async fn list_oauth_grants(after: Option<&str>) -> Result<SavedGrantPage, AppError> {
    let path = after.map_or_else(
        || "/v1/me/oauth/grants".to_string(),
        |cursor| format!("/v1/me/oauth/grants?after={cursor}"),
    );
    get_json_with_credentials(&path).await
}

/// Revokes one grant owned by the current user; the server checks ownership.
pub async fn revoke_oauth_grant(id: &str) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&format!("/v1/me/oauth/grants/{id}"), &[]).await
}
