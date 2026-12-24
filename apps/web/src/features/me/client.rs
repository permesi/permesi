//! Client helpers for current-user endpoints.

use crate::{
    app_lib::{
        AppError,
        api::{
            get_public_json, patch_json_with_credentials, put_bytes_with_credentials,
            put_json_with_credentials,
        },
        delete_json_with_headers_with_credentials, get_json_with_credentials,
    },
    features::me::types::{
        AvatarUploadResponse, MeProfile, MePublicProfileResponse, MePublicProfileUpdateRequest,
        MeUpdateRequest, PublicProfileResponse, SavedGrantPage, SecurityKeySummary, SessionSummary,
        UsernameAvailabilityResponse,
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

/// Fetches the authenticated user's optional public identity configuration.
pub async fn fetch_public_profile_settings() -> Result<MePublicProfileResponse, AppError> {
    get_json_with_credentials("/v1/me/public-profile").await
}

/// Updates the authenticated user's public handle, fields, and independent visibility controls.
pub async fn update_public_profile_settings(
    request: &MePublicProfileUpdateRequest,
) -> Result<MePublicProfileResponse, AppError> {
    put_json_with_credentials("/v1/me/public-profile", request).await
}

/// Checks whether a candidate public username is valid and available to claim.
pub async fn check_username_available(
    username: &str,
) -> Result<UsernameAvailabilityResponse, AppError> {
    let encoded = crate::features::oauth::paths::segment(username);
    get_json_with_credentials(&format!(
        "/v1/me/public-profile/username-available?username={encoded}"
    ))
    .await
}

/// Uploads a square-cropped PNG avatar for the authenticated user.
pub async fn upload_avatar_png(bytes: &[u8]) -> Result<AvatarUploadResponse, AppError> {
    put_bytes_with_credentials("/v1/me/avatar", "image/png", bytes).await
}

/// Permanently deletes the authenticated user's uploaded avatar.
pub async fn delete_avatar() -> Result<(), AppError> {
    delete_json_with_headers_with_credentials("/v1/me/avatar", &[]).await
}

/// Builds the cookie-authenticated owner avatar preview URL (`GET /v1/me/avatar`)
/// so owners can preview private avatars without touching public CDN caches.
#[must_use]
pub fn owner_avatar_preview_url(version: Option<&str>) -> String {
    let base = crate::app_lib::config::AppConfig::load().api_base_url;
    let base = base.trim_end_matches('/');
    let ver = version.unwrap_or("1");
    format!("{base}/v1/me/avatar?v={ver}")
}

/// Builds the public machine-readable URL of a published profile (`profile.json`, `vcard`).
/// These live on the API origin, unlike the profile page itself.
#[must_use]
pub fn public_profile_document_url(username: &str, document: &str) -> String {
    let base = crate::app_lib::config::AppConfig::load().api_base_url;
    let base = base.trim_end_matches('/');
    let encoded = crate::features::oauth::paths::segment(username);
    format!("{base}/u/{encoded}/{document}")
}

/// Fetches a published public profile JSON document by username (unauthenticated).
pub async fn fetch_public_profile_by_username(
    username: &str,
) -> Result<PublicProfileResponse, AppError> {
    let encoded = crate::features::oauth::paths::segment(username);
    get_public_json(&format!("/u/{encoded}/profile.json")).await
}

/// Fetches a published public profile JSON document by stable `public_id` (unauthenticated).
pub async fn fetch_public_profile_by_id(
    public_id: &str,
) -> Result<PublicProfileResponse, AppError> {
    let encoded = crate::features::oauth::paths::segment(public_id);
    get_public_json(&format!("/p/{encoded}/profile.json")).await
}
