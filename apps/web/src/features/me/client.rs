//! Client helpers for current-user endpoints.

use crate::{
    app_lib::{
        AppError, Page,
        api::{
            get_public_json, patch_json_with_credentials,
            post_json_with_headers_with_credentials_response, put_bytes_with_credentials,
            put_json_with_credentials,
        },
        delete_json_with_headers_with_credentials, get_json_with_credentials,
    },
    features::me::types::{
        AddPublicKeyRequest, AvatarUploadResponse, MeProfile, MePublicKeysResponse,
        MePublicProfileResponse, MePublicProfileUpdateRequest, MeUpdateRequest,
        PublicProfileResponse, PublishKeysRequest, SavedGrantPage, SecurityKeySummary,
        SessionSummary, UsernameAvailabilityResponse,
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

/// Deletes the current user's account for good. The server clears the session cookie.
pub async fn delete_me() -> Result<(), AppError> {
    delete_json_with_headers_with_credentials("/v1/me", &[]).await
}

/// Fetches one page of the authenticated user's active sessions, the current one first.
pub async fn list_sessions(after: Option<&str>) -> Result<Page<SessionSummary>, AppError> {
    let path = crate::features::oauth::paths::page_path("/v1/me/sessions", after);
    get_json_with_credentials(&path).await
}

/// Revoke one active session owned by the authenticated user.
pub async fn revoke_session(session_id: &str) -> Result<(), AppError> {
    let encoded = crate::features::oauth::paths::segment(session_id);
    delete_json_with_headers_with_credentials(&format!("/v1/me/sessions/{encoded}"), &[]).await
}

/// End every session of the account, also this one, and the access of all applications.
pub async fn sign_out_everywhere() -> Result<(), AppError> {
    delete_json_with_headers_with_credentials("/v1/me/sessions", &[]).await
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

/// Lists the authenticated user's own public keys, published or not.
pub async fn list_public_keys() -> Result<MePublicKeysResponse, AppError> {
    get_json_with_credentials("/v1/me/public-keys").await
}

/// Adds one public key; needs a recent sign-in.
pub async fn add_public_key(
    request: &AddPublicKeyRequest,
) -> Result<MePublicKeysResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/me/public-keys", request, &[]).await
}

/// Removes one of the authenticated user's public keys.
pub async fn remove_public_key(id: &str) -> Result<(), AppError> {
    let id = crate::features::oauth::paths::segment(id);
    delete_json_with_headers_with_credentials(&format!("/v1/me/public-keys/{id}"), &[]).await
}

/// Publishes or hides the authenticated user's keys; publishing needs a recent sign-in.
pub async fn publish_public_keys(
    request: &PublishKeysRequest,
) -> Result<MePublicKeysResponse, AppError> {
    put_json_with_credentials("/v1/me/public-keys/visibility", request).await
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
pub fn public_profile_document_url(public_id: &str, document: &str) -> String {
    let base = crate::app_lib::config::AppConfig::load().api_base_url;
    let base = base.trim_end_matches('/');
    let encoded = crate::features::oauth::paths::segment(public_id);
    format!("{base}/{encoded}/{document}")
}

/// Fetches a published public profile JSON document by public ID or username (unauthenticated).
pub async fn fetch_public_profile(profile: &str) -> Result<PublicProfileResponse, AppError> {
    let encoded = crate::features::oauth::paths::segment(profile);
    get_public_json(&format!("/{encoded}/profile.json")).await
}
