//! Types for /me API responses.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeProfile {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
    pub mfa_enabled: bool,
    pub totp_enabled: bool,
}

/// Request body for `PATCH /v1/me`. Omitted fields keep their current server value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MeUpdateRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// Summary of an active server session owned by the authenticated user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub expires_at: String,
    /// `Some(true)` for the caller's current session, `Some(false)` for another session,
    /// or `None` when an older API version omits the field during rollout.
    #[serde(default)]
    pub current: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityKeySummary {
    pub credential_id: String,
    pub label: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// Optional tenant-management coordinates returned only when the server confirmed
/// the current user holds an active owner/admin role in the grant's organization.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SavedGrantManagement {
    pub project_slug: String,
    pub project_name: String,
    pub environment_slug: String,
    pub environment_name: String,
    pub application_id: String,
}

/// Saved delegated consent bound to one client and organization.
#[derive(Clone, Debug, Deserialize)]
pub struct SavedGrant {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub application_name: String,
    pub organization_slug: String,
    pub organization_name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub management: Option<SavedGrantManagement>,
}

/// Bounded keyset page of the current user's active OAuth grants.
#[derive(Clone, Debug, Deserialize)]
pub struct SavedGrantPage {
    pub grants: Vec<SavedGrant>,
    pub next_cursor: Option<String>,
}

/// Explicit per-field visibility state for public identity attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldVisibility {
    #[default]
    Private,
    Public,
}

impl FieldVisibility {
    /// Returns `true` when this field is explicitly published.
    #[must_use]
    pub const fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }

    /// Converts a UI checkbox boolean into an explicit visibility state.
    #[must_use]
    pub const fn from_bool(visible: bool) -> Self {
        if visible { Self::Public } else { Self::Private }
    }
}

/// The two kinds of public key a profile can publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicKeyKind {
    Ssh,
    Gpg,
}

/// One key of the signed-in account.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PublicKeyItem {
    pub id: String,
    pub kind: PublicKeyKind,
    pub algorithm: String,
    pub fingerprint: String,
    /// Names inside a PGP key, published with it.
    pub identities: Vec<String>,
    pub created_at: String,
}

/// Whether one kind of key is public, and at which addresses.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PublicKeyFile {
    pub visibility: FieldVisibility,
    pub url: String,
    pub username_url: Option<String>,
}

/// Every key of the signed-in account.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct MePublicKeysResponse {
    pub profile_public: bool,
    pub ssh: Option<PublicKeyFile>,
    pub gpg: Option<PublicKeyFile>,
    pub keys: Vec<PublicKeyItem>,
}

/// Request to add one key. Never a private one: the page refuses those before sending.
#[derive(Clone, Serialize)]
pub struct AddPublicKeyRequest {
    pub key: String,
}

/// Which kinds of key are public from now on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PublishKeysRequest {
    pub ssh: FieldVisibility,
    pub gpg: FieldVisibility,
}

/// Validated external profile link rendered on a public identity card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicProfileLink {
    pub label: String,
    pub url: String,
}

/// Visibility settings for individual public profile attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicProfileVisibility {
    pub display_name: FieldVisibility,
    pub avatar: FieldVisibility,
    pub headline: FieldVisibility,
    pub bio: FieldVisibility,
    pub location: FieldVisibility,
    pub website: FieldVisibility,
    pub links: FieldVisibility,
}

/// Shareable URLs derived from server configuration for the user's public identity.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PublicIdentityUrls {
    pub profile: Option<String>,
    pub stable_profile: String,
    pub stable_profile_json: String,
    pub stable_vcard: String,
    pub stable_avatar: String,
}

/// Lifecycle state of an authenticated user's optional public identity record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicProfileState {
    Uninitialized,
    #[default]
    Initialized,
}

impl PublicProfileState {
    /// Returns `true` when the user already has a persisted public profile row.
    #[must_use]
    pub const fn is_initialized(self) -> bool {
        matches!(self, Self::Initialized)
    }
}

/// Whether an operator currently allows user-uploaded images on this server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserImagesState {
    #[default]
    On,
    Off,
}

/// Whether this account may upload a photo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvatarUploadsState {
    #[default]
    Allowed,
    /// An operator removed the account's photo and has not allowed another one.
    Blocked,
}

/// Authenticated user's editable public identity configuration (`GET`/`PUT /v1/me/public-profile`).
#[derive(Clone, Debug, Deserialize)]
pub struct MePublicProfileResponse {
    /// Defaults to `Initialized` so mixed-version deployments reading a legacy API response
    /// (which always returned a persisted row without `state`) deserialize cleanly.
    #[serde(default)]
    pub state: PublicProfileState,
    pub public_id: Option<String>,
    pub username: Option<String>,
    pub profile_public: bool,
    pub avatar_public: bool,
    pub has_avatar: bool,
    /// Defaults to `On` for servers from before the platform-wide switch existed.
    #[serde(default)]
    pub user_images: UserImagesState,
    /// Defaults to `Allowed` for servers from before operators could remove one photo.
    #[serde(default)]
    pub avatar_uploads: AvatarUploadsState,
    /// When an operator last removed a photo of this account; absent while it has one.
    #[serde(default)]
    pub avatar_removed_at: Option<String>,
    pub avatar_version: Option<String>,
    pub display_name: Option<String>,
    pub headline: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website_url: Option<String>,
    pub links: Vec<PublicProfileLink>,
    pub visibility: PublicProfileVisibility,
    pub profile_version: i64,
    pub username_quarantine_days: i64,
    pub username_changed_at: Option<String>,
    /// The username an operator last withdrew, and when; absent while the account has one.
    #[serde(default)]
    pub username_withdrawn: Option<String>,
    #[serde(default)]
    pub username_withdrawn_at: Option<String>,
    pub updated_at: String,
    pub urls: Option<PublicIdentityUrls>,
}

/// Request body for `PUT /v1/me/public-profile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MePublicProfileUpdateRequest {
    pub username: Option<String>,
    pub profile_public: bool,
    pub avatar_public: bool,
    pub headline: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website_url: Option<String>,
    pub links: Vec<PublicProfileLink>,
    pub visibility: PublicProfileVisibility,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<i64>,
}

/// Response payload for `GET /v1/me/public-profile/username-available`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct UsernameAvailabilityResponse {
    pub normalized: Option<String>,
    pub available: bool,
    pub reason: Option<String>,
}

/// Response returned after uploading an avatar via `PUT /v1/me/avatar`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AvatarUploadResponse {
    pub public_id: String,
    pub avatar_version: String,
    pub sha256_etag: String,
    pub stable_avatar_url: String,
    pub avatar_public: bool,
    #[serde(default)]
    pub profile_version: Option<i64>,
}

/// Machine-readable public profile returned by `/{public_id}/profile.json`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PublicProfileResponse {
    pub version: String,
    pub public_id: String,
    pub username: Option<String>,
    pub profile_url: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub headline: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website: Option<String>,
    #[serde(default)]
    pub links: Vec<PublicProfileLink>,
    pub updated_at: String,
}
