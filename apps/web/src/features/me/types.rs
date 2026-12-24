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
