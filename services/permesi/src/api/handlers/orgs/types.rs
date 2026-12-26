//! Request/response types for organization-scoped APIs.
//!
//! These payloads are shared between handlers and `OpenAPI` generation.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateOrgRequest {
    pub name: String,
    pub slug: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateOrgRequest {
    pub name: Option<String>,
    pub slug: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateProjectRequest {
    pub name: String,
    pub slug: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateEnvironmentRequest {
    pub name: String,
    pub slug: String,
    /// Classification only: either tier may be created first. Defaults to non-production.
    /// A project allows at most one active production environment.
    #[serde(default)]
    pub tier: EnvironmentTier,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApplicationRequest {
    pub name: String,
}

/// One page of a tenant collection, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Send back as `after` for the next page; absent on the last one.
    pub next_cursor: Option<String>,
}

/// Position in a tenant collection.
#[derive(Debug, Deserialize)]
pub struct PageQuery {
    pub(crate) after: Option<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OrgResponse {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: String,
}

/// Current member's role eligibility, never proof of authority for a mutation.
/// Emptiness and recent authentication are checked separately at deletion time.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgCapabilities {
    pub organization_id: String,
    pub can_manage_resources: bool,
    pub can_delete_organization: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectResponse {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentResponse {
    pub id: String,
    pub slug: String,
    pub name: String,
    /// Security/operational classification, independent of the environment's name or slug.
    pub tier: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApplicationResponse {
    pub id: String,
    pub name: String,
    pub created_at: String,
}

/// Classifies sibling environments directly owned by a project, without creation prerequisites.
/// Each project permits zero or one active production environment and many non-production ones.
#[derive(Debug, Deserialize, Serialize, ToSchema, Clone, Copy, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentTier {
    Production,
    #[default]
    NonProduction,
}

impl EnvironmentTier {
    /// Returns the canonical string representation used in API payloads and SQL writes.
    /// The returned value must match the `environment_tier` enum values in the database.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::NonProduction => "non_production",
        }
    }
}
