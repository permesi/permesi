//! Organization, project, environment, and application endpoints.
//!
//! Organizations are the tenant boundary, so every handler scopes by org slug
//! and derives authorization from org membership roles. We return 404 for
//! unauthorized access (including inactive memberships) to avoid exposing
//! resource existence, and we normalize slugs to stable URL-safe identifiers.
//! Environments are independent siblings directly owned by projects. Their tiers
//! classify resources without imposing creation order; each project may have zero
//! or one active production environment and any number of non-production environments.
//!
//! This module is split into small route-focused files plus a shared storage
//! layer so the HTTP surface stays easy to read and the SQL logic stays easy to
//! test. The handler modules only parse inputs and map the high-level flow,
//! while `storage` owns database queries and response shaping.
//!
//! Flow Overview:
//! 1) Authenticate via session cookie.
//! 2) Resolve the organization by slug and verify active membership.
//! 3) Enforce org-scoped roles for write operations.
//! 4) Perform scoped CRUD for projects, environments, and applications.

mod access;
pub(crate) mod activity;
pub(crate) mod admin;
pub(crate) mod applications;
pub(crate) mod capabilities;
pub(crate) mod environments;
pub(crate) mod oauth;
pub(crate) mod organizations;
pub(crate) mod projects;
mod slug;
mod storage;
pub(super) mod types;

const ORG_SLUG_MIN: usize = 3;
const ORG_SLUG_MAX: usize = 63;
const PROJECT_SLUG_MIN: usize = 3;
const PROJECT_SLUG_MAX: usize = 63;
const ENV_SLUG_MIN: usize = 2;
const ENV_SLUG_MAX: usize = 32;

/// Answer for a tenant name that [`name_is_valid`] refuses.
const INVALID_NAME: &str = "Name must contain at most 255 characters without controls.";

/// Applies the bounds of OAuth client names. Listings return many names at once, so an
/// unbounded one would let a single account make a small request cost any amount of memory.
fn name_is_valid(name: &str) -> bool {
    crate::oauth::client::validate_name(name).is_ok()
}

#[cfg(test)]
mod tests;
