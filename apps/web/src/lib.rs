//! Browser-independent application/OAuth console contracts and state transitions.
//!
//! Keeping these helpers outside the wasm entrypoint makes route generation,
//! serialization, and configuration edits testable on the host. They confer no
//! authority; session and operator checks remain enforced by the backend.

#[path = "features/oauth/domain.rs"]
pub mod oauth;

#[path = "features/navigation.rs"]
pub mod navigation;

#[path = "features/applications/types.rs"]
pub mod applications_types;

#[path = "features/machines/domain.rs"]
pub mod machines;

#[path = "features/me/types.rs"]
pub mod me_types;

#[path = "features/auth/authorization.rs"]
pub mod authorization;

#[path = "features/genesis/domain.rs"]
pub mod genesis;

#[path = "features/providers/domain.rs"]
pub mod provider_servers;

#[path = "features/dashboard/domain.rs"]
pub mod dashboard;

#[path = "lib/config.rs"]
pub mod config;

#[path = "lib/errors.rs"]
pub mod errors;

#[path = "lib/version.rs"]
pub mod version;

#[cfg(test)]
#[path = "lib/published_api.rs"]
mod published_api;
