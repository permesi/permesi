//! Passkey and hardware-key proofs backed by shared sealed PostgreSQL ceremonies.
//!
//! Flow Overview: begin binds library state to trusted origin/RP/user/session policy;
//! finish consumes it once before proof verification and persists permanent credentials
//! or issues authority. Replicas share the OpenBao seed; challenge storage has no local fallback.

/// Most passkeys, and most security keys, one account may hold. Every one is loaded for a
/// registration or a sign-in challenge, so the list has to stay whole and small.
pub(crate) const MAX_CREDENTIALS: i64 = 20;

pub(crate) mod exchange;
pub mod models;
pub mod passkey_repo;
pub mod passkeys;
pub mod repo;
pub mod service;

pub use models::*;
pub use passkey_repo::*;
pub use passkeys::*;
pub use repo::*;
pub use service::*;
