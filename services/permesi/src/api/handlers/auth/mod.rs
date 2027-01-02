//! Auth handlers and supporting modules.
//!
//! This module coordinates authentication (`OPAQUE`), session management, and
//! administrative elevation.
//!
//! Flow Overview:
//! - Password auth uses `OPAQUE` to establish sessions without exposing plaintext.
//! - MFA bootstrap/challenge sessions gate access when MFA is required or enabled.
//! - Recovery codes provide the only self-service MFA recovery path.
//! - PostgreSQL-backed counters enforce shared unauthenticated rate limits and
//!   encrypted single-use OPAQUE and `WebAuthn` exchanges work across replicas.
//!   Pending state is bounded, sealed and shared in PostgreSQL without a local fallback.
//!
//! ## Admin Rate Limiting
//!
//! Administrative endpoints (`/v1/auth/admin/*`) are strictly rate-limited to
//! prevent brute-force attacks on OpenBao tokens used for bootstrapping and elevation.
//!
//! - **Attempt Limit:** 3 attempts per user and 10 attempts per IP within 10 minutes.
//! - **Failure Cooldown:** 3 consecutive failures trigger a 15-minute cooldown.
//!
//! ## `OPAQUE` Seed (OpenBao KV v2)
//!
//! The server's `OPAQUE` state is derived from a 32-byte seed stored in OpenBao.
//! All instances of `permesi` must share this seed to ensure that user
//! registration records remain valid across the cluster.
//!
//! > **Warning:** Rotating this seed invalidates all existing user registrations.

pub(crate) mod activity;
pub(crate) mod admin;
pub(crate) mod admin_avatar_moderation;
mod admin_elevation;
pub(crate) mod admin_email_registration;
pub(crate) mod admin_flow_check;
pub(crate) mod admin_human_check;
pub(crate) mod admin_network_limits;
pub(crate) mod admin_passkey;
pub(crate) mod admin_passkey_trust;
mod admin_rate_limit;
pub(crate) mod admin_request_limits;
mod admin_storage;
pub(crate) mod admin_user_images;
pub(crate) mod admin_username;
pub(crate) mod authority_guard;
mod email_registration;
pub(crate) mod human_check;
mod known_browser;
pub(crate) mod mfa;
pub(crate) mod network_bans;
pub(crate) mod network_limits;
pub(crate) mod opaque;
pub(crate) mod operations;
pub(crate) mod passkey_reauth;
pub(crate) mod passkeys;
pub(crate) mod principal;
pub(crate) mod providers;
mod rate_limit;
pub(crate) mod registration;
pub(crate) mod security_notice;
pub(crate) mod session;
mod session_kind;
mod signup_binding;
mod state;
pub(crate) mod storage;
pub(crate) mod types;
mod utils;
pub(crate) mod verification;
mod zero_token;

pub use admin::{AdminConfig, AdminState};
pub(crate) use admin_storage::operator_enabled;
pub(crate) use rate_limit::Refusal;
pub(crate) use rate_limit::{RateLimitAction, RateLimitDecision, client_subject};
pub use rate_limit::{RateLimitConfig, RateLimiter, SubjectKey};
pub(crate) use session_kind::SessionKind;
pub use state::ResetWindow;
pub use state::{AuthConfig, AuthState, OpaqueState};
#[cfg(test)]
pub(crate) use utils::generate_session_token;
pub(crate) use utils::{
    Client, extract_client_ip, generate_verification_token, hash_session_token, normalize_email,
    valid_email,
};

#[cfg(test)]
mod tests;

/// How long a test may look for a request that should be waiting for a lock. It ends at once when the
/// request is there, so the limit only has to be longer than a slow machine needs.
#[cfg(test)]
pub(crate) const OBSERVED_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// Exercises the production atomic password lifecycle from cross-domain integration tests only.
#[cfg(test)]
pub(crate) async fn rotate_password_for_test(
    pool: &sqlx::PgPool,
    user: uuid::Uuid,
    record: &[u8],
) -> anyhow::Result<bool> {
    storage::rotate_password_and_clear_sessions(pool, user, record).await
}

/// Seeds a real limited session for cross-domain HTTP recovery regressions only.
#[cfg(test)]
pub(crate) async fn challenge_session_for_test(
    pool: &sqlx::PgPool,
    user: uuid::Uuid,
) -> anyhow::Result<String> {
    storage::insert_mfa_challenge_session(pool, user, 300).await
}
