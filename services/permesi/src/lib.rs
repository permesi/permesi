//! # Permesi (Core IAM & OIDC Authority)
//!
//! `permesi` is the core identity and access management authority. It handles
//! `OPAQUE`-based authentication, user session management, and sign-in for applications.
//!
//! ## Applications
//!
//! One instance serves one group of people. Its applications belong to the instance and are
//! managed by platform operators only. Each application has its own clients, optional scopes, its
//! own access-token audience, and a rule who may sign in: everyone, or only assigned people.
//! People have one account, and so one user ID, for all applications of an instance.
//!
//! ## Authentication (`OPAQUE`)
//!
//! Authentication uses the **`OPAQUE`** password-authenticated key exchange (PAKE) protocol.
//! Passwords never leave the client; the database only stores an `OPAQUE` registration record.
//!
//! All sensitive authentication `POST` requests require a **Genesis Zero Token** for
//! additional rate-limiting and abuse protection, verified offline via a `PASERK` keyset.
//!
//! ## Authorization
//!
//! Managing applications requires an enabled platform operator with a full session, checked again
//! inside every write. Whether a person may use an application is decided from the database at
//! consent, code redemption, refresh and `UserInfo`, never from what a client sends.

pub mod api;
pub mod cli;
pub mod oauth;
pub mod openbao;
pub(crate) mod outbound;
pub mod public_identity;
pub mod tls;
pub mod totp;
pub mod webauthn;

#[allow(clippy::doc_markdown, clippy::needless_raw_string_hashes)]
pub mod built_info {
    include!(concat!(env!("OUT_DIR"), "/built.rs"));
}

pub const GIT_COMMIT_HASH: &str = match built_info::FALLBACK_GIT_COMMIT_HASH {
    Some(hash) => hash,
    None => match built_info::GIT_COMMIT_HASH {
        Some(hash) => hash,
        None => "unknown",
    },
};

pub const APP_USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"),);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_git_commit_hash_format() {
        if GIT_COMMIT_HASH == "unknown" {
            // Acceptable in non-git build environments
            return;
        }
        // Should be a hex string (full SHA-1 is 40 chars, but could be short)
        assert!(
            GIT_COMMIT_HASH.chars().all(|c| c.is_ascii_hexdigit()),
            "GIT_COMMIT_HASH should be a hex string, got: {GIT_COMMIT_HASH}"
        );
        assert!(
            GIT_COMMIT_HASH.len() >= 7,
            "GIT_COMMIT_HASH should be at least 7 characters long, got: {GIT_COMMIT_HASH}"
        );
    }

    #[test]
    fn test_app_user_agent_format() {
        assert!(APP_USER_AGENT.starts_with(env!("CARGO_PKG_NAME")));
        assert!(APP_USER_AGENT.contains(env!("CARGO_PKG_VERSION")));
    }
}
