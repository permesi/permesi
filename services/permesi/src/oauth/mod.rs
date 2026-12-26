//! OAuth registration and delegated-authority foundation, independent of session permissions.
//!
//! Applications remain tenant resources; each owns multiple OAuth clients and a scope
//! registry. Client configuration is an upper bound on future delegation, never proof
//! that a user may access a resource. Protocol scopes have fixed server semantics.
//! Authorization Code + S256 PKCE, transaction-owned token issuance and rotating refresh
//! families use PostgreSQL state and OpenBao signing. OIDC metadata and shared OpenBao public keys are opt-in.
//!
//! Flow Overview:
//! Session-authenticated management resolves active organization membership and the
//! complete application ancestry before calling the service. The service validates
//! configuration, commits allow-lists atomically, and returns registration records without
//! credentials. Separate credential issuance returns plaintext once after owner/admin
//! authorization; PostgreSQL serializes rotation and revocation across replicas. Authorization independently reloads active client ancestry, exact
//! redirects, tenant membership, registry allow-lists and saved/explicit consent.

pub mod authorization;
pub mod client;
pub mod config;
pub mod credentials;
pub mod grant;
pub(crate) mod locking;
pub mod oidc;
pub mod redirect_uri;
pub mod scope;
pub(crate) mod service;
pub mod tokens;
pub(crate) mod userinfo;

/// Most redirect URIs, and most scopes, one client may have.
pub(crate) const MAX_CLIENT_ENTRIES: usize = 100;

/// Configuration validation failure with a stable message and no submitted values.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{0}")]
pub struct ValidationError(pub(crate) &'static str);
