//! OAuth registration and delegated-authority foundation, independent of session permissions.
//!
//! Applications belong to the instance; each owns multiple OAuth clients and a scope
//! registry. Client configuration is an upper bound on future delegation, never proof
//! that a user may access a resource. Protocol scopes have fixed server semantics.
//! Authorization Code + S256 PKCE, transaction-owned token issuance and rotating refresh
//! families use PostgreSQL state and OpenBao signing. OIDC metadata and shared OpenBao public keys are opt-in.
//!
//! Flow Overview:
//! Session-authenticated management requires an enabled platform operator before calling the
//! service. The service validates configuration, commits allow-lists atomically, and returns
//! registration records without credentials. Separate credential issuance returns plaintext
//! once; PostgreSQL serializes rotation and revocation across replicas. Authorization
//! independently reloads the active application and client, exact redirects, the person's
//! access, registry allow-lists and saved or explicit consent.
//!
//! Lock order: client advisory lock, then application, client and its credentials. After them each
//! flow keeps its own order: `/authorize` takes the request, scopes, then session and account; a
//! code takes the code, account, grant, then scopes; a refresh takes family, token, grant, then
//! scopes. Suspending or deleting an account locks it first, so one side can lose a deadlock or
//! wait too long. It rolls back; `/authorize` and `/token` then answer 503. Whoever
//! changes who may sign in takes the application exclusively and never a client advisory lock.

pub(crate) mod application;
pub mod authorization;
pub mod client;
pub mod config;
pub(crate) mod connections;
pub mod credentials;
pub mod grant;
pub(crate) mod locking;
pub(crate) mod logout;
pub(crate) mod machines;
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
