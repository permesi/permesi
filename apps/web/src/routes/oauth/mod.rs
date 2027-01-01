//! OAuth configuration console beneath application routes.
//!
//! Pages manage registrations and allow-lists only. Native dialogs confirm
//! destructive actions; API helpers enforce cookie handling and the backend
//! remains authoritative for every permission and validation decision.

mod clients;
pub(crate) mod common;
mod credentials;
mod detail;
pub(crate) mod outdated;
pub(super) mod reauth;
mod scopes;
mod sign_out_address;

pub(crate) use clients::ClientsPage;
pub(crate) use detail::ClientDetailPage;
pub(crate) use scopes::ScopesPage;
