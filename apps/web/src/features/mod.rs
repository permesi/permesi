//! Domain-level frontend features (auth, users) and their shared logic. Routes
//! import these modules to keep view code focused while keeping security and API
//! handling in dedicated feature areas.

pub(crate) mod activity;
pub(crate) mod admin_tenants;
pub(crate) mod auth;
pub(crate) mod me;
pub(crate) mod navigation;
pub(crate) mod oauth;
pub(crate) mod orgs;
pub(crate) mod passkeys;
pub(crate) mod users;
