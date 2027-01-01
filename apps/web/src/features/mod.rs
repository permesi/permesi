//! Domain-level frontend features (auth, users) and their shared logic. Routes
//! import these modules to keep view code focused while keeping security and API
//! handling in dedicated feature areas.

pub(crate) mod activity;
pub(crate) mod applications;
pub(crate) mod auth;
pub(crate) mod genesis;
pub(crate) mod machines;
pub(crate) mod me;
pub(crate) mod navigation;
pub(crate) mod oauth;
pub(crate) mod operator_passkey;
pub(crate) mod passkeys;
pub(crate) mod providers;
pub(crate) mod server_status;
pub(crate) mod users;
