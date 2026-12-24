//! User self-service routes for personal account management, privacy, and security.
//!
//! This module is organized into:
//! - **Personal info** (`page.rs`): View and edit display name, language/locale, and private account details.
//! - **Security** (`security.rs`): Password, passkeys, two-factor authentication, recovery codes, and active sessions.
//! - **Connected apps** (`connected_apps.rs`): Review and revoke third-party application access.
//! - **Data & privacy** (`privacy.rs`): Clear visibility boundaries between private, shared, and public data.

pub(crate) mod connected_apps;
pub(crate) mod page;
pub(crate) mod privacy;
pub(crate) mod security;

pub(crate) use connected_apps::ConnectedAppsPage;
pub(crate) use page::MePage;
pub(crate) use privacy::DataPrivacyPage;
pub(crate) use security::MeSecurityPage;
