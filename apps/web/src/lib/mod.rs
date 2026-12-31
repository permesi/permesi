//! Shared frontend utilities for API access, configuration, errors, and build metadata.
//!
//! ## Core Authentication Flows
//!
//! ### Signup & Email Verification
//!
//! 1. **Start:** The client fetches a Genesis Zero Token and POSTs to `/v1/auth/opaque/signup/start`.
//! 2. **Finish:** After receiving the `OPAQUE` response, the client fetches a new Zero Token and POSTs to `/v1/auth/opaque/signup/finish`.
//! 3. **Verification:** The user clicks a link (fragment-based token) which the frontend consumes via `/v1/auth/verify-email`.
//!
//! ### Password Reset
//!
//! 1. **Request:** The client fetches a Zero Token and POSTs the address to `/v1/auth/opaque/password-reset/request`. Every accepted request is acknowledged alike.
//! 2. **Link:** The mailed link carries a fragment-based token. The frontend moves it into memory, clears the fragment and sends nothing until the user confirms a new password.
//! 3. **Ceremony:** `/v1/auth/opaque/password-reset/start` returns the `OPAQUE` response and the account's canonical identifier; `/finish` uploads the new record. Each call uses a fresh Zero Token.
//! 4. **Sign-in:** No session is created. The user signs in normally, including any second factor.
//!
//! ### Admin Elevation (Step-up)
//!
//! Platform operators must elevate their session to access administrative routes.
//! 1. **Claim:** The operator provides an OpenBao token at `/console/admin/claim`.
//! 2. **Exchange:** The API validates the OpenBao token, records a short-lived elevation
//!    for the current session and returns its expiry.
//! 3. **Usage:** The session cookie authorizes elevated admin routes such as
//!    `/v1/auth/admin/infra`; the frontend keeps only the expiry, in memory.
//!
//! Centralizing these helpers keeps network behavior consistent and avoids duplicated
//! logic in routes and features. These utilities do not handle secrets directly, but
//! callers must still avoid logging sensitive data.

pub(crate) mod api;
#[allow(clippy::doc_markdown, clippy::needless_raw_string_hashes)]
pub(crate) mod built_info {
    include!(concat!(env!("OUT_DIR"), "/built.rs"));
}
pub(crate) mod config;
pub(crate) mod errors;
pub(crate) mod puzzle;
pub(crate) mod theme;
pub(crate) mod version;

pub(crate) const GIT_COMMIT_HASH: &str = match built_info::GIT_COMMIT_HASH {
    Some(hash) => hash,
    None => "unknown",
};

/// Address of a guide in this repository, as it was when this web app was built. A link to `main`
/// would miss guides that are not released yet and describe a newer version later.
pub(crate) fn guide_url(path: &str) -> String {
    let version = built_info::GIT_COMMIT_HASH.unwrap_or("main");
    format!("https://github.com/permesi/permesi/blob/{version}/{path}")
}

pub(crate) use api::{
    RawBaseResponse, delete_json_with_headers_with_credentials, get_json_with_base,
    get_json_with_credentials, get_optional_json_with_credentials, get_public_json,
    get_text_with_base, post_empty_with_credentials, post_json_with_headers,
    post_json_with_headers_response, post_json_with_headers_with_credentials,
    post_json_with_headers_with_credentials_response,
};
pub(crate) use errors::AppError;

/// One page of a listing; `next_cursor` goes back as `after` and is absent on the last page.
#[derive(Clone, Debug, serde::Deserialize)]
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) next_cursor: Option<String>,
}

impl<T> Page<T> {
    /// Number of rows for a summary; a plus sign says that more pages follow.
    pub(crate) fn count_label(&self) -> String {
        let more = if self.next_cursor.is_some() { "+" } else { "" };
        format!("{}{more}", self.items.len())
    }
}
