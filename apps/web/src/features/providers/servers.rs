//! `OpenID` Connect servers that operators add beside the built-in providers.
//!
//! Flow Overview: the server reads what an address says about itself and returns it with a digest.
//! The operator looks at the addresses, enters the registration and sends the digest back, so
//! that only what was looked at is stored. Later addresses change the same way, after another
//! check. The client secret goes out once and never comes back.
//!
//! Every refusal has a code. The texts for them are here, because they say what to do on these
//! pages; what the other server answered is never shown. The checks here only save a request:
//! the server decides.

use super::{Change, Entry, Provider, Settings};
use crate::{
    app_lib::{
        AppError,
        api::{
            delete_json_with_headers_with_credentials,
            post_json_with_headers_with_credentials_response, put_json_with_credentials,
        },
    },
    features::oauth::paths::segment,
};
use serde::Serialize;

pub use super::domain::*;

/// A server to add. `Debug` is left out because of the secret.
#[derive(Clone, Serialize)]
pub struct NewServer {
    pub provider: String,
    pub name: String,
    pub address: String,
    pub digest: String,
    pub client_id: String,
    pub client_secret: String,
    pub enabled: bool,
    pub domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<Entry>,
    pub initial_rules: Vec<String>,
}

/// Changed settings of an added server. A missing field keeps what is stored.
#[derive(Clone, Serialize)]
pub struct ServerChange {
    #[serde(flatten)]
    pub settings: Change,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The complete list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    /// Takes over the addresses of the check that returned it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// The state this is based on. The server refuses it if somebody changed that meanwhile.
    pub revision: String,
}

#[derive(Serialize)]
struct Check<'a> {
    address: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<&'a str>,
}

/// Reads what a server says about itself. `provider` names the stored one when it is checked again.
pub async fn check(address: &str, provider: Option<&str>) -> Result<Checked, AppError> {
    let body = Check { address, provider };
    post_json_with_headers_with_credentials_response("/v1/admin/providers/check", &body, &[]).await
}

pub async fn create(server: &NewServer) -> Result<Settings, AppError> {
    post_json_with_headers_with_credentials_response("/v1/admin/providers", server, &[]).await
}

pub async fn change(provider: &Provider, change: &ServerChange) -> Result<Settings, AppError> {
    put_json_with_credentials(&path(provider), change).await
}

/// Removes a server that is turned off and that nothing depends on.
pub async fn remove(provider: &Provider) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&path(provider), &[]).await
}

fn path(provider: &Provider) -> String {
    format!("/v1/admin/providers/{}", segment(&provider.id))
}

/// The code of a refusal.
pub fn code(error: &AppError) -> Option<&str> {
    match error {
        AppError::Http { code, .. } => code.as_deref(),
        _ => None,
    }
}

/// What to do about a failed request.
pub fn explain(error: &AppError) -> String {
    code(error).and_then(text).map_or_else(
        || error.friendly_message("That didn't work. Try again in a moment."),
        str::to_owned,
    )
}
