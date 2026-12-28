//! Requests and wording for signing in with an outside provider such as Google.
//!
//! Flow Overview: a page asks the server for the provider's address, and the browser leaves this
//! site for it. The provider returns to the server, not to this app; the server then opens the
//! sign-in or security page with `provider=done` or a fixed `provider_error`. Neither value proves
//! anything: the page always asks the server who is signed in. No code, state or secret of the
//! round trip ever reaches this app.

use crate::app_lib::{
    AppError,
    api::{
        delete_json_with_headers_with_credentials, get_json_with_credentials, get_public_json,
        post_json_with_headers_with_credentials_response, put_json_with_credentials,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// A provider by the name the server uses. A newer server may know more of them.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Provider(String);

impl Provider {
    /// The name people know.
    pub fn label(&self) -> &str {
        match self.0.as_str() {
            "google" => "Google",
            other => other,
        }
    }

    pub fn name(&self) -> &str {
        &self.0
    }
}

/// How a round trip ended, as the page's address says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Failed(Failure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    NotConnected,
    Taken,
    Reauthenticate,
    PasswordNeeded,
    Unavailable,
    Other,
}

impl Outcome {
    /// Reads the two known parameters. Anybody can write an address, so an unknown value only
    /// ever shows a general message.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Option<Self> {
        if let Some(error) = lookup("provider_error") {
            return Some(Self::Failed(match error.as_str() {
                "cancelled" => Failure::Cancelled,
                "not_connected" => Failure::NotConnected,
                "taken" => Failure::Taken,
                "reauthenticate" => Failure::Reauthenticate,
                "password_needed" => Failure::PasswordNeeded,
                "unavailable" => Failure::Unavailable,
                _ => Failure::Other,
            }));
        }
        (lookup("provider").as_deref() == Some("done")).then_some(Self::Done)
    }
}

impl Failure {
    /// What to tell the person, and what they can do.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "You cancelled. Nothing was changed.",
            Self::NotConnected => {
                "This account can't be used to sign in here. Sign in with your passkey or password, then connect it under Security."
            }
            Self::Taken => {
                "It is already connected to another account here. Disconnect it there first."
            }
            Self::Reauthenticate => {
                "Your last sign-in was a while ago. Connect again and verify your password."
            }
            Self::PasswordNeeded => {
                "Your account needs a second factor. Sign in with your passkey or password to set it up."
            }
            Self::Unavailable => "This isn't available right now. Try again in a moment.",
            Self::Other => "That didn't work, or took too long. Please try again.",
        }
    }
}

#[derive(Deserialize)]
struct ProviderList {
    providers: Vec<Provider>,
}

#[derive(Deserialize)]
struct Redirect {
    url: String,
}

/// A provider as the owner of the account sees it.
#[derive(Clone, Debug, Deserialize)]
pub struct Connection {
    pub provider: Provider,
    pub enabled: bool,
    pub connected: bool,
    pub connected_at: Option<String>,
    pub last_used_at: Option<String>,
}

/// A provider as operators see it. The server never sends the secret.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Settings {
    pub provider: Provider,
    pub enabled: bool,
    pub client_id: Option<String>,
    pub has_secret: bool,
    pub redirect_uri: String,
}

/// The wanted settings. `Debug` is left out because of the secret.
#[derive(Clone, Serialize)]
pub struct Change {
    pub enabled: bool,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

/// Providers anybody can sign in with here.
pub async fn available() -> Result<Vec<Provider>, AppError> {
    get_public_json::<ProviderList>("/v1/auth/providers")
        .await
        .map(|list| list.providers)
}

/// Starts to sign in and returns where to go. The answer sets the cookie that the return needs.
pub async fn start_login(provider: &Provider, zero_token: &str) -> Result<String, AppError> {
    let headers = [("X-Permesi-Zero-Token".to_owned(), zero_token.to_owned())];
    let path = format!("/v1/auth/provider/{}/login", provider.name());
    let answer: Redirect =
        post_json_with_headers_with_credentials_response(&path, &json!({}), &headers).await?;
    Ok(answer.url)
}

/// Providers of the signed-in account.
pub async fn mine() -> Result<Vec<Connection>, AppError> {
    get_json_with_credentials("/v1/me/providers").await
}

/// Starts to connect a provider and returns where to go.
pub async fn connect(provider: &Provider) -> Result<String, AppError> {
    let answer: Redirect =
        post_json_with_headers_with_credentials_response(&own(provider), &json!({}), &[]).await?;
    Ok(answer.url)
}

pub async fn disconnect(provider: &Provider) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&own(provider), &[]).await
}

fn own(provider: &Provider) -> String {
    format!("/v1/me/providers/{}", provider.name())
}

/// Settings of every provider this server supports, for operators.
pub async fn settings() -> Result<Vec<Settings>, AppError> {
    get_json_with_credentials("/v1/admin/providers").await
}

pub async fn change(provider: &Provider, change: &Change) -> Result<Settings, AppError> {
    put_json_with_credentials(&format!("/v1/admin/providers/{}", provider.name()), change).await
}

/// Leaves this site for the provider. Only an HTTPS address is opened.
pub fn leave(url: &str) -> Result<(), AppError> {
    let failed = || AppError::Config("The provider's address could not be opened.".to_owned());
    if !url.starts_with("https://") {
        return Err(failed());
    }
    let window = web_sys::window().ok_or_else(failed)?;
    window.location().assign(url).map_err(|_| failed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_reads_only_known_values() {
        let read = |name: &'static str, value: &'static str| {
            Outcome::from_lookup(move |asked| (asked == name).then(|| value.to_owned()))
        };
        assert_eq!(read("provider", "done"), Some(Outcome::Done));
        assert_eq!(read("provider", "other"), None);
        assert_eq!(read("something", "done"), None);
        assert_eq!(
            read("provider_error", "taken"),
            Some(Outcome::Failed(Failure::Taken))
        );
        assert_eq!(
            read("provider_error", "<b>call this number</b>"),
            Some(Outcome::Failed(Failure::Other))
        );
    }

    #[test]
    fn change_sends_no_empty_secret() -> Result<(), serde_json::Error> {
        let change = Change {
            enabled: true,
            client_id: "id".to_owned(),
            client_secret: None,
        };
        assert_eq!(
            serde_json::to_value(change)?,
            json!({"enabled":true,"client_id":"id"})
        );
        Ok(())
    }
}
