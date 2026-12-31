//! Requests and wording for signing in with an outside provider such as Google.
//!
//! Flow Overview: a page asks the server for the provider's address, and the browser leaves this
//! site for it. The provider returns to the server, not to this app; the server then opens the
//! sign-in or security page with `provider=done` or a fixed `provider_error`. Neither value proves
//! anything: the page always asks the server who is signed in. No code, state or secret of the
//! round trip ever reaches this app.

mod domain;
pub mod servers;

use crate::{
    app_lib::{
        AppError,
        api::{
            delete_json_with_headers_with_credentials, get_json_with_credentials, get_public_json,
            post_json_with_headers_with_credentials,
            post_json_with_headers_with_credentials_response, put_json_with_credentials,
        },
    },
    features::oauth::paths::{ApplicationPaths, segment},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// A provider as the server describes it. This app knows none by name, so a server can offer new
/// ones without a change here.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Provider {
    /// Its part of addresses.
    #[serde(rename = "provider")]
    pub id: String,
    /// The name people know.
    pub name: String,
    icon: String,
    /// Whether somebody without an account here can come in with it. Only the public list says it.
    #[serde(default)]
    pub accepts_new_people: bool,
}

impl Provider {
    /// The icon for an image. Nothing but a picture that is part of the answer is ever shown, so
    /// the page asks no other server for it.
    pub fn icon(&self) -> Option<String> {
        self.icon
            .starts_with("data:image/svg+xml;base64,")
            .then(|| self.icon.clone())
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
    NoNewPeople,
    Unverified,
    CheckNeeded,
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
                "no_new_people" => Failure::NoNewPeople,
                "unverified_address" => Failure::Unverified,
                "check_needed" => Failure::CheckNeeded,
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
            Self::NoNewPeople => {
                "This provider accepts no new people here. If you have an account, sign in another way and connect it under Security. Otherwise try another provider."
            }
            Self::Unverified => {
                "The provider did not verify your email address. Verify it there and allow sharing, or try another provider."
            }
            Self::NotConnected => {
                "This account isn't connected or can't sign in here. Sign in another way and connect it under Security. Otherwise ask the person who runs this site."
            }
            Self::CheckNeeded => {
                "You are new here. Continue with the same account once more and confirm that you are human. Then your account is created."
            }
            Self::Taken => {
                "It is already connected to another account here. Disconnect it there first."
            }
            Self::Reauthenticate => {
                "Your last sign-in was a while ago. Connect again and confirm that it is you."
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
    #[serde(flatten)]
    pub provider: Provider,
    pub enabled: bool,
    pub connected: bool,
    pub connected_at: Option<String>,
    pub last_used_at: Option<String>,
}

/// A provider as operators see it. The server never sends the secret.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Settings {
    #[serde(flatten)]
    pub provider: Provider,
    pub enabled: bool,
    pub client_id: Option<String>,
    pub has_secret: bool,
    pub redirect_uri: String,
    /// What the provider is and whom it is for.
    pub summary: String,
    /// How to register this server there, step by step.
    pub setup: Vec<String>,
    /// Where the registration starts, if that is the same for everybody.
    pub console: Option<String>,
    /// Whether the provider's own server has to be entered.
    pub asks_address: bool,
    /// The stored server, or the usual one as a suggestion.
    pub address: Option<String>,
    /// Only providers that host addresses can offer lists and company settings.
    #[serde(default)]
    pub entry_modes: Vec<NewPeople>,
    /// Who may come in without registering. Absent for a provider that confirms no addresses.
    #[serde(default)]
    pub entry: Option<Entry>,
    /// Who may sign up at this server, which also counts for new people of a provider.
    #[serde(default)]
    pub signup: Option<Signup>,
    /// Only for a server that operators added.
    #[serde(default)]
    pub custom: Option<servers::Custom>,
}

impl Settings {
    /// The domains an added server may confirm. None for a built-in provider, which knows its own.
    pub fn domains(&self) -> Option<Vec<String>> {
        let custom = self.custom.as_ref()?;
        Some(custom.domains.iter().map(|one| one.name.clone()).collect())
    }

    /// A provider can offer instance and application rules only if the server offers listed entry.
    pub fn supports_rules(&self) -> bool {
        self.entry_modes.contains(&NewPeople::Listed)
    }
}

/// The signup setting of the server.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Signup {
    pub mode: SignupMode,
    pub allowed_domains: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    Public,
    Restricted,
    Closed,
}

impl Signup {
    /// What it means for new people when anyone may come in with a provider.
    pub fn note(&self) -> String {
        match self.mode {
            SignupMode::Public => "Signup of this server is open, so it adds no limit.".to_owned(),
            SignupMode::Restricted => format!(
                "Signup is restricted to {}.",
                self.allowed_domains.join(", ")
            ),
            SignupMode::Closed => "Signup is closed. Choosing Anyone will not open it.".to_owned(),
        }
    }
}

/// Who may come in with a provider without registering first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NewPeople {
    Nobody,
    Listed,
    Anyone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Entry {
    pub new_people: NewPeople,
    /// How long people of a company stay signed in before the company has to confirm them again.
    pub company_hours: u16,
}

/// An address or a company that may come in without registering.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct EntryRule {
    pub id: String,
    pub provider: String,
    pub kind: RuleKind,
    pub value: String,
    /// Whether somebody came in with this address. The rule belongs to them from then on.
    pub used: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Address,
    Domain,
}

impl EntryRule {
    /// The rule as an operator types it.
    pub fn label(&self) -> String {
        match self.kind {
            RuleKind::Address => self.value.clone(),
            RuleKind::Domain => format!("@{}", self.value),
        }
    }
}

/// Where rules belong: to a provider for the whole instance, or to one application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleOwner {
    Provider(String),
    Application(ApplicationPaths),
}

impl RuleOwner {
    fn api(&self) -> String {
        match self {
            Self::Provider(id) => format!("/v1/admin/providers/{}/rules", segment(id)),
            Self::Application(paths) => format!("{}/rules", paths.api()),
        }
    }

    /// Everything a new rule needs. For a provider, the address of the request names it.
    fn wanted(&self, provider: &str, value: &str) -> serde_json::Value {
        match self {
            Self::Provider(_) => json!({ "value": value }),
            Self::Application(_) => json!({ "provider": provider, "value": value }),
        }
    }
}

/// The wanted settings. `Debug` is left out because of the secret.
#[derive(Clone, Serialize)]
pub struct Change {
    pub enabled: bool,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<Entry>,
}

/// Providers anybody can sign in with here.
pub async fn available() -> Result<Vec<Provider>, AppError> {
    get_public_json::<ProviderList>("/v1/auth/providers")
        .await
        .map(|list| list.providers)
}

/// What to tell the server about a sign-in that starts.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Login {
    /// The server said that this person is new and has to pass the human check.
    pub new_account: bool,
    /// Token of that check, once it is passed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
    /// The application's wish for this provider, which is used up by this start.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub wish: Option<Wish>,
}

/// Names an authorization that waits for a provider, with the proof from its [`Choice`].
#[derive(Clone, Debug, Serialize)]
pub struct Wish {
    pub oauth_request: String,
    pub oauth_csrf: String,
}

/// What the server says about the provider an application asked for.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Choice {
    /// Nothing is left to choose.
    Normal,
    /// Somebody has to sign in, also when a session is still open.
    SignIn,
    /// Nobody is signed in, so the page opens the provider by itself.
    Start { provider: String, csrf: String },
    /// Somebody is signed in and says how to go on.
    Choose {
        provider: String,
        account: String,
        csrf: String,
    },
}

const CHOICE: &str = "/v1/auth/authorization-provider";

/// Reads what is left to choose for a pending authorization.
pub async fn choice(request: &str) -> Result<Choice, AppError> {
    get_json_with_credentials(&format!("{CHOICE}?request_id={}", segment(request))).await
}

/// Continues with the shown account, or gives up the wish for the provider without `stay`.
pub async fn decide(wish: &Wish, stay: bool) -> Result<(), AppError> {
    let decision = if stay { "continue" } else { "dismiss" };
    let body =
        json!({"request_id": wish.oauth_request, "csrf": wish.oauth_csrf, "decision": decision});
    post_json_with_headers_with_credentials(CHOICE, &body, &[]).await
}

/// Starts to sign in and returns where to go. The answer sets the cookie that the return needs.
pub async fn start_login(
    provider: &str,
    login: &Login,
    zero_token: &str,
) -> Result<String, AppError> {
    let headers = [("X-Permesi-Zero-Token".to_owned(), zero_token.to_owned())];
    let path = format!("/v1/auth/provider/{}/login", segment(provider));
    let answer: Redirect =
        post_json_with_headers_with_credentials_response(&path, login, &headers).await?;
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
    format!("/v1/me/providers/{}", provider.id)
}

/// Settings of every provider this server supports, for operators.
pub async fn settings() -> Result<Vec<Settings>, AppError> {
    get_json_with_credentials("/v1/admin/providers").await
}

pub async fn change(provider: &Provider, change: &Change) -> Result<Settings, AppError> {
    put_json_with_credentials(&format!("/v1/admin/providers/{}", provider.id), change).await
}

/// The rules of a provider or an application, newest first.
pub async fn rules(owner: &RuleOwner) -> Result<Vec<EntryRule>, AppError> {
    get_json_with_credentials(&owner.api()).await
}

/// Lets an address or a company in. The server knows which ones the provider can confirm.
pub async fn add_rule(
    owner: &RuleOwner,
    provider: &str,
    value: &str,
) -> Result<EntryRule, AppError> {
    let wanted = owner.wanted(provider, value);
    post_json_with_headers_with_credentials_response(&owner.api(), &wanted, &[]).await
}

/// Removes a rule. Whoever has no other way in is signed out.
pub async fn remove_rule(owner: &RuleOwner, rule: &str) -> Result<(), AppError> {
    let path = format!("{}/{}", owner.api(), segment(rule));
    delete_json_with_headers_with_credentials(&path, &[]).await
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
        for (code, failure) in [
            ("no_new_people", Failure::NoNewPeople),
            ("unverified_address", Failure::Unverified),
            ("not_connected", Failure::NotConnected),
        ] {
            assert_eq!(read("provider_error", code), Some(Outcome::Failed(failure)));
            assert!(failure.message().contains("another"));
        }
        assert_eq!(read("provider", "done"), Some(Outcome::Done));
        assert_eq!(read("provider", "other"), None);
        assert_eq!(read("something", "done"), None);
        assert_eq!(
            read("provider_error", "taken"),
            Some(Outcome::Failed(Failure::Taken))
        );
        assert_eq!(
            read("provider_error", "check_needed"),
            Some(Outcome::Failed(Failure::CheckNeeded))
        );
        assert_eq!(
            read("provider_error", "<b>call this number</b>"),
            Some(Outcome::Failed(Failure::Other))
        );
    }

    #[test]
    fn provider_shows_only_a_picture_from_the_answer() -> Result<(), serde_json::Error> {
        let read = |icon: &str| {
            serde_json::from_value::<Provider>(json!({"provider":"x","name":"X","icon":icon}))
        };
        assert!(read("data:image/svg+xml;base64,PHN2Zy8+")?.icon().is_some());
        for icon in [
            "https://example.test/x.svg",
            "javascript:x",
            "data:text/html,x",
            "",
        ] {
            assert_eq!(read(icon)?.icon(), None, "{icon}");
        }
        Ok(())
    }

    #[test]
    fn change_sends_no_empty_secret() -> Result<(), serde_json::Error> {
        let change = Change {
            enabled: true,
            client_id: "id".to_owned(),
            address: None,
            client_secret: None,
            entry: None,
        };
        assert_eq!(
            serde_json::to_value(change)?,
            json!({"enabled":true,"client_id":"id"})
        );
        Ok(())
    }
}
