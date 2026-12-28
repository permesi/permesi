//! Client and wording for sign-in activity.
//!
//! Two lists share one record format: the caller's own activity, and the whole platform for
//! operators. The server decides what each may contain;
//! filters only narrow it. They carry IDs rather than email addresses because they are part of
//! the page address.

use crate::{
    app_lib::{AppError, get_json_with_credentials},
    features::oauth::paths::segment,
};
use serde::Deserialize;

/// Outcomes offered as a filter, with their labels.
pub const OUTCOMES: [(&str, &str); 4] = [
    ("success", "Successful"),
    ("failed", "Refused"),
    ("incomplete", "Not completed"),
    ("second_factor_required", "Second step needed"),
];

/// Which list to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Mine,
    Platform,
}

impl Source {
    fn api(self) -> &'static str {
        match self {
            Self::Mine => "/v1/me/activity",
            Self::Platform => "/v1/admin/activity",
        }
    }
}

/// Filters as they appear in the page address and in the API query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filters {
    pub account: String,
    pub application: String,
    pub outcome: String,
    pub from: String,
    pub to: String,
}

impl Filters {
    /// Reads known filters from the page address and ignores everything else in it.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let value = |name| lookup(name).unwrap_or_default().trim().to_owned();
        Self {
            account: value("account"),
            application: value("application"),
            outcome: value("outcome"),
            from: value("from"),
            to: value("to"),
        }
    }

    /// Builds an encoded query with only the filters in use, starting with `?` if any.
    pub fn query(&self, after: Option<&str>) -> String {
        let pairs = [
            ("account", self.account.as_str()),
            ("application", self.application.as_str()),
            ("outcome", self.outcome.as_str()),
            ("from", self.from.as_str()),
            ("to", self.to.as_str()),
            ("after", after.unwrap_or_default()),
        ];
        let query: Vec<String> = pairs
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| format!("{name}={}", segment(value)))
            .collect();
        if query.is_empty() {
            String::new()
        } else {
            format!("?{}", query.join("&"))
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Account {
    pub id: String,
    /// The current account email, when available.
    pub email: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Application {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Entry {
    pub kind: String,
    pub outcome: String,
    pub method: String,
    /// The name of the provider, when the method is one.
    #[serde(default)]
    pub provider_name: Option<String>,
    pub attempts: i32,
    pub created_at: String,
    pub last_at: String,
    pub ip_address: Option<String>,
    pub country: Option<String>,
    pub account: Option<Account>,
    pub application: Option<Application>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Page {
    pub items: Vec<Entry>,
    pub next_cursor: Option<String>,
}

impl Entry {
    /// Says what happened in one short line. Unknown values from a newer server stay readable.
    pub fn title(&self) -> String {
        match self.kind.as_str() {
            "login" => self.login_title(),
            "app_sign_in" if self.method == "existing_session" => format!(
                "Signed in to {} from an open Permesi session",
                self.application_name()
            ),
            "app_sign_in" => format!("Signed in to {}", self.application_name()),
            "password_reset" => "Password reset with an email link".to_owned(),
            "session_ended" => format!("Signed out {}", self.cause()),
            "app_access_revoked" => {
                format!(
                    "Access removed from {} {}",
                    self.application_name(),
                    self.cause()
                )
            }
            "provider_connected" => format!("Connected {}", self.method_name()),
            "provider_disconnected" => format!("Disconnected {}", self.method_name()),
            other => other.replace('_', " "),
        }
    }

    fn method_name(&self) -> &str {
        if let Some(name) = &self.provider_name {
            return name;
        }
        match self.method.as_str() {
            "password" => "password",
            "passkey" => "passkey",
            "totp" => "authenticator code",
            "security_key" => "security key",
            "recovery_code" => "recovery code",
            other => other,
        }
    }

    fn login_title(&self) -> String {
        let method = self.method_name();
        // A provider has a name, everything else is a thing.
        let provider = self.provider_name.is_some();
        let with = if provider {
            method.to_owned()
        } else {
            article(method)
        };
        match self.outcome.as_str() {
            "success" => format!("Signed in with {with}"),
            "second_factor_required" if provider => {
                format!("Confirmed by {method}, second step needed to sign in")
            }
            "second_factor_required" => format!("Correct {method}, second step needed to sign in"),
            "failed" if provider => format!("Refused sign-in with {method}"),
            "failed" => format!("Refused {method}"),
            _ => format!("Sign-in with {with} started but not completed"),
        }
    }

    fn application_name(&self) -> &str {
        self.application
            .as_ref()
            .map_or("all applications", |application| application.name.as_str())
    }

    fn cause(&self) -> &'static str {
        match self.method.as_str() {
            "user" => "by the account owner",
            "operator" => "by a platform operator",
            "application" => "by the application",
            "password_change" => "because the password changed",
            "recovery_code" => "because a recovery code was used",
            _ => "by a security rule",
        }
    }

    /// Short outcome shown as a badge.
    pub fn outcome_label(&self) -> &'static str {
        if self.kind != "login" && self.kind != "app_sign_in" {
            return "Done";
        }
        OUTCOMES
            .iter()
            .find(|(value, _)| *value == self.outcome)
            .map_or("Unknown", |(_, label)| label)
    }
}

fn article(noun: &str) -> String {
    let vowel = noun.starts_with(['a', 'e', 'i', 'o', 'u']);
    format!("{} {noun}", if vowel { "an" } else { "a" })
}

/// Reads one page. The server authorizes every request independently.
pub async fn load(
    source: Source,
    filters: &Filters,
    after: Option<&str>,
) -> Result<Page, AppError> {
    get_json_with_credentials(&format!("{}{}", source.api(), filters.query(after))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, outcome: &str, method: &str) -> Entry {
        Entry {
            kind: kind.to_owned(),
            outcome: outcome.to_owned(),
            method: method.to_owned(),
            provider_name: (method == "provider:example").then(|| "Example".to_owned()),
            attempts: 1,
            created_at: String::new(),
            last_at: String::new(),
            ip_address: None,
            country: None,
            account: None,
            application: None,
        }
    }

    #[test]
    fn titles_say_what_happened() {
        for (kind, outcome, method, expected) in [
            (
                "login",
                "success",
                "totp",
                "Signed in with an authenticator code",
            ),
            ("login", "failed", "passkey", "Refused passkey"),
            (
                "login",
                "incomplete",
                "password",
                "Sign-in with a password started but not completed",
            ),
            (
                "app_access_revoked",
                "success",
                "password_change",
                "Access removed from all applications because the password changed",
            ),
            (
                "login",
                "success",
                "provider:example",
                "Signed in with Example",
            ),
            (
                "login",
                "failed",
                "provider:example",
                "Refused sign-in with Example",
            ),
            (
                "provider_connected",
                "success",
                "provider:example",
                "Connected Example",
            ),
            ("something_new", "success", "x", "something new"),
        ] {
            assert_eq!(entry(kind, outcome, method).title(), expected);
        }
    }

    #[test]
    fn titles_say_when_an_app_sign_in_needed_no_login() {
        let mut entry = entry("app_sign_in", "success", "existing_session");
        entry.application = Some(Application {
            id: String::new(),
            name: "Shop".to_owned(),
        });
        assert_eq!(
            entry.title(),
            "Signed in to Shop from an open Permesi session"
        );
        entry.method = "new_session".to_owned();
        assert_eq!(entry.title(), "Signed in to Shop");
    }

    #[test]
    fn filters_encode_values_and_skip_empty_ones() {
        assert_eq!(Filters::default().query(None), "");
        let filters = Filters::from_lookup(|name| match name {
            "account" => Some("a&outcome=success".to_owned()),
            "outcome" => Some(" failed ".to_owned()),
            "after" => Some("ignored".to_owned()),
            _ => None,
        });
        assert_eq!(
            filters.query(Some("next")),
            "?account=a%26outcome%3Dsuccess&outcome=failed&after=next"
        );
    }
}
