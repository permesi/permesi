//! Request and response types of the application endpoints.

use crate::oauth::types::{ClientResponse, ClientType, IssuedSecret};
use serde::{Deserialize, Serialize};

/// Who may sign in when a person has no entry of their own.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Everyone,
    Assigned,
}

impl Access {
    pub const ALL: [Self; 2] = [Self::Everyone, Self::Assigned];

    /// The choice as an operator reads it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Everyone => "Anyone with an account",
            Self::Assigned => "Only people I add",
        }
    }

    /// What the choice means for people without an entry.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Everyone => {
                "Every person with an account here can sign in. You can block individual people."
            }
            Self::Assigned => {
                "Only people on this application's list can sign in. Everybody else is refused."
            }
        }
    }
}

/// The exception for one person, stronger than the rule of the application.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PersonStatus {
    Allowed,
    Blocked,
}

/// An application as operators see it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ApplicationResponse {
    pub id: String,
    pub name: String,
    pub access: Access,
    /// `aud` of its access tokens; the API of the application must check it.
    pub audience: String,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
}

impl ApplicationResponse {
    /// The issuer address a client is configured with. The server builds the audience from it.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.audience
            .strip_suffix(self.id.as_str())?
            .strip_suffix("/apps/")
    }
}

/// `access` has no default on purpose, on the server and here.
#[derive(Clone, Debug, Serialize)]
pub struct CreateApplicationRequest {
    pub name: String,
    pub access: Access,
    pub client: FirstClientRequest,
}

/// The client an application starts with.
#[derive(Clone, Debug, Serialize)]
pub struct FirstClientRequest {
    pub client_type: ClientType,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
}

/// Holds the only copy of a new secret, so it is not `Debug` and never stored.
#[derive(Clone, Deserialize)]
pub struct CreatedApplication {
    pub application: ApplicationResponse,
    pub client: ClientResponse,
    pub credential: Option<IssuedSecret>,
}

/// Omitted fields keep their value.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PatchApplicationRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

/// A person who is allowed or blocked individually.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ApplicationUser {
    pub user_id: String,
    pub email: String,
    pub status: PersonStatus,
    pub created_at: String,
}

/// A person whose consent for the application is valid.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ConnectedPerson {
    pub user_id: String,
    pub email: String,
    /// When the oldest valid consent was given, not the last use.
    pub connected_at: String,
}

/// Names a person by the address of their account.
#[derive(Clone, Debug, Serialize)]
pub struct AddPersonRequest {
    pub email: String,
    pub status: PersonStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct PutPersonRequest {
    pub status: PersonStatus,
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
