//! Centralized application paths for navigation and management requests.
//!
//! Every dynamic value is encoded as one path segment. Public client identifiers
//! are passed explicitly; internal client row IDs are never used by this helper.

use std::fmt::Write;

/// Adds the position of a page to a collection path; the first page needs none.
#[must_use]
pub fn page_path(path: &str, after: Option<&str>) -> String {
    after.map_or_else(
        || path.to_owned(),
        |after| format!("{path}?after={}", segment(after)),
    )
}

/// The application collection endpoint.
pub const APPLICATIONS_API: &str = "/v1/applications";

/// The application list in the console.
pub const APPLICATIONS: &str = "/console/applications";

/// Console routes and API paths of one application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationPaths {
    pub application: String,
}

impl ApplicationPaths {
    #[must_use]
    pub fn new(id: &str) -> Self {
        Self {
            application: id.to_owned(),
        }
    }

    /// Returns the application overview route.
    #[must_use]
    pub fn console(&self) -> String {
        format!("{APPLICATIONS}/{}", segment(&self.application))
    }

    /// Returns the route that shows who may sign in.
    #[must_use]
    pub fn people(&self) -> String {
        format!("{}/people", self.console())
    }

    /// Returns the sign-in activity narrowed to this application.
    #[must_use]
    pub fn activity(&self) -> String {
        format!(
            "/console/admin/activity?application={}",
            segment(&self.application)
        )
    }

    /// Returns the client collection console route.
    #[must_use]
    pub fn clients(&self) -> String {
        format!("{}/clients", self.console())
    }

    /// Returns a client detail route using its public OAuth identifier.
    #[must_use]
    pub fn client(&self, client_id: &str) -> String {
        format!("{}/{}", self.clients(), segment(client_id))
    }

    /// Returns the delegated scope registry console route.
    #[must_use]
    pub fn scopes(&self) -> String {
        format!("{}/scopes", self.console())
    }

    /// Returns the client collection management endpoint.
    #[must_use]
    pub fn clients_api(&self) -> String {
        format!("{}/clients", self.api())
    }

    /// Returns a client management endpoint using its public identifier.
    #[must_use]
    pub fn client_api(&self, client_id: &str) -> String {
        format!("{}/{}", self.clients_api(), segment(client_id))
    }

    /// Returns the redirect replacement/inspection endpoint.
    #[must_use]
    pub fn redirects_api(&self, client_id: &str) -> String {
        format!("{}/redirect-uris", self.client_api(client_id))
    }

    /// Returns the client delegated scope replacement/inspection endpoint.
    #[must_use]
    pub fn client_scopes_api(&self, client_id: &str) -> String {
        format!("{}/scopes", self.client_api(client_id))
    }

    /// Returns the confidential credential metadata/creation endpoint.
    #[must_use]
    pub fn secrets_api(&self, client_id: &str) -> String {
        format!("{}/secrets", self.client_api(client_id))
    }

    /// Returns a credential revocation endpoint without allowing path traversal.
    #[must_use]
    pub fn secret_api(&self, client_id: &str, secret_id: &str) -> String {
        format!("{}/{}", self.secrets_api(client_id), segment(secret_id))
    }

    /// Returns the application scope registry endpoint.
    #[must_use]
    pub fn scopes_api(&self) -> String {
        format!("{}/scopes", self.api())
    }

    /// Returns an application scope metadata endpoint, keyed by scope row ID.
    #[must_use]
    pub fn scope_api(&self, scope_id: &str) -> String {
        format!("{}/{}", self.scopes_api(), segment(scope_id))
    }

    /// Returns the route of the machine list.
    #[must_use]
    pub fn machines(&self) -> String {
        format!("{}/machines", self.console())
    }

    /// Returns the route of one machine.
    #[must_use]
    pub fn machine(&self, machine_id: &str) -> String {
        format!("{}/{}", self.machines(), segment(machine_id))
    }

    /// Returns the machine collection endpoint.
    #[must_use]
    pub fn machines_api(&self) -> String {
        format!("{}/machines", self.api())
    }

    /// Returns one page of the machines that match a search and have a state. Empty text asks for
    /// neither.
    #[must_use]
    pub fn machines_page_api(&self, search: &str, state: &str, after: Option<&str>) -> String {
        let mut path = page_path(&self.machines_api(), after);
        for (name, value) in [("q", search), ("state", state)] {
            if !value.is_empty() {
                path.push(if path.contains('?') { '&' } else { '?' });
                path.push_str(name);
                path.push('=');
                path.push_str(&segment(value));
            }
        }
        path
    }

    /// Returns the endpoint of one machine.
    #[must_use]
    pub fn machine_api(&self, machine_id: &str) -> String {
        format!("{}/{}", self.machines_api(), segment(machine_id))
    }

    /// Returns the endpoint for the permissions of a machine.
    #[must_use]
    pub fn machine_scopes_api(&self, machine_id: &str) -> String {
        format!("{}/scopes", self.machine_api(machine_id))
    }

    /// Returns the endpoint for the secrets of a machine.
    #[must_use]
    pub fn machine_secrets_api(&self, machine_id: &str) -> String {
        format!("{}/secrets", self.machine_api(machine_id))
    }

    /// Returns the endpoint of one secret of a machine, named by its ID.
    #[must_use]
    pub fn machine_secret_api(&self, machine_id: &str, secret_id: &str) -> String {
        format!(
            "{}/{}",
            self.machine_secrets_api(machine_id),
            segment(secret_id)
        )
    }

    /// Returns the collection of people who are allowed or blocked individually.
    #[must_use]
    pub fn people_api(&self) -> String {
        format!("{}/users", self.api())
    }

    /// Returns the collection of people with valid consent.
    #[must_use]
    pub fn connections_api(&self) -> String {
        format!("{}/connections", self.api())
    }

    /// Returns the exception of one person.
    #[must_use]
    pub fn person_api(&self, user_id: &str) -> String {
        format!("{}/{}", self.people_api(), segment(user_id))
    }

    /// Returns the application resource endpoint.
    #[must_use]
    pub fn api(&self) -> String {
        format!("{APPLICATIONS_API}/{}", segment(&self.application))
    }
}

/// Encodes separators and non-ASCII bytes so input cannot escape a single segment.
#[must_use]
pub fn segment(value: &str) -> String {
    let mut result = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            result.push(char::from(byte));
        } else {
            // Writing to a String is infallible.
            let _ = write!(result, "%{byte:02X}");
        }
    }
    result
}
