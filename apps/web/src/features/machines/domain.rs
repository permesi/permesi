//! Machines of an application: types of the API, the state of a secret, and ready text for a setup.
//!
//! A machine is a program that signs in by itself. Its secret is only in the answer that creates
//! it, so the types that hold one are not `Debug` and nothing here writes it into a text. These
//! helpers decide nothing about access; the server checks the operator for each request.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// The random part of a secret has 43 characters without a break, an ID 36.
const SECRET_RUN: usize = 43;
const ID_LENGTH: usize = 36;

/// What one request for a token may ask for; the server refuses more. A machine can have more.
const MAX_TOKEN_SCOPES: usize = 64;
const MAX_TOKEN_SCOPE_BYTES: usize = 4096;
/// What `/token` reads of one request, unless the setting of the server differs.
const MAX_FORM_BYTES: usize = 8192;
/// Envoy Gateway refuses a policy that names more.
const MAX_ENVOY_SCOPES: usize = 16;

const TOO_MANY_FOR_TOKEN: &str = "This machine has more permissions than one token can have, which is 64 with names of 4,096 characters together, so let the program ask only for those that it needs.";
const TOO_LONG_FOR_FORM: &str = "The names of this machine's permissions make a request longer than the 8,192 bytes that Permesi reads, so let the program ask only for those that it needs.";
const UNUSABLE_IN_VMAGENT: &str = "This machine has a permission with ; or %{ in its name, which vmagent reads as something else, so let vmagent ask only for the other permissions that it needs.";
const TOO_MANY_FOR_ENVOY: &str = "This machine has more than the 16 permissions that a policy can name, so name only those that your route needs.";

/// Which machines the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Shown {
    #[default]
    All,
    Active,
    Stopped,
}

impl Shown {
    /// The value of the choice and of `state` in a request. Nothing asks for all machines.
    #[must_use]
    pub const fn state(self) -> &'static str {
        match self {
            Self::All => "",
            Self::Active => "active",
            Self::Stopped => "stopped",
        }
    }

    /// Anything unknown shows all machines.
    #[must_use]
    pub fn from_state(state: &str) -> Self {
        match state {
            "active" => Self::Active,
            "stopped" => Self::Stopped,
            _ => Self::All,
        }
    }
}

/// A machine as operators see it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Machine {
    /// Also the name it signs in with at `/token`.
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
    /// The last token within 30 days. Nothing here doesn't mean never.
    pub last_used_at: Option<String>,
}

/// What is known about a secret, never the secret.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct MachineSecret {
    pub id: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
}

/// What a secret can still do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretState {
    /// Works and has no end.
    Current,
    /// Works until its end, because a newer one took its place.
    Old,
    /// Its time is over.
    Expired,
    /// Somebody ended it, or stopped the machine.
    Ended,
}

impl SecretState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Current => "Current",
            Self::Old => "Old",
            Self::Expired => "Expired",
            Self::Ended => "Ended",
        }
    }

    /// Whether the machine can still sign in with it.
    #[must_use]
    pub const fn works(self) -> bool {
        matches!(self, Self::Current | Self::Old)
    }
}

impl MachineSecret {
    /// `over` tells whether a time is in the past. It is only asked for the end of a secret that
    /// nobody ended by hand.
    #[must_use]
    pub fn state(&self, over: impl FnOnce(&str) -> bool) -> SecretState {
        match (&self.revoked_at, &self.expires_at) {
            (Some(_), _) => SecretState::Ended,
            (None, None) => SecretState::Current,
            (None, Some(end)) if over(end) => SecretState::Expired,
            (None, Some(_)) => SecretState::Old,
        }
    }
}

/// A network that used a secret within 30 days.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct SeenFrom {
    pub secret_id: String,
    /// An IPv4 address or an IPv6 network; missing if the server didn't know it.
    pub network: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    /// Tokens, not requests to the API.
    pub times: i64,
}

/// One machine with its latest secrets, valid ones first, and where they were used.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct MachineDetail {
    pub machine: Machine,
    pub secrets: Vec<MachineSecret>,
    pub seen_from: Vec<SeenFrom>,
}

impl MachineDetail {
    /// The secret that a new one takes the place of. The server wants to know which one the
    /// operator saw.
    #[must_use]
    pub fn current_secret(&self) -> Option<String> {
        self.secrets
            .iter()
            .find(|secret| secret.expires_at.is_none() && secret.revoked_at.is_none())
            .map(|secret| secret.id.clone())
    }
}

/// Holds the only copy of a new secret, so it is not `Debug` and never stored.
#[derive(Clone, Deserialize)]
pub struct IssuedMachineSecret {
    pub credential: MachineSecret,
    pub client_secret: String,
    /// The secret before it, with the end that it got now.
    pub previous: Option<MachineSecret>,
}

/// A new machine with its first secret.
#[derive(Clone, Deserialize)]
pub struct CreatedMachine {
    pub machine: Machine,
    pub credential: IssuedMachineSecret,
}

/// `shared_with_people` says that the operator knows that people can get a permission too.
#[derive(Clone, Debug, Serialize)]
pub struct CreateMachineRequest {
    pub name: String,
    pub scopes: Vec<String>,
    pub shared_with_people: bool,
}

/// Omitted fields keep their value.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PatchMachineRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

/// The whole list of permissions of a machine. `expected_scopes` are those that the operator saw,
/// so the server can refuse a list that is made from older ones.
#[derive(Clone, Debug, Serialize)]
pub struct MachineScopesRequest {
    pub expected_scopes: Vec<String>,
    pub scopes: Vec<String>,
    pub shared_with_people: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CreateMachineSecretRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_current: Option<String>,
    pub keep_old_seconds: u32,
}

/// Whether a search holds a secret, or most of one. The search is part of an address and would
/// be written into logs, so the page must not send it.
#[must_use]
pub fn holds_secret(text: &str) -> bool {
    let long = text
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'))
        .any(|run| run.len() >= SECRET_RUN);
    long || ["pms.", "pcs."].into_iter().any(|prefix| {
        text.match_indices(prefix).any(|(start, prefix)| {
            text.get(start + prefix.len()..)
                .and_then(|rest| rest.get(..ID_LENGTH))
                .is_some_and(|id| {
                    id.bytes()
                        .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
                })
        })
    })
}

/// The values that a program and a gateway need. There is no field for the secret, so none of the
/// texts can have it. A text that would not work is an error that says what to do instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    pub issuer: String,
    pub audience: String,
    pub machine: String,
    pub scopes: Vec<String>,
}

impl Setup {
    /// All permissions as the `scope` of one request for a token.
    fn token_scope(&self) -> Result<String, &'static str> {
        let scope = self.scopes.join(" ");
        if self.scopes.len() > MAX_TOKEN_SCOPES || scope.len() > MAX_TOKEN_SCOPE_BYTES {
            return Err(TOO_MANY_FOR_TOKEN);
        }
        // In a form every other character takes three bytes, in curl also a space.
        let encoded: usize = scope
            .bytes()
            .map(|byte| match byte {
                b'-' | b'.' | b'_' | b'~' => 1,
                _ if byte.is_ascii_alphanumeric() => 1,
                _ => 3,
            })
            .sum();
        if "grant_type=client_credentials&scope=".len() + encoded > MAX_FORM_BYTES {
            return Err(TOO_LONG_FOR_FORM);
        }
        Ok(scope)
    }

    /// A request for a token. The secret comes from a file and reaches curl through its input,
    /// because other people on the computer can read the arguments of a program.
    ///
    /// # Errors
    /// One token can't have all permissions.
    pub fn curl(&self) -> Result<String, &'static str> {
        let scope = self.token_scope()?;
        Ok(format!(
            "printf 'user = \"%s:%s\"\\n' {} \"$(cat permesi-secret)\" |\n  curl --config - \\\n  --data grant_type=client_credentials \\\n  --data-urlencode {} \\\n  {}",
            self.machine,
            quoted(&format!("scope={scope}")),
            quoted(&format!("{}/token", self.issuer)),
        ))
    }

    /// The settings of vmagent. It cuts the list at each `;` and puts a variable in place of `%{…}`.
    ///
    /// # Errors
    /// One token can't have all permissions, or vmagent can't ask for one of them.
    pub fn vmagent(&self) -> Result<String, &'static str> {
        self.token_scope()?;
        if self
            .scopes
            .iter()
            .any(|scope| scope.contains(';') || scope.contains("%{"))
        {
            return Err(UNUSABLE_IN_VMAGENT);
        }
        Ok([
            "-remoteWrite.url=https://write.example.com/api/v1/write".to_owned(),
            format!("-remoteWrite.oauth2.clientID={}", self.machine),
            "-remoteWrite.oauth2.clientSecretFile=/etc/vmagent/permesi-secret".to_owned(),
            quoted(&format!(
                "-remoteWrite.oauth2.tokenUrl={}/token",
                self.issuer
            )),
            // vmagent cuts a value at commas unless it is in double quotes.
            quoted(&format!(
                "-remoteWrite.oauth2.scopes=\"{}\"",
                self.scopes.join(";")
            )),
        ]
        .join("\n"))
    }

    /// The policy of Envoy Gateway that lets only machines with these permissions in.
    ///
    /// # Errors
    /// A policy can't name all permissions.
    pub fn envoy(&self) -> Result<String, &'static str> {
        if self.scopes.len() > MAX_ENVOY_SCOPES {
            return Err(TOO_MANY_FOR_ENVOY);
        }
        let mut text = format!(
            r#"apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata: {{name: machines}}
spec:
  targetRefs:
  - {{group: gateway.networking.k8s.io, kind: HTTPRoute, name: <your route>}}
  jwt:
    providers:
    - name: permesi
      issuer: {issuer}
      audiences: [{audience}]
      remoteJWKS:
        uri: {keys}
        cacheDuration: 60s
      extractFrom:
        headers: [{{name: Authorization, valuePrefix: "Bearer "}}]
      claimToHeaders: [{{claim: sub, header: x-identity}}]
  authorization:
    defaultAction: Deny
    rules:
    - action: Allow
      principal:
        jwt:
          provider: permesi
          scopes: ["#,
            issuer = yaml(&self.issuer),
            audience = yaml(&self.audience),
            keys = yaml(&format!("{}/.well-known/jwks.json", self.issuer)),
        );
        for (index, scope) in self.scopes.iter().enumerate() {
            // Writing to a String is infallible.
            let _ = write!(
                text,
                "{}{}",
                if index == 0 { "" } else { ", " },
                yaml(scope)
            );
        }
        text.push_str("]\n          claims: [{name: principal_kind, values: [\"machine\"]}]");
        Ok(text)
    }
}

/// Keeps a value one word in a shell. Names of permissions may have characters like `$` or `;`.
fn quoted(value: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~/:=@%+,".contains(&byte);
    if value.bytes().all(plain) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

/// A YAML string. JSON strings are valid YAML.
fn yaml(value: &str) -> String {
    serde_json::Value::from(value).to_string()
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
