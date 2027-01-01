//! Explicit request/response DTOs; only issuance responses include one-time plaintext.
//!
//! Unknown request fields are rejected so IDs, client classification changes, and
//! client-supplied roles cannot be silently accepted as configuration.

use crate::api::timestamp::rfc3339;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::oauth::{
    application::{Access, Application, Person, PersonStatus},
    client::{Client, ClientType},
    connections::{ConnectedApplication, ConnectedPerson},
    machines::{Machine, NewSecret, SecretRecord, SeenFrom},
    scope::ScopeRecord,
};

/// One page of a collection, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Send back as `after` for the next page; absent on the last one.
    pub next_cursor: Option<String>,
}

/// Position in a collection.
#[derive(Debug, Deserialize)]
pub struct PageQuery {
    pub(crate) after: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateApplicationRequest {
    #[schema(min_length = 1, max_length = 255)]
    pub name: String,
    /// Who may sign in. Required, because either answer can be a mistake.
    pub access: Access,
    pub client: FirstClientRequest,
}

/// The client an application starts with. A confidential one gets its secret in the answer.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirstClientRequest {
    /// Defaults to the name of the application.
    pub name: Option<String>,
    pub client_type: ClientType,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Defaults to `openid`.
    pub scopes: Option<Vec<String>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchApplicationRequest {
    pub name: Option<String>,
    pub access: Option<Access>,
    pub disabled: Option<bool>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ApplicationResponse {
    pub id: String,
    pub name: String,
    pub access: Access,
    /// `aud` of the access tokens of this application; its API must check it.
    pub audience: String,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
}

impl From<Application> for ApplicationResponse {
    fn from(value: Application) -> Self {
        Self {
            id: value.id.to_string(),
            name: value.name,
            access: value.access,
            audience: value.audience,
            created_at: rfc3339(value.created_at),
            updated_at: rfc3339(value.updated_at),
            disabled_at: value.disabled_at.map(rfc3339),
        }
    }
}

/// A new application with its first client. `credential` holds the only copy of the secret.
#[derive(Serialize, ToSchema)]
pub(crate) struct CreatedApplicationResponse {
    pub application: ApplicationResponse,
    pub client: ClientResponse,
    pub credential: Option<IssuedSecretResponse>,
}

#[derive(Deserialize)]
pub(crate) struct PersonPath {
    #[serde(flatten)]
    pub application: ApplicationPath,
    pub user_id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct ApplicationRulePath {
    #[serde(flatten)]
    pub application: ApplicationPath,
    pub rule_id: Uuid,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutPersonRequest {
    pub status: PersonStatus,
}

/// Names an account by its e-mail address, because operators do not know account IDs.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddPersonRequest {
    #[schema(max_length = 255)]
    pub email: String,
    pub status: PersonStatus,
}

/// An exception to the access rule of an application.
#[derive(Serialize, ToSchema)]
pub(crate) struct ApplicationUserResponse {
    pub user_id: String,
    pub email: String,
    pub status: PersonStatus,
    pub created_at: String,
}

impl From<Person> for ApplicationUserResponse {
    fn from(value: Person) -> Self {
        Self {
            user_id: value.user_id.to_string(),
            email: value.email,
            status: value.status,
            created_at: rfc3339(value.created_at),
        }
    }
}

/// Somebody whose consent for the application is valid.
#[derive(Serialize, ToSchema)]
pub(crate) struct ConnectedPersonResponse {
    pub user_id: String,
    pub email: String,
    /// When the oldest valid consent was given. Not when they last used the application.
    pub connected_at: String,
}

impl From<ConnectedPerson> for ConnectedPersonResponse {
    fn from(value: ConnectedPerson) -> Self {
        Self {
            user_id: value.user_id.to_string(),
            email: value.email,
            connected_at: rfc3339(value.since),
        }
    }
}

/// An application that a person's consent is valid for.
#[derive(Serialize, ToSchema)]
pub(crate) struct ConnectedApplicationResponse {
    pub application_id: String,
    pub name: String,
    /// When the oldest valid consent was given. Not when they last used the application.
    pub connected_at: String,
}

impl From<ConnectedApplication> for ConnectedApplicationResponse {
    fn from(value: ConnectedApplication) -> Self {
        Self {
            application_id: value.application_id.to_string(),
            name: value.name,
            connected_at: rfc3339(value.since),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct ApplicationPath {
    pub app_id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct ClientPath {
    #[serde(flatten)]
    pub application: ApplicationPath,
    pub client_id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct ScopePath {
    #[serde(flatten)]
    pub application: ApplicationPath,
    pub scope_id: Uuid,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateClientRequest {
    pub name: String,
    pub client_type: ClientType,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchClientRequest {
    pub name: Option<String>,
    pub disabled: Option<bool>,
    /// HTTPS address that is told when somebody's access ends. An empty string removes it.
    pub backchannel_logout_uri: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedirectsRequest {
    pub redirect_uris: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientScopesRequest {
    /// The scopes that the client has now. Leave it out only when it has none.
    #[serde(default)]
    pub expected_scopes: Vec<String>,
    /// The whole list; what is missing here is taken away.
    pub scopes: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ClientResponse {
    pub id: String,
    pub application_id: String,
    /// Public identifier used in management paths and future protocol requests.
    pub client_id: String,
    pub name: String,
    pub client_type: ClientType,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
    pub backchannel_logout_uri: Option<String>,
}

impl From<Client> for ClientResponse {
    /// Copies only reviewed registration fields; hashes/credentials cannot be serialized.
    fn from(client: Client) -> Self {
        Self {
            id: client.id.to_string(),
            application_id: client.application_id.to_string(),
            client_id: client.client_id.to_string(),
            name: client.name,
            client_type: client.client_type,
            created_at: rfc3339(client.created_at),
            updated_at: rfc3339(client.updated_at),
            disabled_at: client.disabled_at.map(rfc3339),
            backchannel_logout_uri: client.backchannel_logout_uri,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateScopeRequest {
    /// Case-sensitive OAuth token in resource:action format (for example jobs:read).
    /// Exactly one colon and two nonempty parts are required; protocol/internal names are reserved.
    #[schema(example = "jobs:read", min_length = 1, max_length = 128)]
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchScopeRequest {
    pub description: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ScopeResponse {
    pub id: String,
    pub application_id: String,
    /// Original OAuth token; application resource/action semantics are derived, never duplicated.
    pub name: String,
    pub description: String,
    /// "protocol" entries have server-defined semantics and are read-only.
    pub kind: String,
    pub created_at: String,
    pub updated_at: String,
    /// A client of the application has it, so people can get it.
    pub used_by_clients: bool,
    /// A machine of the application has it.
    pub used_by_machines: bool,
}

impl From<ScopeRecord> for ScopeResponse {
    /// Exposes registry metadata without client configuration or grant/user records.
    fn from(scope: ScopeRecord) -> Self {
        Self {
            id: scope.id.to_string(),
            application_id: scope.application_id.to_string(),
            name: scope.name,
            description: scope.description,
            kind: scope.kind,
            created_at: rfc3339(scope.created_at),
            updated_at: rfc3339(scope.updated_at),
            used_by_clients: scope.used_by_clients,
            used_by_machines: scope.used_by_machines,
        }
    }
}

/// Path-bound credential ID; browser values never select a different application.
#[derive(Deserialize)]
pub(crate) struct SecretPath {
    #[serde(flatten)]
    pub client: ClientPath,
    pub secret_id: Uuid,
}

/// Explicit empty creation body; unknown fields cannot alter hashing/lifecycle policy.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateSecretRequest {}

/// Optimistic concurrency binding to the credential the manager actually reviewed.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RotateSecretRequest {
    #[schema(value_type = String)]
    pub current_secret_id: Uuid,
}

/// Current or retiring metadata, never a credential hash or recoverable secret.
#[derive(Serialize, ToSchema)]
pub(crate) struct SecretResponse {
    pub id: String,
    pub created_at: String,
    pub expires_at: Option<String>,
}

impl From<crate::oauth::credentials::SecretMetadata> for SecretResponse {
    /// Copies reviewed metadata only, preserving PostgreSQL retirement deadlines.
    fn from(value: crate::oauth::credentials::SecretMetadata) -> Self {
        Self {
            id: value.id.to_string(),
            created_at: rfc3339(value.created_at),
            expires_at: value.expires_at.map(rfc3339),
        }
    }
}

/// Sole plaintext-bearing DTO; returned once by successful create/rotate with no-store.
#[derive(Serialize, ToSchema)]
pub(crate) struct IssuedSecretResponse {
    pub credential: SecretResponse,
    pub client_secret: String,
    pub previous: Option<SecretResponse>,
}

impl From<crate::oauth::credentials::IssuedSecret> for IssuedSecretResponse {
    /// Intentionally reveals the fresh secret only at the reviewed issuance boundary.
    fn from(value: crate::oauth::credentials::IssuedSecret) -> Self {
        use secrecy::ExposeSecret;
        Self {
            credential: value.credential.into(),
            client_secret: value.client_secret.expose_secret().to_owned(),
            previous: value.previous.map(Into::into),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct MachinePath {
    #[serde(flatten)]
    pub application: ApplicationPath,
    pub machine_id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct MachineSecretPath {
    #[serde(flatten)]
    pub machine: MachinePath,
    pub secret_id: Uuid,
}

/// Position in the list of machines, an optional search and an optional state.
#[derive(Deserialize)]
pub(crate) struct MachineQuery {
    pub after: Option<Uuid>,
    pub q: Option<String>,
    pub state: Option<MachineState>,
}

/// Which machines a list has.
#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MachineState {
    Active,
    Stopped,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateMachineRequest {
    #[schema(min_length = 1, max_length = 255)]
    pub name: String,
    /// Scopes that this application defines. `openid` and the other protocol scopes are refused.
    pub scopes: Vec<String>,
    /// Confirms scopes that a client of the application has too, so that people can get them.
    #[serde(default)]
    pub shared_with_people: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchMachineRequest {
    pub name: Option<String>,
    /// `true` stops the machine and ends all its secrets. After `false` it needs a new secret.
    pub disabled: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct MachineScopesRequest {
    /// The scopes that the machine has now. Leave it out only when it has none.
    #[serde(default)]
    pub expected_scopes: Vec<String>,
    /// The whole list; what is missing here is taken away.
    pub scopes: Vec<String>,
    /// Confirms added scopes that a client of the application has too, so that people can get them.
    #[serde(default)]
    pub shared_with_people: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateMachineSecretRequest {
    /// ID of the secret without an end. Leave it out only when the machine has none.
    #[schema(value_type = Option<String>)]
    pub expected_current: Option<Uuid>,
    /// How long the present secret stays valid; a day if left out.
    #[schema(minimum = 900, maximum = 604_800)]
    pub keep_old_seconds: Option<i64>,
}

/// A program that gets tokens for itself.
#[derive(Serialize, ToSchema)]
pub(crate) struct MachineResponse {
    /// Also the `client_id` for `/token`.
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
    /// The last token within 30 days.
    pub last_used_at: Option<String>,
}

impl From<Machine> for MachineResponse {
    fn from(value: Machine) -> Self {
        Self {
            id: value.id.to_string(),
            name: value.name,
            scopes: value.scopes,
            created_at: rfc3339(value.created_at),
            updated_at: rfc3339(value.updated_at),
            disabled_at: value.disabled_at.map(rfc3339),
            last_used_at: value.last_used_at.map(rfc3339),
        }
    }
}

/// What is known about a secret of a machine, never the secret or its hash.
#[derive(Serialize, ToSchema)]
pub(crate) struct MachineSecretResponse {
    pub id: String,
    pub created_at: String,
    /// When it stops working because a newer one took its place.
    pub expires_at: Option<String>,
    /// When it was ended by hand or by stopping the machine.
    pub revoked_at: Option<String>,
    /// The last token within 30 days.
    pub last_used_at: Option<String>,
}

impl From<SecretRecord> for MachineSecretResponse {
    fn from(value: SecretRecord) -> Self {
        Self {
            id: value.id.to_string(),
            created_at: rfc3339(value.created_at),
            expires_at: value.expires_at.map(rfc3339),
            revoked_at: value.revoked_at.map(rfc3339),
            last_used_at: value.last_used_at.map(rfc3339),
        }
    }
}

/// A network that used a secret.
#[derive(Serialize, ToSchema)]
pub(crate) struct SeenFromResponse {
    pub secret_id: String,
    /// An IPv4 address or the /64 network of an IPv6 address; `null` if it was not known.
    pub network: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    /// Tokens issued to this network with this secret.
    pub times: i64,
}

impl From<SeenFrom> for SeenFromResponse {
    fn from(value: SeenFrom) -> Self {
        Self {
            secret_id: value.secret_id.to_string(),
            network: value.network,
            first_seen: rfc3339(value.first_seen),
            last_seen: rfc3339(value.last_seen),
            times: value.times,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct MachineDetailResponse {
    pub machine: MachineResponse,
    /// At most the latest 50, valid ones first.
    pub secrets: Vec<MachineSecretResponse>,
    /// The 50 networks that were seen last, within 30 days.
    pub seen_from: Vec<SeenFromResponse>,
}

/// The only answer with the secret itself.
#[derive(Serialize, ToSchema)]
pub(crate) struct IssuedMachineSecretResponse {
    pub credential: MachineSecretResponse,
    pub client_secret: String,
    /// The secret it takes the place of, with its end.
    pub previous: Option<MachineSecretResponse>,
}

impl From<(NewSecret, Option<SecretRecord>)> for IssuedMachineSecretResponse {
    fn from((secret, previous): (NewSecret, Option<SecretRecord>)) -> Self {
        use secrecy::ExposeSecret;
        Self {
            credential: secret.record.into(),
            client_secret: secret.text.expose_secret().to_owned(),
            previous: previous.map(Into::into),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CreatedMachineResponse {
    pub machine: MachineResponse,
    pub credential: IssuedMachineSecretResponse,
}
