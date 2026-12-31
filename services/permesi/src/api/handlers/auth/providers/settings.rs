//! The registration of this instance at a provider, as operators entered it.
//!
//! The client secret is encrypted by the Transit engine of `OpenBao` with a key that never leaves
//! it. PostgreSQL stores only the ciphertext, which is bound to the provider and the client ID, and
//! the secret is in this process only while one code is exchanged. Nothing returns it.
//! Login requests address proof when entry depends on it. Only hosted providers can
//! need that proof for a list. Existing origins still need it after entry closes.

use super::{
    Failure, Provider,
    catalog::{
        AnswersFor, Claim, ClientAuthentication, Description, Identity, Issuer, Proof, Server,
    },
    oidc, unavailable,
};
use crate::cli::globals::GlobalArgs;
use anyhow::{Context, Result, ensure};
use base64ct::{Base64, Encoding as _};
use http::Method;
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, Row as _, postgres::PgRow};
use utoipa::ToSchema;
use uuid::Uuid;

/// The Transit key for these secrets, separate from the one for authenticator codes.
const TRANSIT_KEY: &str = "identity-providers";

/// Who may come in without an account here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NewPeople {
    /// Only people whom a rule of an application names.
    Nobody,
    /// Also the addresses and companies in the rules of the instance.
    Listed,
    /// People with the required address proof who meet the signup policy.
    Anyone,
}

impl NewPeople {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Nobody => "nobody",
            Self::Listed => "listed",
            Self::Anyone => "anyone",
        }
    }
}

/// The stored registration. The secret in it is encrypted.
pub(super) struct Stored {
    pub(super) provider: Provider,
    pub(super) client_id: String,
    pub(super) client_secret: String,
    /// The server, for a provider whose address operators enter.
    pub(super) address: Option<String>,
    pub(super) enabled: bool,
    pub(super) revision: Uuid,
    pub(super) new_people: NewPeople,
    /// How long people of a company stay signed in before the provider confirms them again.
    pub(super) company_hours: i32,
    /// Everything about a server that operators added. The catalog has it for the others.
    pub(super) added: Option<Added>,
}

/// What an added server said about itself when an operator confirmed it, and what they entered.
pub(super) struct Added {
    pub(super) name: String,
    /// Only addresses in these domains count, and only from this server.
    pub(super) domains: Vec<String>,
    pub(super) authorization_endpoint: String,
    pub(super) token_endpoint: String,
    pub(super) jwks_uri: String,
    pub(super) userinfo_endpoint: Option<String>,
    pub(super) client_auth: ClientAuthentication,
    pub(super) names_issuer: bool,
    /// Another client ID gives everybody another identifier.
    pub(super) pairwise: bool,
    pub(super) checked_at: jiff_sqlx::Timestamp,
}

/// The columns of [`Stored`].
pub(super) const COLUMNS: &str = "p.provider,p.client_id,p.client_secret,p.address,p.enabled,p.revision,
    p.new_people,p.company_hours,p.name,p.domains,p.authorization_endpoint,p.token_endpoint,p.jwks_uri,
    p.userinfo_endpoint,p.client_auth,p.names_issuer,p.pairwise,p.discovered_at";

impl FromRow<'_, PgRow> for Stored {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        let provider = Provider::stored(row.try_get("provider")?)
            .ok_or_else(|| sqlx::Error::Decode("unknown provider".into()))?;
        Ok(Self {
            provider,
            client_id: row.try_get("client_id")?,
            client_secret: row.try_get("client_secret")?,
            address: row.try_get("address")?,
            enabled: row.try_get("enabled")?,
            revision: row.try_get("revision")?,
            new_people: match row.try_get("new_people")? {
                "nobody" => NewPeople::Nobody,
                "listed" => NewPeople::Listed,
                "anyone" => NewPeople::Anyone,
                _ => return Err(sqlx::Error::Decode("unknown new_people".into())),
            },
            company_hours: row.try_get("company_hours")?,
            added: match provider.known() {
                Some(_) => None,
                None => Some(Added::from_row(row)?),
            },
        })
    }
}

impl FromRow<'_, PgRow> for Added {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get("name")?,
            domains: row.try_get("domains")?,
            authorization_endpoint: row.try_get("authorization_endpoint")?,
            token_endpoint: row.try_get("token_endpoint")?,
            jwks_uri: row.try_get("jwks_uri")?,
            userinfo_endpoint: row.try_get("userinfo_endpoint")?,
            client_auth: match row.try_get("client_auth")? {
                "basic" => ClientAuthentication::Basic,
                "post" => ClientAuthentication::Form,
                _ => return Err(sqlx::Error::Decode("unknown client_auth".into())),
            },
            names_issuer: row.try_get("names_issuer")?,
            pairwise: row.try_get("pairwise")?,
            checked_at: row.try_get("discovered_at")?,
        })
    }
}

/// Shown for every added server: a plain key.
const ICON: &str = include_str!("added.svg");

/// Which claim proves an address from this issuer. The catalog knows whose tenants send another one
/// than the standard. It follows from the issuer, so nobody can choose the weaker proof.
pub(super) fn proof(issuer: &str) -> Claim {
    let owner = Description::all().iter().any(|known| {
        matches!(known.answers_for, AnswersFor::Verified(Proof::DomainOwner))
            && matches!(known.server, Server::Fixed { issuer: Issuer::PerTenant { before, after }, .. }
                if oidc::tenant(issuer, before, after).is_some())
    });
    if owner {
        Claim::DomainOwner
    } else {
        Claim::Verified
    }
}

impl Stored {
    /// What decides about a sign-in with it: from the catalog, or from the row of an added server.
    /// It says nothing about whether anybody may use it; [`Self::usable`] does. Nothing only for a
    /// row that is not complete, which the database refuses to store.
    pub(super) fn description(&self) -> Option<Description<'_>> {
        if let Some(known) = self.provider.known() {
            return Some(*known);
        }
        let added = self.added.as_ref()?;
        let issuer = self.address.as_deref()?;
        Some(Description {
            id: self.provider.id(),
            name: &added.name,
            summary: "",
            setup: &[],
            console: None,
            icon: ICON,
            server: Server::Added {
                issuer,
                authorize: &added.authorization_endpoint,
                token: &added.token_endpoint,
                keys: &added.jwks_uri,
                revision: self.revision,
            },
            identity: Identity::IdToken {
                client: added.client_auth,
            },
            names_issuer: added.names_issuer,
            choose_account: false,
            // Without a domain the server can't confirm any address.
            answers_for: if added.domains.is_empty() {
                AnswersFor::Nobody
            } else {
                AnswersFor::Domains {
                    domains: &added.domains,
                    proof: proof(issuer),
                    userinfo: added.userinfo_endpoint.as_deref(),
                }
            },
        })
    }

    /// Where the client secret may be used.
    fn binding(&self) -> Binding<'_> {
        match (&self.added, &self.address) {
            (Some(added), Some(issuer)) => Binding::Added {
                client_id: &self.client_id,
                issuer,
                token_endpoint: &added.token_endpoint,
            },
            _ => Binding::BuiltIn {
                client_id: &self.client_id,
                address: self.address.as_deref(),
            },
        }
    }

    /// Authorizes using it for signing in or connecting: an operator turned it on, and this version
    /// lets people use this kind of provider.
    pub(super) fn usable(&self) -> bool {
        self.enabled && self.provider.open_to_people()
    }

    /// Reads a row, or nothing if this version doesn't know its provider.
    pub(super) fn of_row(row: &PgRow) -> Result<Option<Self>, sqlx::Error> {
        if Provider::stored(row.try_get("provider")?).is_none() {
            return Ok(None);
        }
        Self::from_row(row).map(Some)
    }

    /// Every registration: the built-in providers in the order of the catalog, then added servers.
    pub(super) async fn all<'e>(
        executor: impl sqlx::PgExecutor<'e>,
    ) -> Result<Vec<Self>, sqlx::Error> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM identity_providers p ORDER BY p.provider"
        )))
        .fetch_all(executor)
        .await?;
        let mut list = Vec::new();
        for row in &rows {
            list.extend(Self::of_row(row)?);
        }
        list.sort_by_key(|stored| {
            let position = Provider::all().position(|known| known == stored.provider);
            position.unwrap_or(usize::MAX)
        });
        Ok(list)
    }

    pub(super) async fn read<'e>(
        executor: impl sqlx::PgExecutor<'e>,
        provider: Provider,
    ) -> Result<Option<Self>, sqlx::Error> {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM identity_providers p WHERE p.provider=$1"
        )))
        .bind(provider.id())
        .fetch_optional(executor)
        .await
    }

    /// The registration if people can use it now.
    pub(super) async fn enabled<'e>(
        executor: impl sqlx::PgExecutor<'e>,
        provider: Provider,
    ) -> Result<Option<Self>, sqlx::Error> {
        Ok(Self::read(executor, provider).await?.filter(Self::usable))
    }
}

/// The name people know, also of an added server.
pub(super) async fn name<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    provider: Provider,
) -> Result<String, sqlx::Error> {
    if let Some(name) = provider.catalog_name() {
        return Ok(name.to_owned());
    }
    let entered: Option<Option<String>> =
        sqlx::query_scalar("SELECT name FROM identity_providers WHERE provider=$1")
            .bind(provider.id())
            .fetch_optional(executor)
            .await?;
    Ok(entered
        .flatten()
        .unwrap_or_else(|| provider.id().to_owned()))
}

/// Whether this provider can let somebody in without an account here, or did before. Only then is it
/// asked for an address. People who came in need it with every sign-in, also after the last rule
/// was removed: an operator may have allowed them by name.
pub(super) async fn admits_people<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    description: &Description<'_>,
) -> Result<bool, sqlx::Error> {
    if !description.confirms_addresses() {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM identity_providers WHERE provider=$1 AND (new_people='anyone' OR ($2 AND new_people='listed')))
             OR ($2 AND EXISTS(SELECT FROM entry_rules WHERE provider=$1))
             OR EXISTS(SELECT FROM user_origins WHERE provider=$1)",
    )
    .bind(description.id)
    .bind(description.supports_rules())
    .fetch_one(executor)
    .await
}

/// Holds the settings until the caller's transaction ends, and refuses if an operator changed or
/// disabled them since the round trip started. Call it after locking the account.
pub(super) async fn hold(
    connection: &mut PgConnection,
    provider: Provider,
    revision: Uuid,
) -> Result<(), Failure> {
    let current: Option<Uuid> = sqlx::query_scalar(
        "SELECT revision FROM identity_providers WHERE provider=$1 AND enabled FOR SHARE",
    )
    .bind(provider.id())
    .fetch_optional(connection)
    .await
    .map_err(|error| unavailable("lock the settings", &error))?;
    if current == Some(revision) {
        Ok(())
    } else {
        Err(Failure::Failed)
    }
}

/// What a client secret belongs to besides the provider. `OpenBao` decrypts it for nothing else, so
/// whoever can only write to the database can't have it sent to another server.
#[derive(Clone, Copy)]
pub(super) enum Binding<'a> {
    BuiltIn {
        client_id: &'a str,
        address: Option<&'a str>,
    },
    /// The token address is not part of the issuer here, and it is where the secret goes.
    Added {
        client_id: &'a str,
        issuer: &'a str,
        token_endpoint: &'a str,
    },
}

/// Binds a ciphertext to its row: a copied one cannot be used for another registration, nor sent
/// to another server.
fn context(provider: Provider, binding: Binding<'_>) -> String {
    let text = match binding {
        Binding::BuiltIn { client_id, address } => {
            let mut text = format!("permesi/identity-provider/v1|{}|{client_id}", provider.id());
            if let Some(address) = address {
                text.push('|');
                text.push_str(address);
            }
            text
        }
        // JSON keeps the parts apart: a client ID can contain every separator.
        Binding::Added {
            client_id,
            issuer,
            token_endpoint,
        } => json!([
            "permesi/identity-provider/v2",
            provider.id(),
            client_id,
            issuer,
            token_endpoint
        ])
        .to_string(),
    };
    Base64::encode_string(text.as_bytes())
}

/// Encrypts a new client secret.
pub(super) async fn seal(
    globals: &GlobalArgs,
    provider: Provider,
    binding: Binding<'_>,
    secret: &SecretString,
) -> Result<String> {
    let plaintext = Zeroizing::new(Base64::encode_string(secret.expose_secret().as_bytes()));
    let sealed = transit(
        globals,
        "encrypt",
        &json!({"plaintext": plaintext.as_str(), "associated_data": context(provider, binding)}),
        "ciphertext",
    )
    .await?;
    ensure!(
        sealed.starts_with("vault:v"),
        "OpenBao returned no ciphertext"
    );
    Ok(sealed)
}

/// Decrypts the client secret for one exchange.
pub(super) async fn unseal(
    globals: &GlobalArgs,
    provider: Provider,
    stored: &Stored,
) -> Result<SecretString> {
    let plaintext = Zeroizing::new(
        transit(
            globals,
            "decrypt",
            &json!({
                "ciphertext": stored.client_secret,
                "associated_data": context(provider, stored.binding()),
            }),
            "plaintext",
        )
        .await?,
    );
    let bytes = Base64::decode_vec(&plaintext).context("OpenBao returned no plaintext")?;
    Ok(String::from_utf8(bytes)
        .context("the client secret is not text")?
        .into())
}

/// One Transit call. An error names the operation and the status, never the content.
async fn transit(
    globals: &GlobalArgs,
    operation: &str,
    payload: &Value,
    field: &str,
) -> Result<String> {
    let mount = globals.openbao_transit_mount.trim_matches('/');
    let path = format!("/v1/{mount}/{operation}/{TRANSIT_KEY}");
    let token = globals
        .openbao_transport
        .is_tcp()
        .then(|| globals.openbao_token.current());
    let response = globals
        .openbao_transport
        .request_json(
            Method::POST,
            &path,
            token.as_ref().map(ExposeSecret::expose_secret),
            Some(payload),
        )
        .await?;
    ensure!(
        response.status.is_success(),
        "OpenBao refused to {operation} with the key {TRANSIT_KEY} ({})",
        response.status
    );
    response
        .body
        .pointer(&format!("/data/{field}"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("OpenBao returned no {field}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A changed text would make every stored secret unreadable.
    #[test]
    fn context_of_a_stored_secret_never_changes() -> Result<()> {
        let google = Provider::find("google").context("Google")?;
        let added = Provider::stored("oidc_ab").context("an ID")?;
        let binding = |address| Binding::BuiltIn {
            client_id: "a|b",
            address,
        };
        let server = |client_id| Binding::Added {
            client_id,
            issuer: "https://a.example",
            token_endpoint: "https://t.example/token",
        };
        for (context, expected) in [
            (
                context(google, binding(None)),
                "permesi/identity-provider/v1|google|a|b",
            ),
            (
                context(google, binding(Some("https://a.example"))),
                "permesi/identity-provider/v1|google|a|b|https://a.example",
            ),
            (
                context(added, server("a\",\"b")),
                r#"["permesi/identity-provider/v2","oidc_ab","a\",\"b","https://a.example","https://t.example/token"]"#,
            ),
        ] {
            assert_eq!(Base64::decode_vec(&context)?, expected.as_bytes());
        }
        Ok(())
    }
}
