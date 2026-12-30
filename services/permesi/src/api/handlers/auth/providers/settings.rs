//! The registration of this instance at a provider, as operators entered it.
//!
//! The client secret is encrypted by the Transit engine of `OpenBao` with a key that never leaves
//! it. PostgreSQL stores only the ciphertext, which is bound to the provider and the client ID, and
//! the secret is in this process only while one code is exchanged. Nothing returns it.
//! Login requests address proof when entry depends on it. Only hosted providers can
//! need that proof for a list. Existing origins still need it after entry closes.

use super::{Failure, Provider, unavailable};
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
    pub(super) client_id: String,
    pub(super) client_secret: String,
    /// The server, for a provider whose address operators enter.
    pub(super) address: Option<String>,
    pub(super) enabled: bool,
    pub(super) revision: Uuid,
    pub(super) new_people: NewPeople,
    /// How long people of a company stay signed in before the provider confirms them again.
    pub(super) company_hours: i32,
}

impl FromRow<'_, PgRow> for Stored {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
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
        })
    }
}

impl Stored {
    pub(super) async fn read<'e>(
        executor: impl sqlx::PgExecutor<'e>,
        provider: Provider,
    ) -> Result<Option<Self>, sqlx::Error> {
        sqlx::query_as(
            "SELECT client_id,client_secret,address,enabled,revision,new_people,company_hours
             FROM identity_providers WHERE provider=$1",
        )
        .bind(provider.id())
        .fetch_optional(executor)
        .await
    }

    /// The registration if operators enabled it.
    pub(super) async fn enabled<'e>(
        executor: impl sqlx::PgExecutor<'e>,
        provider: Provider,
    ) -> Result<Option<Self>, sqlx::Error> {
        Ok(Self::read(executor, provider)
            .await?
            .filter(|stored| stored.enabled))
    }
}

/// Whether this provider can let somebody in without an account here, or did before. Only then is it
/// asked for an address. People who came in need it with every sign-in, also after the last rule
/// was removed: an operator may have allowed them by name.
pub(super) async fn admits_people<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    provider: Provider,
) -> Result<bool, sqlx::Error> {
    if !provider.confirms_addresses() {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM identity_providers WHERE provider=$1 AND (new_people='anyone' OR ($2 AND new_people='listed')))
             OR ($2 AND EXISTS(SELECT FROM entry_rules WHERE provider=$1))
             OR EXISTS(SELECT FROM user_origins WHERE provider=$1)",
    )
    .bind(provider.id())
    .bind(provider.supports_rules())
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

/// Binds a ciphertext to its row: a copied one cannot be used for another registration, nor sent
/// to another server.
fn context(provider: Provider, client_id: &str, address: Option<&str>) -> String {
    let mut context = format!("permesi/identity-provider/v1|{}|{client_id}", provider.id());
    if let Some(address) = address {
        context.push('|');
        context.push_str(address);
    }
    Base64::encode_string(context.as_bytes())
}

/// Encrypts a new client secret.
pub(super) async fn seal(
    globals: &GlobalArgs,
    provider: Provider,
    client_id: &str,
    address: Option<&str>,
    secret: &SecretString,
) -> Result<String> {
    let plaintext = Zeroizing::new(Base64::encode_string(secret.expose_secret().as_bytes()));
    let sealed = transit(
        globals,
        "encrypt",
        &json!({"plaintext": plaintext.as_str(), "associated_data": context(provider, client_id, address)}),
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
                "associated_data": context(provider, &stored.client_id, stored.address.as_deref()),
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
