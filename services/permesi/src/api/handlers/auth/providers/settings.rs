//! The registration of this instance at a provider, as operators entered it.
//!
//! The client secret is encrypted by the Transit engine of `OpenBao` with a key that never leaves
//! it. PostgreSQL stores only the ciphertext, which is bound to the provider and the client ID, and
//! the secret is in this process only while one code is exchanged. Nothing returns it.

use super::{Failure, Provider, unavailable};
use crate::cli::globals::GlobalArgs;
use anyhow::{Context, Result, ensure};
use base64ct::{Base64, Encoding as _};
use http::Method;
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

/// The Transit key for these secrets, separate from the one for authenticator codes.
const TRANSIT_KEY: &str = "identity-providers";

/// The stored registration. The secret in it is encrypted.
pub(super) struct Stored {
    pub(super) client_id: String,
    pub(super) client_secret: String,
    /// The server, for a provider whose address operators enter.
    pub(super) address: Option<String>,
    pub(super) enabled: bool,
    pub(super) revision: Uuid,
}

impl Stored {
    pub(super) async fn read<'e>(
        executor: impl sqlx::PgExecutor<'e>,
        provider: Provider,
    ) -> Result<Option<Self>, sqlx::Error> {
        let row: Option<(String, String, Option<String>, bool, Uuid)> = sqlx::query_as(
            "SELECT client_id,client_secret,address,enabled,revision
             FROM identity_providers WHERE provider=$1",
        )
        .bind(provider.id())
        .fetch_optional(executor)
        .await?;
        Ok(row.map(
            |(client_id, client_secret, address, enabled, revision)| Self {
                client_id,
                client_secret,
                address,
                enabled,
                revision,
            },
        ))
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
        .then(|| globals.openbao_token.expose_secret());
    let response = globals
        .openbao_transport
        .request_json(Method::POST, &path, token, Some(payload))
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
