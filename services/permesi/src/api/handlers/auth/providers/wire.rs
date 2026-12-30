//! Every request this server sends to a provider: the code exchange and the account it leads to.
//!
//! Security boundary: requests use the clients of [`outbound`] and end after a long answer.
//! `--provider-private-addresses` lets an address that an operator entered lead to a provider
//! inside the same network. Errors name neither the address with its parameters nor the content.

use super::catalog::{AnswersFor, ClientAuthentication};
use crate::outbound;
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use serde::{Deserialize, de::DeserializeOwned};
use std::time::Duration;

/// Far more than any answer with an ID token or an account.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// Why a code did not lead to an identity.
#[derive(Debug, thiserror::Error)]
pub(super) enum RedeemError {
    /// The provider refused the code, or its answer does not belong to this round trip.
    #[error("{0}")]
    Refused(&'static str),
    /// The provider gave no usable answer, or refused this server's registration.
    #[error("{0}")]
    Unavailable(String),
}

/// One code and what has to match it.
pub(super) struct Redemption<'a> {
    /// Evidence allowed for this login. Connections always use identity alone.
    pub(super) answers: &'a AnswersFor,
    pub(super) code: &'a str,
    pub(super) client_id: &'a str,
    pub(super) client_secret: &'a SecretString,
    pub(super) redirect_uri: &'a str,
    pub(super) verifier: &'a str,
    pub(super) nonce: &'a str,
}

/// Whose address a request goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Destination {
    /// Written in the catalog.
    Known,
    /// Entered by an operator.
    Entered,
}

/// What a token endpoint answers. Some report an error with HTTP 200.
#[derive(Default, Deserialize)]
pub(super) struct Tokens {
    pub(super) id_token: Option<SecretString>,
    pub(super) access_token: Option<SecretString>,
    pub(super) scope: Option<String>,
    error: Option<String>,
}

pub(super) struct Wire {
    known: reqwest::Client,
    entered: reqwest::Client,
    /// A stand-in for all providers. It gets the host it stands for as the first part of the path.
    #[cfg(test)]
    stand_in: Option<String>,
}

impl Wire {
    pub(super) fn new(timeout: Duration, private_addresses: bool) -> Result<Self> {
        Ok(Self {
            known: outbound::client(timeout)
                .build()
                .context("provider client")?,
            entered: outbound::client_for_entered(timeout, private_addresses)
                .build()
                .context("provider client")?,
            #[cfg(test)]
            stand_in: None,
        })
    }

    #[cfg(test)]
    pub(super) fn for_tests(stand_in: String) -> Result<Self> {
        let client = outbound::client(Duration::from_millis(500)).https_only(false);
        let client = client.build()?;
        Ok(Self {
            known: client.clone(),
            entered: client,
            stand_in: Some(stand_in),
        })
    }

    fn client(&self, destination: Destination) -> &reqwest::Client {
        match destination {
            Destination::Known => &self.known,
            Destination::Entered => &self.entered,
        }
    }

    #[cfg(not(test))]
    fn address(&self, address: &str) -> String {
        let _ = self;
        address.to_owned()
    }

    #[cfg(test)]
    fn address(&self, address: &str) -> String {
        self.stand_in.as_ref().map_or_else(
            || address.to_owned(),
            |stand_in| address.replacen("https://", &format!("{stand_in}/"), 1),
        )
    }

    /// Exchanges the code. An answer that reports an error is refused whatever else it holds.
    pub(super) async fn exchange(
        &self,
        destination: Destination,
        address: &str,
        client: ClientAuthentication,
        redemption: &Redemption<'_>,
    ) -> Result<Tokens, RedeemError> {
        let mut request = self.client(destination).post(self.address(address));
        let secret = redemption.client_secret.expose_secret();
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", redemption.code),
            ("redirect_uri", redemption.redirect_uri),
            ("code_verifier", redemption.verifier),
        ];
        match client {
            ClientAuthentication::Form => {
                fields.extend([
                    ("client_id", redemption.client_id),
                    ("client_secret", secret),
                ]);
            }
            ClientAuthentication::Basic => {
                request = request.header("authorization", basic(redemption.client_id, secret)?);
            }
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let request = request
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        let (status, answer) = send(request).await?;
        let tokens: Option<Tokens> = serde_json::from_slice(&answer).ok();
        if let Some(error) = tokens.as_ref().and_then(|tokens| tokens.error.as_deref()) {
            return Err(refusal(error, status));
        }
        if !status.is_success() {
            return Err(http(status));
        }
        tokens.ok_or_else(|| RedeemError::Unavailable("the answer is not usable".to_owned()))
    }

    /// Read a fixed account endpoint or the `UserInfo` path of the validated issuer.
    /// The latter always uses the guarded client. Neither client follows redirects.
    pub(super) async fn account<T: DeserializeOwned>(
        &self,
        destination: Destination,
        address: &str,
        access_token: &SecretString,
    ) -> Result<T, RedeemError> {
        let mut bearer = reqwest::header::HeaderValue::from_str(&format!(
            "Bearer {}",
            access_token.expose_secret()
        ))
        .map_err(|_| RedeemError::Unavailable("the access token is not usable".to_owned()))?;
        bearer.set_sensitive(true);
        let request = self
            .client(destination)
            .get(self.address(address))
            .header("authorization", bearer);
        let (status, answer) = send(request).await?;
        if matches!(
            status,
            reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::NOT_FOUND
        ) {
            return Err(RedeemError::Refused(
                "the provider denied access to the requested account data",
            ));
        }
        if !status.is_success() {
            return Err(http(status));
        }
        serde_json::from_slice(&answer)
            .map_err(|_| RedeemError::Unavailable("the account is not usable".to_owned()))
    }
}

/// Both parts are form-encoded before they are joined (RFC 6749, section 2.3.1).
fn basic(client_id: &str, secret: &str) -> Result<reqwest::header::HeaderValue, RedeemError> {
    let encoded = |value: &str| -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    };
    let pair = Zeroizing::new(format!("{}:{}", encoded(client_id), encoded(secret)));
    let mut value = reqwest::header::HeaderValue::from_str(&format!(
        "Basic {}",
        STANDARD.encode(pair.as_str())
    ))
    .map_err(|_| RedeemError::Unavailable("the client secret is not usable".to_owned()))?;
    value.set_sensitive(true);
    Ok(value)
}

fn http(status: reqwest::StatusCode) -> RedeemError {
    RedeemError::Unavailable(format!("HTTP {}", status.as_u16()))
}

/// Tells a code nobody can use from a registration that operators have to correct. The name of
/// the error comes from the provider and is only logged when it is a known one.
fn refusal(error: &str, status: reqwest::StatusCode) -> RedeemError {
    match error {
        "invalid_grant" | "bad_verification_code" => RedeemError::Refused("the code is not valid"),
        "invalid_client"
        | "unauthorized_client"
        | "redirect_uri_mismatch"
        | "incorrect_client_credentials" => RedeemError::Unavailable(
            "the provider refuses the client ID, secret or return address".to_owned(),
        ),
        _ => http(status),
    }
}

async fn send(
    request: reqwest::RequestBuilder,
) -> Result<(reqwest::StatusCode, Zeroizing<Vec<u8>>), RedeemError> {
    let answer = async {
        let mut response = request.header("accept", "application/json").send().await?;
        let status = response.status();
        let mut answer = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await? {
            if answer.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Ok(None);
            }
            answer.extend_from_slice(&chunk);
        }
        Ok::<_, reqwest::Error>(Some((status, answer)))
    };
    match answer.await {
        Ok(Some(answer)) => Ok(answer),
        Ok(None) => Err(RedeemError::Unavailable(
            "the answer is too long".to_owned(),
        )),
        Err(error) => {
            let error = anyhow::Error::from(error.without_url());
            Err(RedeemError::Unavailable(format!("{error:#}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The check has to be in the client that connects, not only in a function.
    #[tokio::test]
    async fn an_entered_address_cannot_reach_this_machine() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("https://localhost:{}/", listener.local_addr()?.port());
        let token = SecretString::from("token");
        let guarded = Wire::new(Duration::from_secs(1), false)?;
        let request = guarded.entered.get(&address).bearer_auth("token");
        let Err(RedeemError::Unavailable(reason)) = send(request).await else {
            anyhow::bail!("reached");
        };
        assert!(reason.contains("private address"), "{reason}");
        assert!(!reason.contains("localhost"), "{reason}");
        let waiting = tokio::time::timeout(Duration::from_millis(50), listener.accept());
        assert!(waiting.await.is_err(), "nothing connected");

        let open = Wire::new(Duration::from_secs(1), true)?;
        let (_, accepted) = tokio::join!(
            async { send(open.entered.get(&address)).await.is_err() },
            tokio::time::timeout(Duration::from_secs(1), listener.accept()),
        );
        assert!(accepted?.is_ok(), "the setting lifts the check");
        drop(token);
        Ok(())
    }

    #[test]
    fn basic_encodes_both_parts_before_joining_them() -> Result<()> {
        let value = basic("a:b", "c d%")?;
        let encoded = value.to_str()?.strip_prefix("Basic ").context("scheme")?;
        assert_eq!(STANDARD.decode(encoded)?, b"a%3Ab:c+d%25");
        assert!(value.is_sensitive());
        Ok(())
    }
}
