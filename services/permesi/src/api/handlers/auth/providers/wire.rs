//! Every request this server sends to a provider: the code exchange and the account it leads to.
//!
//! Security boundary: requests use verified TLS, follow no redirect, and end after a short time or
//! a long answer. An address that an operator entered could otherwise make this server reach
//! services that only it can reach, so its name must lead to public addresses only. That is checked
//! when connecting and the checked addresses are the ones used, because a name can change its
//! address at any time. `--provider-private-addresses` lifts it for a provider inside the same
//! network. Errors name neither the address with its parameters nor the content.

use super::catalog::ClientAuthentication;
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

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
        let entered = client(timeout);
        let entered = if private_addresses {
            entered
        } else {
            // A proxy would resolve the name itself.
            entered.dns_resolver(Arc::new(PublicOnly)).no_proxy()
        };
        Ok(Self {
            known: client(timeout).build().context("provider client")?,
            entered: entered.build().context("provider client")?,
            #[cfg(test)]
            stand_in: None,
        })
    }

    #[cfg(test)]
    pub(super) fn for_tests(stand_in: String) -> Result<Self> {
        let client = client(Duration::from_millis(500)).https_only(false);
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

    /// Reads the account an access token belongs to.
    pub(super) async fn account<T: DeserializeOwned>(
        &self,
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
            .client(Destination::Known)
            .get(self.address(address))
            .header("authorization", bearer);
        let (status, answer) = send(request).await?;
        if !status.is_success() {
            return Err(http(status));
        }
        serde_json::from_slice(&answer)
            .map_err(|_| RedeemError::Unavailable("the account is not usable".to_owned()))
    }
}

fn client(timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(timeout)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        // GitHub refuses requests without one.
        .user_agent("Permesi")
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

/// Resolves a name only if every address it has is public.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            require_public(found.iter().map(SocketAddr::ip))?;
            Ok::<Addrs, _>(Box::new(found.into_iter()))
        })
    }
}

fn require_public(addresses: impl Iterator<Item = IpAddr>) -> Result<()> {
    let mut addresses = addresses.peekable();
    ensure!(addresses.peek().is_some(), "the name has no address");
    ensure!(
        addresses.all(is_public),
        "the name leads to a private address (see --provider-private-addresses)"
    );
    Ok(())
}

/// Whether an address belongs to the public internet. Special ranges of the IANA registries
/// count as private, and an IPv6 address that carries an IPv4 one is judged by it or refused.
fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (18..20).contains(&b)))
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(address) = address.to_ipv4_mapped() {
        return is_public_v4(address);
    }
    let [first, second, ..] = address.segments();
    // Only 2000::/3 is assigned to the public internet; Teredo, documentation and 6to4 are in it.
    first & 0xe000 == 0x2000
        && !(first == 0x2001 && (second < 0x0200 || second == 0x0db8))
        && first != 0x2002
        && !(first == 0x3fff && second < 0x1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_public() -> Result<()> {
        for address in [
            "8.8.8.8",
            "140.82.121.4",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(address.parse()?), "{address}");
        }
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002:7f00:1::1",
            "3fff::1",
        ] {
            assert!(!is_public(address.parse()?), "{address}");
        }
        Ok(())
    }

    #[test]
    fn one_private_address_refuses_the_name() -> Result<()> {
        let public: IpAddr = "8.8.8.8".parse()?;
        assert!(require_public([public].into_iter()).is_ok());
        assert!(require_public([public, "10.0.0.1".parse()?].into_iter()).is_err());
        assert!(require_public(std::iter::empty()).is_err());
        Ok(())
    }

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
