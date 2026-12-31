//! Every request this server sends to a provider: the code exchange and the account it leads to.
//!
//! Security boundary: requests use the clients of [`outbound`] and end after a long answer.
//! An address that an operator entered leads into a private network only for the hosts of
//! `--provider-private-host`, or everywhere with `--provider-private-addresses`. The authorities of
//! `--provider-ca-file` count for entered addresses only. Errors name neither the address with its
//! parameters nor the content.

use super::catalog::{AnswersFor, ClientAuthentication};
use crate::outbound::{self, Reach, Route};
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

/// Why a public document of a server could not be read. None of them holds a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum FetchError {
    #[error("the server gave no answer")]
    Unreachable,
    /// Its name leads into a private network, or its port or plain IP address was not allowed.
    #[error("the address is not allowed")]
    PrivateAddress,
    #[error("the certificate of the server is not trusted")]
    Certificate,
    #[error("the answer is too long")]
    TooLong,
    #[error("the server answered HTTP {0}")]
    Status(u16),
}

/// A public document of a server.
pub(super) struct Document {
    pub(super) body: Vec<u8>,
    pub(super) max_age: Option<Duration>,
}

/// One code and what has to match it.
pub(super) struct Redemption<'a> {
    /// Evidence allowed for this login. Connections always use identity alone.
    pub(super) answers: &'a AnswersFor<'a>,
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

#[derive(Clone)]
pub(super) struct Wire {
    known: reqwest::Client,
    entered: reqwest::Client,
    /// For the hosts of the own network that whoever runs this server named.
    listed: reqwest::Client,
    reach: Reach,
    /// A stand-in for all providers. It gets the host it stands for as the first part of the path.
    #[cfg(test)]
    stand_in: Option<String>,
}

impl Wire {
    /// `authorities` count beside the usual ones, and never for the addresses of the catalog.
    pub(super) fn new(
        timeout: Duration,
        reach: Reach,
        authorities: &[reqwest::Certificate],
    ) -> Result<Self> {
        let entered = |client: reqwest::ClientBuilder| {
            client
                .tls_certs_merge(authorities.iter().cloned())
                .build()
                .context("provider client")
        };
        Ok(Self {
            known: outbound::client(timeout)
                .build()
                .context("provider client")?,
            // Never through a proxy of the environment, whatever the options: the ID token and the
            // secret of an entered server go to its address directly.
            entered: entered(
                outbound::client_for_entered(timeout, reach.is_anywhere()).no_proxy(),
            )?,
            listed: entered(outbound::client_for_listed(timeout))?,
            reach,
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
            entered: client.clone(),
            listed: client,
            reach: Reach::Public(Vec::new()),
            stand_in: Some(stand_in),
        })
    }

    /// See [`super::Providers::for_tests_at`].
    #[cfg(test)]
    pub(super) fn lead_listed_to(
        &mut self,
        name: &str,
        address: std::net::SocketAddr,
        settings: &super::Settings,
    ) -> Result<()> {
        self.listed = outbound::client(settings.timeout)
            .no_proxy()
            .resolve(name, address)
            .tls_certs_merge(settings.authorities.iter().cloned())
            .build()?;
        Ok(())
    }

    /// The client that may connect to this address, or a refusal.
    fn client(
        &self,
        destination: Destination,
        address: &str,
    ) -> Result<&reqwest::Client, RedeemError> {
        if destination == Destination::Known {
            return Ok(&self.known);
        }
        let route = url::Url::parse(address)
            .ok()
            .and_then(|url| self.reach.route(&url));
        match route {
            Some(Route::Entered) => Ok(&self.entered),
            Some(Route::Listed) => Ok(&self.listed),
            None => Err(RedeemError::Unavailable(
                "the server address is not allowed".to_owned(),
            )),
        }
    }

    /// Whether this server may connect to an address that an operator entered or that such a server
    /// named. Where its name leads to is checked with every connection.
    pub(super) fn allows(&self, url: &url::Url) -> bool {
        self.reach.route(url).is_some()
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
        let mut request = self
            .client(destination, address)?
            .post(self.address(address));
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

    /// Reads a public document at an address that an operator entered or that such a server named. It
    /// sends nothing that identifies anybody.
    pub(super) async fn document(
        &self,
        address: &str,
        limit: usize,
    ) -> Result<Document, FetchError> {
        let request = self
            .client(Destination::Entered, address)
            .map_err(|_| FetchError::PrivateAddress)?
            .get(self.address(address));
        let answer = read(request, limit)
            .await
            .map_err(|error| failure(&error))?;
        let answer = answer.ok_or(FetchError::TooLong)?;
        if answer.status != reqwest::StatusCode::OK {
            return Err(FetchError::Status(answer.status.as_u16()));
        }
        Ok(Document {
            max_age: max_age(&answer.headers),
            body: answer.body.to_vec(),
        })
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
            .client(destination, address)?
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

/// One complete answer.
struct Answer {
    status: reqwest::StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Zeroizing<Vec<u8>>,
}

/// Sends a request and reads its answer, or nothing if that is longer than `limit`.
async fn read(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<Option<Answer>, reqwest::Error> {
    let mut response = request.header("accept", "application/json").send().await?;
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(Answer {
        status: response.status(),
        headers: std::mem::take(response.headers_mut()),
        body,
    }))
}

async fn send(
    request: reqwest::RequestBuilder,
) -> Result<(reqwest::StatusCode, Zeroizing<Vec<u8>>), RedeemError> {
    match read(request, MAX_ANSWER_BYTES).await {
        Ok(Some(answer)) => Ok((answer.status, answer.body)),
        Ok(None) => Err(RedeemError::Unavailable(
            "the answer is too long".to_owned(),
        )),
        Err(error) => {
            let error = anyhow::Error::from(error.without_url());
            Err(RedeemError::Unavailable(format!("{error:#}")))
        }
    }
}

/// How long the server lets others keep an answer. One that must not be kept has no time left.
fn max_age(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let mut found = None;
    for value in headers.get_all("cache-control") {
        for directive in value.to_str().ok()?.split(',') {
            let directive = directive.trim().to_ascii_lowercase();
            if directive == "no-store" || directive == "no-cache" {
                return Some(Duration::ZERO);
            }
            if let Some(seconds) = directive.strip_prefix("max-age=") {
                found = seconds.parse().ok().map(Duration::from_secs);
            }
        }
    }
    found
}

/// Sorts a failed request without keeping anything of it.
fn failure(error: &reqwest::Error) -> FetchError {
    if outbound::cause(error) == Some(&outbound::NameRefused::Private) {
        return FetchError::PrivateAddress;
    }
    match outbound::cause(error) {
        Some(rustls::Error::InvalidCertificate(_)) => FetchError::Certificate,
        _ => FetchError::Unreachable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// The check has to be in the client that connects, not only in a function.
    #[tokio::test]
    async fn an_entered_address_cannot_reach_this_machine() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("https://localhost:{}/", listener.local_addr()?.port());
        let token = SecretString::from("token");
        let guarded = Wire::new(Duration::from_secs(1), Reach::Public(Vec::new()), &[])?;
        let request = guarded.entered.get(&address).bearer_auth("token");
        let Err(RedeemError::Unavailable(reason)) = send(request).await else {
            anyhow::bail!("reached");
        };
        assert!(reason.contains("private address"), "{reason}");
        assert!(!reason.contains("localhost"), "{reason}");
        let waiting = tokio::time::timeout(Duration::from_millis(50), listener.accept());
        assert!(waiting.await.is_err(), "nothing connected");

        let open = Wire::new(Duration::from_secs(1), Reach::Anywhere, &[])?;
        let (_, accepted) = tokio::join!(
            async { send(open.entered.get(&address)).await.is_err() },
            tokio::time::timeout(Duration::from_secs(1), listener.accept()),
        );
        assert!(accepted?.is_ok(), "the setting lifts the check");
        drop(token);
        Ok(())
    }

    /// Naming a host opens the own network, not the machine this server runs on, and no other port.
    #[tokio::test]
    async fn listed_host_cannot_lead_to_this_machine() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let host = format!("localhost:{port}")
            .parse()
            .map_err(anyhow::Error::msg)?;
        let wire = Wire::new(Duration::from_secs(1), Reach::Public(vec![host]), &[])?;
        for (address, expected) in [
            (format!("https://localhost:{port}/"), "private address"),
            ("https://localhost/".to_owned(), "private address"),
            (format!("https://127.0.0.1:{port}/"), "not allowed"),
            (format!("https://localhost:{}/", port ^ 1), "not allowed"),
        ] {
            let token = SecretString::from("token");
            let answer: Result<serde_json::Value, _> =
                wire.account(Destination::Entered, &address, &token).await;
            let Err(RedeemError::Unavailable(reason)) = answer else {
                anyhow::bail!("reached {address}");
            };
            assert!(reason.contains(expected), "{address}: {reason}");
        }
        let waiting = tokio::time::timeout(Duration::from_millis(50), listener.accept());
        assert!(waiting.await.is_err(), "nothing connected");
        Ok(())
    }

    /// An HTTPS server for `localhost` with an authority of its own, and that authority.
    async fn private_server() -> Result<(u16, Vec<u8>)> {
        private_server_at("localhost", std::net::Ipv4Addr::LOCALHOST.into()).await
    }

    async fn private_server_at(name: &str, address: std::net::IpAddr) -> Result<(u16, Vec<u8>)> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let authority_key = rcgen::KeyPair::generate()?;
        let mut authority = rcgen::CertificateParams::new(Vec::new())?;
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority = rcgen::CertifiedIssuer::self_signed(authority, authority_key)?;
        let key = rcgen::KeyPair::generate()?;
        let certificate =
            rcgen::CertificateParams::new(vec![name.to_owned()])?.signed_by(&key, &authority)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .map_err(anyhow::Error::msg)?,
            )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind((address, 0)).await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let _ = stream.read(&mut [0; 4096]).await;
                let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}";
                let _ = stream.write_all(answer).await;
                let _ = stream.shutdown().await;
            }
        });
        Ok((port, authority.der().to_vec()))
    }

    /// The configured authority is trusted for entered addresses only, and only with the right name.
    #[tokio::test]
    async fn authority_counts_for_entered_addresses_only() -> Result<()> {
        let (port, authority) = private_server().await?;
        let authority = [reqwest::Certificate::from_der(&authority)?];
        let trusting = Wire::new(Duration::from_secs(2), Reach::Anywhere, &authority)?;
        let usual = Wire::new(Duration::from_secs(2), Reach::Anywhere, &[])?;
        let address = format!("https://localhost:{port}/");
        let ask = async |wire: &Wire, destination, address: &str| {
            let token = SecretString::from("token");
            wire.account::<serde_json::Value>(destination, address, &token)
                .await
                .is_ok()
        };
        assert!(ask(&trusting, Destination::Entered, &address).await);
        assert!(!ask(&trusting, Destination::Known, &address).await);
        assert!(!ask(&usual, Destination::Entered, &address).await);
        let other = format!("https://127.0.0.1:{port}/");
        assert!(!ask(&trusting, Destination::Entered, &other).await);
        // The listed client has it too, but its own check comes first here.
        assert!(send(trusting.listed.get(&address)).await.is_err());
        Ok(())
    }

    /// The whole way to a server in the own network: its listed name and port, a private address of a
    /// real interface, and the authority of the organization.
    #[tokio::test]
    async fn listed_host_in_the_own_network_answers_over_tls() -> Result<()> {
        const NAME: &str = "login.corp.test";
        // Sends nothing: it only tells which address of this machine leads outside.
        let outside = std::net::UdpSocket::bind("0.0.0.0:0")?;
        outside.connect("192.0.2.1:9").context("no network")?;
        let own = outside.local_addr()?.ip();
        let (port, authority) = private_server_at(NAME, own).await?;
        let authority = [reqwest::Certificate::from_der(&authority)?];
        let host = format!("{NAME}:{port}");
        let host = host.parse().map_err(anyhow::Error::msg)?;
        let timeout = Duration::from_secs(2);
        let mut wire = Wire::new(timeout, Reach::Public(vec![host]), &authority)?;
        let listed = |authority: &[reqwest::Certificate]| {
            outbound::client_for_listed_at(timeout, own)
                .tls_certs_merge(authority.iter().cloned())
                .build()
        };
        let address = format!("https://{NAME}:{port}/");
        wire.listed = listed(&authority)?;
        assert_eq!(wire.document(&address, 10).await?.body, b"{}");
        let other = format!("https://other.corp.test:{port}/");
        let refused = wire.document(&other, 10).await.err();
        assert_eq!(refused, Some(FetchError::PrivateAddress), "not listed");
        wire.listed = listed(&[])?;
        let refused = wire.document(&address, 10).await.err();
        assert_eq!(refused, Some(FetchError::Certificate));
        Ok(())
    }

    /// The operator learns which of the two it was, and nothing about the address.
    #[tokio::test]
    async fn document_tells_a_bad_certificate_from_a_private_address() -> Result<()> {
        let (port, authority) = private_server().await?;
        let authority = [reqwest::Certificate::from_der(&authority)?];
        let address = format!("https://localhost:{port}/");
        let usual = Wire::new(Duration::from_secs(2), Reach::Anywhere, &[])?;
        let refused = usual.document(&address, 10).await.err();
        assert_eq!(refused, Some(FetchError::Certificate));
        let trusting = Wire::new(Duration::from_secs(2), Reach::Anywhere, &authority)?;
        assert_eq!(trusting.document(&address, 2).await?.body, b"{}");
        let refused = trusting.document(&address, 1).await.err();
        assert_eq!(refused, Some(FetchError::TooLong));

        let host = format!("localhost:{port}");
        let host = host.parse().map_err(anyhow::Error::msg)?;
        let listed = Wire::new(
            Duration::from_secs(2),
            Reach::Public(vec![host]),
            &authority,
        )?;
        for address in [&address, "https://localhost/", "https://127.0.0.1/"] {
            let refused = listed.document(address, 10).await.err();
            assert_eq!(refused, Some(FetchError::PrivateAddress), "{address}");
        }
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let gone = format!("https://localhost:{}/", closed.local_addr()?.port());
        drop(closed);
        let refused = usual.document(&gone, 10).await.err();
        assert_eq!(refused, Some(FetchError::Unreachable));
        Ok(())
    }

    #[test]
    fn max_age_reads_what_the_server_allows() {
        let age = |value: &'static str| {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                "cache-control",
                reqwest::header::HeaderValue::from_static(value),
            );
            max_age(&headers).map(|age| age.as_secs())
        };
        assert_eq!(age("public, max-age=600"), Some(600));
        assert_eq!(age("Max-Age=600, no-store"), Some(0));
        assert_eq!(age("no-cache"), Some(0));
        for other in ["", "public", "max-age=-1", "max-age=x"] {
            assert_eq!(age(other), None, "{other}");
        }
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
