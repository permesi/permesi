//! A real `OpenID` Connect server over HTTPS, for tests of servers that operators add.
//!
//! [Keycloak](https://www.keycloak.org) runs in its development mode with an in-memory database and
//! a certificate of an authority made for this one container. It is reachable on the loopback
//! address of this machine only, under any name that the test chose.

use crate::container::{resolve_host_port, start_with_port_retry, with_loopback_port};
use anyhow::{Context, Result, bail};
use reqwest::{Method, StatusCode, Url, header};
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::time::{Duration, Instant, sleep};
use uuid::Uuid;

const IMAGE: &str = "quay.io/keycloak/keycloak";
/// The index digest belongs to the version: change both together.
const TAG: &str = "26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165";
const PORT: u16 = 8443;
const START_LIMIT: Duration = Duration::from_mins(2);

#[derive(Debug)]
pub struct KeycloakContainer {
    _container: ContainerAsync<GenericImage>,
    origin: String,
    address: SocketAddr,
    authority: Vec<u8>,
    password: String,
    /// Follows no redirect and keeps no cookies.
    client: reqwest::Client,
}

impl KeycloakContainer {
    /// Starts a server that answers as `name`.
    ///
    /// # Errors
    /// Returns an error if the container fails to start or gives no answer in time.
    pub async fn start(name: &str) -> Result<Self> {
        crate::runtime::ensure_container_runtime()?;
        let mut authority = rcgen::CertificateParams::new(Vec::new())?;
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority =
            rcgen::CertifiedIssuer::self_signed(authority, rcgen::KeyPair::generate()?)?;
        let key = rcgen::KeyPair::generate()?;
        let certificate =
            rcgen::CertificateParams::new(vec![name.to_owned()])?.signed_by(&key, &authority)?;
        let password = Uuid::new_v4().to_string();
        let (container, _) = start_with_port_retry("Keycloak", "keycloak", |container_name| {
            let image = GenericImage::new(IMAGE, TAG)
                .with_cmd([
                    "start-dev",
                    "--https-certificate-file=/fixture/cert.pem",
                    "--https-certificate-key-file=/fixture/key.pem",
                ])
                .with_env_var("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
                .with_env_var("KC_BOOTSTRAP_ADMIN_PASSWORD", &password)
                .with_container_name(container_name)
                .with_copy_to("/fixture/cert.pem", certificate.pem().into_bytes())
                .with_copy_to("/fixture/key.pem", key.serialize_pem().into_bytes());
            with_loopback_port(image, PORT)
        })
        .await?;
        let port = resolve_host_port(&container, PORT).await?;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let authority = authority.der().to_vec();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .resolve(name, address)
            .tls_certs_only([reqwest::Certificate::from_der(&authority)?])
            .build()?;
        let server = Self {
            _container: container,
            origin: format!("https://{name}:{port}"),
            address,
            authority,
            password,
            client,
        };
        server.wait().await?;
        Ok(server)
    }

    async fn wait(&self) -> Result<()> {
        let started = Instant::now();
        let address = format!(
            "{}/realms/master/.well-known/openid-configuration",
            self.origin
        );
        loop {
            let answer = self.client.get(&address).send().await;
            if answer.is_ok_and(|answer| answer.status() == StatusCode::OK) {
                return Ok(());
            }
            if started.elapsed() > START_LIMIT {
                bail!("Keycloak gave no answer in time");
            }
            sleep(Duration::from_millis(500)).await;
        }
    }

    /// `https://`, the name and the port that was published.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Where its name leads.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The certificate that signed the one of the server, as DER.
    #[must_use]
    pub fn authority(&self) -> &[u8] {
        &self.authority
    }

    /// Uses the administration API below `/admin/realms`. Returns `null` for an empty answer.
    ///
    /// # Errors
    /// Returns an error if the server refuses the request.
    pub async fn admin(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        // Such a token lives for a minute.
        let tokens: Value = self
            .client
            .post(format!(
                "{}/realms/master/protocol/openid-connect/token",
                self.origin
            ))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=password&client_id=admin-cli&username=admin&password={}",
                self.password
            ))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let token = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .context("no token")?;
        let mut request = self
            .client
            .request(method, format!("{}/admin/realms{path}", self.origin))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(body);
        }
        let answer = request.send().await?.error_for_status()?;
        let body = answer.bytes().await?;
        if body.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// Opens a sign-in page like a new browser and enters the name and password. Returns where the
    /// server sends the browser then, or `None` if it shows its page again.
    ///
    /// # Errors
    /// Returns an error if there is no sign-in page.
    pub async fn sign_in(
        &self,
        address: &str,
        username: &str,
        password: &str,
    ) -> Result<Option<Url>> {
        let page = self.client.get(address).send().await?.error_for_status()?;
        let cookies: Vec<String> = page
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|cookie| cookie.to_str().ok()?.split(';').next().map(str::to_owned))
            .collect();
        let page = page.text().await?;
        let target = page
            .split_once("action=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .context("no sign-in form")?
            .0
            .replace("&amp;", "&");
        let mut form = Url::parse("form:")?;
        form.query_pairs_mut()
            .append_pair("username", username)
            .append_pair("password", password);
        let answer = self
            .client
            .post(target)
            .header(header::COOKIE, cookies.join("; "))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form.query().unwrap_or_default().to_owned())
            .send()
            .await?;
        if !answer.status().is_redirection() {
            return Ok(None);
        }
        let location = answer.headers().get(header::LOCATION).context("location")?;
        Ok(Some(Url::parse(location.to_str()?)?))
    }
}
