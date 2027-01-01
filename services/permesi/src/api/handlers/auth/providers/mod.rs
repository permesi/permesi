//! Signing in with an account at an outside provider. [`catalog`] says which ones are built in, and
//! [`custom`] what identifies a server that is not.
//!
//! An operator enters the registration of this instance at the provider. A person who already has
//! an account connects it to theirs while signed in, and can use it to sign in from then on. It
//! never matches an account by email address: whoever controls an address at the provider would
//! otherwise take over the account that uses the same one here. If an operator allows it, somebody
//! without an account gets one at their first sign-in; [`entry`] says who.
//!
//! Flow Overview:
//! 1) `login` or `connect` starts a round trip: one row in `provider_exchanges`, a cookie for this
//!    browser, and the address at the provider the browser goes to (OAuth
//!    authorization code flow with PKCE).
//! 2) The provider sends the browser to `callback`. Cookie, state and issuer have to match the
//!    row, which is consumed before anything else happens.
//! 3) The server exchanges the code and learns which account it is: from an ID token in [`oidc`],
//!    or from the provider's account address in [`user_endpoint`]. When needed, a second
//!    request uses that same exchange to verify an address for entry only.
//! 4) One transaction locks the account, the connection and the provider's settings, and issues
//!    the session or stores the connection.
//!
//! Security boundary: the provider confirms the first factor only. A second factor of this account
//! is still asked for, and the session never counts as a recent sign-in, so taking over the
//! outside account is not enough to change a password, a factor or an application. The browser
//! learns nothing but one of a few fixed results.

#[cfg(test)]
mod added;
pub(crate) mod admin;
mod catalog;
pub(crate) mod connect;
mod custom;
mod discovery;
pub(crate) mod entry;
mod exchange;
#[cfg(test)]
pub(in crate::api::handlers::auth) mod fake;
mod keys;
pub(crate) mod login;
pub(in crate::api::handlers::auth) mod lost;
mod oidc;
pub(crate) mod rules;
pub(crate) mod servers;
mod settings;
mod user_endpoint;
mod wire;

pub(crate) use self::keys::KEY_REFRESHES;
use self::{
    catalog::{AnswersFor, Description, Identity, Server},
    custom::CustomId,
    entry::Person,
    keys::{KeyCache, Source},
    oidc::{ExpectedIssuer, Trust},
    settings::{COLUMNS, NewPeople, Stored},
    wire::{Destination, RedeemError, Redemption, Wire},
};
use crate::{
    cli::globals::GlobalArgs,
    outbound::{PrivateHost, Reach},
};
use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, LOCATION, REFERRER_POLICY, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use sqlx::{PgConnection, Row as _};
use std::{path::Path, time::Duration};
use utoipa::ToSchema;

/// A provider that people can sign in with: a built-in one, or a server that operators added. In
/// addresses, answers and stored rows it is its identifier.
#[derive(Clone, Copy)]
pub(crate) struct Provider(Kind);

/// Stands for all added servers in the metrics.
pub(crate) const ADDED_LABEL: &str = "custom";

#[derive(Clone, Copy)]
enum Kind {
    /// The catalog has everything about it but the registration.
    Known(&'static Description<'static>),
    /// Its row has everything about it.
    Custom(CustomId),
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.id())
    }
}

impl PartialEq for Provider {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Eq for Provider {}

impl Serialize for Provider {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.id())
    }
}

/// Reads what a request names, so it accepts what [`Provider::find`] does. Text that can't be one is
/// refused before anything else happens. The handler has to look whether an added server exists.
impl<'de> Deserialize<'de> for Provider {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = String::deserialize(deserializer)?;
        Self::find(&id).ok_or_else(|| D::Error::custom("unknown provider"))
    }
}

impl From<&'static Description<'static>> for Provider {
    fn from(description: &'static Description<'static>) -> Self {
        Self(Kind::Known(description))
    }
}

impl Provider {
    /// The built-in ones, in the order people see them.
    pub(crate) fn all() -> impl Iterator<Item = Self> {
        Description::all().iter().map(Self::from)
    }

    /// The provider that a request names, if this version lets people use its kind. A built-in one, or
    /// any well-formed identifier of an added server: its row says whether there is one.
    pub(crate) fn find(id: &str) -> Option<Self> {
        Self::stored(id).filter(|provider| provider.open_to_people())
    }

    /// The provider of a stored row. Never use it for text from a request: it also reads added
    /// servers while this version doesn't let people use them.
    pub(crate) fn stored(id: &str) -> Option<Self> {
        let built_in = Self::all().find(|provider| provider.id() == id);
        built_in.or_else(|| CustomId::parse(id).map(|id| Self(Kind::Custom(id))))
    }

    /// Stable value in addresses and the database.
    pub(crate) fn id(&self) -> &str {
        match &self.0 {
            Kind::Known(description) => description.id,
            Kind::Custom(id) => id.as_str(),
        }
    }

    /// The name people know, or the identifier of an added server, whose name is in its row.
    pub(crate) fn name(&self) -> &str {
        self.catalog_name().unwrap_or_else(|| self.id())
    }

    /// The name of a built-in provider.
    pub(crate) fn catalog_name(self) -> Option<&'static str> {
        self.known().map(|description| description.name)
    }

    /// The value in the metrics. Those are written in the code, so that nothing stored can become
    /// one: all added servers share theirs.
    pub(crate) const fn label(self) -> &'static str {
        match self.0 {
            Kind::Known(description) => description.id,
            Kind::Custom(_) => ADDED_LABEL,
        }
    }

    /// What the catalog says about it. Nothing for an added server.
    const fn known(self) -> Option<&'static Description<'static>> {
        match self.0 {
            Kind::Known(description) => Some(description),
            Kind::Custom(_) => None,
        }
    }

    /// Whether this version lets people sign in with this kind of provider.
    const fn open_to_people(self) -> bool {
        self.known().is_some() || Self::added_ready()
    }

    /// Whether operators can add servers, and people sign in with them. The one switch for all of it:
    /// without it every route, list and stored preference treats them as unknown, whatever is stored.
    pub(crate) const fn added_ready() -> bool {
        true
    }

    const fn method(self) -> super::activity::Method {
        super::activity::Method::Provider(self)
    }
}

/// What the facts about a provider mean for a sign-in.
impl Description<'_> {
    /// The icon as an address for an image. An image never runs scripts and loads nothing.
    fn icon(&self) -> String {
        format!("data:image/svg+xml;base64,{}", STANDARD.encode(self.icon))
    }

    /// The address of the provider for one of its paths, with the server that operators entered.
    fn addresses(&self, entered: Option<&str>) -> Option<Addresses> {
        match &self.server {
            Server::Fixed {
                authorize, token, ..
            } => Some(Addresses {
                authorize: (*authorize).to_owned(),
                token: (*token).to_owned(),
                destination: Destination::Known,
            }),
            Server::Operated {
                authorize_path,
                token_path,
                ..
            } => entered.map(|server| Addresses {
                authorize: format!("{server}{authorize_path}"),
                token: format!("{server}{token_path}"),
                destination: Destination::Entered,
            }),
            Server::Added {
                authorize, token, ..
            } => Some(Addresses {
                authorize: (*authorize).to_owned(),
                token: (*token).to_owned(),
                destination: Destination::Entered,
            }),
        }
    }

    fn issuer<'a>(&'a self, entered: Option<&'a str>) -> Option<ExpectedIssuer<'a>> {
        match &self.server {
            Server::Fixed { issuer, .. } => Some(ExpectedIssuer::Known(issuer)),
            Server::Operated { .. } => entered.map(ExpectedIssuer::Entered),
            Server::Added { issuer, .. } => Some(ExpectedIssuer::Entered(issuer)),
        }
    }

    /// Whether a response with this `iss` can come from the provider (RFC 9207). It has to be right
    /// whenever it is there. A provider that never sends one is told apart by its own return address
    /// here, which the consumed round trip is bound to.
    fn answers(&self, entered: Option<&str>, issuer: Option<&str>) -> bool {
        match issuer {
            Some(issuer) => self
                .issuer(entered)
                .is_some_and(|expected| expected.answers(issuer)),
            None => !self.names_issuer,
        }
    }

    /// Whether the provider has a source of address evidence for new accounts.
    const fn confirms_addresses(&self) -> bool {
        !matches!(self.answers_for, AnswersFor::Nobody)
    }

    /// Only a mailbox host, or an added server for the domains that operators entered, can authorize
    /// address and company rules.
    const fn supports_rules(&self) -> bool {
        matches!(
            self.answers_for,
            AnswersFor::Hosted { .. } | AnswersFor::Domains { .. }
        )
    }

    /// The same choices drive validation and the operator console.
    const fn entry_modes(&self) -> &'static [settings::NewPeople] {
        use settings::NewPeople::{Anyone, Listed, Nobody};
        match self.answers_for {
            AnswersFor::Nobody => &[],
            AnswersFor::Verified(_) => &[Nobody, Anyone],
            AnswersFor::Hosted { .. } | AnswersFor::Domains { .. } => &[Nobody, Listed, Anyone],
        }
    }

    /// The sign-in page. It asks for the permanent identifier, and for the address only while it
    /// can decide whether somebody may enter.
    fn authorization_url(
        &self,
        registration: &exchange::Registration<'_>,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> Option<String> {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", registration.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        match self.identity {
            Identity::IdToken { .. } => {
                query
                    .append_pair(
                        "scope",
                        if registration.with_email {
                            "openid email"
                        } else {
                            "openid"
                        },
                    )
                    .append_pair("nonce", nonce);
            }
            Identity::UserEndpoint {
                scope, email_scope, ..
            } => {
                let requested = if registration.with_email {
                    Some(email_scope)
                } else {
                    scope
                };
                if let Some(scope) = requested {
                    query.append_pair("scope", scope);
                }
            }
        }
        if self.choose_account {
            query.append_pair("prompt", "select_account");
        }
        let address = self.addresses(registration.address)?.authorize;
        // An added server can have parameters of its own there.
        let joint = if address.contains('?') { '&' } else { '?' };
        Some(format!("{address}{joint}{}", query.finish()))
    }
}

/// Reads a real ID token of this service the way another Permesi server would.
#[cfg(test)]
pub(crate) fn subject_from_permesi(
    id_token: &str,
    issuer: &str,
    client_id: &str,
    nonce: &str,
) -> Result<String, &'static str> {
    let now = jiff::Timestamp::now().as_second();
    let issuer = ExpectedIssuer::Entered(issuer);
    oidc::person(
        id_token,
        (issuer, &AnswersFor::Nobody),
        client_id,
        nonce,
        now,
    )
    .map(|person| person.subject)
}

/// Matches the database constraint.
const MAX_ADDRESS_BYTES: usize = 255;

/// Where the browser and this server go.
struct Addresses {
    authorize: String,
    token: String,
    destination: Destination,
}

/// Limits of a round trip, validated by the command line and again here.
#[derive(Clone, Debug)]
pub struct Settings {
    timeout: Duration,
    ttl_seconds: i64,
    /// Where the addresses that operators enter may lead.
    reach: Reach,
    /// Trusted for those addresses beside the usual authorities.
    authorities: Vec<reqwest::Certificate>,
}

/// More private hosts than anybody needs. Every one of them is a hole in the wall.
const MAX_PRIVATE_HOSTS: usize = 64;
/// Far more than a bundle of the authorities of one organization.
const MAX_AUTHORITIES_BYTES: u64 = 1024 * 1024;

impl Settings {
    /// Reads and validates the limits, and reads the file with the authorities.
    ///
    /// # Errors
    /// Returns an error for a limit out of range, both ways to open private networks at once, and
    /// a file that holds no usable certificate.
    pub(crate) fn from_matches(matches: &clap::ArgMatches) -> Result<Self> {
        let timeout = matches
            .get_one::<u64>("provider-timeout-seconds")
            .context("--provider-timeout-seconds is missing")?;
        let ttl = matches
            .get_one::<i64>("provider-login-ttl-seconds")
            .context("--provider-login-ttl-seconds is missing")?;
        let hosts: Vec<PrivateHost> = matches
            .get_many("provider-private-host")
            .map_or_default(|hosts| hosts.cloned().collect());
        ensure!(
            hosts.len() <= MAX_PRIVATE_HOSTS,
            "--provider-private-host takes at most {MAX_PRIVATE_HOSTS} hosts"
        );
        let reach = if matches.get_flag("provider-private-addresses") {
            // The list would look like a limit and be none.
            ensure!(
                hosts.is_empty(),
                "--provider-private-addresses opens every address: remove it to use --provider-private-host"
            );
            Reach::Anywhere
        } else {
            Reach::Public(hosts)
        };
        let authorities = matches
            .get_one::<std::path::PathBuf>("provider-ca-file")
            .map(|file| {
                // The file can still arrive or be completed, so each failure is an I/O error.
                authorities(file)
                    .map_err(|err| std::io::Error::other(format!("{err:#}")))
                    .context("--provider-ca-file")
            })
            .transpose()?
            .unwrap_or_default();
        Self::new(*timeout, *ttl, reach, authorities)
    }

    fn new(
        timeout_seconds: u64,
        ttl_seconds: i64,
        reach: Reach,
        authorities: Vec<reqwest::Certificate>,
    ) -> Result<Self> {
        ensure!(
            (1..=10).contains(&timeout_seconds) && (60..=3600).contains(&ttl_seconds),
            "invalid limits for signing in with a provider"
        );
        Ok(Self {
            timeout: Duration::from_secs(timeout_seconds),
            ttl_seconds,
            reach,
            authorities,
        })
    }

    /// The defaults of the command line.
    pub(crate) const fn defaults() -> Self {
        Self {
            timeout: Duration::from_secs(crate::cli::commands::DEFAULT_PROVIDER_TIMEOUT_SECONDS),
            ttl_seconds: crate::cli::commands::DEFAULT_PROVIDER_LOGIN_TTL_SECONDS,
            reach: Reach::Public(Vec::new()),
            authorities: Vec::new(),
        }
    }
}

/// Reads the certificates of a PEM file. One that can't be used is an error, and so is a file
/// without any: ignoring it would only show when somebody tries to sign in.
fn authorities(file: &Path) -> Result<Vec<reqwest::Certificate>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};
    use std::io::Read as _;
    let mut pem = Vec::new();
    std::fs::File::open(file)
        .context("cannot open the file")?
        .take(MAX_AUTHORITIES_BYTES + 1)
        .read_to_end(&mut pem)
        .context("cannot read the file")?;
    ensure!(
        u64::try_from(pem.len())? <= MAX_AUTHORITIES_BYTES,
        "the file is too long"
    );
    let mut usable = rustls::RootCertStore::empty();
    let mut authorities = Vec::new();
    for certificate in CertificateDer::pem_slice_iter(&pem) {
        let certificate = certificate.map_err(|_| anyhow!("the file is not valid PEM"))?;
        authorities.push(reqwest::Certificate::from_der(&certificate)?);
        usable
            .add(certificate)
            .map_err(|_| anyhow!("a certificate can't be used"))?;
    }
    ensure!(!authorities.is_empty(), "the file has no certificate");
    Ok(authorities)
}

/// An operator needs one at a time; more would only help to use this server for scanning.
const MAX_CHECKS: usize = 2;

/// What every replica needs to talk to the providers. It holds no provider secret.
pub(crate) struct Providers {
    issuer: String,
    settings: Settings,
    wire: Wire,
    /// Of added servers only.
    keys: KeyCache,
    /// How many servers are read for operators at the same time.
    checks: tokio::sync::Semaphore,
    globals: GlobalArgs,
    subject_key: super::SubjectKey,
}

impl Providers {
    /// `issuer` is the validated HTTPS origin of this instance, where the provider returns to.
    pub(crate) fn new(
        issuer: String,
        settings: Settings,
        globals: GlobalArgs,
        subject_key: super::SubjectKey,
    ) -> Result<Self> {
        Ok(Self {
            issuer,
            wire: Wire::new(
                settings.timeout,
                settings.reach.clone(),
                &settings.authorities,
            )?,
            keys: KeyCache::default(),
            checks: tokio::sync::Semaphore::new(MAX_CHECKS),
            settings,
            globals,
            subject_key,
        })
    }

    /// Talks to one stand-in for all providers.
    #[cfg(test)]
    pub(crate) fn for_tests(globals: GlobalArgs, stand_in: String) -> Result<Self> {
        let mut providers = Self::new(
            "https://issuer.test".to_owned(),
            Settings::new(1, 600, Reach::Public(Vec::new()), Vec::new())?,
            globals,
            super::SubjectKey::derive(&[9; 32])?,
        )?;
        providers.wire = Wire::for_tests(stand_in)?;
        Ok(providers)
    }

    /// Talks to one real server on this machine, `name:port`, as if it were a listed host of the own
    /// network. Only where its name leads is not asked and not checked: loopback is refused otherwise.
    #[cfg(test)]
    pub(crate) fn for_tests_at(
        globals: GlobalArgs,
        host: &str,
        address: std::net::SocketAddr,
        authority: &[u8],
    ) -> Result<Self> {
        let timeout = 10;
        let authorities = vec![reqwest::Certificate::from_der(authority)?];
        let listed = vec![host.parse().map_err(anyhow::Error::msg)?];
        let settings = Settings::new(timeout, 600, Reach::Public(listed), authorities)?;
        let mut providers = Self::new(
            "https://issuer.test".to_owned(),
            settings,
            globals,
            super::SubjectKey::derive(&[9; 32])?,
        )?;
        let (name, _) = host.split_once(':').context("name:port")?;
        providers
            .wire
            .lead_listed_to(name, address, &providers.settings)?;
        Ok(providers)
    }

    /// Exercise the real exchange against the test stand-in without a database or `OpenBao`.
    /// Only the test identity and the accepted address leave the provider module.
    #[cfg(test)]
    pub(in crate::api::handlers::auth) async fn test_exchange(
        &self,
        provider: Provider,
        entered: Option<&str>,
        client_id: &str,
        nonce: &str,
    ) -> Result<(String, Option<String>)> {
        let description = provider.known().context("no built-in provider")?;
        let person = self
            .redeem(
                description,
                entered,
                &Redemption {
                    answers: &description.answers_for,
                    code: "fixture",
                    client_id,
                    client_secret: &secrecy::SecretString::from("fixture"),
                    redirect_uri: &self.redirect_uri(provider),
                    verifier: "fixture",
                    nonce,
                },
            )
            .await?;
        Ok((
            person.subject,
            person
                .address
                .ok()
                .map(|address| address.email().to_owned()),
        ))
    }

    /// Decrypts the stored secret as a sign-in does.
    #[cfg(test)]
    pub(in crate::api::handlers::auth) async fn test_unseal(
        &self,
        pool: &sqlx::PgPool,
        provider: Provider,
    ) -> Result<String> {
        use secrecy::ExposeSecret as _;
        let stored = Stored::read(pool, provider).await?.context("no row")?;
        let secret = settings::unseal(&self.globals, provider, &stored).await?;
        Ok(secret.expose_secret().to_owned())
    }

    /// The providers that are on and can let in somebody who has no account here: anyone, somebody in
    /// the list of the instance, or somebody whom an application names. `strangers` says whether the
    /// signup options of this server let in people whom no operator named. It authorizes nobody.
    pub(super) async fn open_to_new_people(
        &self,
        connection: &mut PgConnection,
        strangers: bool,
    ) -> Result<Vec<Provider>, sqlx::Error> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS},EXISTS(SELECT FROM entry_rules r LEFT JOIN applications a ON a.id=r.application_id
                     WHERE r.provider=p.provider AND CASE WHEN r.application_id IS NULL
                         THEN p.new_people<>'nobody'
                         ELSE a.disabled_at IS NULL AND a.deleted_at IS NULL END) AS has_rules
             FROM identity_providers p WHERE p.enabled"
        )))
        .fetch_all(connection)
        .await?;
        let mut open = Vec::new();
        for row in &rows {
            let Some(stored) = Stored::of_row(row)? else {
                continue;
            };
            let has_rules: bool = row.try_get("has_rules")?;
            let description = stored.description().filter(|_| stored.usable());
            let lets_in = description.is_some_and(|description| {
                description.confirms_addresses()
                    && ((strangers && stored.new_people == NewPeople::Anyone)
                        || (has_rules && description.supports_rules()))
            });
            // Such a server is refused at every sign-in once the options of this one exclude it.
            let allowed = description
                .is_some_and(|description| self.reaches(&description, stored.address.as_deref()));
            if lets_in && allowed {
                open.push(stored.provider);
            }
        }
        Ok(open)
    }

    /// The return address that has to be registered at the provider, character by character.
    fn redirect_uri(&self, provider: Provider) -> String {
        format!(
            "{}/v1/auth/provider/{}/callback",
            self.issuer,
            provider.id()
        )
    }

    /// Whether operators can enter this server: an exact HTTPS origin, with a name on the usual port
    /// unless whoever runs this server allows more. Where the name leads to is checked with every connection.
    fn accepts_address(&self, address: &str) -> bool {
        address.len() <= MAX_ADDRESS_BYTES
            && crate::oauth::config::parse_issuer(address).is_ok()
            && url::Url::parse(address).is_ok_and(|url| self.settings.reach.route(&url).is_some())
    }

    /// Whether this server may still connect to an entered or added one, or to the built-in provider.
    fn reaches(&self, description: &Description<'_>, entered: Option<&str>) -> bool {
        match description.server {
            Server::Fixed { .. } => true,
            Server::Operated { .. } => entered.is_some_and(|address| self.accepts_address(address)),
            Server::Added { token, keys, .. } => [token, keys].iter().all(|address| {
                url::Url::parse(address).is_ok_and(|address| self.wire.allows(&address))
            }),
        }
    }

    /// Exchanges a code and returns whose account at the provider it is.
    async fn redeem(
        &self,
        description: &Description<'_>,
        entered: Option<&str>,
        redemption: &Redemption<'_>,
    ) -> Result<Person, RedeemError> {
        let missing = || RedeemError::Unavailable("the server address is missing".to_owned());
        let addresses = description.addresses(entered).ok_or_else(missing)?;
        // The option may have changed since the address was stored.
        if !self.reaches(description, entered) {
            return Err(RedeemError::Unavailable(
                "the server address is not allowed".to_owned(),
            ));
        }
        match description.identity {
            Identity::IdToken { client, .. } => {
                let issuer = description.issuer(entered).ok_or_else(missing)?;
                let Addresses {
                    token, destination, ..
                } = &addresses;
                let trust = match description.server {
                    Server::Fixed { .. } | Server::Operated { .. } => Trust::Connection,
                    Server::Added { keys, revision, .. } => Trust::Signature(
                        &self.keys,
                        Source {
                            id: description.id,
                            revision,
                            address: keys,
                        },
                    ),
                };
                let signed = matches!(trust, Trust::Signature(..));
                let from = (issuer, trust);
                let person =
                    oidc::redeem(&self.wire, *destination, token, client, from, redemption);
                if !signed {
                    return person.await;
                }
                // Up to three requests, and maybe one that others wait for too.
                let deadline = self.settings.timeout.saturating_mul(2);
                tokio::time::timeout(deadline, person)
                    .await
                    .unwrap_or_else(|_| {
                        Err(RedeemError::Unavailable(
                            "the server took too long".to_owned(),
                        ))
                    })
            }
            Identity::UserEndpoint { address, id, .. } => {
                user_endpoint::redeem(&self.wire, &addresses.token, address, id, redemption).await
            }
        }
    }
}

/// Where the browser goes next.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ProviderRedirect {
    /// Address of the provider's sign-in page.
    url: String,
}

/// Sends the address and the cookie that binds the round trip to this browser.
fn started(started: exchange::Started) -> Response {
    let mut response = axum::Json(ProviderRedirect { url: started.url }).into_response();
    response.headers_mut().insert(SET_COOKIE, started.cookie);
    private(response)
}

/// The result of a round trip, as the page reads it from its address. A stranger learns from none
/// of them whether an account exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The person declined at the provider.
    Cancelled,
    /// Nobody can sign in with this outside account.
    NotConnected,
    /// Only previously connected accounts can sign in.
    NoNewPeople,
    /// The provider did not supply the required proof for this address.
    Unverified,
    /// They would get a new account, but have to show first that they are human. Only somebody who
    /// just signed in at the provider and may come in learns this.
    CheckNeeded,
    /// Another account here already uses it.
    Taken,
    /// The password is needed again before connecting.
    Reauthenticate,
    /// The account must set up a second factor first, which needs its own password or passkey.
    PasswordNeeded,
    /// The round trip is not valid, or no longer.
    Failed,
    /// The provider, `OpenBao` or the database did not answer, or a limit was reached.
    Unavailable,
}

impl Failure {
    const fn code(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::NotConnected => "not_connected",
            Self::NoNewPeople => "no_new_people",
            Self::Unverified => "unverified_address",
            Self::CheckNeeded => "check_needed",
            Self::Taken => "taken",
            Self::Reauthenticate => "reauthenticate",
            Self::PasswordNeeded => "password_needed",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Refuses without telling the browser why. The log says it, without naming anybody.
fn refused(provider: Provider, reason: &str) -> Failure {
    tracing::info!(
        provider = provider.id(),
        "Sign-in provider: refused, {reason}"
    );
    Failure::NotConnected
}

/// Keeps a dependency's error out of the browser; its cause was logged without values.
fn unavailable(step: &str, error: &dyn std::fmt::Display) -> Failure {
    tracing::error!("Sign-in provider: failed to {step}: {error}");
    Failure::Unavailable
}

/// Sends the browser back to one of the two fixed pages and drops the round trip's cookie.
fn back_to(
    config: &super::AuthConfig,
    purpose: exchange::Purpose,
    result: Result<(), Failure>,
) -> Response {
    let page = match purpose {
        exchange::Purpose::Login => "/login",
        exchange::Purpose::Connect => "/account/security",
    };
    let query = match result {
        Ok(()) => "provider=done".to_owned(),
        Err(failure) => format!("provider_error={}", failure.code()),
    };
    let location = format!("{}{page}?{query}", config.frontend_origin());
    let Ok(location) = HeaderValue::from_str(&location) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(LOCATION, location);
    if let Ok(cookie) = exchange::clear_cookie(config) {
        headers.append(SET_COOKIE, cookie);
    }
    private((StatusCode::SEE_OTHER, headers).into_response())
}

/// Codes and states must stay out of caches and of the `Referer` header.
fn private(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}
