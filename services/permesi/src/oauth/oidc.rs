//! Explicit OIDC discovery, public verification keys and OpenBao-owned RS256 signing.
//!
//! Flow Overview: deployment configuration enables code/token metadata; JWKS converts
//! retained shared transit versions through a bounded public-response cache. Token exchanges
//! select a fresh shared version and locally verify OpenBao signatures before database commit.
//! OpenBao owns private material and rotation. No process-local key/version confers authority.
//! Unknown-kid refresh is explicitly rate limited; retirement is operator-only after all
//! token lifetimes and downstream caches expire. `UserInfo` uses exact issuance receipts;
//! signing keys are not a second source of scope authority.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::Method;
use openbao_client::OpenBaoTransport;
use rsa::{PublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::Value;
use service_utils::openbao::token::ServiceToken;
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    sync::{Mutex, Semaphore, SemaphorePermit},
    time::Instant,
};
use utoipa::ToSchema;

use super::config::OAuthConfig;
mod signing;
mod verify;
pub(super) use signing::SigningKey;
pub(crate) use verify::{
    AccessClaims, AccessTokenClaims, AccessVerifyError, MAX_ACCESS_JWT_BYTES, MachineClaims,
};

/// Immutable policy plus shared OpenBao connectivity; contains no locally generated keys.
#[derive(Clone)]
pub struct OAuthState {
    pub config: OAuthConfig,
    /// Bounded credential hashing; all credential authority lives in PostgreSQL.
    pub credentials: super::credentials::CredentialService,
    transport: OpenBaoTransport,
    token: ServiceToken,
    transit_mount: String,
    cache: Arc<Mutex<Option<CachedJwks>>>,
    exchange_slots: Arc<OnceLock<Semaphore>>,
    /// What the log said last about the version that signs.
    signer: Arc<std::sync::Mutex<Option<signing::Signer>>>,
    #[cfg(test)]
    pub(crate) machine_stops: Arc<super::machines::grant::Stops>,
}

/// Public response cache, never an authoritative signing version or authorization state.
struct CachedJwks {
    expires: Instant,
    keys: Option<Jwks>,
}

impl OAuthState {
    /// Connects to an operator-provisioned key; authentication/renewal reuse existing OpenBao state.
    pub(crate) fn new(config: OAuthConfig, globals: &crate::cli::globals::GlobalArgs) -> Self {
        Self {
            credentials: super::credentials::CredentialService::new(config.credentials.clone()),
            config,
            transport: globals.openbao_transport.clone(),
            token: globals.openbao_token.clone(),
            transit_mount: globals.openbao_transit_mount.clone(),
            cache: Arc::new(Mutex::new(None)),
            exchange_slots: Arc::new(OnceLock::new()),
            signer: Arc::default(),
            #[cfg(test)]
            machine_stops: Arc::default(),
        }
    }

    /// The token for the next request; the Agent adds its own.
    fn token(&self) -> Option<SecretString> {
        self.transport.is_tcp().then(|| self.token.current())
    }

    /// Reserve a connection for other work in a multi-connection pool.
    /// A pool with one connection still permits a single exchange.
    pub(super) fn try_exchange_slot(&self, pool: &sqlx::PgPool) -> Option<SemaphorePermit<'_>> {
        let capacity = usize::try_from(pool.options().get_max_connections()).ok()?;
        self.exchange_slots
            .get_or_init(|| {
                Semaphore::new(capacity.saturating_sub(1).clamp(1, Semaphore::MAX_PERMITS))
            })
            .try_acquire()
            .ok()
    }

    /// Reads all retained verification versions, requiring a usable current RSA key.
    /// Only public key fields are returned; neither OpenBao errors nor bodies reach clients.
    pub(crate) async fn jwks(&self) -> Result<Jwks> {
        self.jwks_with_max_age(false).await.map(|(keys, _)| keys)
    }

    /// Refreshes public metadata after an unknown kid, serializing with ordinary cache writes.
    pub(crate) async fn refresh_jwks(&self) -> Result<Jwks> {
        self.jwks_with_max_age(true).await.map(|(keys, _)| keys)
    }

    /// Return the public keys and the remaining cache life, rounded down to seconds.
    pub(crate) async fn jwks_with_max_age(&self, refresh: bool) -> Result<(Jwks, i64)> {
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        if !refresh && let Some(cached) = cache.as_ref().filter(|cached| cached.expires > now) {
            let keys = cached.keys.clone().context("OIDC key unavailable")?;
            return Ok((keys, i64::try_from((cached.expires - now).as_secs())?));
        }
        // A slow response must not extend the life of its snapshot.
        let expires = now + Duration::from_secs(u64::try_from(self.config.jwks_cache_ttl)?);
        let keys = self.fetch_jwks().await;
        *cache = Some(CachedJwks {
            expires,
            keys: keys.as_ref().ok().cloned(),
        });
        Ok((
            keys?,
            i64::try_from(expires.saturating_duration_since(Instant::now()).as_secs())?,
        ))
    }

    /// Refreshes shared public versions. Failures are briefly cached and never serve stale keys.
    async fn fetch_jwks(&self) -> Result<Jwks> {
        let path = format!(
            "/v1/{}/keys/{}",
            self.transit_mount, self.config.signing_key
        );
        let token = self.token();
        let token = token.as_ref().map(ExposeSecret::expose_secret);
        let response = self
            .transport
            .request_json(Method::GET, &path, token, None)
            .await?;
        ensure!(response.status.is_success(), "OIDC key unavailable");
        parse_jwks(&response.body)
    }
}

/// Public-only JSON Web Key Set; every retained OpenBao version is independently identifiable.
#[derive(Clone, Serialize, ToSchema)]
pub(crate) struct Jwks {
    pub keys: Vec<Jwk>,
}

/// RSA verification key encoded using unsigned big-endian base64url integers.
#[derive(Clone, Serialize, ToSchema)]
pub(crate) struct Jwk {
    kty: &'static str,
    #[serde(rename = "use")]
    usage: &'static str,
    alg: &'static str,
    kid: String,
    n: String,
    e: String,
}

/// Metadata advertises only implemented code/token behavior and public key location.
/// One document serves OIDC Discovery and RFC 8414: it carries both specifications'
/// required members, and RFC 8414 registers the OIDC members it shares.
#[derive(Serialize, ToSchema)]
pub(crate) struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    /// Protocol scopes with an effect; application scopes live in per-application registries.
    pub scopes_supported: Vec<&'static str>,
    /// Claims an ID token or `UserInfo` response can carry.
    pub claims_supported: Vec<&'static str>,
    pub response_types_supported: Vec<&'static str>,
    pub response_modes_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    #[serde(flatten)]
    pub token_security: TokenSecurityMetadata,
    #[serde(flatten)]
    pub logout: LogoutMetadata,
    /// Values of `prompt`. The member comes from the specification for `prompt=create`.
    pub prompt_values_supported: Vec<&'static str>,
    pub request_parameter_supported: bool,
    pub request_uri_parameter_supported: bool,
    pub claims_parameter_supported: bool,
}

/// `OpenID` Connect Back-Channel Logout: messages name the person, not one session.
#[derive(Serialize, ToSchema)]
pub(crate) struct LogoutMetadata {
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
}

/// Implemented client authentication and issuer identification capabilities.
#[derive(Serialize, ToSchema)]
pub(crate) struct TokenSecurityMetadata {
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    #[serde(rename = "revocation_endpoint_auth_methods_supported")]
    pub revocation_auth_methods: Vec<&'static str>,
    #[serde(rename = "introspection_endpoint_auth_methods_supported")]
    pub introspection_auth_methods: Vec<&'static str>,
    pub authorization_response_iss_parameter_supported: bool,
}

/// Validates the transit key type and converts all available public versions without
/// trusting OpenBao's map order. RFC 7638 thumbprints make kid stable across replicas/rotation.
fn parse_jwks(body: &Value) -> Result<Jwks> {
    let data = body.get("data").context("missing key data")?;
    ensure!(
        data.get("type").and_then(Value::as_str) == Some("rsa-2048"),
        "OIDC requires an RSA-2048 transit key"
    );
    let latest = data
        .get("latest_version")
        .and_then(Value::as_u64)
        .context("missing active version")?;
    let versions = data
        .get("keys")
        .and_then(Value::as_object)
        .context("missing versions")?;
    ensure!(
        latest > 0 && versions.contains_key(&latest.to_string()),
        "active version unavailable"
    );
    let mut ordered = versions
        .iter()
        .map(|(v, k)| Ok((v.parse::<u64>()?, k)))
        .collect::<Result<Vec<_>>>()?;
    ordered.sort_by_key(|(v, _)| *v);
    let mut keys = Vec::new();
    for (_, version) in ordered {
        let pem = version
            .get("public_key")
            .and_then(Value::as_str)
            .context("missing public key")?;
        let key = PublicKey::from_public_key_pem(pem)?;
        ensure!(key.n().bit_width_vartime() == 2048, "invalid RSA modulus");
        let n = URL_SAFE_NO_PAD.encode(key.n_bytes());
        let e = URL_SAFE_NO_PAD.encode(key.e_bytes());
        let kid = rsa_kid(&n, &e);
        keys.push(Jwk {
            kty: "RSA",
            usage: "sig",
            alg: "RS256",
            kid,
            n,
            e,
        });
    }
    Ok(Jwks { keys })
}

/// Derive the canonical RSA public-key thumbprint used by JWKS and JWT headers.
fn rsa_kid(n: &str, e: &str) -> String {
    let thumbprint = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(thumbprint.as_bytes()))
}

#[cfg(test)]
mod tests;
