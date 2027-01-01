//! Typed native management client and real OPAQUE account registration.
//!
//! Flow Overview: fetch real Genesis admission, register an OPAQUE account, read
//! its verification capability only from the isolated outbox, then establish a real
//! session through the browser or native OPAQUE proofs. Both paths verify session
//! kind and identity server-side. Fixture applications, scopes and clients are created
//! through management APIs. Cookies and proofs are never persisted or reported.

use crate::{
    browser::Browser,
    error::{Failure, Result, Safe, check},
    infrastructure::random,
    manifest::Manifest,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    errors::ProtocolError, key_exchange::tripledh::TripleDh,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use reqwest::{Method, StatusCode};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use test_support::mailpit::{CapturedMessage, MailpitCapture};
use url::Url;
use uuid::Uuid;

/// Explicit admission and link endpoints of the packaged services under test.
///
/// Scenario cases leave this unset: they reach Genesis through the gateway with the
/// fixture's nil client. The package gate names a real client, the Genesis origin and
/// the frontend origin its mailed links must carry, so nothing else changes.
#[derive(Clone)]
pub struct Admission {
    pub genesis_origin: String,
    pub client_id: Uuid,
    pub link_origin: String,
}

/// Cookie-backed client restricted to the generated issuer origin; no automatic redirects.
#[derive(Clone)]
pub struct Api {
    pub origin: String,
    pub client: reqwest::Client,
    cookie: SecretString,
    pub user_id: Option<Uuid>,
    admission: Option<Admission>,
}

impl Api {
    /// Back-channel token exchange without session cookies, redirects or authority-bearing queries.
    pub async fn token(
        &self,
        fields: &[(&str, &str)],
        basic: Option<&str>,
    ) -> Result<reqwest::Response> {
        self.token_from(None, fields, basic).await
    }

    /// The same as a proxy sends it for a client at this address.
    pub async fn token_from(
        &self,
        address: Option<Ipv4Addr>,
        fields: &[(&str, &str)],
        basic: Option<&str>,
    ) -> Result<reqwest::Response> {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish();
        let mut request = self
            .client
            .post(format!("{}/token", self.origin))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form);
        if let Some(basic) = basic {
            request = request.header(reqwest::header::AUTHORIZATION, basic);
        }
        if let Some(address) = address {
            request = request.header("X-Real-IP", address.to_string());
        }
        request.send().await.safe("Token HTTP request failed.")
    }
    /// Constructs an anonymous client before registration; callers cannot supply an external origin.
    pub fn anonymous(origin: String, client: reqwest::Client) -> Self {
        Self {
            origin,
            client,
            cookie: SecretString::from(String::new()),
            user_id: None,
            admission: None,
        }
    }

    /// The origin mailed links must carry: the named frontend of a packaged deployment, else the issuer.
    pub(crate) fn link_origin(&self) -> &str {
        self.admission
            .as_ref()
            .map_or(self.origin.as_str(), |admission| {
                admission.link_origin.as_str()
            })
    }

    /// Anonymous client for a packaged deployment with an explicit client and Genesis origin.
    pub fn packaged(origin: String, client: reqwest::Client, admission: Admission) -> Self {
        Self {
            admission: Some(admission),
            ..Self::anonymous(origin, client)
        }
    }

    /// Retains only the actual browser's full-session cookie after verifying session kind server-side.
    pub async fn authenticated(&self, login: &Value) -> Result<Self> {
        let cookie = login
            .get("cookies")
            .and_then(Value::as_array)
            .and_then(|cookies| {
                cookies.iter().find(|cookie| {
                    cookie.get("name").and_then(Value::as_str) == Some("__Host-permesi_session")
                })
            })
            .and_then(|cookie| cookie.get("value"))
            .and_then(Value::as_str)
            .ok_or_else(|| Failure::assertion("Real login did not set the session cookie."))?;
        self.authenticate_cookie(cookie).await
    }

    /// Verify a cookie actually issued by the native OPAQUE endpoint against the session API.
    pub async fn authenticated_response(&self, response: &reqwest::Response) -> Result<Self> {
        let mut authenticated = self.session_from_login(response)?;
        authenticated.verify_full_session().await?;
        Ok(authenticated)
    }

    /// Retain an issued session cookie without asserting full authority; MFA can issue a limited cookie.
    pub(crate) fn session_from_login(&self, response: &reqwest::Response) -> Result<Self> {
        check(
            response.status() == StatusCode::NO_CONTENT,
            "Native OPAQUE login did not succeed.",
        )?;
        let cookie = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| {
                value
                    .split(';')
                    .next()?
                    .strip_prefix("__Host-permesi_session=")
            })
            .ok_or_else(|| {
                Failure::assertion("Native OPAQUE login did not issue its session cookie.")
            })?;
        Ok(self.with_session_cookie(cookie))
    }

    /// Accept only a verified full session; browser/native response data alone confers no authority.
    async fn authenticate_cookie(&self, cookie: &str) -> Result<Self> {
        let mut authenticated = self.with_session_cookie(cookie);
        authenticated.verify_full_session().await?;
        Ok(authenticated)
    }

    /// Keep a session proof in memory and attach it only to the verified issuer.
    fn with_session_cookie(&self, cookie: &str) -> Self {
        Self {
            origin: self.origin.clone(),
            client: self.client.clone(),
            cookie: SecretString::from(format!("__Host-permesi_session={cookie}")),
            user_id: None,
            admission: self.admission.clone(),
        }
    }

    /// Borrow the real session header for a controlled cross-instance check on loopback.
    pub(crate) fn session_header(&self) -> &str {
        self.cookie.expose_secret()
    }

    /// Populate user identity only after the server reports full session authority.
    async fn verify_full_session(&mut self) -> Result<()> {
        let session: Value = self
            .json(Method::GET, "/v1/auth/session", None, StatusCode::OK)
            .await?;
        check(
            session.get("session_kind").and_then(Value::as_str) == Some("full"),
            "Real login did not establish a full session.",
        )?;
        self.user_id = Some(
            text_field(&session, "user_id")?
                .parse()
                .safe("Invalid authenticated user identity.")?,
        );
        Ok(())
    }

    /// Sends one request without retries. A relative management path cannot exfiltrate cookies.
    pub async fn response(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response> {
        check(
            (path.starts_with("/v1/")
                || path.starts_with("/authorize?")
                || path.starts_with("/.well-known/")
                || path == "/jwks.json")
                && !path.contains(['\r', '\n'])
                && !path.starts_with("//"),
            "Invalid native API path.",
        )?;
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.origin));
        if !self.cookie.expose_secret().is_empty() {
            request = request.header(reqwest::header::COOKIE, self.cookie.expose_secret());
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.safe("Management HTTP request failed.")
    }

    /// Checks exact status before decoding a DTO; response bodies are not error diagnostics.
    pub async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<T> {
        let response = self.response(method, path, body).await?;
        check(
            response.status() == expected,
            match response.status().as_u16() {
                401 => "Management API unexpectedly rejected the session.",
                403 => "Management API unexpectedly denied authority.",
                409 => "Management API unexpectedly reported a conflict.",
                429 => "Management API unexpectedly rate limited the request.",
                500..=599 => "Management API unexpectedly reported a server error.",
                _ => "Management API returned an unexpected status.",
            },
        )?;
        response
            .json()
            .await
            .safe("Management API returned an invalid DTO.")
    }

    /// Asserts lifecycle status without decoding an error response or following its redirect.
    pub async fn status(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<()> {
        check(
            self.response(method, path, body).await?.status() == expected,
            "Lifecycle API returned an unexpected status.",
        )
    }

    /// Fetch one real Genesis token for the step at `path`; it stays in memory and is never a
    /// diagnostic. Permesi refuses a token for another purpose, so this has to agree with it.
    pub(crate) async fn admission_token(&self, path: &str) -> Result<SecretString> {
        let purpose = match path.trim_start_matches("/v1/auth/") {
            "verify-email" | "resend-verification" => "signup",
            step if step.starts_with("opaque/signup/") => "signup",
            step if step.starts_with("opaque/password-reset/") => "reset",
            step if step.starts_with("opaque/reauth/") || step.starts_with("opaque/password/") => {
                "account"
            }
            step if step.starts_with("/v1/me/") => "account",
            _ => "login",
        };
        let url = self.admission.as_ref().map_or_else(
            || {
                format!(
                    "{}/admission/token?client_id={}&purpose={purpose}",
                    self.origin,
                    Uuid::nil()
                )
            },
            |admission| {
                format!(
                    "{}/token?client_id={}&purpose={purpose}",
                    admission.genesis_origin, admission.client_id
                )
            },
        );
        let response = self
            .client
            .get(url)
            .send()
            .await
            .safe("Admission token request failed.")?;
        not_refused(response.status())?;
        let token: Value = response
            .error_for_status()
            .safe("Genesis rejected admission token issuance.")?
            .json()
            .await
            .safe("Invalid admission response.")?;
        let token = text_field(&token, "token")?;
        Ok(SecretString::from(token))
    }

    /// Send admission-protected account requests, retaining the original session for reauthentication.
    pub(crate) async fn auth_response(&self, path: &str, body: Value) -> Result<reqwest::Response> {
        self.auth_response_as(path, body, self.cookie.expose_secret())
            .await
    }

    /// Same request with an explicit cookie header, for flows bound to another browser state.
    async fn auth_response_as(
        &self,
        path: &str,
        body: Value,
        cookie: &str,
    ) -> Result<reqwest::Response> {
        let token = self.admission_token(path).await?;
        let mut request = self
            .client
            .post(format!("{}{path}", self.origin))
            .header("X-Permesi-Zero-Token", token.expose_secret())
            // Passkeys belong to a site, so Permesi wants to know which page asks.
            .header(reqwest::header::ORIGIN, &self.origin)
            .json(&body);
        if !cookie.is_empty() {
            request = request.header(reqwest::header::COOKIE, cookie);
        }
        request.send().await.safe("Account HTTP request failed.")
    }

    /// Uses a fresh real admission token for every OPAQUE/email mutation.
    async fn auth_post(&self, path: &str, body: Value, expected: StatusCode) -> Result<Value> {
        let response = self.auth_response(path, body).await?;
        not_refused(response.status())?;
        if response.status() != expected {
            let body = response
                .text()
                .await
                .safe("Cannot inspect account failure category.")?;
            let message = match body.as_str() {
                "Invalid token" => "Real Genesis admission token was rejected.",
                "Missing zero token" => "Registration omitted the admission header.",
                "Invalid email" => "Fixture account email was rejected.",
                "Invalid registration request" => "OPAQUE registration request was rejected.",
                _ => match path {
                    "/v1/auth/opaque/signup/start" => {
                        "OPAQUE signup start returned an unexpected status."
                    }
                    "/v1/auth/opaque/signup/finish" => {
                        "OPAQUE signup finish returned an unexpected status."
                    }
                    _ => "Email verification returned an unexpected status.",
                },
            };
            return Err(Failure::assertion(message));
        }
        if expected == StatusCode::NO_CONTENT {
            Ok(Value::Null)
        } else {
            response
                .json()
                .await
                .safe("Invalid account registration response.")
        }
    }
}

/// A pending signup's mailed link capability together with the binding cookie the
/// registering browser received; activation needs both.
pub(crate) struct Verification {
    token: SecretString,
    binding: SecretString,
}

impl Verification {
    /// Compares only the expected non-authorizing digest with the persisted verifier.
    pub(crate) fn token_hash(&self) -> Vec<u8> {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(self.token.expose_secret().as_bytes()).to_vec()
    }

    /// Opens the link in the browser that registered.
    pub(crate) async fn open(&self, api: &Api) -> Result<reqwest::Response> {
        api.auth_response_as(
            "/v1/auth/verify-email",
            json!({"token":self.token.expose_secret()}),
            self.binding.expose_secret(),
        )
        .await
    }

    /// Opens the link in a browser that never registered, as a mailbox owner who did not
    /// sign up (or an attacker holding only the link) would.
    pub(crate) async fn open_elsewhere(&self, api: &Api) -> Result<reqwest::Response> {
        api.auth_response_as(
            "/v1/auth/verify-email",
            json!({"token":self.token.expose_secret()}),
            "",
        )
        .await
    }
}

/// Existing-account credentials held only for real OPAQUE login and never serializable.
pub struct Actor {
    pub email: String,
    pub password: SecretString,
}

impl Actor {
    /// Start a native proof on the selected real replica; no protocol state is seeded in SQL.
    pub async fn password_proof(&self, api: &Api, flow: PasswordFlow) -> Result<PasswordProof> {
        self.try_password_proof(api, flow)
            .await?
            .ok_or_else(|| Failure::assertion("Cannot complete OPAQUE client proof."))
    }

    /// Distinguish a wrong password from a transport failure or malformed server response.
    pub(crate) async fn try_password_proof(
        &self,
        api: &Api,
        flow: PasswordFlow,
    ) -> Result<Option<PasswordProof>> {
        let mut rng =
            StdRng::try_from_rng(&mut SysRng).safe("Cannot initialize OPAQUE randomness.")?;
        let client =
            ClientLogin::<Suite>::start(&mut rng, self.password.expose_secret().as_bytes())
                .safe("Cannot start OPAQUE login.")?;
        let credential_request = STANDARD.encode(client.message.serialize());
        let payload = match flow {
            PasswordFlow::Login => {
                json!({"email":self.email,"credential_request":credential_request})
            }
            PasswordFlow::Reauthenticate => json!({"credential_request":credential_request}),
        };
        let response = api
            .auth_post(flow.start_path(), payload, StatusCode::OK)
            .await?;
        let id = text_field(&response, "login_id")?
            .parse()
            .safe("Invalid OPAQUE exchange reference.")?;
        let bytes = STANDARD
            .decode(text_field(&response, "credential_response")?)
            .safe("Invalid OPAQUE credential response encoding.")?;
        let response = CredentialResponse::<Suite>::deserialize(&bytes)
            .safe("Invalid OPAQUE credential response.")?;
        let ksf = argon2::Argon2::default();
        let finish = match client.state.finish(
            &mut rng,
            self.password.expose_secret().as_bytes(),
            response,
            ClientLoginFinishParameters::new(
                None,
                Identifiers {
                    client: Some(self.email.as_bytes()),
                    server: Some(b"auth.permesi.dev"),
                },
                Some(&ksf),
            ),
        ) {
            Ok(finish) => finish,
            Err(ProtocolError::InvalidLoginError) => return Ok(None),
            Err(_) => return Err(Failure::harness("Cannot complete OPAQUE client proof.")),
        };
        Ok(Some(PasswordProof {
            id,
            email: self.email.clone(),
            finalization: SecretString::from(STANDARD.encode(finish.message.serialize())),
            flow,
        }))
    }
    /// Registers a pending account and obtains its capability from the owned capture inbox.
    pub(crate) async fn pending_signup(
        api: &Api,
        mail: &MailpitCapture,
    ) -> Result<(Self, Verification)> {
        let (actor, binding) = Self::register(api).await?;
        let verification = actor.capture_verification(api, mail, binding).await?;
        Ok((actor, verification))
    }

    /// Obtains a real pending account and retains its original binding only in memory.
    pub(crate) async fn register(api: &Api) -> Result<(Self, SecretString)> {
        let email = format!("scenario-{}@example.test", Uuid::new_v4().simple());
        let password = random()?;
        let mut rng =
            StdRng::try_from_rng(&mut SysRng).safe("Cannot initialize OPAQUE randomness.")?;
        let start = ClientRegistration::<Suite>::start(&mut rng, password.as_bytes())
            .safe("Cannot start OPAQUE registration.")?;
        let response = api.auth_post("/v1/auth/opaque/signup/start", json!({"email":email,"registration_request":STANDARD.encode(start.message.serialize())}), StatusCode::OK).await?;
        let bytes = STANDARD
            .decode(text_field(&response, "registration_response")?)
            .safe("Invalid OPAQUE registration encoding.")?;
        let response = RegistrationResponse::<Suite>::deserialize(&bytes)
            .safe("Invalid OPAQUE registration transcript.")?;
        let ksf = argon2::Argon2::default();
        let params = ClientRegistrationFinishParameters::new(
            Identifiers {
                client: Some(email.as_bytes()),
                server: Some(b"auth.permesi.dev"),
            },
            Some(&ksf),
        );
        let finish = start
            .state
            .finish(&mut rng, password.as_bytes(), response, params)
            .safe("Cannot finish OPAQUE registration.")?;
        let finished = api.auth_response("/v1/auth/opaque/signup/finish", json!({"email":email,"registration_record":STANDARD.encode(finish.message.serialize())})).await?;
        check(
            finished.status() == StatusCode::CREATED,
            "OPAQUE signup finish returned an unexpected status.",
        )?;
        let binding = finished
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .find(|pair| pair.starts_with("__Host-permesi_signup="))
            .map(str::to_owned)
            .ok_or_else(|| Failure::assertion("Signup finish set no browser binding."))?;
        Ok((
            Self {
                email,
                password: SecretString::from(password),
            },
            SecretString::from(binding),
        ))
    }

    /// Validates the capture before using its capability; errors never print the body.
    pub(crate) async fn capture_verification(
        &self,
        api: &Api,
        mail: &MailpitCapture,
        binding: SecretString,
    ) -> Result<Verification> {
        let captured = mail
            .wait_for_message(&self.email)
            .await
            .safe("Cannot capture signup mail.")?;
        self.verification_from_capture(api, &captured, binding)
    }

    /// Validates the exact envelope and trusted link before creating an in-memory proof.
    pub(crate) fn verification_from_capture(
        &self,
        api: &Api,
        captured: &CapturedMessage,
        binding: SecretString,
    ) -> Result<Verification> {
        check(
            captured.recipients().eq([self.email.as_str()])
                && captured
                    .from
                    .as_ref()
                    .is_some_and(|sender| sender.address == "no-reply@example.test")
                && captured.subject == "Verify your Permesi email address",
            "Unexpected verification envelope, sender or subject.",
        )?;
        let url = captured
            .text
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("https://"))
            .ok_or_else(|| Failure::assertion("Captured verification link is missing."))
            .and_then(|line| Url::parse(line).safe("Invalid isolated verification URL."))?;
        check(
            url.origin().ascii_serialization() == api.link_origin()
                && url.path() == "/verify-email"
                && url.query().is_none()
                && url.username().is_empty()
                && url.password().is_none(),
            "Verification URL escaped the isolated issuer.",
        )?;
        let token = url::form_urlencoded::parse(url.fragment().unwrap_or("").as_bytes())
            .find(|(key, value)| key == "token" && !value.is_empty())
            .map(|(_, value)| value.into_owned())
            .ok_or_else(|| Failure::harness("Verification capability missing."))?;
        Ok(Verification {
            token: SecretString::from(token),
            binding,
        })
    }

    /// Verifies the mailbox capability through the real HTTP endpoint before any login.
    pub async fn signup(api: &Api, mail: &MailpitCapture) -> Result<Self> {
        let (actor, verification) = Self::pending_signup(api, mail).await?;
        check(
            verification.open(api).await?.status() == StatusCode::NO_CONTENT,
            "Email verification returned an unexpected status.",
        )?;
        Ok(actor)
    }

    /// Establishes a fresh real browser context; no session row or role claim is seeded.
    pub async fn login(
        &self,
        browser: &mut Browser,
        api: &Api,
        callback: &str,
        name: &str,
    ) -> Result<Api> {
        browser
            .call(json!({"action":"new","actor":name,"origin":api.origin,"callback":callback}))
            .await?;
        let login = browser.call(json!({"action":"login","actor":name,"navigate":true,"email":self.email,"password":self.password.expose_secret()})).await?;
        api.authenticated(&login).await
    }
}

/// Native fixture purposes mirror existing endpoints; no browser field selects server authority.
#[derive(Clone, Copy)]
pub enum PasswordFlow {
    Login,
    Reauthenticate,
}

impl PasswordFlow {
    /// Start endpoint for one fixed protocol purpose.
    fn start_path(self) -> &'static str {
        match self {
            Self::Login => "/v1/auth/opaque/login/start",
            Self::Reauthenticate => "/v1/auth/opaque/reauth/start",
        }
    }
    /// Finish endpoint must retain the purpose selected at start.
    fn finish_path(self) -> &'static str {
        match self {
            Self::Login => "/v1/auth/opaque/login/finish",
            Self::Reauthenticate => "/v1/auth/opaque/reauth/finish",
        }
    }
}

/// The answer 429 of a limit.
pub(crate) const LIMITED: &str = "A limit refused the request (429).";
/// The answer 503: a full limit inside the service, or something the service needs has failed.
pub(crate) const UNAVAILABLE: &str = "The service was not available for the request (503).";

/// Keeps the two answers of an overloaded service apart from every other failure.
pub(crate) fn not_refused(status: StatusCode) -> Result<()> {
    check(status != StatusCode::TOO_MANY_REQUESTS, LIMITED)?;
    check(status != StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE)
}

/// Real client finalization retained only in memory; no Debug or Serialize implementation.
pub struct PasswordProof {
    id: Uuid,
    email: String,
    finalization: SecretString,
    flow: PasswordFlow,
}

impl PasswordProof {
    /// Submit exactly one proof with fresh admission; callers assert both success and replay denial.
    pub async fn finish(&self, api: &Api) -> Result<reqwest::Response> {
        let payload = match self.flow {
            PasswordFlow::Login => {
                json!({"login_id":self.id.to_string(),"email":self.email,"credential_finalization":self.finalization.expose_secret()})
            }
            PasswordFlow::Reauthenticate => {
                json!({"login_id":self.id.to_string(),"credential_finalization":self.finalization.expose_secret()})
            }
        };
        api.auth_response(self.flow.finish_path(), payload).await
    }
}

pub(crate) struct Suite;
impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

/// One page of a management listing. Every fixture stays far below one page.
#[derive(Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
}

#[derive(Deserialize, Clone)]
pub struct Resource {
    pub id: Uuid,
    pub name: String,
    /// The `aud` of its access tokens.
    pub audience: String,
}

#[derive(Deserialize, Clone)]
pub struct Registration {
    pub id: Uuid,
    pub client_id: Uuid,
    pub application_id: Uuid,
    pub client_type: String,
}

/// A newly provisioned application with its clients and custom scopes.
pub struct Application {
    pub resource: Resource,
    pub path: String,
    pub scopes: Vec<String>,
    pub descriptions: Vec<String>,
    pub public: Registration,
    pub confidential: Registration,
}

/// Fresh case-local applications; setup is a fixture operation, not a dependency on another case.
pub struct Fixture {
    pub applications: Vec<Application>,
}

impl Fixture {
    /// Creates the manifest's applications through the API; every case has independent clients and
    /// consent. `api` must belong to a platform operator with a recent sign-in.
    pub async fn create(api: &Api, manifest: &Manifest, seed: u64, callback: &str) -> Result<Self> {
        let identity = Uuid::new_v4().simple().to_string();
        let mut applications = Vec::new();
        for application in &manifest.applications {
            let created: Created = api
                .json(
                    Method::POST,
                    "/v1/applications",
                    Some(json!({
                        "name": format!("{} [{seed}-{identity}]", application.name),
                        "access": "everyone",
                        "client": {
                            "client_type": "public",
                            "redirect_uris": [callback, format!("{callback}/alternate")],
                            "scopes": ["openid", "profile"],
                        },
                    })),
                    StatusCode::CREATED,
                )
                .await?;
            check(
                created.credential.is_none(),
                "A public client was given a secret.",
            )?;
            let app = created.application;
            let public = created.client;
            let path = format!("/v1/applications/{}", app.id);
            let mut scopes = Vec::new();
            for scope in &application.scopes {
                let _: Value = api
                    .json(
                        Method::POST,
                        &format!("{path}/scopes"),
                        Some(json!({"name":scope.name,"description":scope.description})),
                        StatusCode::CREATED,
                    )
                    .await?;
                scopes.push(scope.name.clone());
            }
            let first = scopes
                .first()
                .ok_or_else(|| Failure::harness("Fixture omitted required scopes."))?;
            let _: Value = api
                .json(
                    Method::PUT,
                    &format!("{path}/clients/{}/scopes", public.client_id),
                    Some(json!({"expected_scopes":["openid","profile"],"scopes":["openid","profile",first]})),
                    StatusCode::OK,
                )
                .await?;
            // Confidential callbacks require HTTPS, so they use the gateway-owned callback path.
            let confidential = create_client(
                api,
                &path,
                "confidential",
                &format!("{}/client-callback", api.origin),
                &scopes,
            )
            .await?;
            applications.push(Application {
                resource: app,
                path,
                scopes,
                descriptions: application
                    .scopes
                    .iter()
                    .map(|scope| scope.description.clone())
                    .collect(),
                public,
                confidential,
            });
        }
        Ok(Self { applications })
    }

    /// Returns the first application for cases that exercise one registration; all others stay isolated.
    pub fn app(&self) -> Result<&Application> {
        self.applications
            .first()
            .ok_or_else(|| Failure::harness("Fixture omitted application."))
    }
}

/// An application together with its first client. Only a confidential client gets a credential.
#[derive(Deserialize)]
struct Created {
    application: Resource,
    client: Registration,
    credential: Option<Value>,
}

/// Replaces the scopes of a client from the ones that it has now, as the console does.
pub async fn replace_client_scopes(api: &Api, path: &str, scopes: &[String]) -> Result<()> {
    let present: Vec<String> = api.json(Method::GET, path, None, StatusCode::OK).await?;
    let _: Vec<String> = api
        .json(
            Method::PUT,
            path,
            Some(json!({"expected_scopes":present,"scopes":scopes})),
            StatusCode::OK,
        )
        .await?;
    Ok(())
}

/// Creates and configures a client through separate existing management endpoints.
pub async fn create_client(
    api: &Api,
    path: &str,
    kind: &str,
    callback: &str,
    scopes: &[String],
) -> Result<Registration> {
    let client: Registration = api
        .json(
            Method::POST,
            &format!("{path}/clients"),
            Some(json!({"name":format!("Scenario {kind} [{}]", Uuid::new_v4().simple()),"client_type":kind})),
            StatusCode::CREATED,
        )
        .await?;
    let redirects = if kind == "public" {
        vec![callback.to_owned(), format!("{callback}/alternate")]
    } else {
        vec![callback.to_owned()]
    };
    let _: Value = api
        .json(
            Method::PUT,
            &format!("{path}/clients/{}/redirect-uris", client.client_id),
            Some(json!({"redirect_uris":redirects})),
            StatusCode::OK,
        )
        .await?;
    let _: Value = api
        .json(
            Method::PUT,
            &format!("{path}/clients/{}/scopes", client.client_id),
            Some(json!({"scopes":scopes})),
            StatusCode::OK,
        )
        .await?;
    let persisted: Vec<String> = api
        .json(
            Method::GET,
            &format!("{path}/clients/{}/redirect-uris", client.client_id),
            None,
            StatusCode::OK,
        )
        .await?;
    check(
        persisted.len() == redirects.len() && redirects.iter().all(|uri| persisted.contains(uri)),
        "Registered redirects did not round-trip exactly.",
    )?;
    Ok(client)
}

/// Extracts private fields without ever embedding the response or field value in an error.
pub fn text_field(value: &Value, key: &str) -> Result<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Failure::harness("Expected response field is missing."))
}
