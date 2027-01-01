//! Signing in with an outside provider: PostgreSQL, a real `OpenBao` for the client secret, the
//! production routes, and a stand-in for the providers that answers as each case needs. The cases
//! here use Google; `every` runs all providers of the catalog through a round trip.

use super::{
    application_deletion::{EMAIL, Fixture, call, router},
    *,
};
use crate::api::handlers::auth::{
    mfa::{MfaState, storage::upsert_mfa_state},
    providers::{Provider, Providers},
};
use axum::http::{HeaderMap, header::LOCATION};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openbao_client::{OpenBaoTarget, OpenBaoTransport};
use secrecy::SecretString;
use serde_json::Value;
use std::collections::BTreeMap;
use test_support::openbao::OpenBaoContainer;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

const CLIENT_ID: &str = "instance.apps.example";
const CLIENT_SECRET: &str = "a-secret-that-never-comes-back";
const SUBJECT: &str = "108000000000000000001";
const SETTINGS: &str = "/v1/admin/providers/google";
const LOGIN: &str = "/v1/auth/provider/google/login";
const CONNECTION: &str = "/v1/me/providers/google";
const CALLBACK: &str = "/v1/auth/provider/google/callback";
const COOKIE_NAME: &str = "__Host-permesi_provider";

mod changes;
mod email_registration;
mod every;
mod hinted;
mod lost;
mod newcomers;
mod servers;
mod strangers;

type Query = BTreeMap<String, String>;

struct Lab {
    f: Fixture,
    google: MockServer,
    _openbao: OpenBaoContainer,
}

/// A round trip as the browser holds it between leaving and returning.
struct Trip {
    /// Where the browser went, without parameters.
    address: String,
    cookie: String,
    /// The session this browser shows: the operator's for a connection. People sign in with another
    /// browser, so that the operator's session isn't replaced.
    session: String,
    sent: Query,
}

/// What the browser got on return.
#[derive(Debug)]
struct Landing {
    location: String,
    session: Option<String>,
    provider_cookie_dropped: bool,
}

impl Landing {
    /// The browser is on the page for `purpose`, without a session, and reads `error` there.
    fn refused(&self, page: &str, error: &str) {
        let expected = format!("https://permesi.dev{page}?provider_error={error}");
        assert_eq!(self.location, expected);
        assert_eq!(self.session, None, "{error}");
        assert!(self.provider_cookie_dropped);
    }
}

impl Lab {
    /// An operator with a password and an old session, and Google enabled.
    async fn new() -> Result<Self> {
        let lab = Self::without_provider().await?;
        lab.f.confirm().await?;
        assert_eq!(lab.configure(true).await?.0, StatusCode::OK);
        Ok(lab)
    }

    async fn without_provider() -> Result<Self> {
        Self::with(Providers::for_tests).await
    }

    /// `connect` gets the address of the stand-in and may ignore it.
    async fn with(
        connect: impl FnOnce(crate::cli::globals::GlobalArgs, String) -> Result<Providers>,
    ) -> Result<Self> {
        let mut f = Fixture::new().await?.context("PostgreSQL")?;
        let openbao = OpenBaoContainer::start("bridge").await?;
        openbao
            .enable_secrets_engine("transit/permesi", "transit")
            .await?;
        openbao
            .create_transit_key("transit/permesi", "identity-providers", "chacha20-poly1305")
            .await?;
        let transport =
            OpenBaoTransport::from_target("providers", OpenBaoTarget::parse(openbao.base_url())?)?;
        let mut globals =
            crate::cli::globals::GlobalArgs::new(openbao.base_url().into(), transport);
        globals.set_token(SecretString::from("root-token"));
        globals.openbao_transit_mount = "transit/permesi".into();
        let google = MockServer::start().await;
        let providers = connect(globals, google.uri())?;
        f.router = Router::new();
        let auth = Arc::into_inner(std::mem::replace(&mut f.state.auth, auth_state()))
            .context("the state is shared")?;
        f.state.auth = Arc::new(auth.with_providers(providers));
        f.router = router(&f.state);
        Ok(Self {
            f,
            google,
            _openbao: openbao,
        })
    }

    fn pool(&self) -> &PgPool {
        &self.f.db.pool
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(StatusCode, Value)> {
        let f = &self.f;
        call(
            &f.router,
            &f.token,
            &fitting_token(path)?,
            method,
            path,
            body,
        )
        .await
    }

    /// Restarts the service with something changed; the database stays.
    fn restart(&mut self, change: impl FnOnce(AuthState) -> AuthState) -> Result<()> {
        self.f.router = Router::new();
        let auth = Arc::into_inner(std::mem::replace(&mut self.f.state.auth, auth_state()))
            .context("the state is shared")?;
        self.f.state.auth = Arc::new(change(auth));
        self.f.router = router(&self.f.state);
        Ok(())
    }

    async fn configure(&self, enabled: bool) -> Result<(StatusCode, Value)> {
        let body = json!({"enabled":enabled,"client_id":CLIENT_ID,"client_secret":CLIENT_SECRET});
        self.send("PUT", SETTINGS, Some(body)).await
    }

    /// Leaves for the provider: `LOGIN` as anybody, `CONNECTION` as the operator.
    async fn leave(&self, path: &str) -> Result<Trip> {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header(COOKIE, format!("__Host-permesi_session={}", self.f.token))
            .header("X-Permesi-Zero-Token", fitting_token(path)?)
            .body(Body::empty())?;
        let response = self.f.router.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let cookie = cookie(response.headers(), COOKIE_NAME).context("provider cookie")?;
        let attributes = response
            .headers()
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .context("provider cookie")?;
        for needed in [
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Secure",
            "Max-Age=600",
        ] {
            assert!(attributes.contains(needed), "{attributes}");
        }
        assert!(!attributes.contains("Domain"));
        let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
        let address = body.get("url").and_then(Value::as_str).context("address")?;
        let url = url::Url::parse(address)?;
        Ok(Trip {
            address: address.split('?').next().unwrap_or_default().to_owned(),
            cookie,
            session: if path.ends_with("/login") {
                "none".into()
            } else {
                self.f.token.clone()
            },
            sent: url.query_pairs().into_owned().collect(),
        })
    }

    /// Returns with `query`, the trip's cookie and the operator's session.
    async fn land(&self, cookie: Option<&str>, query: &str) -> Result<Landing> {
        self.land_as(&self.f.token, cookie, query).await
    }

    async fn land_as(&self, token: &str, cookie: Option<&str>, query: &str) -> Result<Landing> {
        self.land_at(CALLBACK, token, cookie, query).await
    }

    async fn land_at(
        &self,
        callback: &str,
        token: &str,
        cookie: Option<&str>,
        query: &str,
    ) -> Result<Landing> {
        let mut cookies = format!("__Host-permesi_session={token}");
        if let Some(value) = cookie {
            cookies = format!("{cookies}; {COOKIE_NAME}={value}");
        }
        let request = Request::builder()
            .uri(format!("{callback}?{query}"))
            .header(COOKIE, cookies)
            .body(Body::empty())?;
        let response = self.f.router.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let headers = response.headers();
        for (name, value) in [
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
        ] {
            assert_eq!(headers.get(name).context("header")?, value);
        }
        Ok(Landing {
            location: headers.get(LOCATION).context("location")?.to_str()?.into(),
            session: super::providers::cookie(headers, "__Host-permesi_session"),
            provider_cookie_dropped: super::providers::cookie(headers, COOKIE_NAME).as_deref()
                == Some(""),
        })
    }

    /// Lets Google answer the next exchanges with this.
    async fn google_says(&self, answer: ResponseTemplate) {
        self.google.reset().await;
        Mock::given(method("POST"))
            .respond_with(answer)
            .mount(&self.google)
            .await;
    }

    /// Google confirms `subject` for this trip, and the browser returns with the right values.
    async fn return_as(&self, trip: &Trip, subject: &str) -> Result<Landing> {
        self.google_says(token(&claims(trip, subject)?)).await;
        self.land_as(&trip.session, Some(&trip.cookie), &trip.query()?)
            .await
    }

    async fn sign_in(&self, subject: &str) -> Result<Landing> {
        self.return_as(&self.leave(LOGIN).await?, subject).await
    }

    async fn connect(&self) -> Result<()> {
        let landing = self
            .return_as(&self.leave(CONNECTION).await?, SUBJECT)
            .await?;
        assert_eq!(
            landing.location,
            "https://permesi.dev/account/security?provider=done"
        );
        assert_eq!(landing.session, None, "connecting is no sign-in");
        Ok(())
    }

    async fn count(&self, query: &'static str) -> Result<i64> {
        Ok(sqlx::query_scalar(query).fetch_one(self.pool()).await?)
    }

    async fn run(&self, statement: &'static str) -> Result<()> {
        sqlx::query(statement).execute(self.pool()).await?;
        Ok(())
    }

    async fn calls_to_google(&self) -> usize {
        self.google
            .received_requests()
            .await
            .map_or(0, |all| all.len())
    }
}

impl Trip {
    fn sent(&self, name: &str) -> Result<&str> {
        self.sent
            .get(name)
            .map(String::as_str)
            .with_context(|| format!("no {name}"))
    }

    /// The answer Google sends for this trip.
    fn query(&self) -> Result<String> {
        Ok(self.query_with("https%3A%2F%2Faccounts.google.com")? + "&code=one-time&scope=openid")
    }

    fn query_with(&self, issuer: &str) -> Result<String> {
        Ok(format!("state={}&iss={issuer}", self.sent("state")?))
    }
}

/// The value a response sets for `name`.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next()?.split_once('='))
        .find(|(found, _)| *found == name)
        .map(|(_, value)| value.to_owned())
}

fn claims(trip: &Trip, subject: &str) -> Result<Value> {
    let now = unix_now();
    Ok(
        json!({"iss":"https://accounts.google.com","aud":CLIENT_ID,"azp":CLIENT_ID,"sub":subject,
        "iat":now,"exp":now+3600,"nonce":trip.sent("nonce")?}),
    )
}

fn token(claims: &Value) -> ResponseTemplate {
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    ResponseTemplate::new(200)
        .set_body_json(json!({"access_token":"unused","id_token":format!("e30.{claims}.c2ln")}))
}

/// The connection is enough to sign in. No browser is remembered: there is no password to guess.
#[tokio::test]
async fn provider_signs_in_an_account_without_a_password() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    lab.run("UPDATE users SET opaque_registration_record=NULL")
        .await?;
    let landing = lab.sign_in(SUBJECT).await?;
    assert_eq!(landing.location, "https://permesi.dev/login?provider=done");
    assert!(landing.session.is_some());
    Ok(())
}

/// Operators enter the registration; the secret is stored encrypted and never leaves again.
#[tokio::test]
async fn provider_settings_need_a_recent_operator_and_hide_the_secret() -> Result<()> {
    let lab = Lab::without_provider().await?;
    let first = json!({"enabled":true,"client_id":CLIENT_ID});
    let (status, body) = lab.send("PUT", SETTINGS, Some(first.clone())).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "an old session: {body}");
    lab.f.confirm().await?;
    let (status, body) = lab.send("PUT", SETTINGS, Some(first)).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body.to_string().contains("client_secret_required"),
        "{body}"
    );
    for (id, secret) in [
        ("", "x"),
        ("with space", "x"),
        (CLIENT_ID, ""),
        (CLIENT_ID, "x\n"),
    ] {
        let body = json!({"enabled":true,"client_id":id,"client_secret":secret});
        let (status, _) = lab.send("PUT", SETTINGS, Some(body)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{id:?} {secret:?}");
    }
    let public = "/v1/auth/providers";
    assert_eq!(
        lab.send("GET", public, None).await?.1,
        json!({"providers":[]})
    );

    let (status, written) = lab.configure(true).await?;
    assert_eq!(status, StatusCode::OK);
    for (name, value) in [
        ("provider", json!("google")),
        ("name", json!("Google")),
        ("enabled", json!(true)),
        ("client_id", json!(CLIENT_ID)),
        ("has_secret", json!(true)),
        ("asks_address", json!(false)),
        ("address", json!(null)),
        (
            "redirect_uri",
            json!("https://issuer.test/v1/auth/provider/google/callback"),
        ),
    ] {
        assert_eq!(written.get(name), Some(&value), "{name}");
    }
    assert!(!written.to_string().contains(CLIENT_SECRET));
    let (_, read) = lab.send("GET", "/v1/admin/providers", None).await?;
    let read = read.as_array().context("a list")?;
    assert_eq!(read.first(), Some(&written));
    for other in read.iter().skip(1) {
        assert_eq!(other.get("enabled"), Some(&json!(false)), "{other}");
        assert_eq!(other.get("has_secret"), Some(&json!(false)), "{other}");
    }
    let (_, offered) = lab.send("GET", public, None).await?;
    for (pointer, value) in [
        ("/providers/0/provider", Some("google")),
        ("/providers/0/name", Some("Google")),
        ("/providers/1/provider", None),
    ] {
        let found = offered.pointer(pointer).and_then(Value::as_str);
        assert_eq!(found, value, "{pointer}");
    }
    let stored: String = sqlx::query_scalar("SELECT client_secret FROM identity_providers")
        .fetch_one(lab.pool())
        .await?;
    assert!(stored.starts_with("vault:v1:") && !stored.contains(CLIENT_SECRET));

    // Without a secret the stored one stays, but only for its own client ID.
    let other = json!({"enabled":true,"client_id":"another"});
    assert_eq!(
        lab.send("PUT", SETTINGS, Some(other)).await?.0,
        StatusCode::CONFLICT
    );
    let off = json!({"enabled":false,"client_id":CLIENT_ID});
    assert_eq!(
        lab.send("PUT", SETTINGS, Some(off)).await?.0,
        StatusCode::OK
    );
    assert_eq!(
        lab.send("GET", public, None).await?.1,
        json!({"providers":[]})
    );
    assert_eq!(
        lab.send("POST", LOGIN, None).await?.0,
        StatusCode::NOT_FOUND
    );
    let history: Vec<(bool, bool)> = sqlx::query_as(
        "SELECT enabled,secret_replaced FROM identity_provider_audit_log ORDER BY created_at",
    )
    .fetch_all(lab.pool())
    .await?;
    assert_eq!(history, [(true, true), (false, false)]);

    lab.run("UPDATE platform_operators SET enabled=FALSE")
        .await?;
    assert_eq!(lab.configure(true).await?.0, StatusCode::FORBIDDEN);
    let (status, _) = lab.send("GET", "/v1/admin/providers", None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}

/// Connect once, then sign in: a full session that is no proof of the password.
#[tokio::test]
async fn provider_connects_and_signs_in_without_a_local_proof() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    let (status, _) = lab.send("POST", CONNECTION, None).await?;
    assert_eq!(status, StatusCode::CONFLICT, "one for each provider");

    let trip = lab.leave(LOGIN).await?;
    let landing = lab.return_as(&trip, SUBJECT).await?;
    assert_eq!(landing.location, "https://permesi.dev/login?provider=done");
    assert!(landing.provider_cookie_dropped);
    let session = landing.session.context("session")?;

    // The code went to Google with this registration and the verifier of this trip.
    let requests = lab.google.received_requests().await.context("requests")?;
    let [request] = requests.as_slice() else {
        return Err(anyhow!("{} requests", requests.len()));
    };
    let form: Query = url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect();
    let field = |name: &str| form.get(name).cloned().unwrap_or_default();
    assert_eq!(field("code"), "one-time");
    assert_eq!(field("client_id"), CLIENT_ID);
    assert_eq!(field("client_secret"), CLIENT_SECRET);
    assert_eq!(field("redirect_uri"), trip.sent("redirect_uri")?);
    let challenge = {
        use sha2::Digest as _;
        URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(field("code_verifier")))
    };
    assert_eq!(challenge, trip.sent("code_challenge")?);

    let (owner, proved): (Uuid, bool) = sqlx::query_as(
        "SELECT user_id,local_auth_at IS NOT NULL FROM user_sessions WHERE session_hash=$1",
    )
    .bind(hash_session_token(&session))
    .fetch_one(lab.pool())
    .await?;
    assert_eq!((owner, proved), (lab.f.user, false));
    let own = async |method: &str, path: &str| {
        call(
            &lab.f.router,
            &session,
            &lab.f.admission,
            method,
            path,
            None,
        )
        .await
    };
    assert_eq!(own("GET", "/v1/me").await?.0, StatusCode::OK);
    // It can neither remove the connection nor delete anything.
    assert_eq!(own("DELETE", CONNECTION).await?.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        own("DELETE", &lab.f.path()).await?.0,
        StatusCode::UNAUTHORIZED
    );

    let activity: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind,method FROM sign_in_activity WHERE method='provider:google' ORDER BY created_at",
    )
    .fetch_all(lab.pool())
    .await?;
    let expected = [
        ("provider_connected", "provider:google"),
        ("login", "provider:google"),
    ];
    assert_eq!(
        activity,
        expected.map(|(kind, how)| (kind.into(), how.into()))
    );
    let (_, list) = lab.send("GET", "/v1/me/providers", None).await?;
    let entry = list.get(0).context("provider")?;
    assert_eq!(entry.get("connected"), Some(&json!(true)));
    assert!(entry.get("last_used_at").is_some_and(Value::is_string));
    assert!(!list.to_string().contains(SUBJECT));
    Ok(())
}

/// The owner hears about both changes by mail. Only connecting depends on it.
#[tokio::test]
async fn provider_changes_are_mailed_to_the_owner() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE users SET email='alice@example.com',email_verified_at=NOW() WHERE email='owner@deletion-browser.test'")
        .await?;
    let mails = "SELECT count(*) FROM email_outbox WHERE purpose='security_notice'
        AND to_email='alice@example.com' AND status='pending'
        AND id IN (SELECT id FROM email_live_capability)";
    lab.connect().await?;
    assert_eq!(lab.count(mails).await?, 1);
    let removed = lab.send("DELETE", CONNECTION, None).await?;
    assert_eq!(removed.0, StatusCode::NO_CONTENT);
    assert_eq!(lab.count(mails).await?, 2);

    // Without a place in the queue nothing is connected, but disconnecting works.
    let full = async || {
        let mut blocker = lab.pool().begin().await?;
        sqlx::query("SELECT 1 FROM email_outbox_slot FOR UPDATE")
            .execute(&mut *blocker)
            .await?;
        anyhow::Ok(blocker)
    };
    let connected = "SELECT count(*) FROM user_identities";
    let blocker = full().await?;
    let landing = lab
        .return_as(&lab.leave(CONNECTION).await?, SUBJECT)
        .await?;
    assert!(landing.location.contains("provider_error="), "{landing:?}");
    assert_eq!(lab.count(connected).await?, 0, "nothing changed unheard");
    blocker.rollback().await?;
    lab.connect().await?;
    let blocker = full().await?;
    let removed = lab.send("DELETE", CONNECTION, None).await?;
    assert_eq!(removed.0, StatusCode::NO_CONTENT);
    assert_eq!(lab.count(connected).await?, 0);
    blocker.rollback().await?;
    assert_eq!(lab.count(mails).await?, 3);
    // Ending all sessions, or a suspension, does not hide what happened before.
    lab.run("UPDATE users SET authorization_revision=uuidv4(),status='disabled' WHERE email='alice@example.com'")
        .await?;
    assert_eq!(lab.count(mails).await?, 3);
    Ok(())
}

/// A return is believed only with the cookie, the state and the issuer of its own trip, once.
#[tokio::test]
async fn provider_return_must_belong_to_this_browser_and_trip() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    let sessions = "SELECT count(*) FROM user_sessions";
    let before = lab.count(sessions).await?;

    // Wrong values: Google is never asked.
    lab.google_says(ResponseTemplate::new(500)).await;
    let trip = lab.leave(LOGIN).await?;
    let stranger = lab.leave(LOGIN).await?;
    let good = trip.query()?;
    let twice = format!("{};", trip.cookie) + &format!(" {COOKIE_NAME}={}", trip.cookie);
    for (cookie, query) in [
        (None, good.clone()),
        (Some(stranger.cookie.as_str()), good.clone()),
        (Some(""), good.clone()),
        (Some("AAAA"), good.clone()),
        (Some(twice.as_str()), good.clone()),
        (Some(&trip.cookie), String::new()),
        (
            Some(&trip.cookie),
            "state=AAAA&code=x&iss=https://accounts.google.com".into(),
        ),
        (
            Some(&trip.cookie),
            format!("{good}&state={}", trip.sent("state")?),
        ),
        (Some(&trip.cookie), format!("{good}&code=second")),
    ] {
        lab.land(cookie, &query).await?.refused("/login", "failed");
    }
    assert_eq!(lab.calls_to_google().await, 0);
    // None of them consumed the trip, and the right values work exactly once.
    let landing = lab.return_as(&trip, SUBJECT).await?;
    assert!(landing.session.is_some());
    let replay = lab.land(Some(&trip.cookie), &good).await?;
    replay.refused("/login", "failed");
    assert_eq!(lab.calls_to_google().await, 1);
    assert_eq!(lab.count(sessions).await?, before + 1);

    // Another issuer, an error or no code ends the trip.
    for (issuer, rest, error) in [
        ("", "&code=x", "failed"),
        ("https://evil.example", "&code=x", "failed"),
        ("accounts.google.com", "&code=x", "failed"),
        ("https://accounts.google.com", "", "failed"),
        ("https://accounts.google.com", "&code=", "failed"),
        (
            "https://accounts.google.com",
            "&code=x&error=access_denied",
            "failed",
        ),
        (
            "https://accounts.google.com",
            "&error=server_error",
            "failed",
        ),
        (
            "https://accounts.google.com",
            "&error=access_denied",
            "cancelled",
        ),
        ("https://evil.example", "&error=access_denied", "failed"),
    ] {
        let trip = lab.leave(LOGIN).await?;
        let query = trip.query_with(issuer)? + rest;
        let landing = lab.land(Some(&trip.cookie), &query).await?;
        landing.refused("/login", error);
        let again = lab.land(Some(&trip.cookie), &trip.query()?).await?;
        again.refused("/login", "failed");
    }
    let trip = lab.leave(LOGIN).await?;
    let without = format!("state={}&code=x", trip.sent("state")?);
    let landing = lab.land(Some(&trip.cookie), &without).await?;
    landing.refused("/login", "failed");

    let trip = lab.leave(LOGIN).await?;
    lab.run("UPDATE provider_exchanges SET created_at=NOW()-INTERVAL '2 minutes',expires_at=NOW()-INTERVAL '1 second'")
        .await?;
    lab.return_as(&trip, SUBJECT)
        .await?
        .refused("/login", "failed");
    assert_eq!(lab.calls_to_google().await, 0);
    assert_eq!(lab.count(sessions).await?, before + 1);
    Ok(())
}

/// Every answer of Google that isn't a valid token for this trip ends without a session.
#[tokio::test]
async fn provider_refuses_every_unusable_answer_of_google() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    let before = lab.count("SELECT count(*) FROM user_sessions").await?;
    let now = unix_now();
    for (name, value) in [
        ("nonce", json!("of-another-trip")),
        ("aud", json!("another-client")),
        ("aud", json!([CLIENT_ID, "another-client"])),
        ("azp", json!("another-client")),
        ("iss", json!("https://evil.example")),
        ("exp", json!(now - 1)),
        ("iat", json!(now - 3600)),
        ("sub", json!("")),
    ] {
        let trip = lab.leave(LOGIN).await?;
        let mut changed = claims(&trip, SUBJECT)?;
        changed
            .as_object_mut()
            .context("claims")?
            .insert(name.into(), value);
        lab.google_says(token(&changed)).await;
        let landing = lab.land(Some(&trip.cookie), &trip.query()?).await?;
        landing.refused("/login", "failed");
    }
    let refuses = |code: &str| ResponseTemplate::new(400).set_body_json(json!({"error":code}));
    for (answer, error) in [
        (refuses("invalid_grant"), "failed"),
        (refuses("invalid_client"), "unavailable"),
        (
            ResponseTemplate::new(200).set_body_string("{}"),
            "unavailable",
        ),
        (
            ResponseTemplate::new(200).set_body_string("x".repeat(70_000)),
            "unavailable",
        ),
        (ResponseTemplate::new(503), "unavailable"),
        (
            ResponseTemplate::new(307).insert_header("location", "https://evil.example/"),
            "unavailable",
        ),
        (
            token(&json!({})).set_delay(Duration::from_secs(2)),
            "unavailable",
        ),
    ] {
        let trip = lab.leave(LOGIN).await?;
        lab.google_says(answer).await;
        let counted = || super::super::providers::login::PROVIDER_FAILURES.value(["google"]);
        let failures = counted();
        let landing = lab.land(Some(&trip.cookie), &trip.query()?).await?;
        landing.refused("/login", error);
        assert!(error == "failed" || counted() > failures, "not counted");
    }
    assert_eq!(
        lab.count("SELECT count(*) FROM user_sessions").await?,
        before
    );
    Ok(())
}

/// Only the account that connected it can be signed in to, while it is active.
#[tokio::test]
async fn provider_signs_in_only_an_active_connected_account() -> Result<()> {
    let lab = Lab::new().await?;
    let users = "SELECT count(*) FROM users";
    let before = lab.count(users).await?;
    lab.sign_in(SUBJECT)
        .await?
        .refused("/login", "no_new_people");
    assert_eq!(lab.count(users).await?, before, "it never creates accounts");
    lab.connect().await?;
    lab.sign_in("another")
        .await?
        .refused("/login", "no_new_people");

    // A suspension ends round trips from before it, also after it is lifted.
    let early = lab.leave(LOGIN).await?;
    lab.run("UPDATE users SET status='disabled' WHERE email='owner@deletion-browser.test'")
        .await?;
    lab.sign_in(SUBJECT)
        .await?
        .refused("/login", "not_connected");
    lab.run("UPDATE users SET status='active' WHERE email='owner@deletion-browser.test'")
        .await?;
    let late = lab.return_as(&early, SUBJECT).await?;
    late.refused("/login", "not_connected");
    assert!(lab.sign_in(SUBJECT).await?.session.is_some());
    let refused: i64 = lab
        .count("SELECT COALESCE(sum(attempts),0)::bigint FROM sign_in_activity WHERE method='provider:google' AND outcome='failed'")
        .await?;
    assert_eq!(refused, 4);

    // Saving the same settings again disturbs nobody.
    let trip = lab.leave(LOGIN).await?;
    lab.f.confirm().await?;
    let same = json!({"enabled":true,"client_id":CLIENT_ID});
    assert_eq!(
        lab.send("PUT", SETTINGS, Some(same)).await?.0,
        StatusCode::OK
    );
    assert!(lab.return_as(&trip, SUBJECT).await?.session.is_some());

    // Any change ends pending trips.
    let trip = lab.leave(LOGIN).await?;
    assert_eq!(lab.configure(true).await?.0, StatusCode::OK);
    lab.return_as(&trip, SUBJECT)
        .await?
        .refused("/login", "failed");
    let trip = lab.leave(LOGIN).await?;
    assert_eq!(lab.configure(false).await?.0, StatusCode::OK);
    lab.return_as(&trip, SUBJECT)
        .await?
        .refused("/login", "failed");
    assert_eq!(
        lab.calls_to_google().await,
        0,
        "no code is used after a change"
    );

    // The owner can disconnect while it is disabled.
    let removed = lab.send("DELETE", CONNECTION, None).await?;
    assert_eq!(removed.0, StatusCode::NO_CONTENT);
    let removed = lab.send("DELETE", CONNECTION, None).await?;
    assert_eq!(removed.0, StatusCode::NOT_FOUND);
    assert_eq!(lab.configure(true).await?.0, StatusCode::OK);
    lab.sign_in(SUBJECT)
        .await?
        .refused("/login", "no_new_people");
    Ok(())
}

/// Settings that change while Google answers count too: they are checked again at the end.
#[tokio::test]
async fn provider_checks_the_settings_again_after_google_answered() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    for purpose in [LOGIN, CONNECTION] {
        let page = if purpose == LOGIN {
            "/login"
        } else {
            lab.run("DELETE FROM user_identities").await?;
            "/account/security"
        };
        let trip = lab.leave(purpose).await?;
        let slow = token(&claims(&trip, SUBJECT)?).set_delay(Duration::from_millis(350));
        lab.google_says(slow).await;
        let query = trip.query()?;
        let (landing, changed) = tokio::join!(lab.land(Some(&trip.cookie), &query), async {
            let asked = async {
                while lab.calls_to_google().await == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), asked).await?;
            lab.run("UPDATE identity_providers SET revision=uuidv4()")
                .await
        });
        changed?;
        landing?.refused(page, "failed");
    }
    assert_eq!(lab.count("SELECT count(*) FROM user_identities").await?, 0);
    Ok(())
}

/// Connecting needs the same session with a recent password at the start and at the end.
#[tokio::test]
async fn provider_connection_needs_the_same_recent_session() -> Result<()> {
    const PAGE: &str = "/account/security";
    let lab = Lab::new().await?;
    let stored = "SELECT count(*) FROM user_identities";
    let age = "UPDATE user_sessions SET local_auth_at=NOW()-INTERVAL '11 minutes'";

    // Another person's browser session cannot finish it.
    let other: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email<>$1")
        .bind(EMAIL)
        .fetch_one(lab.pool())
        .await?;
    let foreign = generate_session_token()?;
    sqlx::query("INSERT INTO user_sessions (user_id,session_hash,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 hour')")
        .bind(other)
        .bind(hash_session_token(&foreign))
        .execute(lab.pool())
        .await?;
    let trip = lab.leave(CONNECTION).await?;
    lab.google_says(token(&claims(&trip, SUBJECT)?)).await;
    let landing = lab
        .land_as(&foreign, Some(&trip.cookie), &trip.query()?)
        .await?;
    landing.refused(PAGE, "failed");

    // The proof grew old at Google, or was none from the start.
    let trip = lab.leave(CONNECTION).await?;
    lab.run(age).await?;
    let landing = lab.return_as(&trip, SUBJECT).await?;
    landing.refused(PAGE, "reauthenticate");
    let (status, body) = lab.send("POST", CONNECTION, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.to_string().contains("reauthentication_required"));
    lab.run("UPDATE user_sessions SET auth_time=NOW(),local_auth_at=NULL")
        .await?;
    let (status, _) = lab.send("POST", CONNECTION, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(lab.count(stored).await?, 0);

    // An outside account belongs to one account here.
    lab.f.confirm().await?;
    sqlx::query("INSERT INTO user_identities (user_id,provider,subject) VALUES ($1,'google',$2)")
        .bind(other)
        .bind(SUBJECT)
        .execute(lab.pool())
        .await?;
    let trip = lab.leave(CONNECTION).await?;
    let landing = lab.return_as(&trip, SUBJECT).await?;
    landing.refused(PAGE, "taken");
    assert_eq!(lab.count(stored).await?, 1);
    lab.run("DELETE FROM user_identities").await?;

    // Starting again replaces the pending trip, and ending the session ends it.
    let first = lab.leave(CONNECTION).await?;
    let second = lab.leave(CONNECTION).await?;
    let landing = lab.return_as(&first, SUBJECT).await?;
    landing.refused("/login", "failed");
    sqlx::query("DELETE FROM user_sessions WHERE session_hash=$1")
        .bind(hash_session_token(&lab.f.token))
        .execute(lab.pool())
        .await?;
    let landing = lab.return_as(&second, SUBJECT).await?;
    landing.refused("/login", "failed");
    assert_eq!(lab.count(stored).await?, 0);
    let pending = "SELECT count(*) FROM provider_exchanges";
    assert_eq!(lab.count(pending).await?, 0);
    Ok(())
}

/// Google replaces the password, not the second factor.
#[tokio::test]
async fn provider_sign_in_keeps_the_second_factor() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    upsert_mfa_state(lab.pool(), lab.f.user, MfaState::Enabled, None).await?;
    super::only_with_deadline(lab.pool(), "user_mfa_challenge_sessions").await?;
    let mut trip = lab.leave(LOGIN).await?;
    trip.session.clone_from(&lab.f.token);
    let landing = lab.return_as(&trip, SUBJECT).await?;
    assert_eq!(landing.location, "https://permesi.dev/login?provider=done");
    let session = landing.session.context("limited session")?;
    let hash = hash_session_token(&session);
    let full: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM user_sessions WHERE session_hash=$1)")
            .bind(&hash)
            .fetch_one(lab.pool())
            .await?;
    assert!(!full);
    let local: bool = sqlx::query_scalar(
        "SELECT local_auth FROM user_mfa_challenge_sessions WHERE session_hash=$1",
    )
    .bind(&hash)
    .fetch_one(lab.pool())
    .await?;
    assert!(!local, "the second factor must not become a password proof");
    let replaces: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT replaces_hash FROM user_mfa_challenge_sessions WHERE session_hash=$1",
    )
    .bind(&hash)
    .fetch_one(lab.pool())
    .await?;
    assert_eq!(replaces, Some(hash_session_token(&lab.f.token)));
    let f = &lab.f;
    let (status, _) = call(&f.router, &session, &f.admission, "GET", "/v1/me", None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

/// Whoever controls the Google account could otherwise choose the second factor and lock the
/// owner out. The owner's sessions stay, and nothing is issued.
#[tokio::test]
async fn provider_sign_in_never_leads_to_setting_up_a_second_factor() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    upsert_mfa_state(lab.pool(), lab.f.user, MfaState::RequiredUnenrolled, None).await?;
    let sessions = "SELECT count(*) FROM user_sessions";
    let before = lab.count(sessions).await?;
    assert!(before > 0);
    lab.sign_in(SUBJECT)
        .await?
        .refused("/login", "password_needed");
    assert_eq!(lab.count(sessions).await?, before);
    let limited = "SELECT count(*) FROM user_mfa_bootstrap_sessions";
    assert_eq!(lab.count(limited).await?, 0);
    Ok(())
}

/// One network can only hold its share of pending trips, and no request works without admission.
#[tokio::test]
async fn provider_login_start_is_limited_and_needs_admission() -> Result<()> {
    let lab = Lab::new().await?;
    let share = crate::cli::commands::DEFAULT_AUTH_SUBJECT_LIMIT;
    let start = async |admission: &str, ip: &str| -> Result<StatusCode> {
        let request = Request::builder()
            .method("POST")
            .uri(LOGIN)
            .header("X-Permesi-Zero-Token", admission)
            .header("x-permesi-client-ip", ip)
            .body(Body::empty())?;
        Ok(lab.f.router.clone().oneshot(request).await?.status())
    };
    let pending = "SELECT count(*) FROM provider_exchanges";
    let refused = start("", "2001:db8:0:1::1").await?;
    assert_eq!(refused, StatusCode::BAD_REQUEST);
    assert_eq!(lab.count(pending).await?, 0);
    // Changing the address inside of one IPv6 network makes no difference.
    for host in 1..=share {
        let ip = format!("2001:db8:0:1::{host:x}");
        assert_eq!(start(&fitting_token(LOGIN)?, &ip).await?, StatusCode::OK);
    }
    let own = start(&fitting_token(LOGIN)?, "2001:db8:0:1:ffff::1").await?;
    assert_eq!(own, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(lab.count(pending).await?, share);
    let other = start(&fitting_token(LOGIN)?, "2001:db8:0:2::1").await?;
    assert_eq!(other, StatusCode::OK, "another network has its own share");
    Ok(())
}

/// Any website can send its visitors to the return address. Only a browser that has the cookie of a
/// round trip counts against the limit of its network.
#[tokio::test]
async fn provider_return_counts_only_with_a_cookie() -> Result<()> {
    let mut lab = Lab::new().await?;
    let limiter = RateLimiter::postgres(
        lab.pool().clone(),
        RateLimitConfig::new(600, 100, 50),
        crate::api::handlers::auth::SubjectKey::derive(&[9; 32])?,
    );
    lab.restart(|auth| auth.with_rate_limiter(limiter))?;
    let counted = "SELECT COALESCE(sum(attempts),0)::bigint FROM auth_rate_limits WHERE action='provider_login'";
    let query = "state=x&iss=https%3A%2F%2Faccounts.google.com&code=x";
    for _ in 0..3 {
        lab.land(None, query).await?.refused("/login", "failed");
    }
    assert_eq!(lab.count(counted).await?, 0);
    lab.leave(LOGIN).await?;
    assert!(lab.count(counted).await? > 0, "starting counts too");
    lab.run("DELETE FROM auth_rate_limits").await?;
    let cookie = URL_SAFE_NO_PAD.encode([7; 32]);
    lab.land(Some(&cookie), query)
        .await?
        .refused("/login", "failed");
    assert!(lab.count(counted).await? > 0);
    Ok(())
}
