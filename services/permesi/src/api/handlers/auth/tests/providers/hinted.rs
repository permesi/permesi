//! Browser-bound provider selections through the served router and local provider fixture.

use super::*;
use crate::{
    api::handlers::authorize::BROWSER_COOKIE,
    oauth::authorization::redemption::{RedemptionInput, redeem_authorization_code},
};
use axum::{http::header::ORIGIN, response::Response};
use sqlx::postgres::PgPoolOptions;

const CHOICE: &str = "/v1/auth/authorization-provider";
const FRONTEND: &str = "https://permesi.dev";
const ISSUER: &str = "https://issuer.test";
const REDIRECT: &str = "https://client.test/cb?existing=%2f";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct App<'a> {
    lab: &'a Lab,
    router: Router,
    client: Uuid,
    application: Uuid,
}

struct Browser {
    request: String,
    binding: String,
}

impl App<'_> {
    async fn new(lab: &Lab) -> Result<App<'_>> {
        let application = lab
            .application("Provider authorization", "everyone")
            .await?;
        let (internal, client): (Uuid, Uuid) = sqlx::query_as(
            "INSERT INTO oauth_clients (client_id, application_id, name, client_type)
             VALUES (uuidv4(), $1, 'Provider test', 'public') RETURNING id, client_id",
        )
        .bind(application)
        .fetch_one(lab.pool())
        .await?;
        sqlx::query(
            "INSERT INTO oauth_client_redirect_uris (client_id,redirect_uri) VALUES ($1,$2)",
        )
        .bind(internal)
        .bind(REDIRECT)
        .execute(lab.pool())
        .await?;
        sqlx::query(
            "INSERT INTO oauth_client_scopes (client_id,application_id,scope_id)
             SELECT $1,$2,id FROM oauth_scopes WHERE name='openid' AND application_id=$2",
        )
        .bind(internal)
        .bind(application)
        .execute(lab.pool())
        .await?;
        let router = crate::api::build_router(&lab.f.state, crate::api::test_http_limits()?)?;
        Ok(App {
            lab,
            router,
            client,
            application,
        })
    }

    async fn replica(&self) -> Result<Router> {
        let mut state = self.lab.f.state.clone();
        state.pool = PgPoolOptions::new()
            .max_connections(3)
            .connect_with(self.lab.pool().connect_options().as_ref().clone())
            .await?;
        crate::api::build_router(&state, crate::api::test_http_limits()?)
    }

    fn url(&self, extra: &[(&str, &str)]) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        let client = self.client.to_string();
        let defaults = [
            ("client_id", client.as_str()),
            ("redirect_uri", REDIRECT),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", "original + state"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("nonce", "original-nonce"),
        ];
        query.extend_pairs(
            defaults
                .into_iter()
                .filter(|(key, _)| !extra.iter().any(|(overridden, _)| overridden == key)),
        );
        query.extend_pairs(extra.iter().copied());
        format!("/authorize?{}", query.finish())
    }

    async fn authorize(&self, extra: &[(&str, &str)], session: Option<&str>) -> Result<Response> {
        let request = Request::get(self.url(extra)).header(COOKIE, session_cookie(session));
        Ok(self
            .router
            .clone()
            .oneshot(request.body(Body::empty())?)
            .await?)
    }

    async fn hinted(&self, session: Option<&str>) -> Result<Browser> {
        self.hinted_to("google", session).await
    }

    async fn hinted_to(&self, provider: &str, session: Option<&str>) -> Result<Browser> {
        let response = self.authorize(&[("provider", provider)], session).await?;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let mut pairs = url::Url::parse(location(&response)?)?
            .query_pairs()
            .into_owned()
            .collect::<Query>();
        assert_eq!(pairs.remove("oauth_provider").as_deref(), Some("1"));
        Ok(Browser {
            request: pairs
                .remove("oauth_request")
                .context("authorization locator")?,
            binding: cookie(response.headers(), BROWSER_COOKIE).context("authorization cookie")?,
        })
    }

    async fn continue_ordinary(
        &self,
        response: Response,
        session: &str,
        browser: &str,
    ) -> Result<Response> {
        assert_eq!(response.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(response.into_body(), 65536).await?.to_vec())?;
        let input = |name: &str| -> Result<&str> {
            let rest = html
                .split_once(&format!("name=\"{name}\" value=\""))
                .context("input")?
                .1;
            Ok(rest.split_once('"').context("value")?.0)
        };
        let body = format!(
            "request_id={}&csrf={}&decision=allow",
            input("request_id")?,
            input("csrf")?
        );
        let request = Request::post("/authorize/consent")
            .header(
                COOKIE,
                format!(
                    "{}; {BROWSER_COOKIE}={browser}",
                    session_cookie(Some(session))
                ),
            )
            .header(ORIGIN, ISSUER)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))?;
        Ok(self.router.clone().oneshot(request).await?)
    }

    async fn grant(&self, session: &str) -> Result<()> {
        let response = self.authorize(&[], Some(session)).await?;
        let binding = cookie(response.headers(), BROWSER_COOKIE).context("cookie")?;
        let result = self.continue_ordinary(response, session, &binding).await?;
        assert_eq!(parameter(location(&result)?, "state")?, "original + state");
        Ok(())
    }

    async fn redeem(&self, result: &Response) -> Result<()> {
        let location = location(result)?;
        assert!(location.starts_with(&format!("{REDIRECT}&")));
        assert_eq!(parameter(location, "state")?, "original + state");
        assert_eq!(parameter(location, "iss")?, ISSUER);
        let code = parameter(location, "code")?;
        let config = &self.lab.f.state.oauth.config;
        let mut tx = self.lab.pool().begin().await?;
        assert!(
            redeem_authorization_code(
                &mut tx,
                config,
                RedemptionInput {
                    code: &code,
                    client_id: self.client,
                    redirect_uri: REDIRECT,
                    code_verifier: CHALLENGE,
                }
            )
            .await
            .is_err()
        );
        tx.rollback().await?;
        let mut tx = self.lab.pool().begin().await?;
        let redeemed = redeem_authorization_code(
            &mut tx,
            config,
            RedemptionInput {
                code: &code,
                client_id: self.client,
                redirect_uri: REDIRECT,
                code_verifier: VERIFIER,
            },
        )
        .await?;
        assert_eq!(redeemed.nonce.as_deref(), Some("original-nonce"));
        tx.commit().await?;
        Ok(())
    }
}

fn session_cookie(session: Option<&str>) -> String {
    session.map_or_else(String::new, |session| {
        format!("__Host-permesi_session={session}")
    })
}

fn location(response: &Response) -> Result<&str> {
    Ok(response
        .headers()
        .get(LOCATION)
        .context("redirect")?
        .to_str()?)
}

fn parameter(url: &str, name: &str) -> Result<String> {
    url::Url::parse(url)?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .context("query parameter")
}

impl Browser {
    fn cookie(&self, session: Option<&str>) -> String {
        format!(
            "{BROWSER_COOKIE}={}; {}",
            self.binding,
            session_cookie(session)
        )
    }

    async fn get(&self, router: &Router, session: Option<&str>) -> Result<Value> {
        let response = router
            .clone()
            .oneshot(
                Request::get(format!("{CHOICE}?request_id={}", self.request))
                    .header(COOKIE, self.cookie(session))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .context("response cache policy")?,
            "no-store"
        );
        Ok(serde_json::from_slice(
            &to_bytes(response.into_body(), 65536).await?,
        )?)
    }

    async fn start(
        &self,
        router: &Router,
        path: &str,
        csrf: &str,
        session: Option<&str>,
        admission: Option<&str>,
    ) -> Result<Response> {
        let mut request = Request::post(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, FRONTEND)
            .header(COOKIE, self.cookie(session));
        if let Some(admission) = admission {
            request = request.header("x-permesi-zero-token", admission);
        }
        let body = json!({"oauth_request":self.request,"oauth_csrf":csrf});
        Ok(router
            .clone()
            .oneshot(request.body(Body::from(body.to_string()))?)
            .await?)
    }

    async fn decide(
        &self,
        router: &Router,
        csrf: &str,
        action: &str,
        session: Option<&str>,
        origin: &str,
    ) -> Result<StatusCode> {
        let body = json!({"request_id":self.request,"csrf":csrf,"decision":action});
        let response = router
            .clone()
            .oneshot(
                Request::post(CHOICE)
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, origin)
                    .header(COOKIE, self.cookie(session))
                    .body(Body::from(body.to_string()))?,
            )
            .await?;
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .context("response cache policy")?,
            "no-store"
        );
        Ok(response.status())
    }

    async fn resume(&self, router: &Router, session: Option<&str>) -> Result<Response> {
        Ok(router
            .clone()
            .oneshot(
                Request::get(format!("/authorize/resume?request_id={}", self.request))
                    .header(COOKIE, self.cookie(session))
                    .body(Body::empty())?,
            )
            .await?)
    }
}

fn proof(choice: &Value) -> Result<&str> {
    choice
        .get("csrf")
        .and_then(Value::as_str)
        .context("decision proof")
}

async fn trip(response: Response) -> Result<Trip> {
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie(response.headers(), COOKIE_NAME).context("trip cookie")?;
    let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
    let mut url = url::Url::parse(
        body.get("url")
            .and_then(Value::as_str)
            .context("provider URL")?,
    )?;
    let sent = url.query_pairs().into_owned().collect();
    url.set_query(None);
    Ok(Trip {
        address: url.into(),
        cookie,
        session: "none".into(),
        sent,
    })
}

#[tokio::test]
async fn provider_hint_starts_one_exchange_and_completes_normal_code_flow() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    let github = lab
        .send(
            "PUT",
            "/v1/admin/providers/github",
            Some(json!({"enabled":true,"client_id":CLIENT_ID,"client_secret":CLIENT_SECRET})),
        )
        .await?;
    assert_eq!(github.0, StatusCode::OK);
    let app = App::new(&lab).await?;
    let other = app.replica().await?;
    let browser = app.hinted(None).await?;
    let choice = browser.get(&app.router, None).await?;
    assert_eq!(choice.get("state"), Some(&json!("start")));
    assert_eq!(choice.get("provider"), Some(&json!("google")));
    let csrf = proof(&choice)?;
    let admission = fitting_token(LOGIN)?;

    for (path, sent, expected) in [
        (LOGIN, None, StatusCode::BAD_REQUEST),
        (LOGIN, Some("invalid"), StatusCode::BAD_REQUEST),
        (
            "/v1/auth/provider/github/login",
            Some(admission.as_str()),
            StatusCode::CONFLICT,
        ),
    ] {
        assert_eq!(
            browser
                .start(&app.router, path, csrf, None, sent)
                .await?
                .status(),
            expected
        );
    }
    let (first, second) = tokio::try_join!(
        browser.start(&app.router, LOGIN, csrf, None, Some(&admission)),
        browser.start(&other, LOGIN, csrf, None, Some(&admission)),
    )?;
    let started = if first.status() == StatusCode::OK {
        assert_eq!(second.status(), StatusCode::CONFLICT);
        first
    } else {
        assert_eq!(first.status(), StatusCode::CONFLICT);
        second
    };
    let trip = trip(started).await?;
    assert_eq!(trip.address, "https://accounts.google.com/o/oauth2/v2/auth");
    assert_eq!(browser.get(&other, None).await?, json!({"state":"normal"}));

    lab.google_says(token(&claims(&trip, SUBJECT)?)).await;
    let landing = lab
        .land_as("none", Some(&trip.cookie), &trip.query()?)
        .await?;
    let session = landing.session.context("full provider session")?;
    let consent = browser.resume(&other, Some(&session)).await?;
    let result = app
        .continue_ordinary(consent, &session, &browser.binding)
        .await?;
    app.redeem(&result).await?;
    Ok(())
}

#[tokio::test]
async fn provider_hint_requires_explicit_continue_even_with_existing_consent() -> Result<()> {
    let lab = Lab::new().await?;
    let app = App::new(&lab).await?;
    let full = &lab.f.token;
    app.grant(full).await?;
    let before = lab
        .count("SELECT count(*) FROM oauth_authorization_codes")
        .await?;
    let browser = app.hinted(Some(full)).await?;
    let choice = browser.get(&app.router, Some(full)).await?;
    assert_eq!(choice.get("state"), Some(&json!("choose")));
    assert_eq!(choice.get("account"), Some(&json!(EMAIL)));
    assert!(
        location(&browser.resume(&app.router, Some(full)).await?)?.contains("oauth_provider=1")
    );
    let csrf = proof(&choice)?;

    let foreign = Browser {
        request: browser.request.clone(),
        binding: crate::oauth::authorization::crypto::SecretValue::generate()?
            .expose()
            .to_owned(),
    };
    assert_eq!(
        foreign
            .decide(&app.router, csrf, "continue", Some(full), FRONTEND)
            .await?,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        browser
            .decide(
                &app.router,
                csrf,
                "continue",
                Some(full),
                "https://other.test"
            )
            .await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        browser
            .decide(&app.router, "bad", "continue", Some(full), FRONTEND)
            .await?,
        StatusCode::BAD_REQUEST
    );
    let changed = insert_session(lab.pool(), lab.f.user).await?;
    assert_eq!(
        browser
            .decide(&app.router, csrf, "continue", Some(&changed), FRONTEND)
            .await?,
        StatusCode::CONFLICT
    );
    assert_eq!(
        lab.count("SELECT count(*) FROM oauth_authorization_codes")
            .await?,
        before
    );

    assert_eq!(
        browser
            .decide(&app.router, csrf, "continue", Some(full), FRONTEND)
            .await?,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        lab.count("SELECT count(*) FROM oauth_authorization_codes")
            .await?,
        before
    );
    let wrong = browser.resume(&app.router, Some(&changed)).await?;
    assert_eq!(parameter(location(&wrong)?, "error")?, "access_denied");
    let result = browser.resume(&app.router, Some(full)).await?;
    app.redeem(&result).await?;
    assert_eq!(
        browser
            .decide(&app.router, csrf, "continue", Some(full), FRONTEND)
            .await?,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn provider_hint_cancel_refusal_and_disablement_retire_the_wish() -> Result<()> {
    let lab = Lab::new().await?;
    let app = App::new(&lab).await?;
    let admission = fitting_token(LOGIN)?;
    let full = &lab.f.token;
    let browser = app.hinted(Some(full)).await?;
    let choice = browser.get(&app.router, Some(full)).await?;
    let started = trip(
        browser
            .start(
                &app.router,
                LOGIN,
                proof(&choice)?,
                Some(full),
                Some(&admission),
            )
            .await?,
    )
    .await?;
    let query = started.query_with("https%3A%2F%2Faccounts.google.com")? + "&error=access_denied";
    lab.land(Some(&started.cookie), &query)
        .await?
        .refused("/login", "cancelled");
    assert_eq!(
        browser.get(&app.router, Some(full)).await?,
        json!({"state":"sign_in"})
    );
    assert_eq!(
        browser.get(&app.router, None).await?,
        json!({"state":"normal"})
    );
    assert!(
        location(&browser.resume(&app.router, Some(full)).await?)?.contains("oauth_provider=1")
    );

    let browser = app.hinted(None).await?;
    let choice = browser.get(&app.router, None).await?;
    let started = trip(
        browser
            .start(&app.router, LOGIN, proof(&choice)?, None, Some(&admission))
            .await?,
    )
    .await?;
    lab.arrive(
        &started,
        newcomers::ALICE,
        &newcomers::gmail("new@example.test"),
    )
    .await?
    .refused("/login", "no_new_people");
    assert_eq!(
        browser.get(&app.router, None).await?,
        json!({"state":"normal"})
    );

    let browser = app.hinted(None).await?;
    let choice = browser.get(&app.router, None).await?;
    lab.run("UPDATE identity_providers SET enabled=false WHERE provider='google'")
        .await?;
    assert_eq!(
        browser
            .start(&app.router, LOGIN, proof(&choice)?, None, Some(&admission))
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    lab.run("UPDATE identity_providers SET enabled=true WHERE provider='google'")
        .await?;
    assert_eq!(
        browser.get(&app.router, None).await?,
        json!({"state":"normal"})
    );
    assert!(!location(&browser.resume(&app.router, None).await?)?.contains("oauth_provider="));
    Ok(())
}

/// An application can ask for a server that operators added. One that doesn't exist, or is off, is
/// ignored like any other text.
#[tokio::test]
async fn provider_hint_can_name_an_added_server() -> Result<()> {
    let lab = Lab::new().await?;
    let app = App::new(&lab).await?;
    let wish = [("provider", "oidc_acme")];
    let ignored = async || -> Result<()> {
        let answer = app.authorize(&wish, None).await?;
        assert!(!location(&answer)?.contains("oauth_provider="));
        Ok(())
    };
    ignored().await?;
    lab.run(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,
             authorization_endpoint,token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at)
         VALUES ('oidc_acme','client','vault:v1:x',FALSE,'https://a.example','Example','{}',
             'https://a.example/auth','https://a.example/token','https://a.example/keys','basic',FALSE,FALSE,NOW())",
    )
    .await?;
    ignored().await?;
    lab.run("UPDATE identity_providers SET enabled=TRUE WHERE provider='oidc_acme'")
        .await?;
    let browser = app.hinted_to("oidc_acme", None).await?;
    let choice = browser.get(&app.router, None).await?;
    assert_eq!(choice.get("state"), Some(&json!("start")));
    assert_eq!(choice.get("provider"), Some(&json!("oidc_acme")));
    let (csrf, admission) = (proof(&choice)?, fitting_token(LOGIN)?);
    let start = |path| browser.start(&app.router, path, csrf, None, Some(&admission));
    assert_eq!(start(LOGIN).await?.status(), StatusCode::CONFLICT);
    let trip = trip(start("/v1/auth/provider/oidc_acme/login").await?).await?;
    assert_eq!(trip.address, "https://a.example/auth");
    assert_eq!(trip.sent("scope")?, "openid");
    Ok(())
}

#[tokio::test]
async fn provider_hint_preserves_fallback_protocol_rules_and_application_access() -> Result<()> {
    let lab = Lab::new().await?;
    let app = App::new(&lab).await?;
    for value in [
        "not-listed",
        "https://elsewhere.test/login",
        "github",
        " GOOGLE",
    ] {
        let plain = app.authorize(&[], None).await?;
        let hinted = app.authorize(&[("provider", value)], None).await?;
        assert_eq!(hinted.status(), plain.status());
        assert_eq!(
            location(&hinted)?.split_once('?').map(|pair| pair.0),
            location(&plain)?.split_once('?').map(|pair| pair.0)
        );
        assert!(!location(&hinted)?.contains("oauth_provider="));
    }
    let duplicate = app
        .authorize(&[("provider", "google"), ("provider", "google")], None)
        .await?;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    assert!(duplicate.headers().get(LOCATION).is_none());
    for (key, value, expected) in [
        ("prompt", "none", "login_required"),
        ("prompt", "select_account", "invalid_request"),
        ("max_age", "-1", "invalid_request"),
        ("code_challenge_method", "plain", "invalid_request"),
    ] {
        let response = app
            .authorize(&[("provider", "google"), (key, value)], None)
            .await?;
        assert_eq!(parameter(location(&response)?, "error")?, expected);
    }
    let response = app
        .authorize(
            &[
                ("provider", "google"),
                ("redirect_uri", "https://elsewhere.test"),
            ],
            None,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get(LOCATION).is_none());

    let full = &lab.f.token;
    app.grant(full).await?;
    let silent = app
        .authorize(&[("provider", "google"), ("prompt", "none")], Some(full))
        .await?;
    app.redeem(&silent).await?;
    sqlx::query("UPDATE applications SET access='assigned' WHERE id=$1")
        .bind(app.application)
        .execute(lab.pool())
        .await?;
    let browser = app.hinted(Some(full)).await?;
    let choice = browser.get(&app.router, Some(full)).await?;
    assert_eq!(
        browser
            .decide(
                &app.router,
                proof(&choice)?,
                "continue",
                Some(full),
                FRONTEND
            )
            .await?,
        StatusCode::NO_CONTENT
    );
    let refused = browser.resume(&app.router, Some(full)).await?;
    assert_eq!(parameter(location(&refused)?, "error")?, "access_denied");
    Ok(())
}

#[tokio::test]
async fn provider_hint_survives_human_check_and_waits_for_a_full_session() -> Result<()> {
    let check = Box::pin(strangers::Checked::new(
        crate::api::handlers::auth::human_check::Mode::Always,
        0,
    ))
    .await?;
    let app = App::new(&check.lab).await?;
    let browser = app.hinted(None).await?;
    let choice = browser.get(&app.router, None).await?;
    let csrf = proof(&choice)?;
    let limited = crate::api::handlers::auth::storage::insert_mfa_challenge_session(
        check.lab.pool(),
        check.lab.f.user,
        600,
    )
    .await?;
    assert_eq!(
        browser.get(&app.router, Some(&limited)).await?,
        json!({"state":"sign_in"})
    );
    assert_eq!(
        browser
            .decide(&app.router, csrf, "continue", Some(&limited), FRONTEND)
            .await?,
        StatusCode::CONFLICT
    );

    let admission = fitting_token(LOGIN)?;
    let started = trip(
        browser
            .start(&app.router, LOGIN, csrf, None, Some(&admission))
            .await?,
    )
    .await?;
    let email = newcomers::gmail("hinted@gmail.com");
    check
        .lab
        .arrive(&started, newcomers::ALICE, &email)
        .await?
        .refused("/login", "check_needed");
    assert_eq!(
        browser.get(&app.router, None).await?,
        json!({"state":"normal"})
    );

    let rejected = check.start(&json!({"new_account":true})).await?;
    assert_eq!(rejected.err().as_deref(), Some("challenge_required"));
    let started = check
        .start(&json!({"new_account":true,"challenge_token":"good"}))
        .await?
        .map_err(|error| anyhow!(error))?;
    let landed = check.lab.arrive(&started, newcomers::ALICE, &email).await?;
    let full = landed
        .session
        .context("session issued after the human check")?;
    let consent = browser.resume(&app.router, Some(&full)).await?;
    let code = app
        .continue_ordinary(consent, &full, &browser.binding)
        .await?;
    app.redeem(&code).await?;
    Ok(())
}

#[tokio::test]
async fn provider_hint_continue_keeps_consent_and_dismiss_only_retires_the_wish() -> Result<()> {
    let lab = Lab::new().await?;
    let app = App::new(&lab).await?;
    let full = &lab.f.token;
    let browser = app.hinted(Some(full)).await?;
    let choice = browser.get(&app.router, Some(full)).await?;
    let guest = insert_active_user(lab.pool(), "guest@provider-choice.test").await?;
    let guest_token = insert_session(lab.pool(), guest).await?;
    assert_eq!(
        browser
            .decide(
                &app.router,
                proof(&choice)?,
                "continue",
                Some(&guest_token),
                FRONTEND
            )
            .await?,
        StatusCode::CONFLICT
    );
    assert_eq!(
        browser
            .decide(
                &app.router,
                proof(&choice)?,
                "continue",
                Some(full),
                FRONTEND
            )
            .await?,
        StatusCode::NO_CONTENT
    );
    let consent = browser.resume(&app.router, Some(full)).await?;
    assert_eq!(consent.status(), StatusCode::OK);
    assert_eq!(lab.count("SELECT count(*) FROM oauth_grants").await?, 0);
    assert_eq!(
        lab.count("SELECT count(*) FROM oauth_authorization_codes")
            .await?,
        0
    );

    let browser = app.hinted(None).await?;
    let choice = browser.get(&app.router, None).await?;
    assert_eq!(
        browser
            .decide(&app.router, proof(&choice)?, "dismiss", None, FRONTEND)
            .await?,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        browser.get(&app.router, None).await?,
        json!({"state":"normal"})
    );
    assert!(!location(&browser.resume(&app.router, None).await?)?.contains("oauth_provider="));
    assert_eq!(
        lab.count("SELECT count(*) FROM provider_exchanges").await?,
        0
    );
    Ok(())
}

/// Signing in with a provider first changes nothing about who has to send a nonce.
#[tokio::test]
async fn provider_hint_needs_a_nonce_only_from_public_clients() -> Result<()> {
    let lab = Lab::new().await?;
    lab.connect().await?;
    let app = App::new(&lab).await?;
    let hint = ("provider", "google");
    let without = app.url(&[hint]).replace("&nonce=original-nonce", "");
    let ask = || async {
        let request = Request::get(&without).body(Body::empty())?;
        anyhow::Ok(app.router.clone().oneshot(request).await?)
    };
    let refused = ask().await?;
    assert_eq!(parameter(location(&refused)?, "error")?, "invalid_request");
    sqlx::query("UPDATE oauth_clients SET client_type='confidential',auth_method='client_secret_basic' WHERE client_id=$1")
        .bind(app.client)
        .execute(lab.pool())
        .await?;
    let accepted = ask().await?;
    assert_eq!(parameter(location(&accepted)?, "oauth_provider")?, "1");
    let stored: Vec<Option<String>> =
        sqlx::query_scalar("SELECT nonce FROM oauth_authorization_requests")
            .fetch_all(lab.pool())
            .await?;
    assert_eq!(stored, vec![None]);
    Ok(())
}

/// A provider and a new sign-in together. Somebody without a session is offered the provider. A session
/// that is too old can't be continued with, neither on the page that is open already nor on a new one,
/// so the ordinary sign-in page takes over and nothing is bound.
#[tokio::test]
async fn provider_hint_never_continues_with_a_session_that_is_too_old() -> Result<()> {
    let lab = Lab::new().await?;
    let app = App::new(&lab).await?;
    let wish = [("provider", "google"), ("max_age", "600")];
    let full = &lab.f.token;
    sqlx::query("UPDATE user_sessions SET auth_time=NOW(), proved_at=NOW(), local_auth_at=NOW()")
        .execute(lab.pool())
        .await?;
    let opened = async || -> Result<Browser> {
        let response = app.authorize(&wish, None).await?;
        let login = location(&response)?;
        assert_eq!(parameter(login, "oauth_provider")?, "1");
        assert_eq!(parameter(login, "oauth_sign_in")?, "1");
        Ok(Browser {
            request: parameter(login, "oauth_request")?,
            binding: cookie(response.headers(), BROWSER_COOKIE).context("browser")?,
        })
    };
    let (shown, later) = (opened().await?, opened().await?);
    // Recent enough: the person is asked as usual.
    let choice = shown.get(&app.router, Some(full)).await?;
    let proof = proof(&choice)?;

    sqlx::query("UPDATE user_sessions SET proved_at=NULL")
        .execute(lab.pool())
        .await?;
    let refused = shown
        .decide(&app.router, proof, "continue", Some(full), FRONTEND)
        .await?;
    assert_eq!(refused, StatusCode::CONFLICT);
    let choice = later.get(&app.router, Some(full)).await?;
    assert_eq!(choice.get("state"), Some(&json!("normal")), "{choice}");
    for response in [
        later.resume(&app.router, Some(full)).await?,
        app.authorize(&wish, Some(full)).await?,
    ] {
        let login = location(&response)?;
        assert_eq!(parameter(login, "oauth_sign_in")?, "1");
        assert!(parameter(login, "oauth_provider").is_err(), "{login}");
    }
    let bound = "SELECT count(*) FROM oauth_authorization_requests WHERE session_hash IS NOT NULL";
    assert_eq!(lab.count(bound).await?, 0);
    Ok(())
}
