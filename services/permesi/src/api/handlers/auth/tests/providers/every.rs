//! Every provider of the catalog, with the requests it documents written out here once more. A
//! wrong address or a forgotten check in an entry fails here, before anybody registers anything.

mod entry;

use super::*;
use crate::api::handlers::auth::providers::Provider;
use base64::engine::general_purpose::STANDARD;
use wiremock::matchers::{header, path};

const TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// How the provider says who signed in.
#[derive(Clone, Copy, PartialEq)]
enum Says {
    /// An ID token with this issuer.
    Token(&'static str),
    /// The field `id` at this address.
    Account(&'static str, Kind),
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Number,
    Text,
}

struct Case {
    id: &'static str,
    /// What an operator enters, for a provider that asks.
    server: Option<&'static str>,
    authorize: &'static str,
    token: &'static str,
    basic: bool,
    scope: Option<&'static str>,
    choose_account: bool,
    /// The `iss` of the return, if the provider sends one.
    returns: Option<&'static str>,
    says: Says,
}

const CASES: [Case; 6] = [
    Case {
        id: "google",
        server: None,
        authorize: "https://accounts.google.com/o/oauth2/v2/auth",
        token: "/oauth2.googleapis.com/token",
        basic: false,
        scope: Some("openid"),
        choose_account: true,
        returns: Some("https://accounts.google.com"),
        says: Says::Token("https://accounts.google.com"),
    },
    Case {
        id: "microsoft",
        server: None,
        authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        token: "/login.microsoftonline.com/common/oauth2/v2.0/token",
        basic: false,
        scope: Some("openid"),
        choose_account: true,
        returns: None,
        says: Says::Token(
            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
        ),
    },
    Case {
        id: "github",
        server: None,
        authorize: "https://github.com/login/oauth/authorize",
        token: "/github.com/login/oauth/access_token",
        basic: false,
        scope: None,
        choose_account: true,
        returns: None,
        says: Says::Account("/api.github.com/user", Kind::Number),
    },
    Case {
        id: "gitlab",
        server: Some("https://gitlab.com"),
        authorize: "https://gitlab.com/oauth/authorize",
        token: "/gitlab.com/oauth/token",
        basic: false,
        scope: Some("openid"),
        choose_account: false,
        returns: None,
        says: Says::Token("https://gitlab.com"),
    },
    Case {
        id: "discord",
        server: None,
        authorize: "https://discord.com/oauth2/authorize",
        token: "/discord.com/api/oauth2/token",
        basic: false,
        scope: Some("identify"),
        choose_account: false,
        returns: Some("https://discord.com"),
        says: Says::Account("/discord.com/api/v10/users/@me", Kind::Text),
    },
    Case {
        id: "permesi",
        server: Some("https://sign-in.example.test"),
        authorize: "https://sign-in.example.test/authorize",
        token: "/sign-in.example.test/token",
        basic: true,
        scope: Some("openid"),
        choose_account: false,
        returns: Some("https://sign-in.example.test"),
        says: Says::Token("https://sign-in.example.test"),
    },
];

impl Case {
    fn login(&self) -> String {
        format!("/v1/auth/provider/{}/login", self.id)
    }

    fn callback(&self) -> String {
        format!("/v1/auth/provider/{}/callback", self.id)
    }

    fn connection(&self) -> String {
        format!("/v1/me/providers/{}", self.id)
    }

    fn settings(&self) -> String {
        format!("/v1/admin/providers/{}", self.id)
    }

    async fn configure(&self, lab: &Lab, server: Option<&str>) -> Result<(StatusCode, Value)> {
        let body = json!({"enabled":true,"client_id":CLIENT_ID,"client_secret":CLIENT_SECRET,
            "address":server});
        lab.send("PUT", &self.settings(), Some(body)).await
    }

    /// The return of the browser for this trip, with `issuer` as who sent it.
    fn query(trip: &Trip, issuer: Option<&str>) -> Result<String> {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("state", trip.sent("state")?)
            .append_pair("code", "one-time");
        if let Some(issuer) = issuer {
            query.append_pair("iss", issuer);
        }
        Ok(query.finish())
    }

    /// The claims this provider sends for `subject`.
    fn claims(issuer: &str, trip: &Trip, subject: &str) -> Result<Value> {
        let mut claims = claims(trip, subject)?;
        let all = claims.as_object_mut().context("claims")?;
        all.insert("iss".into(), json!(issuer));
        all.insert("tid".into(), json!(TENANT));
        Ok(claims)
    }

    /// Answers with this access token, and with an error that repeats the code if `refused`. Returns
    /// the ID token, if this provider has one.
    async fn says_secrets(
        &self,
        lab: &Lab,
        trip: &Trip,
        subject: &str,
        (code, access): (&str, &str),
        refused: bool,
    ) -> Result<Option<String>> {
        let mut answer = json!({"access_token":access,"token_type":"bearer"});
        let mut secret = None;
        match self.says {
            Says::Token(issuer) => {
                let claims = Self::claims(issuer, trip, subject)?.to_string();
                let id_token = format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims));
                answer = json!({"access_token":access,"token_type":"bearer","id_token":id_token});
                secret = Some(id_token);
            }
            Says::Account(address, kind) => {
                let id = match kind {
                    Kind::Number => json!(subject.parse::<u64>()?),
                    Kind::Text => json!(subject),
                };
                Mock::given(method("GET"))
                    .and(path(address))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":id})))
                    .with_priority(1)
                    .mount(&lab.google)
                    .await;
            }
        }
        if refused {
            answer =
                json!({"error":"invalid_grant","access_token":access,"error_description":code});
        }
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .with_priority(1)
            .mount(&lab.google)
            .await;
        Ok(secret)
    }

    /// Lets the provider confirm `subject`, as an account or in a token.
    async fn confirms(&self, lab: &Lab, trip: &Trip, subject: &str) -> Result<()> {
        let answer = match self.says {
            Says::Token(issuer) => token(&Self::claims(issuer, trip, subject)?),
            Says::Account(..) => ResponseTemplate::new(200)
                .set_body_json(json!({"access_token":"one-use","token_type":"bearer"})),
        };
        lab.google.reset().await;
        Mock::given(method("POST"))
            .and(path(self.token))
            .and(header("accept", "application/json"))
            .respond_with(answer)
            .mount(&lab.google)
            .await;
        if let Says::Account(address, kind) = self.says {
            let id = match kind {
                Kind::Number => json!(subject.parse::<u64>()?),
                Kind::Text => json!(subject),
            };
            Mock::given(method("GET"))
                .and(path(address))
                .and(header("authorization", "Bearer one-use"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":id})))
                .mount(&lab.google)
                .await;
        }
        Ok(())
    }

    async fn land(&self, lab: &Lab, trip: &Trip, query: &str) -> Result<Landing> {
        let token = &trip.session;
        lab.land_at(&self.callback(), token, Some(&trip.cookie), query)
            .await
    }

    async fn round_trip(&self, lab: &Lab, from: &str, subject: &str) -> Result<Landing> {
        let trip = lab.leave(from).await?;
        self.confirms(lab, &trip, subject).await?;
        self.land(lab, &trip, &Self::query(&trip, self.returns)?)
            .await
    }

    /// The browser is sent with what the provider documents, and nothing that names a person.
    fn left_correctly(&self, trip: &Trip) -> Result<()> {
        assert_eq!(trip.address, self.authorize, "{}", self.id);
        let sent = |name: &str| trip.sent.get(name).map(String::as_str);
        assert_eq!(sent("response_type"), Some("code"));
        assert_eq!(sent("client_id"), Some(CLIENT_ID));
        assert_eq!(sent("code_challenge_method"), Some("S256"));
        assert_eq!(sent("scope"), self.scope, "{}", self.id);
        assert_eq!(
            sent("prompt"),
            self.choose_account.then_some("select_account"),
            "{}",
            self.id
        );
        assert_eq!(
            sent("nonce").is_some(),
            matches!(self.says, Says::Token(_)),
            "{}",
            self.id
        );
        assert_eq!(
            sent("redirect_uri"),
            Some(format!("https://issuer.test{}", self.callback()).as_str())
        );
        assert!(!trip.sent("state")?.is_empty() && !trip.sent("code_challenge")?.is_empty());
        Ok(())
    }

    /// The client ID and secret travel in one place, the way the provider accepts.
    async fn exchanged_correctly(&self, lab: &Lab) -> Result<()> {
        let requests = lab.google.received_requests().await.context("requests")?;
        let expected = if matches!(self.says, Says::Token(_)) {
            1
        } else {
            2
        };
        assert_eq!(requests.len(), expected, "{}", self.id);
        let request = requests.first().context("request")?;
        assert_eq!(request.url.path(), self.token);
        let form: Query = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect();
        let field = |name: &str| form.get(name).map(String::as_str);
        assert_eq!(field("grant_type"), Some("authorization_code"));
        assert_eq!(field("code"), Some("one-time"));
        assert!(field("code_verifier").is_some());
        let authorization = request
            .headers
            .get("authorization")
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;
        if self.basic {
            let pair = STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
            assert_eq!(authorization, Some(format!("Basic {pair}")));
            assert_eq!((field("client_id"), field("client_secret")), (None, None));
        } else {
            assert_eq!(authorization, None);
            assert_eq!(field("client_id"), Some(CLIENT_ID));
            assert_eq!(field("client_secret"), Some(CLIENT_SECRET));
        }
        Ok(())
    }
}

/// Adding a provider means adding its case here.
#[test]
fn every_provider_has_a_case() {
    let catalog: Vec<_> = Provider::all()
        .map(|provider| provider.id().to_owned())
        .collect();
    let cases: Vec<_> = CASES.iter().map(|case| case.id).collect();
    assert_eq!(catalog, cases);
}

#[tokio::test]
async fn every_provider_connects_and_signs_in() -> Result<()> {
    let lab = Lab::without_provider().await?;
    lab.f.confirm().await?;
    for case in &CASES {
        let id = case.id;
        let (status, body) = case.configure(&lab, case.server).await?;
        assert_eq!(status, StatusCode::OK, "{id}: {body}");
        let trip = lab.leave(&case.login()).await?;
        case.left_correctly(&trip)?;
        let landing = case.round_trip(&lab, &case.login(), "4711").await?;
        landing.refused("/login", "no_new_people");

        let landing = case.round_trip(&lab, &case.connection(), "4711").await?;
        assert_eq!(
            landing.location,
            "https://permesi.dev/account/security?provider=done"
        );
        let landing = case.round_trip(&lab, &case.login(), "4711").await?;
        assert_eq!(landing.location, "https://permesi.dev/login?provider=done");
        let session = landing.session.context("session")?;
        let proved: bool = sqlx::query_scalar(
            "SELECT proved_at IS NOT NULL FROM user_sessions WHERE session_hash=$1",
        )
        .bind(hash_session_token(&session))
        .fetch_one(lab.pool())
        .await?;
        assert!(!proved, "{id} says who it is, not that they signed in now");
        case.exchanged_correctly(&lab).await?;
        let landing = case.round_trip(&lab, &case.login(), "4712").await?;
        landing.refused("/login", "no_new_people");
    }
    // The same number is another account at every provider, and has the tenant where it needs one.
    let subjects: Vec<(String, String)> =
        sqlx::query_as("SELECT provider,subject FROM user_identities ORDER BY provider")
            .fetch_all(lab.pool())
            .await?;
    assert_eq!(subjects.len(), CASES.len());
    for (provider, subject) in &subjects {
        let expected = if provider == "microsoft" {
            format!("{TENANT}:4711")
        } else {
            "4711".to_owned()
        };
        assert_eq!(*subject, expected, "{provider}");
    }
    let (_, activity) = lab.send("GET", "/v1/me/activity", None).await?;
    let entries = activity
        .get("items")
        .and_then(Value::as_array)
        .context("items")?;
    for case in &CASES {
        let method = format!("provider:{}", case.id);
        let entry = entries
            .iter()
            .find(|entry| entry.get("method") == Some(&json!(method)))
            .with_context(|| format!("no activity of {}", case.id))?;
        let name = Provider::find(case.id).map(|provider| provider.name().to_owned());
        assert_eq!(entry.get("provider_name"), Some(&json!(name)));
    }
    Ok(())
}

/// Every provider refuses what does not come from it, whatever its protocol.
#[tokio::test]
async fn every_provider_refuses_what_it_did_not_say() -> Result<()> {
    let lab = Lab::without_provider().await?;
    lab.f.confirm().await?;
    for case in &CASES {
        let id = case.id;
        assert_eq!(case.configure(&lab, case.server).await?.0, StatusCode::OK);
        let landing = case.round_trip(&lab, &case.connection(), "4711").await?;
        assert!(landing.location.ends_with("provider=done"), "{id}");
        let sessions = "SELECT count(*) FROM user_sessions";
        let before = lab.count(sessions).await?;

        // Another sender, and none from a provider that always names itself. No code is used.
        let mut senders = vec![Some("https://evil.example"), Some("")];
        if case.returns.is_some() {
            senders.push(None);
        }
        for sender in senders {
            let trip = lab.leave(&case.login()).await?;
            case.confirms(&lab, &trip, "4711").await?;
            let landing = case.land(&lab, &trip, &Case::query(&trip, sender)?).await?;
            landing.refused("/login", "failed");
            assert_eq!(lab.calls_to_google().await, 0, "{id} {sender:?}");
        }

        // One network may only hold a few pending trips, and these are left open on purpose.
        lab.run("DELETE FROM provider_exchanges").await?;
        // The return address of every other provider refuses this trip.
        for other in CASES.iter().filter(|other| other.id != id) {
            let trip = lab.leave(&case.login()).await?;
            case.confirms(&lab, &trip, "4711").await?;
            let query = Case::query(&trip, other.returns)?;
            let landing = other.land(&lab, &trip, &query).await?;
            landing.refused("/login", "failed");
            assert_eq!(lab.calls_to_google().await, 0, "{id} at {}", other.id);
            // Refused before the trip is touched, not only because the settings are others.
            let waiting = "SELECT count(*) FROM provider_exchanges";
            assert_eq!(lab.count(waiting).await?, 1, "{id} at {}", other.id);
            lab.run("DELETE FROM provider_exchanges").await?;
        }

        // An error is an error with any status, whatever else the answer holds.
        for (status, error, expected) in [
            (400, "invalid_grant", "failed"),
            (200, "bad_verification_code", "failed"),
            (401, "invalid_client", "unavailable"),
            (200, "incorrect_client_credentials", "unavailable"),
            (404, "Not Found", "unavailable"),
        ] {
            let trip = lab.leave(&case.login()).await?;
            let id_token = match case.says {
                Says::Token(issuer) => {
                    let claims = Case::claims(issuer, &trip, "4711")?.to_string();
                    format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims))
                }
                Says::Account(..) => String::new(),
            };
            lab.google_says(ResponseTemplate::new(status).set_body_json(
                json!({"error":error,"access_token":"one-use","id_token":id_token}),
            ))
            .await;
            let query = Case::query(&trip, case.returns)?;
            let landing = case.land(&lab, &trip, &query).await?;
            landing.refused("/login", expected);
            assert_eq!(lab.calls_to_google().await, 1, "{id}: {error}");
        }
        assert_eq!(lab.count(sessions).await?, before, "{id}");
    }
    Ok(())
}

/// Tokens of another tenant, and accounts without the documented identifier.
#[tokio::test]
async fn every_identity_has_the_documented_form() -> Result<()> {
    let lab = Lab::without_provider().await?;
    lab.f.confirm().await?;
    for case in &CASES {
        assert_eq!(case.configure(&lab, case.server).await?.0, StatusCode::OK);
        let query = |trip: &Trip| Case::query(trip, case.returns);
        match case.says {
            Says::Token(issuer) => {
                let mut wrong = vec![
                    ("iss", json!("https://evil.example")),
                    ("nonce", json!("x")),
                ];
                if case.id == "microsoft" {
                    let other = "11111111-2222-4333-8444-555555555555";
                    wrong.push(("tid", json!(other)));
                    wrong.push(("tid", json!(null)));
                    wrong.push((
                        "iss",
                        json!(format!("https://login.microsoftonline.com/{other}/v2.0")),
                    ));
                }
                for (name, value) in wrong {
                    let trip = lab.leave(&case.login()).await?;
                    let mut claims = Case::claims(issuer, &trip, "4711")?;
                    let all = claims.as_object_mut().context("claims")?;
                    all.insert(name.into(), value);
                    lab.google_says(token(&claims)).await;
                    let landing = case.land(&lab, &trip, &query(&trip)?).await?;
                    landing.refused("/login", "failed");
                }
            }
            Says::Account(address, kind) => {
                let other = match kind {
                    Kind::Number => json!("4711"),
                    Kind::Text => json!(4711),
                };
                for (status, body, expected) in [
                    (200, json!({"id":other}), "failed"),
                    (200, json!({"id":null}), "failed"),
                    (200, json!({"login":"alice"}), "unavailable"),
                    (401, json!({"id":4711}), "unavailable"),
                    (302, json!({"id":4711}), "unavailable"),
                ] {
                    let trip = lab.leave(&case.login()).await?;
                    case.confirms(&lab, &trip, "4711").await?;
                    let first = Mock::given(method("GET")).and(path(address));
                    first
                        .respond_with(ResponseTemplate::new(status).set_body_json(body))
                        .with_priority(1)
                        .mount(&lab.google)
                        .await;
                    let landing = case.land(&lab, &trip, &query(&trip)?).await?;
                    landing.refused("/login", expected);
                }
            }
        }
    }
    Ok(())
}

/// A connection that is being stored counts, and an address that the options no longer allow can
/// still be turned off, but nothing else.
#[tokio::test]
async fn provider_server_change_waits_for_a_connection_and_can_always_end() -> Result<()> {
    let lab = Lab::without_provider().await?;
    lab.f.confirm().await?;
    let [.., permesi] = &CASES;
    assert_eq!(
        permesi.configure(&lab, permesi.server).await?.0,
        StatusCode::OK
    );
    let mut connecting = lab.pool().begin().await?;
    sqlx::query("SELECT 1 FROM identity_providers WHERE provider='permesi' FOR SHARE")
        .execute(&mut *connecting)
        .await?;
    let (changed, stored) = tokio::join!(
        permesi.configure(&lab, Some("https://other.example.test")),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            sqlx::query(
                "INSERT INTO user_identities(user_id,provider,subject) VALUES($1,'permesi','1')",
            )
            .bind(lab.f.user)
            .execute(&mut *connecting)
            .await?;
            connecting.commit().await
        }
    );
    stored?;
    let (status, body) = changed?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("provider_address_in_use"));

    let private = "https://10.0.0.5";
    sqlx::query("UPDATE identity_providers SET address=$1 WHERE provider='permesi'")
        .bind(private)
        .execute(lab.pool())
        .await?;
    let settings = permesi.settings();
    for (address, enabled, expected) in [
        (private, true, StatusCode::BAD_REQUEST),
        ("https://10.0.0.6", false, StatusCode::BAD_REQUEST),
        (private, false, StatusCode::OK),
    ] {
        let change = json!({"enabled":enabled,"client_id":CLIENT_ID,"address":address});
        let (status, body) = lab.send("PUT", &settings, Some(change)).await?;
        assert_eq!(status, expected, "{address} {enabled}: {body}");
    }
    Ok(())
}

/// Operators choose a server only where one is asked for, and never replace one that people use.
#[tokio::test]
async fn provider_server_is_exact_and_stays_while_people_use_it() -> Result<()> {
    let lab = Lab::without_provider().await?;
    lab.f.confirm().await?;
    let [google, .., permesi] = &CASES;
    let (status, body) = google.configure(&lab, Some("https://evil.example")).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    for wrong in [
        None,
        Some(""),
        Some("http://sign-in.example.test"),
        Some("https://sign-in.example.test/"),
        Some("https://sign-in.example.test/path"),
        Some("https://sign-in.example.test?x"),
        Some("https://sign-in.example.test:8443"),
        Some("https://user@sign-in.example.test"),
        Some("https://Sign-In.example.test"),
        Some("https://127.0.0.1"),
        Some("https://[::1]"),
        Some("https://169.254.169.254"),
        Some("https://2130706433"),
        Some("sign-in.example.test"),
    ] {
        let (status, body) = permesi.configure(&lab, wrong).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong:?}: {body}");
    }
    assert_eq!(
        permesi.configure(&lab, permesi.server).await?.0,
        StatusCode::OK
    );

    // The stored secret is never sent to another server.
    let other = "https://other.example.test";
    let without_secret = json!({"enabled":true,"client_id":CLIENT_ID,"address":other});
    let answer = lab
        .send("PUT", &permesi.settings(), Some(without_secret))
        .await?;
    assert_eq!(answer.0, StatusCode::CONFLICT);
    assert!(answer.1.to_string().contains("client_secret_required"));
    assert_eq!(
        permesi.configure(&lab, Some(other)).await?.0,
        StatusCode::OK
    );
    assert_eq!(
        permesi.configure(&lab, permesi.server).await?.0,
        StatusCode::OK
    );

    let landing = permesi
        .round_trip(&lab, &permesi.connection(), "4711")
        .await?;
    assert!(landing.location.ends_with("provider=done"));
    let (status, body) = permesi.configure(&lab, Some(other)).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body.to_string().contains("provider_address_in_use"),
        "{body}"
    );
    let stored: Option<String> =
        sqlx::query_scalar("SELECT address FROM identity_providers WHERE provider='permesi'")
            .fetch_one(lab.pool())
            .await?;
    assert_eq!(stored.as_deref(), permesi.server);
    let landing = permesi.round_trip(&lab, &permesi.login(), "4711").await?;
    assert!(
        landing.session.is_some(),
        "the refused change disturbed nobody"
    );
    let (status, _) = lab.send("DELETE", &permesi.connection(), None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        permesi.configure(&lab, Some(other)).await?.0,
        StatusCode::OK
    );
    let history: Vec<Option<String>> =
        sqlx::query_scalar("SELECT address FROM identity_provider_audit_log ORDER BY created_at")
            .fetch_all(lab.pool())
            .await?;
    assert_eq!(history.last(), Some(&Some(other.to_owned())));
    Ok(())
}

/// What passes between the browser, the provider and this server opens accounts, so it is in no line
/// of the log, at any level and however the sign-in ends.
#[tokio::test]
async fn every_provider_round_trip_leaves_no_secret_in_the_log() -> Result<()> {
    use tracing::instrument::WithSubscriber;
    let mut lab = Lab::without_provider().await?;
    lab.f.confirm().await?;
    let recording = test_support::logs::Recording::new(|sink| {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NEW)
            .with_writer(move || sink.clone())
            .finish()
    });
    let mut secrets = vec![CLIENT_SECRET.to_owned()];
    let router = std::mem::take(&mut lab.f.router);
    lab.f.router = service_utils::request_id::with_request_correlation(router);
    for case in &CASES {
        let id = case.id;
        let configured = case
            .configure(&lab, case.server)
            .with_subscriber(recording.subscriber())
            .await?;
        assert_eq!(configured.0, StatusCode::OK, "{id}");
        // Connects, comes in, answers for somebody unknown, is refused with its code, and returns to
        // another browser, with another sender and with an error.
        for (step, from) in [
            ("done", case.connection()),
            ("done", case.login()),
            ("stranger", case.login()),
            ("refused", case.login()),
            ("cookie", case.login()),
            ("sender", case.login()),
            ("error", case.login()),
        ] {
            let trip = lab
                .leave(&from)
                .with_subscriber(recording.subscriber())
                .await?;
            let code = format!("code-{}", Uuid::new_v4());
            let access = format!("access-{}", Uuid::new_v4());
            let subject = if step == "stranger" { "4712" } else { "4711" };
            case.confirms(&lab, &trip, subject).await?;
            let tokens = (code.as_str(), access.as_str());
            secrets.extend(
                case.says_secrets(&lab, &trip, subject, tokens, step == "refused")
                    .await?,
            );
            let sender = if step == "sender" {
                Some("https://evil.example")
            } else {
                case.returns
            };
            let query = Case::query(&trip, sender)?.replace("one-time", &code);
            let query = if step == "error" {
                query.replace("code=", "error=access_denied&error_description=")
            } else {
                query
            };
            let cookie = if step == "cookie" {
                "another"
            } else {
                &trip.cookie
            };
            let landing = lab
                .land_at(&case.callback(), &trip.session, Some(cookie), &query)
                .with_subscriber(recording.subscriber())
                .await?;
            assert_eq!(
                landing.location.ends_with("provider=done"),
                step == "done",
                "{id} {step}: {landing:?}"
            );
            secrets.extend([code, access, trip.cookie.clone()]);
            secrets.extend(landing.session);
            for name in ["state", "nonce", "code_challenge"] {
                secrets.extend(trip.sent.get(name).cloned());
            }
            lab.run("DELETE FROM provider_exchanges").await?;
        }
    }
    let logs = recording.text("Sign-in provider: refused")?;
    assert!(
        logs.contains("/v1/auth/provider/{provider}/callback"),
        "the requests themselves are recorded"
    );
    for secret in secrets {
        assert!(!logs.contains(&secret), "{secret} is in the log");
    }
    Ok(())
}
