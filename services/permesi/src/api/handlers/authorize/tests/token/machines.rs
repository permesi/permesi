//! Tokens of machines: who gets one, what ends one while it is made, and what `/introspect`,
//! `/revoke` and `UserInfo` answer about one.
use super::{
    introspection::{Api, post},
    *,
};
use crate::oauth::machines::grant;

/// A machine of the fixture's application that may write metrics, and one valid secret of it.
struct Machine {
    id: Uuid,
    secret: Uuid,
    text: String,
}

impl Machine {
    async fn new(t: &TokenFixture) -> Result<Self> {
        sqlx::query(
            "INSERT INTO oauth_scopes (application_id,name,kind)
             SELECT $1,n,'application' FROM unnest(ARRAY['metrics:read','metrics:write']) n
             ON CONFLICT DO NOTHING",
        )
        .bind(t.f.application)
        .execute(&t.f.pool)
        .await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO application_machines (application_id,name) VALUES ($1,'collector '||uuidv4())
             RETURNING id",
        )
        .bind(t.f.application)
        .fetch_one(&t.f.pool)
        .await?;
        sqlx::query(
            "INSERT INTO application_machine_scopes (machine_id,application_id,scope_id)
             SELECT $1,application_id,id FROM oauth_scopes
             WHERE application_id=$2 AND name IN ('metrics:read','metrics:write')",
        )
        .bind(id)
        .bind(t.f.application)
        .execute(&t.f.pool)
        .await?;
        let secret = Uuid::new_v4();
        let mut random = [0_u8; 32];
        getrandom::fill(&mut random).map_err(|error| anyhow::anyhow!("{error}"))?;
        let text = format!("pms.{secret}.{}", URL_SAFE_NO_PAD.encode(random));
        sqlx::query(
            "INSERT INTO application_machine_secrets (id,machine_id,secret_hash) VALUES ($1,$2,$3)",
        )
        .bind(secret)
        .bind(id)
        .bind(Sha256::digest(text.as_bytes()).to_vec())
        .execute(&t.f.pool)
        .await?;
        Ok(Self { id, secret, text })
    }

    /// The claims of a good token, valid for five minutes.
    fn claims(&self, t: &TokenFixture) -> Value {
        let now = jiff::Timestamp::now().as_second();
        json!({
            "iss": t.f.state.oauth.config.issuer, "sub": format!("machine_{}", self.id),
            "aud": t.f.audience, "iat": now - 1, "exp": now + 299, "jti": Uuid::new_v4(),
            "client_id": self.id, "scope": "metrics:write", "principal_kind": "machine",
            "application_id": t.f.application,
        })
    }

    /// Signs `claims` and stores a receipt that says what `receipt` says.
    async fn token(&self, t: &TokenFixture, claims: &Value, receipt: &Value) -> Result<String> {
        let oauth = &t.f.state.oauth;
        let key = oauth.signing_key().await?;
        let token = oauth.sign_jwt(&key, "at+jwt", claims).await?;
        let token = token.expose_secret().to_owned();
        sqlx::query(
            "INSERT INTO application_machine_tokens (access_jti,token_hash,machine_id,application_id,
                 secret_id,issuer,audience,scope_names,issued_at,expires_at)
             VALUES (($1::json->>'jti')::uuid,$2,$3,$4,$5,$1::json->>'iss',$1::json->>'aud',
                 string_to_array($1::json->>'scope',' '),to_timestamp(($1::json->>'iat')::bigint),
                 to_timestamp(($1::json->>'exp')::bigint))",
        )
        .bind(receipt.to_string())
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(self.id)
        .bind(t.f.application)
        .bind(self.secret)
        .execute(&t.f.pool)
        .await?;
        Ok(token)
    }
}

async fn active(api: &Api, router: &Router, token: &str) -> Result<bool> {
    let answer = api.ask(router, token).await?;
    if answer == json!({"active": false}) {
        return Ok(false);
    }
    assert_eq!(answer["active"], true);
    Ok(true)
}

#[tokio::test]
async fn introspection_describes_a_machine_and_no_person() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let claims = machine.claims(&t);
    let token = machine.token(&t, &claims, &claims).await?;
    // The service runs with fewer rights than the owner of the tables.
    for service in [t.f.router.clone(), runtime_router(&t.f).await?] {
        let answer = api.ask(&service, &token).await?;
        let mut expected = claims.clone();
        let fields = expected.as_object_mut().context("object")?;
        fields.remove("application_id");
        fields.insert("active".into(), json!(true));
        fields.insert("token_type".into(), json!("Bearer"));
        assert_eq!(answer, expected);
    }
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(name,issuer,access,created_by) SELECT 'Other',issuer,'everyone',created_by FROM applications LIMIT 1 RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    let stranger = Api::new(&t, other, "Stranger").await?;
    assert!(!active(&stranger, &t.f.router, &token).await?);

    let bearer = format!("Bearer {token}");
    let request = Request::get("/userinfo")
        .header("authorization", &bearer)
        .body(Body::empty())?;
    let response = t.f.router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    ensure!(
        response
            .headers()
            .get("www-authenticate")
            .context("no challenge")?
            .to_str()?
            .contains("invalid_token")
    );
    Ok(())
}

/// Each change ends the token at once, and only the change does: undoing it brings it back.
#[tokio::test]
async fn introspection_follows_what_a_machine_token_depends_on() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let claims = machine.claims(&t);
    let token = machine.token(&t, &claims, &claims).await?;
    let asker = &api;
    for (name, change, undo) in [
        (
            "stopped",
            "UPDATE application_machines SET disabled_at=now() WHERE id=$1",
            "UPDATE application_machines SET disabled_at=NULL WHERE id=$1",
        ),
        (
            "another permission taken away",
            "DELETE FROM application_machine_scopes WHERE machine_id=$1
                 AND scope_id=(SELECT id FROM oauth_scopes WHERE name='metrics:read')",
            "",
        ),
        (
            "its permission taken away",
            "DELETE FROM application_machine_scopes WHERE machine_id=$1",
            "INSERT INTO application_machine_scopes (machine_id,application_id,scope_id)
                 SELECT $1,application_id,id FROM oauth_scopes WHERE name='metrics:write'",
        ),
    ] {
        ensure!(active(asker, &t.f.router, &token).await?, "before {name}");
        sqlx::query(sqlx::AssertSqlSafe(change))
            .bind(machine.id)
            .execute(&t.f.pool)
            .await?;
        assert_eq!(
            active(asker, &t.f.router, &token).await?,
            undo.is_empty(),
            "{name}"
        );
        if !undo.is_empty() {
            sqlx::query(sqlx::AssertSqlSafe(undo))
                .bind(machine.id)
                .execute(&t.f.pool)
                .await?;
        }
    }
    // The time of a secret that runs out ends no token; ending the secret does, also afterwards.
    sqlx::query("UPDATE application_machine_secrets SET expires_at=clock_timestamp() WHERE id=$1")
        .bind(machine.secret)
        .execute(&t.f.pool)
        .await?;
    assert!(active(asker, &t.f.router, &token).await?);
    sqlx::query("UPDATE application_machine_secrets SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(machine.secret)
        .execute(&t.f.pool)
        .await?;
    assert!(!active(asker, &t.f.router, &token).await?);
    Ok(())
}

/// The signature alone is not enough: every claim has to be the one of the receipt.
#[tokio::test]
async fn introspection_refuses_machine_claims_that_differ_from_the_receipt() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let good = machine.claims(&t);
    let token = machine.token(&t, &good, &good).await?;
    assert!(active(&api, &t.f.router, &token).await?);
    for (claim, value) in [
        ("iss", json!("https://other.example")),
        ("sub", json!(machine.id)),
        ("sub", json!(format!("machine_{}", Uuid::new_v4()))),
        ("aud", json!("https://other.example/apps/x")),
        ("client_id", json!(Uuid::new_v4())),
        ("application_id", json!(Uuid::new_v4())),
        ("jti", json!(Uuid::new_v4())),
        ("scope", json!("metrics:write metrics:read")),
        ("principal_kind", json!("user")),
        ("grant_id", json!(Uuid::new_v4())),
        ("exp", json!(good["exp"].as_i64().context("exp")? + 1)),
        ("iat", json!(good["iat"].as_i64().context("iat")? - 1)),
    ] {
        let mut receipt = good.clone();
        receipt["jti"] = json!(Uuid::new_v4());
        let mut claims = receipt.clone();
        claims[claim] = value;
        let token = machine.token(&t, &claims, &receipt).await?;
        ensure!(!active(&api, &t.f.router, &token).await?, "{claim} differs");
    }
    Ok(())
}

/// "Done" would be a lie: the token goes on working, because only an operator can end a machine.
#[tokio::test]
async fn revocation_says_that_it_cannot_end_a_machine_token() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(name,issuer,access,created_by) SELECT 'Other',issuer,'everyone',created_by FROM applications LIMIT 1 RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    let stranger = Api::new(&t, other, "Stranger").await?;
    let machine = Machine::new(&t).await?;
    let claims = machine.claims(&t);
    let token = machine.token(&t, &claims, &claims).await?;
    let public = t.f.client.to_string();
    let unsupported = (
        StatusCode::BAD_REQUEST,
        json!({"error": "unsupported_token_type"}),
    );
    for (router, form, basic, expected) in [
        (
            &t.f.router,
            vec![("token", token.as_str())],
            Some(api.basic.as_str()),
            &unsupported,
        ),
        (
            &runtime_router(&t.f).await?,
            vec![("token", token.as_str())],
            Some(api.basic.as_str()),
            &unsupported,
        ),
        (
            &t.f.router,
            vec![("token", token.as_str()), ("client_id", public.as_str())],
            None,
            &unsupported,
        ),
        (
            &t.f.router,
            vec![("token", token.as_str())],
            Some(stranger.basic.as_str()),
            &(StatusCode::OK, Value::Null),
        ),
    ] {
        assert_eq!(&post(router, "/revoke", &form, basic).await?, expected);
    }
    assert!(active(&api, &t.f.router, &token).await?);

    // Nobody learns here that the machine was stopped.
    let form = [("token", token.as_str())];
    sqlx::query("UPDATE application_machines SET disabled_at=now() WHERE id=$1")
        .bind(machine.id)
        .execute(&t.f.pool)
        .await?;
    assert!(!active(&api, &t.f.router, &token).await?);
    let stopped = post(&t.f.router, "/revoke", &form, Some(&api.basic)).await?;
    assert_eq!(stopped, unsupported);
    sqlx::query(
        "UPDATE application_machine_tokens
         SET issued_at=now()-INTERVAL '5 minutes', expires_at=now()-INTERVAL '1 second'",
    )
    .execute(&t.f.pool)
    .await?;
    let expired = post(&t.f.router, "/revoke", &form, Some(&api.basic)).await?;
    assert_eq!(expired, (StatusCode::OK, Value::Null));
    Ok(())
}

/// `Basic` with a machine or client and a secret.
fn basic(id: Uuid, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

const GRANT: (&str, &str) = ("grant_type", "client_credentials");
const WRITE: [(&str, &str); 2] = [GRANT, ("scope", "metrics:write")];

impl Machine {
    fn basic(&self) -> String {
        basic(self.id, &self.text)
    }

    async fn ask(&self, router: &Router) -> Result<(StatusCode, Value)> {
        post(router, "/token", &WRITE, Some(&self.basic())).await
    }

    /// Receipts and notes about use, which a refused request must not leave.
    async fn traces(&self, t: &TokenFixture) -> Result<(i64, i64)> {
        Ok(sqlx::query_as(
            "SELECT (SELECT count(*) FROM application_machine_tokens WHERE machine_id=$1),
                 (SELECT coalesce(sum(times),0)::bigint FROM application_machine_use WHERE machine_id=$1)",
        )
        .bind(self.id)
        .fetch_one(&t.f.pool)
        .await?)
    }
}

/// Changes one row of the tests' database, with the ID of a machine, secret or application.
async fn change(t: &TokenFixture, statement: &'static str, id: Uuid) -> Result<()> {
    let done = sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(id)
        .execute(&t.f.pool)
        .await?;
    ensure!(done.rows_affected() > 0, "nothing changed: {statement}");
    Ok(())
}

#[tokio::test]
async fn machine_token_names_the_machine_and_nobody_else() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let state = runtime_state(&t.f).await?;
    let service = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let keys = serde_json::to_value(t.f.state.oauth.jwks().await?)?;
    let people: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_token_issuances")
        .fetch_one(&t.f.pool)
        .await?;
    let mut lifetimes = std::collections::BTreeSet::new();
    for number in 1..=8 {
        let (status, answer) = machine.ask(&service).await?;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer.as_object().context("object")?.len(), 4);
        assert_eq!(answer["token_type"], "Bearer");
        assert_eq!(answer["scope"], "metrics:write");
        let token = answer["access_token"].as_str().context("token")?;
        let claims = verify(token, &keys, "at+jwt")?;
        let mut expected = machine.claims(&t);
        for name in ["iat", "exp", "jti"] {
            expected[name] = claims[name].clone();
        }
        assert_eq!(claims, expected);
        let life =
            claims["exp"].as_i64().context("exp")? - claims["iat"].as_i64().context("iat")?;
        assert_eq!(answer["expires_in"], life);
        ensure!((240..=300).contains(&life), "a token lives {life} seconds");
        lifetimes.insert(life);
        assert!(active(&api, &service, token).await?);
        assert_eq!(machine.traces(&t).await?, (number, number));
    }
    ensure!(lifetimes.len() > 1, "all tokens end together");
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_token_issuances")
        .fetch_one(&t.f.pool)
        .await?;
    assert_eq!(people, after);
    Ok(())
}

/// The whole answer, so that nothing tells one refusal from another.
async fn refusal(router: &Router, authorization: &str) -> Result<String> {
    let request = Request::post("/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("authorization", authorization)
        .body(Body::from(
            "grant_type=client_credentials&scope=metrics%3Awrite",
        ))?;
    let response = router.clone().oneshot(request).await?;
    let (status, headers) = (response.status(), response.headers().clone());
    let body = to_bytes(response.into_body(), 65536).await?;
    Ok(format!(
        "{status} {headers:?} {}",
        String::from_utf8(body.to_vec())?
    ))
}

/// Unknown, wrong, ended, stopped and paused look the same from outside. The log knows better.
#[tokio::test]
async fn machine_refusals_are_equal_and_leave_nothing() -> Result<()> {
    use tracing::instrument::WithSubscriber as _;
    let mut t = TokenFixture::new().await?;
    t.f.router = service_utils::request_id::with_request_correlation(t.f.router.clone());
    let machine = Machine::new(&t).await?;
    let other = Machine::new(&t).await?;
    let unknown = format!("pms.{}.{}", Uuid::new_v4(), "A".repeat(43));
    let wrong = format!("pms.{}.{}", machine.secret, "A".repeat(43));
    let mut answers = std::collections::BTreeSet::new();
    let mut asked = |answer: String| {
        ensure!(answer.starts_with("401"), "{answer}");
        // The ID of each request differs, and nothing else may.
        answers.insert(
            answer
                .split("\"x-request-id\"")
                .map(|part| part.split_once(", ").map_or(part, |(_, rest)| rest))
                .collect::<String>(),
        );
        Ok(())
    };
    for (authorization, reason) in [
        (basic(Uuid::new_v4(), &machine.text), None),
        (basic(machine.id, "garbage"), None),
        (basic(machine.id, &unknown), Some("unknown_secret")),
        (basic(machine.id, &other.text), Some("unknown_secret")),
        (basic(machine.id, &wrong), Some("wrong_secret")),
    ] {
        let recording = trace_recording();
        asked(
            refusal(&t.f.router, &authorization)
                .with_subscriber(recording.subscriber())
                .await?,
        )?;
        let log = recording.text("http.request").unwrap_or_default();
        ensure!(
            reason.is_none_or(|reason| {
                log.contains(reason) && log.contains(&machine.id.to_string())
            }),
            "no {reason:?} in {log}"
        );
        ensure!(!log.contains("pms."), "a secret is in the log");
    }
    assert_eq!(machine.ask(&t.f.router).await?.0, StatusCode::OK);
    let before = (machine.traces(&t).await?, other.traces(&t).await?);
    // Last the state that a version before this one leaves: it deletes an application and knows
    // nothing of its machines.
    for (what, id, made, undone) in [
        (
            "stopped",
            machine.id,
            "UPDATE application_machines SET disabled_at=now() WHERE id=$1",
            "UPDATE application_machines SET disabled_at=NULL WHERE id=$1",
        ),
        (
            "paused_application",
            t.f.application,
            "UPDATE applications SET disabled_at=now() WHERE id=$1",
            "UPDATE applications SET disabled_at=NULL WHERE id=$1",
        ),
        (
            "expired_secret",
            machine.secret,
            "UPDATE application_machine_secrets SET expires_at=clock_timestamp() WHERE id=$1",
            "",
        ),
        (
            "revoked_secret",
            machine.secret,
            "UPDATE application_machine_secrets SET revoked_at=clock_timestamp() WHERE id=$1",
            "",
        ),
        (
            "deleted",
            machine.id,
            "UPDATE application_machines SET disabled_at=now(),deleted_at=now() WHERE id=$1",
            "",
        ),
        (
            "paused_application",
            t.f.application,
            "UPDATE applications SET disabled_at=now(),deleted_at=now() WHERE id=$1",
            "",
        ),
    ] {
        change(&t, made, id).await?;
        // The deleted application is seen through the machine that is otherwise fine.
        let subject = if what == "paused_application" {
            &other
        } else {
            &machine
        };
        let recording = trace_recording();
        asked(
            refusal(&t.f.router, &subject.basic())
                .with_subscriber(recording.subscriber())
                .await?,
        )?;
        let log = recording.text("http.request")?;
        ensure!(
            log.contains(what) && log.contains(&subject.id.to_string()) && !log.contains("pms."),
            "{what}: {log}"
        );
        if !undone.is_empty() {
            change(&t, undone, id).await?;
            assert_eq!(subject.ask(&t.f.router).await?.0, StatusCode::OK, "{what}");
        }
    }
    assert_eq!(answers.len(), 1, "{answers:#?}");
    let after = (machine.traces(&t).await?, other.traces(&t).await?);
    // One more token for each of the two changes that were undone.
    assert_eq!(after, ((before.0.0 + 1, before.0.1 + 1), (1, 1)));
    Ok(())
}

/// Only somebody who holds a secret that was ended makes this number grow.
#[tokio::test]
async fn machine_metrics_tell_an_ended_secret_from_a_wrong_one() -> Result<()> {
    use crate::oauth::machines::grant::MACHINE_TOKENS;
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    change(
        &t,
        "UPDATE application_machine_secrets SET revoked_at=clock_timestamp() WHERE id=$1",
        machine.secret,
    )
    .await?;
    let service = crate::api::build_router(&t.f.state, crate::api::test_http_limits()?)?;
    let before = MACHINE_TOKENS.value(["revoked_secret"]);
    let wrong = format!("pms.{}.{}", machine.secret, "A".repeat(43));
    let (status, _) = post(&service, "/token", &WRITE, Some(&basic(machine.id, &wrong))).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = machine.ask(&service).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Other tests run beside this one, but only two of them use an ended secret, once each.
    let grown = MACHINE_TOKENS.value(["revoked_secret"]) - before;
    ensure!((1..=3).contains(&grown), "{grown}");
    Ok(())
}

/// The form of a secret decides which of the two worlds it belongs to, never a fallback.
#[tokio::test]
async fn machine_and_client_secrets_never_pass_for_each_other() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let decoded = STANDARD.decode(api.basic.strip_prefix("Basic ").context("Basic")?)?;
    let decoded = String::from_utf8(decoded)?;
    let (_, client_secret) = decoded.split_once(':').context("secret")?;
    let public = t.f.client.to_string();
    let unauthorized = (
        StatusCode::BAD_REQUEST,
        json!({"error": "unauthorized_client"}),
    );
    let invalid = (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}));
    // Nothing is looked up for these, so they answer the same without a database.
    let mut offline = t.f.state.clone();
    offline.pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://127.0.0.1:1/none")?;
    for service in [&t.f.router, &router(&offline)] {
        for authorization in [api.basic.clone(), basic(machine.id, client_secret)] {
            assert_eq!(
                post(service, "/token", &WRITE, Some(&authorization)).await?,
                unauthorized
            );
        }
        let form = [GRANT, ("scope", "metrics:write"), ("client_id", &public)];
        assert_eq!(post(service, "/token", &form, None).await?, unauthorized);
    }
    let code = [
        ("grant_type", "authorization_code"),
        ("code", "x"),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];
    let refresh = [("grant_type", "refresh_token"), ("refresh_token", "x")];
    let token = [("token", "x")];
    for authorization in [
        machine.basic(),
        basic(api.client, &machine.text),
        basic(t.f.client, &machine.text),
    ] {
        for (path, form) in [
            ("/token", &code[..]),
            ("/token", &refresh[..]),
            ("/introspect", &token[..]),
            ("/revoke", &token[..]),
        ] {
            assert_eq!(
                post(&t.f.router, path, form, Some(&authorization)).await?,
                invalid,
                "{path}"
            );
        }
    }
    // The secret of a machine with the ID of a client finds nothing either.
    for id in [api.client, t.f.client] {
        assert_eq!(
            post(
                &t.f.router,
                "/token",
                &WRITE,
                Some(&basic(id, &machine.text))
            )
            .await?,
            invalid
        );
    }
    assert_eq!(machine.traces(&t).await?, (0, 0));
    Ok(())
}

#[tokio::test]
async fn machine_request_accepts_no_input_of_another_grant() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    for name in [
        "code",
        "redirect_uri",
        "code_verifier",
        "refresh_token",
        "device_code",
        "client_secret",
    ] {
        let form = [WRITE[0], WRITE[1], (name, "x")];
        assert_eq!(
            post(&t.f.router, "/token", &form, Some(&machine.basic())).await?,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{name}"
        );
    }
    assert_eq!(machine.traces(&t).await?, (0, 0));
    Ok(())
}

/// A program learns at once that a permission is missing, instead of getting a weaker token.
#[tokio::test]
async fn machine_gets_exactly_the_scopes_it_asked_for() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let foreign: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(name,issuer,access,created_by) SELECT 'Other',issuer,'everyone',created_by FROM applications LIMIT 1 RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    sqlx::query("INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'foreign:read','application'),($2,'unassigned:read','application')")
        .bind(foreign)
        .bind(t.f.application)
        .execute(&t.f.pool)
        .await?;
    let refused = (StatusCode::BAD_REQUEST, json!({"error": "invalid_scope"}));
    for scope in [
        None,
        Some(""),
        Some(" "),
        Some("openid"),
        Some("metrics:write openid"),
        Some("metrics:write offline_access"),
        Some("foreign:read"),
        Some("unassigned:read"),
        Some("metrics:write unassigned:read"),
        Some("metrics:write metrics:write"),
        Some("metrics:write  metrics:read"),
        Some("METRICS:WRITE"),
    ] {
        let mut form = vec![GRANT];
        form.extend(scope.map(|scope| ("scope", scope)));
        assert_eq!(
            post(&t.f.router, "/token", &form, Some(&machine.basic())).await?,
            refused,
            "{scope:?}"
        );
    }
    assert_eq!(machine.traces(&t).await?, (0, 0));
    let form = [GRANT, ("scope", "metrics:write metrics:read")];
    let (status, answer) = post(&t.f.router, "/token", &form, Some(&machine.basic())).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["scope"], "metrics:write metrics:read");
    Ok(())
}

/// The token of a machine opens nothing that belongs to a person or an operator.
#[tokio::test]
async fn machine_is_never_a_person() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let (_, answer) = machine.ask(&t.f.router).await?;
    let token = answer["access_token"].as_str().context("token")?;
    let service = crate::api::build_router(&t.f.state, crate::api::test_http_limits()?)?;
    for path in ["/v1/me", "/v1/users", "/v1/applications", "/v1/me/sessions"] {
        for (header, value) in [
            ("authorization", format!("Bearer {token}")),
            ("cookie", format!("__Host-permesi_session={token}")),
        ] {
            let request = Request::get(path)
                .header(header, value)
                .body(Body::empty())?;
            let status = service.clone().oneshot(request).await?.status();
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} with {header}");
        }
    }
    // Nobody can sign in through it.
    let query = {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("response_type", "code"),
            ("client_id", &machine.id.to_string()),
            ("redirect_uri", REDIRECT),
            ("scope", "metrics:write"),
            ("state", "s"),
            ("code_challenge", &"A".repeat(43)),
            ("code_challenge_method", "S256"),
        ]);
        query.finish()
    };
    let request = Request::get(format!("/authorize?{query}")).body(Body::empty())?;
    let response = service.clone().oneshot(request).await?;
    ensure!(
        response.status().is_client_error() && !response.headers().contains_key("location"),
        "/authorize answered {}",
        response.status()
    );
    Ok(())
}

/// A stranger who knows the ID of a machine can't use up what it may ask for.
#[tokio::test]
async fn machine_budget_is_charged_only_after_the_proof() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let mut state = runtime_state(&t.f).await?;
    let mut oauth = (*state.oauth).clone();
    oauth.config.tokens.machine_attempts = 2;
    state.oauth = Arc::new(oauth);
    state.auth = counting(&t.f, &state.pool)?;
    let service = router(&state);
    let wrong = basic(
        machine.id,
        &format!("pms.{}.{}", machine.secret, "A".repeat(43)),
    );
    for _ in 0..5 {
        let (status, _) = post(&service, "/token", &WRITE, Some(&wrong)).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(machine.ask(&service).await?.0, StatusCode::OK);
    assert_eq!(machine.ask(&service).await?.0, StatusCode::OK);
    assert_eq!(
        machine.ask(&service).await?,
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "temporarily_unavailable"})
        )
    );
    let neighbour = Machine::new(&t).await?;
    assert_eq!(neighbour.ask(&service).await?.0, StatusCode::OK);
    assert_eq!(machine.traces(&t).await?, (2, 2));
    Ok(())
}

/// Machines have only the budgets of machines: neither the 30 requests of a client at one address nor
/// the 120 of that address are theirs.
#[tokio::test]
async fn machines_behind_one_address_are_no_client() -> Result<()> {
    let t = TokenFixture::new().await?;
    let mut state = runtime_state(&t.f).await?;
    state.auth = counting(&t.f, &state.pool)?;
    let service = router(&state);
    let busy = Machine::new(&t).await?;
    for _ in 0..60 {
        assert_eq!(busy.ask(&service).await?.0, StatusCode::OK);
    }
    assert_eq!(busy.ask(&service).await?.0, StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..70 {
        let machine = Machine::new(&t).await?;
        assert_eq!(machine.ask(&service).await?.0, StatusCode::OK);
    }
    let charged: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT action::text FROM auth_rate_limits ORDER BY 1")
            .fetch_all(&t.f.pool)
            .await?;
    assert_eq!(charged, ["machine_token", "machine_token_client"]);
    Ok(())
}

/// While machines hold all their places, people still get their tokens.
#[tokio::test]
async fn machine_flood_leaves_the_places_of_people_alone() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let service = crate::api::build_router(&t.f.state, crate::api::test_http_limits()?)?;
    let work = &t.f.state.machine_budgets.work;
    let busy = [work.enter(), work.enter(), work.enter(), work.enter()];
    ensure!(busy.iter().all(Option::is_some), "no place was taken");
    assert_eq!(
        machine.ask(&service).await?.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let code = t.f.issue().await?;
    let client = t.f.client.to_string();
    let (status, _) = exchange(&service, &fields(&code, &client, REDIRECT, VERIFIER), None).await?;
    assert_eq!(status, StatusCode::OK);
    drop(busy);
    assert_eq!(machine.ask(&service).await?.0, StatusCode::OK);
    Ok(())
}

/// Without `OpenBao` there is no signature, and nothing says that there was a token.
#[tokio::test]
async fn machine_token_without_a_signature_leaves_no_receipt() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let mut state = t.f.state.clone();
    let mut oauth = (*state.oauth).clone();
    oauth.config.signing_key = "missing".into();
    state.oauth = Arc::new(oauth);
    assert_eq!(
        machine.ask(&router(&state)).await?,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "temporarily_unavailable"})
        )
    );
    assert_eq!(machine.traces(&t).await?, (0, 0));
    assert_eq!(machine.ask(&t.f.router).await?.0, StatusCode::OK);
    Ok(())
}

/// What an operator does while a token is on its way.
#[derive(Clone, Copy, Debug)]
enum Race {
    Stop,
    /// Only the machine, by hand: its secrets stay valid.
    StopInDatabase,
    DeleteMachine,
    EndSecret,
    TakeScope,
    DeleteScope,
    Pause,
    DeleteApplication,
}

impl Race {
    const ALL: [Self; 8] = [
        Self::Stop,
        Self::StopInDatabase,
        Self::DeleteMachine,
        Self::EndSecret,
        Self::TakeScope,
        Self::DeleteScope,
        Self::Pause,
        Self::DeleteApplication,
    ];

    /// Goes the way of the management API, on another connection.
    async fn run(self, t: &TokenFixture, machine: &Machine) -> Result<()> {
        use crate::{
            api::mutation::MutationPolicy,
            oauth::{
                application,
                machines::manage::{self, Change, Scopes},
                service::{self, ApplicationContext},
            },
        };
        let pool = &t.f.pool;
        let policy = MutationPolicy::for_tests();
        let context = ApplicationContext::resolved(t.f.application, t.f.user);
        let actor = application::Actor {
            user: t.f.user,
            recent_session: None,
        };
        let failed = |error: &dyn std::fmt::Debug| anyhow::anyhow!("{self:?}: {error:?}");
        match self {
            Self::Stop => {
                let change = Change {
                    disabled: Some(true),
                    ..Change::default()
                };
                manage::update(pool, policy, &context, machine.id, change)
                    .await
                    .map_err(|e| failed(&e))?;
            }
            Self::StopInDatabase => {
                sqlx::query("UPDATE application_machines SET disabled_at=now() WHERE id=$1")
                    .bind(machine.id)
                    .execute(pool)
                    .await?;
            }
            Self::DeleteMachine => manage::delete(pool, policy, &context, machine.id)
                .await
                .map_err(|e| failed(&e))?,
            Self::EndSecret => {
                manage::end_secret(pool, policy, &context, machine.id, machine.secret)
                    .await
                    .map_err(|e| failed(&e))?;
            }
            Self::TakeScope => {
                let scopes = Scopes {
                    names: vec!["metrics:read".into()],
                    shared_with_people: false,
                };
                let seen: Vec<String> = sqlx::query_scalar("SELECT s.name FROM application_machine_scopes ms JOIN oauth_scopes s ON s.id=ms.scope_id WHERE ms.machine_id=$1")
                    .bind(machine.id)
                    .fetch_all(pool)
                    .await?;
                manage::replace_scopes(
                    pool,
                    policy,
                    actor,
                    t.f.application,
                    machine.id,
                    seen,
                    scopes,
                )
                .await
                .map_err(|e| failed(&e))?;
            }
            Self::DeleteScope => {
                let scope: Uuid = sqlx::query_scalar(
                    "SELECT id FROM oauth_scopes WHERE application_id=$1 AND name='metrics:write'",
                )
                .bind(t.f.application)
                .fetch_one(pool)
                .await?;
                service::delete_scope(pool, &context, scope)
                    .await
                    .map_err(|e| failed(&e))?;
            }
            Self::Pause => {
                let change = application::Change {
                    disabled: Some(true),
                    ..application::Change::default()
                };
                application::update(pool, policy, &context, change)
                    .await
                    .map_err(|e| failed(&e))?;
            }
            Self::DeleteApplication => application::delete(pool, policy, &context)
                .await
                .map_err(|e| failed(&e))?,
        }
        Ok(())
    }
}

/// A router whose token requests stop at the given places.
fn stopping(t: &TokenFixture, stops: grant::Stops) -> (Router, Arc<grant::Stops>) {
    let stops = Arc::new(stops);
    let mut state = t.f.state.clone();
    let mut oauth = (*state.oauth).clone();
    oauth.machine_stops = Arc::clone(&stops);
    state.oauth = Arc::new(oauth);
    (router(&state), stops)
}

async fn waiting(t: &TokenFixture) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')")
        .fetch_one(&t.f.pool)
        .await?)
}

/// A change that was answered before the receipt is written wins, although the token is signed.
#[tokio::test]
async fn machine_token_signed_before_a_change_is_thrown_away() -> Result<()> {
    for race in Race::ALL {
        let t = TokenFixture::new().await?;
        t.f.operator(t.f.user).await?;
        let machine = Machine::new(&t).await?;
        let (service, stops) = stopping(
            &t,
            grant::Stops {
                before_record: Some(tokio::sync::Barrier::new(2)),
                while_locked: None,
            },
        );
        let barrier = stops.before_record.as_ref().context("barrier")?;
        let change = async {
            barrier.wait().await;
            let changed = race.run(&t, &machine).await;
            barrier.wait().await;
            changed
        };
        let (answer, changed) = tokio::join!(machine.ask(&service), change);
        changed?;
        let (status, body) = answer?;
        ensure!(
            matches!(
                (status.as_u16(), body["error"].as_str()),
                (401, Some("invalid_client")) | (400, Some("invalid_scope"))
            ),
            "{race:?}: {status} {body}"
        );
        assert_eq!(machine.traces(&t).await?, (0, 0), "{race:?}");
    }
    Ok(())
}

/// Gives a machine a method that only a newer version knows, as after a rollback.
async fn use_newer_method(t: &TokenFixture, machine: &Machine) -> Result<()> {
    sqlx::raw_sql(
        "ALTER TABLE application_machines DROP CONSTRAINT application_machines_auth_method_check;
         ALTER TABLE application_machines DISABLE TRIGGER protect_application_machine",
    )
    .execute(&t.f.pool)
    .await?;
    change(
        t,
        "UPDATE application_machines SET auth_method='private_key_jwt' WHERE id=$1",
        machine.id,
    )
    .await
}

/// The secret is refused before it counts as a proof, so it takes nothing from the machine's budget.
#[tokio::test]
async fn machine_with_a_newer_method_is_refused_like_a_wrong_secret() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let mut state = runtime_state(&t.f).await?;
    let mut oauth = (*state.oauth).clone();
    oauth.config.tokens.machine_attempts = 1;
    state.oauth = Arc::new(oauth);
    state.auth = counting(&t.f, &state.pool)?;
    let service = router(&state);
    let wrong = format!("pms.{}.{}", machine.secret, "A".repeat(43));
    let wrong = refusal(&service, &basic(machine.id, &wrong)).await?;
    use_newer_method(&t, &machine).await?;
    for _ in 0..3 {
        let refused = refusal(&service, &basic(machine.id, &machine.text)).await?;
        assert_eq!(refused, wrong);
    }
    assert_eq!(machine.traces(&t).await?, (0, 0));
    Ok(())
}

/// The method is read again when the receipt is written.
#[tokio::test]
async fn machine_token_signed_before_a_newer_method_is_thrown_away() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    let (service, stops) = stopping(
        &t,
        grant::Stops {
            before_record: Some(tokio::sync::Barrier::new(2)),
            while_locked: None,
        },
    );
    let barrier = stops.before_record.as_ref().context("barrier")?;
    let change = async {
        barrier.wait().await;
        let changed = use_newer_method(&t, &machine).await;
        barrier.wait().await;
        changed
    };
    let (answer, changed) = tokio::join!(machine.ask(&service), change);
    changed?;
    let (status, body) = answer?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");
    assert_eq!(machine.traces(&t).await?, (0, 0));
    Ok(())
}

/// A change that comes later waits for the commit, so its answer means that no more tokens come.
#[tokio::test]
async fn machine_change_waits_for_a_token_that_is_being_recorded() -> Result<()> {
    for race in Race::ALL {
        let t = TokenFixture::new().await?;
        t.f.operator(t.f.user).await?;
        let api = Api::new(&t, t.f.application, "API").await?;
        let machine = Machine::new(&t).await?;
        let (service, stops) = stopping(
            &t,
            grant::Stops {
                before_record: None,
                while_locked: Some(tokio::sync::Barrier::new(2)),
            },
        );
        let barrier = stops.while_locked.as_ref().context("barrier")?;
        let order = std::sync::Mutex::new(Vec::new());
        let note = |what| {
            if let Ok(mut order) = order.lock() {
                order.push(what);
            }
        };
        let token = async {
            let answer = machine.ask(&service).await;
            note("token");
            answer
        };
        let change = async {
            barrier.wait().await;
            let running = async {
                let changed = race.run(&t, &machine).await;
                note("change");
                changed
            };
            let release = async {
                // Long enough for a change that doesn't wait to finish first.
                for _ in 0..50 {
                    if waiting(&t).await? {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let waited = waiting(&t).await?;
                barrier.wait().await;
                anyhow::Ok(waited)
            };
            let (changed, waited) = tokio::join!(running, release);
            changed?;
            waited
        };
        let (answer, waited) = tokio::join!(token, change);
        ensure!(waited?, "{race:?} did not wait");
        let (status, body) = answer?;
        assert_eq!(status, StatusCode::OK, "{race:?}");
        let token = body["access_token"].as_str().context("token")?;
        // What was issued a moment before ends with the change like every other token.
        if !matches!(race, Race::Pause | Race::DeleteApplication) {
            assert!(!active(&api, &t.f.router, token).await?, "{race:?}");
        }
        assert_ne!(
            machine.ask(&t.f.router).await?.0,
            StatusCode::OK,
            "{race:?}"
        );
        assert_eq!(machine.traces(&t).await?.0, 1);
    }
    Ok(())
}

/// The end of a secret is compared with the time after the locks, not with the time of the proof.
#[tokio::test]
async fn machine_secret_that_runs_out_during_the_wait_gives_nothing() -> Result<()> {
    let t = TokenFixture::new().await?;
    let machine = Machine::new(&t).await?;
    change(
        &t,
        "UPDATE application_machine_secrets SET expires_at=clock_timestamp()+interval '700 milliseconds' WHERE id=$1",
        machine.secret,
    )
    .await?;
    let mut barrier = t.f.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE")
        .bind(t.f.application)
        .execute(&mut *barrier)
        .await?;
    let release = async {
        for _ in 0..200 {
            if waiting(&t).await? {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ensure!(waiting(&t).await?, "the token did not wait");
        tokio::time::sleep(Duration::from_millis(750)).await;
        barrier.commit().await?;
        Ok(())
    };
    let (answer, released) = tokio::join!(machine.ask(&t.f.router), release);
    released?;
    assert_eq!(
        answer?,
        (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}))
    );
    assert_eq!(machine.traces(&t).await?, (0, 0));
    Ok(())
}
