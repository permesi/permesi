//! The human check on the real routes, with a stand-in for the provider.

use super::{
    admin_elevation::{Fixture, elevate, operator, send, user},
    *,
};
use crate::api::handlers::{
    AdmissionVerifier,
    auth::{
        human_check::{HumanCheck, Mode, proof_of_work::solve},
        rate_limit::SubjectKey,
        storage,
    },
};
use axum::http::Method;
use serde_json::Value;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method},
};

const START: &str = "/v1/auth/opaque/signup/start";
const FINISH: &str = "/v1/auth/opaque/signup/finish";
const RESEND: &str = "/v1/auth/resend-verification";
const RESET: &str = "/v1/auth/opaque/password-reset/request";
const LOGIN: &str = "/v1/auth/opaque/login/start";
const ADMIN: &str = "/v1/auth/admin/human-check";

/// One replica with a configured check, its provider and a way to call it.
struct Checked {
    f: Fixture,
    provider: MockServer,
    state: Arc<AuthState>,
    router: Router,
    admission: Arc<AdmissionVerifier>,
}

impl Checked {
    /// Without `mode` nobody has chosen one yet.
    async fn new(mode: Option<Mode>, automatic_after: i64) -> Result<Self> {
        let f = Fixture::new().await?;
        if let Some(mode) = mode {
            let operator = user(&f.db.pool).await?;
            let mut connection = f.db.pool.acquire().await?;
            mode.store(&mut connection, operator).await?;
        }
        let provider = MockServer::start().await;
        let (admission, _, _) = test_admission_context()?;
        let (state, router) =
            replica(&f, &provider, automatic_after, Arc::clone(&admission)).await?;
        Ok(Self {
            f,
            provider,
            state,
            router,
            admission,
        })
    }

    /// Makes the provider answer a check of `token` this way.
    async fn answers(&self, token: &str, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(body_json(
                json!({"secret": "test-secret", "response": token}),
            ))
            .respond_with(response)
            .mount(&self.provider)
            .await;
    }

    async fn call(&self, path: &str, ip: &str, body: &Value) -> Result<(StatusCode, Value)> {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header("x-permesi-client-ip", ip)
            .header("X-Permesi-Zero-Token", fitting_token(path)?)
            .body(Body::from(body.to_string()))?;
        let response = self.router.clone().oneshot(request).await?;
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024).await?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    /// The status of an answer with the error code, if it has one.
    async fn outcome(&self, path: &str, ip: &str, body: &Value) -> Result<(u16, String)> {
        let (status, body) = self.call(path, ip, body).await?;
        let code = body.pointer("/error/code").and_then(Value::as_str);
        // The page can show the widget from this answer alone, and gets it only then.
        let widget = matches!(code, Some("challenge_required" | "challenge_failed"))
            .then(|| json!({"provider": "turnstile", "site_key": "test-site-key"}));
        assert_eq!(body.get("human_check"), widget.as_ref(), "{body}");
        Ok((status.as_u16(), code.unwrap_or_default().to_owned()))
    }

    async fn provider_requests(&self) -> usize {
        self.provider
            .received_requests()
            .await
            .map_or(0, |requests| requests.len())
    }

    async fn mails(&self) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM email_outbox")
            .fetch_one(&self.f.db.pool)
            .await?)
    }
}

async fn replica(
    f: &Fixture,
    provider: &MockServer,
    automatic_after: i64,
    admission: Arc<AdmissionVerifier>,
) -> Result<(Arc<AuthState>, Router)> {
    let limiter = RateLimiter::postgres(
        f.db.pool.clone(),
        RateLimitConfig::new(600, 100, 50),
        SubjectKey::derive(&[1; 32])?,
    );
    let check = HumanCheck::for_tests(provider.uri(), automatic_after)?;
    let (state, router) = f.checked_replica(limiter, check, admission)?;
    refresh(&state, &f.db.pool).await?;
    Ok((state, router))
}

async fn refresh(state: &AuthState, pool: &PgPool) -> Result<()> {
    state
        .human_check()
        .context("configured")?
        .refresh(pool)
        .await
}

fn solved(hostname: &str, action: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(
        json!({"success": true, "hostname": hostname, "action": action, "error-codes": []}),
    )
}

fn rejected(code: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"success": false, "error-codes": [code]}))
}

/// Provider answers that must never let anybody through, by the token that causes them.
fn unacceptable_answers() -> [(&'static str, ResponseTemplate); 12] {
    [
        ("invalid", rejected("invalid-input-response")),
        ("used", rejected("timeout-or-duplicate")),
        ("other-site", solved("evil.example", "signup")),
        ("test-key", solved("example.com", "")),
        ("other-form", solved("permesi.dev", "login")),
        (
            "slow",
            solved("permesi.dev", "signup").set_delay(Duration::from_secs(2)),
        ),
        ("broken", ResponseTemplate::new(500).set_body_string("oops")),
        (
            "refused",
            ResponseTemplate::new(403).set_body_json(
                json!({"success": true, "hostname": "permesi.dev", "action": "signup"}),
            ),
        ),
        (
            "endless",
            ResponseTemplate::new(200).set_body_json(json!({
                "success": true, "hostname": "permesi.dev", "action": "signup",
                "padding": "x".repeat(20_000),
            })),
        ),
        ("internal", rejected("internal-error")),
        ("bad-secret", rejected("invalid-input-secret")),
        (
            "silent",
            ResponseTemplate::new(200).set_body_json(json!({"success": false})),
        ),
    ]
}

fn needed(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

/// A valid request for one of the three routes that can ask for the check.
fn request(path: &str, email: &str) -> Result<Value> {
    if path != START {
        return Ok(json!({"email": email}));
    }
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let started = ClientRegistration::<OpaqueSuite>::start(&mut rng, b"a long enough password")
        .map_err(|error| anyhow!("{error}"))?;
    Ok(json!({
        "email": email,
        "registration_request": STANDARD.encode(started.message.serialize()),
    }))
}

fn with(mut body: Value, field: &str, value: &str) -> Value {
    if let Some(fields) = body.as_object_mut() {
        fields.insert(field.to_owned(), json!(value));
    }
    body
}

#[tokio::test]
async fn human_check_accepts_only_a_fresh_token_for_this_site_and_form() -> Result<()> {
    let c = Checked::new(Some(Mode::Always), 0).await?;
    let known = "known@example.com";
    insert_user_and_verification(
        &c.f.db.pool,
        known,
        &opaque_test_record()?,
        c.state.config(),
        Admission::fresh(),
    )
    .await?;
    sqlx::query("UPDATE users SET status='active', email_verified_at=now()")
        .execute(&c.f.db.pool)
        .await?;
    let before = c.mails().await?;

    for (token, response) in unacceptable_answers() {
        c.answers(token, response).await;
    }
    for path in [START, RESEND, RESET] {
        // The answer is the same whether or not the address has an account.
        for email in [known, "stranger@example.com"] {
            let body = request(path, email)?;
            assert_eq!(
                c.outcome(path, "192.0.2.1", &body).await?,
                needed(403, "challenge_required"),
                "{path}"
            );
            for blank in ["", "  "] {
                assert_eq!(
                    c.outcome(
                        path,
                        "192.0.2.1",
                        &with(body.clone(), "challenge_token", blank)
                    )
                    .await?,
                    needed(403, "challenge_required")
                );
            }
        }
        let body = request(path, known)?;
        for token in ["invalid", "used", "other-site", "test-key", "other-form"] {
            let body = with(body.clone(), "challenge_token", token);
            assert_eq!(
                c.outcome(path, "192.0.2.2", &body).await?,
                needed(403, "challenge_failed"),
                "{path} {token}"
            );
        }
        for token in [
            "slow",
            "broken",
            "refused",
            "endless",
            "internal",
            "bad-secret",
            "silent",
        ] {
            let body = with(body.clone(), "challenge_token", token);
            assert_eq!(
                c.outcome(path, "192.0.2.3", &body).await?,
                needed(503, "challenge_unavailable"),
                "{path} {token}"
            );
        }
        let asked = c.provider_requests().await;
        let long = with(body, "challenge_token", &"x".repeat(2049));
        assert_eq!(
            c.outcome(path, "192.0.2.2", &long).await?,
            needed(403, "challenge_failed")
        );
        assert_eq!(c.provider_requests().await, asked, "too long to be a token");
    }
    assert_eq!(c.mails().await?, before, "a refused request sends nothing");

    for (path, action, expected) in [
        (START, "signup", 200),
        (RESEND, "resend", 204),
        (RESET, "reset", 204),
    ] {
        c.answers(action, solved("permesi.dev", action)).await;
        let body = with(request(path, known)?, "challenge_token", action);
        assert_eq!(c.outcome(path, "192.0.2.4", &body).await?.0, expected);
    }
    assert_eq!(c.mails().await?, before + 1, "the reset mail");
    Ok(())
}

/// Two replicas that ask for easy puzzles, always.
async fn puzzling() -> Result<(Fixture, [Router; 2])> {
    let f = Fixture::new().await?;
    let (admission, _, _) = test_admission_context()?;
    let operator = user(&f.db.pool).await?;
    let mut connection = f.db.pool.acquire().await?;
    Mode::Always.store(&mut connection, operator).await?;
    drop(connection);
    let replica = async || {
        let limiter = RateLimiter::postgres(
            f.db.pool.clone(),
            RateLimitConfig::new(600, 100, 50),
            SubjectKey::derive(&[1; 32])?,
        );
        let check = HumanCheck::easy_puzzles(&f.db.pool);
        let (state, router) = f.checked_replica(limiter, check, Arc::clone(&admission))?;
        refresh(&state, &f.db.pool).await?;
        anyhow::Ok(router)
    };
    let routers = [replica().await?, replica().await?];
    Ok((f, routers))
}

/// Status, error code and, when the page has to solve one, the token for the puzzle.
async fn puzzled(
    router: &Router,
    path: &str,
    body: &Value,
) -> Result<(u16, String, Option<String>)> {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .header("x-permesi-client-ip", "192.0.2.1")
        .header("X-Permesi-Zero-Token", fitting_token(path)?)
        .body(Body::from(body.to_string()))?;
    let (status, body) = send(router, request).await?;
    let code = body.pointer("/error/code").and_then(Value::as_str);
    let token = body.get("human_check").map(|widget| {
        assert_eq!(widget.get("provider"), Some(&json!("proof_of_work")));
        assert_eq!(widget.get("parts"), Some(&json!(16)));
        assert_eq!(widget.get("bits"), Some(&json!(4)));
        let puzzle = widget.get("puzzle").and_then(Value::as_str);
        solve(puzzle.unwrap_or_default(), 16, 4).unwrap_or_default()
    });
    Ok((status.as_u16(), code.unwrap_or_default().to_owned(), token))
}

#[tokio::test]
async fn a_solved_puzzle_counts_once_on_all_replicas_and_only_for_its_form() -> Result<()> {
    let (f, [one, other]) = puzzling().await?;
    let spent = async || -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM spent_admissions")
            .fetch_one(&f.db.pool)
            .await?)
    };
    let failed = |outcome: (u16, String, Option<String>)| {
        assert_eq!((outcome.0, outcome.1.as_str()), (403, "challenge_failed"));
        outcome.2.context("a new puzzle after a refusal")
    };
    for (path, wrong, expected) in [
        (START, RESET, 200),
        (RESEND, START, 204),
        (RESET, RESEND, 204),
    ] {
        // Accepted steps that can send mail use up their admission token as well.
        let used = if path == START { 1 } else { 2 };
        let body = request(path, "somebody@example.com")?;
        let before = spent().await?;
        let (status, code, token) = puzzled(&one, path, &body).await?;
        assert_eq!((status, code.as_str()), (403, "challenge_required"));
        let token = token.context("a puzzle")?;

        // Nothing wrong reaches the database.
        let elsewhere = with(
            request(wrong, "somebody@example.com")?,
            "challenge_token",
            &token,
        );
        failed(puzzled(&other, wrong, &elsewhere).await?)?;
        for bad in ["x", &token.replace('.', ""), &format!("{token}A")] {
            failed(puzzled(&one, path, &with(body.clone(), "challenge_token", bad)).await?)?;
        }
        assert_eq!(spent().await?, before, "{path}");

        // The other replica made none of this puzzle, and two requests at once share one solution.
        let body = with(body, "challenge_token", &token);
        let (a, b) = tokio::try_join!(puzzled(&one, path, &body), puzzled(&other, path, &body))?;
        let mut statuses = [a.0, b.0];
        statuses.sort_unstable();
        assert_eq!(statuses, [expected, 403], "{path}");
        failed(puzzled(&one, path, &body).await?)?;
        assert_eq!(spent().await?, before + used, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_solved_puzzle_is_refused_while_nobody_can_say_whether_it_was_used() -> Result<()> {
    let (f, [one, _]) = puzzling().await?;
    let body = request(RESET, "somebody@example.com")?;
    let token = puzzled(&one, RESET, &body).await?.2.context("a puzzle")?;
    let solved = with(body, "challenge_token", &token);
    // Only the puzzle's own statement fails; the check of the admission token still works.
    sqlx::query("ALTER TABLE spent_admissions ADD CONSTRAINT nothing CHECK (false)")
        .execute(&f.db.pool)
        .await?;
    let (status, code, puzzle) = puzzled(&one, RESET, &solved).await?;
    assert_eq!((status, code.as_str()), (503, "challenge_unavailable"));
    assert_eq!(puzzle, None, "solving another one would not help");
    sqlx::query("ALTER TABLE spent_admissions DROP CONSTRAINT nothing")
        .execute(&f.db.pool)
        .await?;
    assert_eq!(puzzled(&one, RESET, &solved).await?.0, 204);
    Ok(())
}

/// Requests that wait for the provider hold work slots that signing in needs too.
#[tokio::test]
async fn human_check_waits_for_a_slow_provider_in_few_places_only() -> Result<()> {
    let c = Checked::new(Some(Mode::Always), 0).await?;
    c.answers(
        "slow",
        solved("permesi.dev", "resend").set_delay(Duration::from_secs(2)),
    )
    .await;
    let body = with(
        request(RESEND, "new@example.com")?,
        "challenge_token",
        "slow",
    );
    let call = || c.outcome(RESEND, "192.0.2.1", &body);
    let (a, b, c1, d) = tokio::try_join!(call(), call(), call(), call())?;
    for outcome in [a, b, c1, d] {
        assert_eq!(outcome, needed(503, "challenge_unavailable"));
    }
    assert_eq!(c.provider_requests().await, 2);
    Ok(())
}

/// Sign-in must keep working whatever happens to the provider.
#[tokio::test]
async fn human_check_leaves_sign_in_alone() -> Result<()> {
    let c = Checked::new(Some(Mode::Always), 0).await?;
    let mut rng = ChaCha20Rng::from_seed([6; 32]);
    let login = ClientLogin::<OpaqueSuite>::start(&mut rng, b"password")
        .map_err(|error| anyhow!("{error}"))?;
    let body = json!({
        "email": "somebody@example.com",
        "credential_request": STANDARD.encode(login.message.serialize()),
    });
    assert_eq!(c.outcome(LOGIN, "192.0.2.1", &body).await?.0, 200);
    assert_eq!(c.provider_requests().await, 0);
    Ok(())
}

#[tokio::test]
async fn signup_finish_needs_the_ticket_of_an_accepted_start() -> Result<()> {
    let c = Checked::new(Some(Mode::Always), 0).await?;
    c.answers("good", solved("permesi.dev", "signup")).await;
    let email = "new@example.com";
    let start = with(request(START, email)?, "challenge_token", "good");
    let (status, started) = c.call(START, "192.0.2.1", &start).await?;
    assert_eq!(status, StatusCode::OK);
    let ticket = started
        .pointer("/signup_ticket")
        .and_then(Value::as_str)
        .context("a ticket")?
        .to_owned();

    let record = client_upload()?;
    let finish = |email: &str| json!({"email": email, "registration_record": record});
    let expired = c.state.opaque().signup_ticket(email, 1)?;
    let mut changed = ticket.clone().into_bytes();
    if let Some(byte) = changed.get_mut(20) {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
    }
    let changed = String::from_utf8(changed)?;
    for (email, ticket) in [
        (email, None),
        (email, Some("")),
        (email, Some(expired.as_str())),
        (email, Some(changed.as_str())),
        ("other@example.com", Some(ticket.as_str())),
    ] {
        let mut body = finish(email);
        if let Some(ticket) = ticket {
            body = with(body, "signup_ticket", ticket);
        }
        assert_eq!(
            c.outcome(FINISH, "192.0.2.1", &body).await?,
            needed(403, "challenge_required"),
            "{ticket:?}"
        );
    }
    let accounts = "SELECT count(*) FROM users WHERE email LIKE '%@example.com'";
    let stored: i64 = sqlx::query_scalar(accounts).fetch_one(&c.f.db.pool).await?;
    assert_eq!((stored, c.mails().await?), (0, 0));

    let body = with(finish(email), "signup_ticket", &ticket);
    assert_eq!(c.outcome(FINISH, "192.0.2.1", &body).await?.0, 201);
    assert_eq!(c.mails().await?, 1);
    Ok(())
}

/// What the browser uploads at signup finish.
fn client_upload() -> Result<String> {
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let setup = ServerSetup::<OpaqueSuite>::new(&mut rng);
    let started = ClientRegistration::<OpaqueSuite>::start(&mut rng, b"a long enough password")
        .map_err(|error| anyhow!("{error}"))?;
    let answer = ServerRegistration::start(&setup, started.message, b"new@example.com")
        .map_err(|error| anyhow!("{error}"))?;
    let finished = started
        .state
        .finish(
            &mut rng,
            b"a long enough password",
            answer.message,
            ClientRegistrationFinishParameters::default(),
        )
        .map_err(|error| anyhow!("{error}"))?;
    Ok(STANDARD.encode(finished.message.serialize()))
}

/// Nobody chose a mode, so it is automatic: only the network that keeps asking is checked.
#[tokio::test]
async fn automatic_mode_asks_only_the_network_that_causes_the_requests() -> Result<()> {
    let c = Checked::new(None, 4).await?;
    let (signup, resend, reset) = (
        request(START, "a@example.com")?,
        request(RESEND, "b@example.com")?,
        request(RESET, "c@example.com")?,
    );
    for (path, body, expected) in [
        (START, &signup, 200),
        (RESEND, &resend, 204),
        (RESET, &reset, 204),
        (RESET, &reset, 204),
    ] {
        assert_eq!(c.outcome(path, "192.0.2.1", body).await?.0, expected);
    }
    // All kinds count together, and the network keeps being asked.
    for (path, body) in [(START, &signup), (RESEND, &resend), (RESET, &reset)] {
        assert_eq!(
            c.outcome(path, "192.0.2.1", body).await?,
            needed(403, "challenge_required")
        );
    }
    assert_eq!(c.outcome(START, "192.0.2.2", &signup).await?.0, 200);
    assert_eq!(c.provider_requests().await, 0);

    // Even without a check, finish belongs to a start.
    let finish = json!({"email": "a@example.com", "registration_record": client_upload()?});
    assert_eq!(
        c.outcome(FINISH, "192.0.2.2", &finish).await?,
        needed(403, "challenge_required")
    );

    // One customer can use every /64 of a /48, so ten times as many count for all of them.
    for n in 0..40 {
        let ip = format!("2001:db8:1:{n:x}::1");
        assert_eq!(c.outcome(RESET, &ip, &reset).await?.0, 204, "{n}");
    }
    assert_eq!(
        c.outcome(RESET, "2001:db8:1:ffff::1", &reset).await?,
        needed(403, "challenge_required")
    );
    assert_eq!(c.outcome(RESET, "2001:db8:2::1", &reset).await?.0, 204);

    // A window that ended no longer counts.
    sqlx::query("UPDATE auth_rate_limits SET expires_at=clock_timestamp()-INTERVAL '1 second'")
        .execute(&c.f.db.pool)
        .await?;
    assert_eq!(c.outcome(RESET, "192.0.2.1", &reset).await?.0, 204);
    Ok(())
}

#[tokio::test]
async fn human_check_mode_needs_an_elevated_operator_and_reaches_every_replica() -> Result<()> {
    let c = Checked::new(None, 0).await?;
    let pool = &c.f.db.pool;
    c.f.openbao_token(3600, Duration::ZERO).await;
    let (other_state, other) = replica(&c.f, &c.provider, 0, Arc::clone(&c.admission)).await?;
    let (actor, cookie) = operator(pool).await?;
    let ordinary = user(pool).await?;
    let ordinary = storage::insert_session(pool, ordinary, 3600).await?;
    let ask = async |method: Method, cookie: Option<&str>, body: Value| {
        let mut request = Request::builder()
            .method(method)
            .uri(ADMIN)
            .header(CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
        }
        send(&c.router, request.body(Body::from(body.to_string()))?).await
    };
    let off = json!({"mode": "off"});
    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(ordinary.as_str()), StatusCode::FORBIDDEN),
        (Some(cookie.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(ask(Method::GET, caller, json!({})).await?.0, expected);
        assert_eq!(ask(Method::PUT, caller, off.clone()).await?.0, expected);
    }
    assert_eq!(elevate(&c.router, &cookie).await?.0, StatusCode::OK);
    let state = |mode: &str| json!({"configured": true, "provider": "turnstile", "mode": mode, "automatic_after": 0});
    assert_eq!(
        ask(Method::GET, Some(&cookie), json!({})).await?,
        (StatusCode::OK, state("automatic"))
    );
    for wrong in [
        json!({"mode": "sometimes"}),
        json!({"mode": "off", "actor_id": actor}),
    ] {
        assert_eq!(
            ask(Method::PUT, Some(&cookie), wrong).await?.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for _ in 0..2 {
        assert_eq!(
            ask(Method::PUT, Some(&cookie), off.clone()).await?,
            (StatusCode::OK, state("off"))
        );
    }
    let events: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT actor_id, mode FROM human_check_events ORDER BY id")
            .fetch_all(pool)
            .await?;
    assert_eq!(events, [(actor, "off".to_owned())]);

    // An elevation that ends while the change waits for another operator's does not count.
    let mut other_operator = pool.begin().await?;
    Mode::lock(&mut other_operator).await?;
    let always = json!({"mode": "always"});
    let change = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
        )
        .fetch_one(pool)
        .await?
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        sqlx::query(
            "UPDATE platform_operator_elevations SET created_at = NOW() - INTERVAL '1 minute',
             expires_at = NOW() - INTERVAL '1 millisecond'",
        )
        .execute(pool)
        .await?;
        other_operator.commit().await?;
        Ok(())
    };
    let (late, ()) = tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        tokio::try_join!(ask(Method::PUT, Some(&cookie), always), change)
    })
    .await??;
    assert_eq!(late.0, StatusCode::FORBIDDEN);

    // This replica follows at once, the other one with its next read.
    let reset = request(RESET, "a@example.com")?;
    assert_eq!(c.outcome(RESET, "192.0.2.1", &reset).await?.0, 204);
    let elsewhere = Checked { router: other, ..c };
    assert_eq!(
        elsewhere.outcome(RESET, "192.0.2.1", &reset).await?,
        needed(403, "challenge_required")
    );
    refresh(&other_state, &elsewhere.f.db.pool).await?;
    assert_eq!(elsewhere.outcome(RESET, "192.0.2.1", &reset).await?.0, 204);

    // A mode that cannot be read leaves the known one in force.
    sqlx::query("ALTER TABLE human_check_events RENAME TO away")
        .execute(&elsewhere.f.db.pool)
        .await?;
    assert!(refresh(&other_state, &elsewhere.f.db.pool).await.is_err());
    assert_eq!(elsewhere.outcome(RESET, "192.0.2.1", &reset).await?.0, 204);
    Ok(())
}

/// Without a key pair nothing changes: no ticket, no setting and nothing to switch.
#[tokio::test]
async fn human_check_without_a_key_pair_does_not_exist() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(3600)?;
    let settings = Request::builder()
        .uri("/v1/auth/settings")
        .body(Body::empty())?;
    assert_eq!(
        send(&router, settings).await?,
        (
            StatusCode::OK,
            json!({"password_reset_enabled": false, "email_registration_enabled": true})
        )
    );
    let (_, cookie) = operator(&f.db.pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let put = Request::builder()
        .method("PUT")
        .uri(ADMIN)
        .header(CONTENT_TYPE, "application/json")
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .body(Body::from(json!({"mode": "always"}).to_string()))?;
    assert_eq!(send(&router, put).await?.0, StatusCode::CONFLICT);
    Ok(())
}
