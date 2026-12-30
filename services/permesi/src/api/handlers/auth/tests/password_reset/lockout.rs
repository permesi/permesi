//! Strangers who know an address must not be able to keep its owner from signing in.
use super::*;

const LOGIN: &str = "/v1/auth/opaque/login/start";

/// A complete, valid first message with some password: it passes every check there is.
fn attempt() -> Result<Value> {
    let mut rng = rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng)?;
    let start = ClientLogin::<OpaqueSuite>::start(&mut rng, b"a guess")?;
    Ok(json!({"email":EMAIL,"credential_request":STANDARD.encode(start.message.serialize())}))
}

/// The name and value of every cookie an answer sets.
fn cookies(response: &axum::response::Response) -> Result<Vec<String>> {
    let cookies = response.headers().get_all(SET_COOKIE).iter();
    cookies
        .map(|value| {
            let pair = value.to_str()?.split(';').next().context("pair")?;
            Ok(pair.to_owned())
        })
        .collect()
}

fn known(cookies: &[String]) -> Result<&str> {
    cookies
        .iter()
        .find(|pair| pair.starts_with("__Host-permesi_known="))
        .map(String::as_str)
        .context("the browser is remembered")
}

impl Fixture {
    /// Signs the owner in and returns the cookies the browser received.
    async fn sign_in(&self) -> Result<Vec<String>> {
        let proof = proof(&self.router, EMAIL, &self.old, FITTING, None).await?;
        let finish = "/v1/auth/opaque/login/finish";
        let response = self.call(finish, proof.payload()).await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        cookies(&response)
    }

    async fn start(&self, ip: &str, cookie: Option<&str>) -> Result<StatusCode> {
        let mut request = Request::builder()
            .method("POST")
            .uri(LOGIN)
            .header(CONTENT_TYPE, "application/json")
            .header("X-Permesi-Zero-Token", fitting_token(LOGIN)?)
            .header("x-permesi-client-ip", ip);
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie);
        }
        let request = request.body(Body::from(attempt()?.to_string()))?;
        Ok(self.router.clone().oneshot(request).await?.status())
    }

    /// Attempts allowed from one address before it is refused.
    async fn allowed(&self, ip: &str, cookie: Option<&str>) -> Result<usize> {
        for count in 0..100 {
            match self.start(ip, cookie).await? {
                StatusCode::OK => {}
                StatusCode::TOO_MANY_REQUESTS => return Ok(count),
                other => anyhow::bail!("unexpected {other}"),
            }
        }
        anyhow::bail!("never refused")
    }
}

/// The password alone, where a second factor is still missing, must not make a browser known.
#[tokio::test]
async fn a_half_finished_sign_in_is_not_remembered() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let f = Fixture::with_limits(db, [73; 32], LIMITS, true).await?;
    let cookies = f.sign_in().await?;
    assert_eq!(cookies.len(), 1);
    assert!(cookies.iter().all(|pair| pair.contains("permesi_session=")));
    Ok(())
}

/// 10 attempts for each network and 25 for the account. Unfinished sign-ins are capped at 16.
const LIMITS: RateLimitConfig = RateLimitConfig::new(600, 1000, 10).with_account_total(25);

#[tokio::test]
async fn one_stranger_uses_up_only_their_own_password_attempts() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let f = Fixture::with_limits(db, [71; 32], LIMITS, false).await?;
    sqlx::query("DELETE FROM auth_rate_limits")
        .execute(&f.db.pool)
        .await?;
    assert_eq!(f.allowed("203.0.113.5", None).await?, 10);
    // Refused attempts cost the total nothing, however many follow.
    for _ in 0..30 {
        let refused = f.start("203.0.113.5", None).await?;
        assert_eq!(refused, StatusCode::TOO_MANY_REQUESTS);
    }
    // The same person elsewhere in their IPv6 network is still one client, a second network
    // is another one, and unfinished sign-ins of both leave the owner room as well.
    assert_eq!(f.allowed("2001:db8:0:1::1", None).await?, 10);
    let neighbour = f.start("2001:db8:0:1:ffff::2", None).await?;
    assert_eq!(neighbour, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(f.start("198.51.100.7", None).await?, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_known_browser_signs_in_while_strangers_use_up_the_whole_account_total() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let f = Fixture::with_limits(db, [72; 32], LIMITS, false).await?;
    let signed_in = f.sign_in().await?;
    let known = known(&signed_in)?;
    sqlx::query("DELETE FROM auth_rate_limits")
        .execute(&f.db.pool)
        .await?;

    for (network, allowed) in [(1, 10), (2, 10), (3, 5), (4, 0)] {
        let ip = format!("203.0.113.{network}");
        assert_eq!(f.allowed(&ip, None).await?, allowed, "network {network}");
    }
    // Nobody unknown gets in now, not even the owner's own address, but this browser does.
    let new_browser = f.start("198.51.100.7", None).await?;
    assert_eq!(new_browser, StatusCode::TOO_MANY_REQUESTS);
    let known_browser = f.start("198.51.100.7", Some(known)).await?;
    assert_eq!(known_browser, StatusCode::OK);
    // Together with the ordinary budget, which is used up here, it gives as many guesses as one
    // network and not unlimited ones.
    assert_eq!(f.allowed("198.51.100.7", Some(known)).await?, 9);
    let moved = f.start("198.51.100.8", Some(known)).await?;
    assert_eq!(moved, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

/// Whoever had the old password may hold cookies. They end with it, except in the browser that
/// changed it, and a used-up browser budget leaves the ordinary one.
#[tokio::test]
async fn a_password_change_forgets_browsers_and_a_used_budget_falls_back() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let f = Fixture::with_limits(db, [74; 32], LIMITS, false).await?;
    let signed_in = f.sign_in().await?;
    let before = known(&signed_in)?;
    let token = f.token().await?;
    let upload = f.upload(&token, &test_password()).await?;
    let clear = "DELETE FROM auth_rate_limits; DELETE FROM opaque_exchanges;";
    let mut connection = f.db.pool.acquire().await?;
    test_support::sql::execute_script(&mut connection, "clear", clear).await?;
    assert_eq!(f.allowed("203.0.113.5", Some(before)).await?, 20);
    let session = super::super::super::storage::insert_session(&f.db.pool, f.user, 600).await?;
    let finish = "/v1/auth/opaque/password/finish";
    let record = json!({"registration_record":upload});
    let changed = post(&f.router, finish, record, FITTING, Some(&session)).await?;
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    let changed = cookies(&changed)?;
    test_support::sql::execute_script(&mut connection, "clear", clear).await?;
    assert_eq!(f.allowed("203.0.113.5", Some(before)).await?, 10);
    // Only the browser that made the change is remembered under the new password.
    assert_eq!(f.allowed("203.0.113.5", Some(known(&changed)?)).await?, 10);
    Ok(())
}

/// Somebody abusing a shared address must not keep the people behind it out, and everybody else
/// there learns how long the block lasts.
#[tokio::test]
async fn a_known_browser_signs_in_while_its_network_is_blocked() -> Result<()> {
    const SHARED: &str = "203.0.113.5";
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let limits = RateLimitConfig::new(600, 12, 10)
        .with_account_total(25)
        .with_longest_block(14_400);
    let f = Fixture::with_limits(db, [75; 32], limits, false).await?;
    let signed_in = f.sign_in().await?;
    let known = known(&signed_in)?;
    sqlx::query("DELETE FROM auth_rate_limits")
        .execute(&f.db.pool)
        .await?;
    let other = |email: &str| -> Result<Value> {
        let mut body = attempt()?;
        if let Some(value) = body.get_mut("email") {
            *value = json!(email);
        }
        Ok(body)
    };
    let send = async |path: &str, body: Value, cookie: Option<&str>| -> Result<_> {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header("X-Permesi-Zero-Token", fitting_token(path)?)
            .header("x-permesi-client-ip", SHARED);
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie);
        }
        let request = request.body(Body::from(body.to_string()))?;
        Ok(f.router.clone().oneshot(request).await?)
    };
    for guess in 0..12 {
        send(LOGIN, other(&format!("nobody{guess}@example.com"))?, None).await?;
    }
    let refused = send(LOGIN, attempt()?, None).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait: i64 = refused
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .context("tells how long")?
        .to_str()?
        .parse()?;
    assert!((1..=600).contains(&wait));
    // The cookie counts for its own account only, and buys no more than its own budget.
    let stranger = send(LOGIN, other("nobody@example.com")?, Some(known)).await?;
    assert_eq!(stranger.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(f.allowed(SHARED, Some(known)).await?, 10);
    // Signing in is blocked here, other things are not.
    let reset = "/v1/auth/opaque/password-reset/request";
    let asked = send(reset, json!({"email":EMAIL}), None).await?;
    assert_eq!(asked.status(), StatusCode::NO_CONTENT);
    // A blocked network is told so, the same for every address it names.
    for guess in 0..12 {
        send(
            reset,
            json!({"email":format!("nobody{guess}@example.com")}),
            None,
        )
        .await?;
    }
    for email in [EMAIL, "nobody@example.com"] {
        let blocked = send(reset, json!({"email":email}), None).await?;
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            blocked
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
    }
    Ok(())
}

/// The shared total is charged by strangers and owner alike, so its end is not disclosed.
#[tokio::test]
async fn a_used_up_total_does_not_say_when_somebody_tried() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let limiter = RateLimiter::postgres(
        db.pool.clone(),
        RateLimitConfig::new(600, 9, 1),
        super::super::super::rate_limit::SubjectKey::derive(&[3u8; 32])?,
    );
    let guess = async |share: &str| {
        let budget = super::super::super::known_browser::Budget {
            share: share.to_owned(),
            total: "alice@example.com".to_owned(),
            browser: false,
        };
        limiter.admit_password_guess(vec![budget]).await
    };
    assert!(guess("first").await.is_ok());
    sqlx::query("UPDATE auth_rate_limits SET expires_at=expires_at-interval '500 seconds'")
        .execute(&db.pool)
        .await?;
    let Err(refused) = guess("second").await else {
        anyhow::bail!("the total was not enforced");
    };
    let response = axum::response::IntoResponse::into_response(refused);
    let wait = response.headers().get("retry-after");
    assert_eq!(wait.and_then(|value| value.to_str().ok()), Some("600"));
    Ok(())
}
