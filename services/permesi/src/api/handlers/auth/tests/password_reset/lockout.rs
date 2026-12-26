//! Strangers who know an address must not be able to keep its owner from signing in.
use super::*;

const LOGIN: &str = "/v1/auth/opaque/login/start";

/// A complete, valid first message with some password: it passes every check there is.
fn attempt() -> Result<Value> {
    let mut rng = rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng)?;
    let start = ClientLogin::<OpaqueSuite>::start(&mut rng, b"a guess")?;
    Ok(json!({"email":EMAIL,"credential_request":STANDARD.encode(start.message.serialize())}))
}

impl Fixture {
    /// Signs the owner in and returns the cookies the browser received.
    async fn sign_in(&self) -> Result<Vec<String>> {
        let proof = proof(&self.router, EMAIL, &self.old, &self.zero, None).await?;
        let finish = "/v1/auth/opaque/login/finish";
        let response = self.call(finish, proof.payload()).await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let cookies = response.headers().get_all(SET_COOKIE).iter();
        cookies
            .map(|value| {
                Ok(value
                    .to_str()?
                    .split(';')
                    .next()
                    .context("pair")?
                    .to_owned())
            })
            .collect()
    }

    async fn start(&self, ip: &str, cookie: Option<&str>) -> Result<StatusCode> {
        let mut request = Request::builder()
            .method("POST")
            .uri(LOGIN)
            .header(CONTENT_TYPE, "application/json")
            .header("X-Permesi-Zero-Token", &self.zero)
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
    let known = signed_in
        .iter()
        .find(|pair| pair.starts_with("__Host-permesi_known="))
        .context("a full session remembers the browser")?;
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
    // A stolen or shared cookie gives as many guesses as one network, not unlimited ones.
    assert_eq!(f.allowed("198.51.100.7", Some(known.as_str())).await?, 10);
    let moved = f.start("198.51.100.8", Some(known.as_str())).await?;
    assert_eq!(moved, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}
