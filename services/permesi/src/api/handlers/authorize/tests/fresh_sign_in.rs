//! `prompt=login` and `max_age`: no request gets a code for a session that proved nothing recently,
//! and nobody is sent round in a circle.

use super::*;
use crate::oauth::authorization::sign_in::SIGN_IN_DEMANDS;

const PENDING: &str = "/v1/auth/authorization";
const DECLINE: &str = "/v1/auth/authorization/decline";

impl Fixture {
    /// A full session of `user` whose first own proof was `age` seconds ago, or is unknown.
    async fn session_of(&self, user: Uuid, age: Option<i64>) -> Result<String> {
        let token = super::super::super::auth::generate_session_token()?;
        sqlx::query(
            "INSERT INTO user_sessions (user_id,session_hash,created_at,auth_time,proved_at,expires_at)
             SELECT $1,$2,at,at,CASE WHEN $3::bigint IS NOT NULL THEN at END,at+INTERVAL '31 days'
             FROM (SELECT clock_timestamp()-COALESCE($3,0)*INTERVAL '1 second' AS at)",
        )
        .bind(user)
        .bind(hash_session_token(&token))
        .bind(age)
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    async fn proved(&self, age: i64) -> Result<String> {
        self.session_of(self.user, Some(age)).await
    }

    async fn as_session(
        &self,
        token: Option<&str>,
        overrides: &[(&str, Option<String>)],
    ) -> Result<Reply> {
        let url = self.url(overrides);
        self.call(&self.router, "GET", &url, token, Some(&self.browser), None)
            .await
    }

    async fn resume(&self, request: &str, token: Option<&str>) -> Result<Reply> {
        let url = format!("/authorize/resume?request_id={request}");
        self.call(&self.router, "GET", &url, token, Some(&self.browser), None)
            .await
    }

    async fn pending(
        &self,
        request: &str,
        token: Option<&str>,
        browser: Option<&SecretValue>,
    ) -> Result<(StatusCode, Value)> {
        let url = format!("{PENDING}?request_id={request}");
        let reply = self
            .call(&self.router, "GET", &url, token, browser, None)
            .await?;
        assert_eq!(
            reply.headers.get(CACHE_CONTROL).context("cache")?,
            "no-store"
        );
        Ok((
            reply.status,
            serde_json::from_str(&reply.body).unwrap_or_default(),
        ))
    }

    async fn decline(
        &self,
        request: &str,
        proof: &str,
        browser: Option<&SecretValue>,
        origin: &str,
    ) -> Result<(StatusCode, Value)> {
        let mut builder = Request::post(DECLINE)
            .header(CONTENT_TYPE, "application/json")
            .header("x-permesi-client-ip", "203.0.113.5")
            .header("origin", origin);
        if let Some(browser) = browser {
            builder = builder.header(COOKIE, format!("{BROWSER_COOKIE}={}", browser.expose()));
        }
        let body = json!({"request_id":request,"proof":proof}).to_string();
        let response = self
            .router
            .clone()
            .oneshot(builder.body(Body::from(body))?)
            .await?;
        let status = response.status();
        let body = to_bytes(response.into_body(), 65536).await?;
        Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
    }

    async fn codes(&self) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM oauth_authorization_codes")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// A person without a password or passkey, signed in with Google a moment ago.
    async fn newcomer(&self, company: bool) -> Result<(Uuid, String)> {
        let user: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email,status) VALUES (uuidv4()||'@newcomer.test','active') RETURNING id",
        )
        .fetch_one(&self.pool)
        .await?;
        sqlx::query(
            "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,new_people)
             VALUES ('google','client','vault:v1:x',TRUE,'anyone') ON CONFLICT DO NOTHING",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "INSERT INTO user_origins (user_id,provider,subject,address,organization,company)
             SELECT id,'google',id::text,email,CASE WHEN $2 THEN 'newcomer.test' END,$2 FROM users WHERE id=$1",
        )
        .bind(user)
        .bind(company)
        .execute(&self.pool)
        .await?;
        let token = self.session_of(user, None).await?;
        sqlx::query(
            "UPDATE user_sessions SET from_origin=TRUE,local_auth_at=NULL WHERE user_id=$1",
        )
        .bind(user)
        .execute(&self.pool)
        .await?;
        Ok((user, token))
    }
}

/// The request that the sign-in page was opened for, with the mark of a demanded sign-in.
fn asked(reply: &Reply) -> Result<String> {
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let location = reply.location.as_deref().context("location")?;
    ensure!(
        location.starts_with("https://permesi.dev/login?"),
        "not the sign-in page: {location}"
    );
    assert_eq!(parameter(location, "oauth_sign_in")?, "1");
    parameter(location, "oauth_request")
}

fn with(pairs: &[(&'static str, &str)]) -> Vec<(&'static str, Option<String>)> {
    pairs
        .iter()
        .map(|(name, value)| (*name, Some((*value).to_owned())))
        .collect()
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().with_context(|| format!("no {name}"))
}

/// Every demand against a session of known and unknown age. `openid` isn't asked for, so both
/// parameters work without it.
#[tokio::test]
async fn demand_is_met_only_by_a_proof_that_is_recent_enough() -> Result<()> {
    let f = Fixture::new().await?;
    let login: &[(&str, &str)] = &[("prompt", "login")];
    for (demand, age, enough) in [
        (login, Some(1), false),
        (&[("max_age", "0")], Some(1), false),
        (&[("max_age", "1")], Some(60), false),
        (&[("max_age", "3600")], Some(3590), true),
        (&[("max_age", "3600")], Some(3610), false),
        // More than 30 days counts as 30 days.
        (&[("max_age", "9999999999")], Some(2_591_000), true),
        (&[("max_age", "9999999999")], Some(2_593_000), false),
        // A session from before the upgrade, or one that only a provider confirmed.
        (&[("max_age", "9999999999")], None, false),
        (login, None, false),
        // Both together: the stricter one counts.
        (&[("prompt", "login"), ("max_age", "3600")], Some(1), false),
        (&[("prompt", "consent"), ("max_age", "3600")], Some(1), true),
        (&[], None, true),
        (&[], Some(2_591_000), true),
    ] {
        let token = f.session_of(f.user, age).await?;
        let reply = f.as_session(Some(&token), &with(demand)).await?;
        if enough {
            assert_eq!(reply.status, StatusCode::OK, "{demand:?} {age:?}");
            assert!(reply.body.contains("Jobs application"));
        } else {
            let request = asked(&reply).with_context(|| format!("{demand:?} {age:?}"))?;
            let bound: bool = sqlx::query_scalar(
                "SELECT session_hash IS NOT NULL FROM oauth_authorization_requests WHERE id::text=$1",
            )
            .bind(request)
            .fetch_one(&f.pool)
            .await?;
            assert!(!bound, "the old session must not be bound");
        }
    }
    assert_eq!(f.codes().await?, 0);
    Ok(())
}

/// Both parameters are refused with a fixed text when they can't be read, before anything is stored.
#[tokio::test]
async fn demand_that_cannot_be_read_is_refused() -> Result<()> {
    let f = Fixture::new().await?;
    let token = f.proved(0).await?;
    for (name, value) in [
        ("max_age", "-1"),
        ("max_age", "+5"),
        ("max_age", ""),
        ("max_age", "1.5"),
        ("max_age", "99999999999"),
        ("max_age", "soon"),
        ("prompt", ""),
        ("prompt", "none login"),
        ("prompt", "login none"),
        ("prompt", "login login"),
        ("prompt", "select_account"),
    ] {
        let reply = f.as_session(Some(&token), &with(&[(name, value)])).await?;
        protocol_error(&reply, "invalid_request")?;
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_authorization_requests")
        .fetch_one(&f.pool)
        .await?;
    assert_eq!(stored, 0);
    // Twice the same parameter is no list.
    let url = f.url(&with(&[("max_age", "5")])) + "&max_age=9";
    let reply = f
        .call(&f.router, "GET", &url, Some(&token), Some(&f.browser), None)
        .await?;
    direct_rejection(&reply);
    Ok(())
}

/// `prompt=none` may show nothing, so the application learns at once that a sign-in is needed.
#[tokio::test]
async fn silent_request_with_an_unmet_demand_gets_an_error() -> Result<()> {
    let f = Fixture::new().await?;
    f.issue().await?;
    let silent = with(&[("prompt", "none"), ("max_age", "60")]);
    for age in [Some(120), None] {
        let token = f.session_of(f.user, age).await?;
        let reply = f.as_session(Some(&token), &silent).await?;
        protocol_error(&reply, "login_required")?;
    }
    let token = f.proved(1).await?;
    let reply = f.as_session(Some(&token), &silent).await?;
    parameter(reply.location.as_deref().context("location")?, "code")?;
    Ok(())
}

/// Signing in again leads on without another question if consent is saved, and `consent` asks anyway.
#[tokio::test]
async fn new_sign_in_continues_with_saved_consent_unless_asked_for() -> Result<()> {
    let f = Fixture::new().await?;
    f.issue().await?;
    for (prompt, page) in [
        ("login", false),
        ("login consent", true),
        ("consent login", true),
    ] {
        let old = f.proved(5).await?;
        let request = asked(
            &f.as_session(Some(&old), &with(&[("prompt", prompt)]))
                .await?,
        )?;
        let new = f.proved(0).await?;
        let reply = f.resume(&request, Some(&new)).await?;
        if page {
            assert_eq!(reply.status, StatusCode::OK, "{prompt}");
        } else {
            parameter(reply.location.as_deref().context("location")?, "code")?;
        }
    }
    // The stored value is still consent, which offline_access needs.
    let scope = ("scope", "openid offline_access");
    let old = f.proved(5).await?;
    let wish = with(&[scope, ("nonce", "n"), ("prompt", "login consent")]);
    asked(&f.as_session(Some(&old), &wish).await?)?;
    Ok(())
}

/// The same address again is a new request, so the sign-in of the first time counts for nothing. Going
/// back to an answered request issues nothing either.
#[tokio::test]
async fn replayed_address_and_answered_request_need_a_new_sign_in() -> Result<()> {
    let f = Fixture::new().await?;
    f.issue().await?;
    let again = with(&[("prompt", "login")]);
    let request = asked(&f.as_session(None, &again).await?)?;
    let token = f.proved(0).await?;
    let reply = f.resume(&request, Some(&token)).await?;
    parameter(reply.location.as_deref().context("location")?, "code")?;
    let codes = f.codes().await?;
    direct_rejection(&f.resume(&request, Some(&token)).await?);
    asked(&f.as_session(Some(&token), &again).await?)?;
    assert_eq!(f.codes().await?, codes);
    Ok(())
}

/// An old copy of the web application resumes by itself. The third time the same session comes back,
/// the server shows a page. Another session starts again, and the request still works.
#[tokio::test]
async fn same_old_session_is_not_sent_round_in_a_circle() -> Result<()> {
    let f = Fixture::new().await?;
    let old = f.proved(60).await?;
    let request = asked(
        &f.as_session(Some(&old), &with(&[("prompt", "login")]))
            .await?,
    )?;
    asked(&f.resume(&request, Some(&old)).await?)?;
    for _ in 0..3 {
        let page = f.resume(&request, Some(&old)).await?;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.location.is_none());
        assert!(page.body.contains("Sign in again"));
        assert!(
            page.body
                .contains(&format!("/login?oauth_request={request}&amp;"))
        );
    }
    let other = f.proved(30).await?;
    asked(&f.resume(&request, Some(&other)).await?)?;
    let new = f.proved(0).await?;
    let page = f.resume(&request, Some(&new)).await?;
    assert!(page.body.contains("Jobs application"));
    Ok(())
}

/// Two tabs are two requests, and one sign-in after both arrived is enough for both. Two answers at
/// once give one code.
#[tokio::test]
async fn one_sign_in_serves_the_tabs_that_waited_for_it() -> Result<()> {
    let f = Fixture::new().await?;
    f.issue().await?;
    let old = f.proved(60).await?;
    let wish = with(&[("max_age", "0")]);
    let first = asked(&f.as_session(Some(&old), &wish).await?)?;
    let second = asked(&f.as_session(Some(&old), &wish).await?)?;
    let new = f.proved(0).await?;
    let third = asked(&f.as_session(Some(&new), &wish).await?)?;
    let before = f.codes().await?;
    let (one, two) = tokio::try_join!(f.resume(&first, Some(&new)), f.resume(&first, Some(&new)))?;
    let codes = [&one, &two]
        .iter()
        .filter(|reply| {
            reply
                .location
                .as_deref()
                .is_some_and(|url| url.contains("code="))
        })
        .count();
    assert_eq!(codes, 1);
    let reply = f.resume(&second, Some(&new)).await?;
    parameter(reply.location.as_deref().context("location")?, "code")?;
    assert_eq!(f.codes().await?, before + 2);
    // The tab opened after the sign-in asks for another one.
    asked(&f.resume(&third, Some(&new)).await?)?;
    Ok(())
}

/// Somebody else may sign in. They get their own consent page, and the first person nothing.
#[tokio::test]
async fn another_person_can_answer_a_demand_for_themselves() -> Result<()> {
    let f = Fixture::new().await?;
    f.issue().await?;
    let old = f.proved(60).await?;
    let request = asked(
        &f.as_session(Some(&old), &with(&[("prompt", "login")]))
            .await?,
    )?;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email,status) VALUES ('second@authorization.test','active') RETURNING id",
    )
    .fetch_one(&f.pool)
    .await?;
    let theirs = f.session_of(other, Some(0)).await?;
    let page = f.resume(&request, Some(&theirs)).await?;
    assert!(page.body.contains("second@authorization.test"));
    let mine = f.proved(0).await?;
    protocol_error(&f.resume(&request, Some(&mine)).await?, "access_denied")?;
    Ok(())
}

/// A session that ended in between leads to an ordinary sign-in, which still has to be a new one.
#[tokio::test]
async fn demand_survives_a_session_that_ended() -> Result<()> {
    let f = Fixture::new().await?;
    let old = f.proved(60).await?;
    let request = asked(
        &f.as_session(Some(&old), &with(&[("prompt", "login")]))
            .await?,
    )?;
    sqlx::query("DELETE FROM user_sessions")
        .execute(&f.pool)
        .await?;
    asked(&f.resume(&request, Some(&old)).await?)?;
    asked(&f.resume(&request, None).await?)?;
    let stale = f.proved(30).await?;
    asked(&f.resume(&request, Some(&stale)).await?)?;
    Ok(())
}

/// The time is compared again when somebody allows. Nobody needs a new sign-in to refuse.
#[tokio::test]
async fn consent_checks_the_sign_in_again_and_cancel_does_not() -> Result<()> {
    let f = Fixture::new().await?;
    for (decision, expected) in [("allow", "login_required"), ("cancel", "access_denied")] {
        let request = asked(&f.as_session(None, &with(&[("prompt", "login")])).await?)?;
        let token = f.proved(0).await?;
        let page = f.resume(&request, Some(&token)).await?;
        sqlx::query(
            "UPDATE user_sessions SET proved_at=proved_at-INTERVAL '1 hour' WHERE session_hash=$1",
        )
        .bind(hash_session_token(&token))
        .execute(&f.pool)
        .await?;
        let form = format!(
            "request_id={request}&csrf={}&decision={decision}",
            hidden(&page.body, "csrf")?
        );
        let reply = f
            .call(
                &f.router,
                "POST",
                "/authorize/consent",
                Some(&token),
                Some(&f.browser),
                Some(&form),
            )
            .await?;
        protocol_error(&reply, expected)?;
    }
    assert_eq!(f.codes().await?, 0);
    Ok(())
}

/// The database has the last word. Its refusal is an answer for the application and no outage.
#[tokio::test]
async fn refusal_of_the_database_asks_for_a_sign_in() -> Result<()> {
    let f = Fixture::new().await?;
    f.issue().await?;
    sqlx::raw_sql(
        "CREATE FUNCTION age_session() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN
             UPDATE user_sessions SET proved_at=NULL WHERE user_id=NEW.user_id; RETURN NEW; END $$;
         CREATE TRIGGER a_age_session BEFORE INSERT ON oauth_authorization_codes
             FOR EACH ROW EXECUTE FUNCTION age_session()",
    )
    .execute(&f.pool)
    .await?;
    let before = f.codes().await?;
    let token = f.proved(1).await?;
    let reply = f
        .as_session(Some(&token), &with(&[("max_age", "60")]))
        .await?;
    protocol_error(&reply, "login_required")?;
    assert_eq!(f.codes().await?, before);
    Ok(())
}

/// What the page learns, and from whom. Only a full session of the account shows what it lacks.
#[tokio::test]
async fn pending_sign_in_says_what_this_browser_needs() -> Result<()> {
    let f = Fixture::new().await?;
    let wish = with(&[("max_age", "60")]);
    let request = asked(&f.as_session(None, &wish).await?)?;
    let browser = Some(&f.browser);
    let (status, anonymous) = f.pending(&request, None, browser).await?;
    assert_eq!(status, StatusCode::OK);
    let proof = text(&anonymous, "proof")?.to_owned();
    let sign_in = |signed_in: bool, provider_only: bool, provider: Option<&str>| {
        json!({"state":"sign_in","application":"Jobs application","demand":"max_age",
            "signed_in":signed_in,"provider_only":provider_only,"provider":provider,"proof":proof})
    };
    assert_eq!(anonymous, sign_in(false, false, None));

    let old = f.proved(600).await?;
    sqlx::query("UPDATE user_sessions SET local_auth_at=auth_time WHERE session_hash=$1")
        .bind(hash_session_token(&old))
        .execute(&f.pool)
        .await?;
    let known = f.pending(&request, Some(&old), browser).await?.1;
    assert_eq!(known, sign_in(true, false, None));
    let new = f.proved(1).await?;
    let met = f.pending(&request, Some(&new), browser).await?.1;
    assert_eq!(met, json!({"state":"normal"}));

    let (user, token) = f.newcomer(false).await?;
    let first = f.pending(&request, Some(&token), browser).await?.1;
    assert_eq!(
        first,
        json!({"state":"create_passkey","application":"Jobs application","provider":"Google","proof":proof})
    );
    // An unfinished sign-in of the same account is no full session and learns nothing about it.
    let limited = format!("mfa_challenge_{token}");
    let unknown = f.pending(&request, Some(&limited), browser).await?.1;
    assert_eq!(unknown, sign_in(false, false, None));
    sqlx::query("INSERT INTO passkeys(credential_id,user_id,passkey_data) VALUES('\\x01',$1,'{}')")
        .bind(user)
        .execute(&f.pool)
        .await?;
    let own = f.pending(&request, Some(&token), browser).await?.1;
    assert_eq!(own, sign_in(true, true, Some("Google")));

    let (user, token) = f.newcomer(true).await?;
    // Its passkey only confirms changes, so offering it here would lead nowhere.
    sqlx::query("INSERT INTO passkeys(credential_id,user_id,passkey_data) VALUES('\\x02',$1,'{}')")
        .bind(user)
        .execute(&f.pool)
        .await?;
    let company = f.pending(&request, Some(&token), browser).await?.1;
    assert_eq!(
        company,
        json!({"state":"company","application":"Jobs application","proof":proof})
    );
    sqlx::query("INSERT INTO user_mfa_state (user_id,state) VALUES ($1,'enabled')")
        .bind(user)
        .execute(&f.pool)
        .await?;
    let company = f.pending(&request, Some(&token), browser).await?.1;
    assert_eq!(company, sign_in(true, true, Some("Google")));

    let plain = f.as_session(None, &[]).await?;
    let plain = parameter(
        plain.location.as_deref().context("location")?,
        "oauth_request",
    )?;
    let ordinary = f.pending(&plain, None, browser).await?.1;
    assert_eq!(ordinary, json!({"state":"normal"}));

    let foreign = SecretValue::generate()?;
    for (request, browser) in [
        (request.as_str(), None),
        (request.as_str(), Some(&foreign)),
        ("00000000-0000-4000-8000-000000000000", browser),
        ("x", browser),
    ] {
        let (status, body) = f.pending(request, Some(&new), browser).await?;
        assert_eq!((status, body), (StatusCode::BAD_REQUEST, Value::Null));
    }
    Ok(())
}

/// Going back ends the request once, and only for the page of this browser.
#[tokio::test]
async fn declined_sign_in_tells_the_application_once() -> Result<()> {
    let f = Fixture::new().await?;
    let origin = "https://permesi.dev";
    let wish = with(&[("prompt", "login")]);
    let request = asked(&f.as_session(None, &wish).await?)?;
    let other = asked(&f.as_session(None, &wish).await?)?;
    let browser = Some(&f.browser);
    let proof = f.pending(&request, None, browser).await?.1;
    let proof = text(&proof, "proof")?;
    let foreign = SecretValue::generate()?;
    for (request, proof, browser, origin, expected) in [
        (&request, proof, browser, "https://evil.test", 403),
        (&request, proof, None, origin, 400),
        (&request, proof, Some(&foreign), origin, 400),
        (&request, "", browser, origin, 400),
        (&other, proof, browser, origin, 400),
    ] {
        let (status, _) = f.decline(request, proof, browser, origin).await?;
        assert_eq!(status.as_u16(), expected);
    }
    let (status, body) = f.decline(&request, proof, browser, origin).await?;
    assert_eq!(status, StatusCode::OK);
    let url = text(&body, "url")?;
    assert!(url.starts_with(&format!("{REDIRECT}&")));
    for (name, value) in [
        ("error", "login_required"),
        ("state", "opaque + / & = % ü"),
        ("iss", "https://issuer.test"),
    ] {
        assert_eq!(parameter(url, name)?, value);
    }
    let (status, _) = f.decline(&request, proof, browser, origin).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "only once");
    let new = f.proved(0).await?;
    direct_rejection(&f.resume(&request, Some(&new)).await?);

    // With a session bound, the consent page decides.
    let proof = f.pending(&other, None, browser).await?.1;
    f.resume(&other, Some(&new)).await?;
    let (status, _) = f
        .decline(&other, text(&proof, "proof")?, browser, origin)
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

/// Requests are counted once, however often the browser comes back. Tests run side by side, so this
/// one compares differences of values that only it produces.
#[tokio::test]
async fn demands_are_counted_by_what_became_of_them() -> Result<()> {
    let f = Fixture::new().await?;
    let count = |result| SIGN_IN_DEMANDS.value(["max_age", result]);
    let token = f.proved(600).await?;
    for (result, wish) in [
        ("asked", with(&[("max_age", "60")])),
        ("met_at_once", with(&[("max_age", "6000")])),
        (
            "refused_silent",
            with(&[("max_age", "60"), ("prompt", "none")]),
        ),
    ] {
        let before = count(result);
        f.as_session(Some(&token), &wish).await?;
        assert!(count(result) > before, "{result}");
    }
    let request = asked(
        &f.as_session(Some(&token), &with(&[("max_age", "60")]))
            .await?,
    )?;
    let proof = f.pending(&request, None, Some(&f.browser)).await?.1;
    let before = count("declined");
    f.decline(
        &request,
        text(&proof, "proof")?,
        Some(&f.browser),
        "https://permesi.dev",
    )
    .await?;
    assert!(count("declined") > before);
    Ok(())
}
