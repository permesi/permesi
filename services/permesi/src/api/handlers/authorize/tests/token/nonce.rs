//! A client with a secret may sign people in without a nonce, a public one may not.
#![allow(clippy::indexing_slicing)]
use super::*;

/// Gives the fixture a client with a secret and returns its Basic proof.
async fn confidential(t: &mut TokenFixture) -> Result<String> {
    let client = Uuid::new_v4();
    let internal: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (application_id,client_id,name,client_type)
         VALUES ($1,$2,'With a secret','confidential') RETURNING id",
    )
    .bind(t.f.application)
    .bind(client)
    .fetch_one(&t.f.pool)
    .await?;
    sqlx::query("INSERT INTO oauth_client_redirect_uris (client_id,redirect_uri) VALUES ($1,$2)")
        .bind(internal)
        .bind(REDIRECT)
        .execute(&t.f.pool)
        .await?;
    sqlx::query(
        "INSERT INTO oauth_client_scopes (client_id,application_id,scope_id)
         SELECT $1,application_id,id FROM oauth_scopes WHERE application_id=$2",
    )
    .bind(internal)
    .bind(t.f.application)
    .execute(&t.f.pool)
    .await?;
    t.f.operator(t.f.user).await?;
    t.f.client = client;
    t.f.client_internal = internal;
    let context = crate::oauth::service::ApplicationContext::resolved(t.f.application, t.f.user);
    let issued =
        t.f.state
            .oauth
            .credentials
            .issue(&t.f.pool, &context, client, None)
            .await?;
    Ok(format!(
        "Basic {}",
        STANDARD.encode(format!("{client}:{}", issued.client_secret.expose_secret()))
    ))
}

fn scope(names: &str) -> (&'static str, Option<String>) {
    ("scope", Some(names.into()))
}

fn code_in(reply: &Reply) -> Result<String> {
    parameter(reply.location.as_deref().context("redirect")?, "code")
}

/// The verified claims of the ID token that a code leads to, and the whole answer.
async fn sign_in(t: &TokenFixture, code: &str, basic: Option<&str>) -> Result<(Value, Value)> {
    let client = t.f.client.to_string();
    let (status, body) = exchange(
        &t.f.router,
        &fields(code, &client, REDIRECT, VERIFIER),
        basic,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let keys = serde_json::to_value(t.f.state.oauth.jwks().await?)?;
    let id = verify(body["id_token"].as_str().context("ID token")?, &keys, "JWT")?;
    Ok((id, body))
}

async fn count(t: &TokenFixture, table: &str) -> Result<i64> {
    Ok(
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&t.f.pool)
            .await?,
    )
}

#[tokio::test]
async fn nonce_may_be_missing_with_a_secret_from_consent_to_refresh() -> Result<()> {
    let mut t = TokenFixture::new().await?;
    let basic = confidential(&mut t).await?;
    let client = t.f.client.to_string();
    let page =
        t.f.start(&[
            scope("openid offline_access jobs:read"),
            ("prompt", Some("consent".into())),
        ])
        .await?;
    assert_eq!(page.status, StatusCode::OK);
    let code = code_in(&t.f.decide(&page, "allow", "").await?)?;
    // The secret and the PKCE verifier stay necessary.
    for (verifier, basic) in [(VERIFIER, None), (CHALLENGE, Some(basic.as_str()))] {
        let input = fields(&code, &client, REDIRECT, verifier);
        let (status, _) = exchange(&t.f.router, &input, basic).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (id, body) = sign_in(&t, &code, Some(&basic)).await?;
    let claims = id.as_object().context("claims")?;
    assert!(!claims.contains_key("nonce"), "the claim is left out");
    assert_eq!(id["aud"], json!(client));
    assert_eq!(id["sub"], json!(t.f.user));

    let input = [
        ("grant_type", "refresh_token"),
        ("client_id", client.as_str()),
        (
            "refresh_token",
            body["refresh_token"].as_str().context("refresh token")?,
        ),
    ];
    let (status, next) = exchange(&t.f.router, &input, Some(&basic)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(next.get("access_token").is_some() && next.get("id_token").is_none());

    // The person agreed before, so these answer with a code at once, the second one silently.
    for prompt in [None, Some("none".to_owned())] {
        let request = [scope("openid jobs:read"), ("prompt", prompt)];
        code_in(&t.f.start(&request).await?)?;
    }
    Ok(())
}

#[tokio::test]
async fn nonce_that_is_sent_is_checked_and_returned_for_every_client() -> Result<()> {
    let mut t = TokenFixture::new().await?;
    for with_secret in [false, true] {
        let basic = if with_secret {
            Some(confidential(&mut t).await?)
        } else {
            None
        };
        let before = count(&t, "oauth_authorization_requests").await?;
        for (scopes, nonce) in [
            ("openid", String::new()),
            ("openid", "n".repeat(2049)),
            ("openid", "line\nbreak".into()),
            ("jobs:read", "orphan".into()),
        ] {
            let request = [scope(scopes), ("nonce", Some(nonce))];
            protocol_error(&t.f.start(&request).await?, "invalid_request")?;
        }
        let url = t.f.url(&[scope("openid"), ("nonce", Some("first".into()))]);
        let twice = format!("{url}&nonce=second");
        let (token, browser) = (Some(t.f.token.as_str()), Some(&t.f.browser));
        let reply =
            t.f.call(&t.f.router, "GET", &twice, token, browser, None)
                .await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        // PKCE stays mandatory, with a nonce and without one.
        for nonce in [None, Some("sent".to_owned())] {
            for missing in ["code_challenge", "code_challenge_method"] {
                let request = [scope("openid"), ("nonce", nonce.clone()), (missing, None)];
                protocol_error(&t.f.start(&request).await?, "invalid_request")?;
            }
        }
        assert_eq!(count(&t, "oauth_authorization_requests").await?, before);

        let longest = "n".repeat(2048);
        let request = [scope("openid"), ("nonce", Some(longest.clone()))];
        let page = t.f.start(&request).await?;
        let code = code_in(&t.f.decide(&page, "allow", "").await?)?;
        let (id, _) = sign_in(&t, &code, basic.as_deref()).await?;
        assert_eq!(id["nonce"], json!(longest));
    }
    Ok(())
}

#[tokio::test]
async fn nonce_rule_follows_the_stored_client_and_not_the_request() -> Result<()> {
    let t = TokenFixture::new().await?;
    protocol_error(&t.f.start(&[scope("openid")]).await?, "invalid_request")?;
    for (name, value) in [
        ("client_type", "confidential"),
        ("client_secret", "invented"),
        ("token_endpoint_auth_method", "client_secret_basic"),
        ("prompt", "none"),
        ("provider", "google"),
    ] {
        let request = [scope("openid"), (name, Some(value.into()))];
        protocol_error(&t.f.start(&request).await?, "invalid_request")?;
    }
    assert_eq!(count(&t, "oauth_authorization_requests").await?, 0);
    Ok(())
}

/// Nothing in the service changes the kind of a client. Rows from before must not count if it happens.
#[tokio::test]
async fn nonce_is_needed_again_once_the_client_is_public() -> Result<()> {
    let mut t = TokenFixture::new().await?;
    confidential(&mut t).await?;
    let page = t.f.start(&[scope("openid")]).await?;
    let code = code_in(&t.f.decide(&page, "allow", "").await?)?;
    let consent = ("prompt", Some("consent".into()));
    let waiting = t.f.start(&[scope("openid"), consent]).await?;
    assert_eq!(waiting.status, StatusCode::OK);
    sqlx::query("DELETE FROM oauth_client_secrets WHERE client_id=$1")
        .bind(t.f.client_internal)
        .execute(&t.f.pool)
        .await?;
    sqlx::query("UPDATE oauth_clients SET client_type='public',auth_method='none' WHERE id=$1")
        .bind(t.f.client_internal)
        .execute(&t.f.pool)
        .await?;

    let client = t.f.client.to_string();
    let input = fields(&code, &client, REDIRECT, VERIFIER);
    let (status, error) = exchange(&t.f.router, &input, None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error, json!({"error":"invalid_grant"}));
    let reply = t.f.decide(&waiting, "allow", "").await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    assert_eq!(count(&t, "oauth_token_issuances").await?, 0);
    let unused: Vec<bool> =
        sqlx::query_scalar("SELECT consumed_at IS NULL FROM oauth_authorization_codes")
            .fetch_all(&t.f.pool)
            .await?;
    assert_eq!(unused, vec![true]);
    Ok(())
}
