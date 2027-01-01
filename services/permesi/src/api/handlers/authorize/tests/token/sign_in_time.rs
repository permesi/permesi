//! `auth_time`: what the ID token says about the sign-in, and that no access token claims one yet.

use super::*;
use crate::oauth::{oidc::AccessClaims, userinfo::check_receipt};

/// Exchanges one code of the fixture's session, which proved something `age` seconds ago or never.
async fn issued(t: &TokenFixture, age: Option<i64>, wish: &[(&str, &str)]) -> Result<(Value, i64)> {
    let f = &t.f;
    sqlx::query(
        "UPDATE user_sessions SET created_at=NOW()-INTERVAL '2 hours', auth_time=NOW(),
             proved_at=NOW()-$1*INTERVAL '1 second'",
    )
    .bind(age)
    .execute(&f.pool)
    .await?;
    let mut request = vec![
        ("scope", Some("openid jobs:read".to_owned())),
        ("nonce", Some("n".to_owned())),
    ];
    request.extend(
        wish.iter()
            .map(|(name, value)| (*name, Some((*value).to_owned()))),
    );
    let mut reply = f.start(&request).await?;
    if reply.status == StatusCode::OK {
        reply = f.decide(&reply, "allow", "").await?;
    }
    let code = parameter(reply.location.as_deref().context("redirect")?, "code")?;
    let client = f.client.to_string();
    let (status, body) =
        exchange(&f.router, &fields(&code, &client, REDIRECT, VERIFIER), None).await?;
    assert_eq!(status, StatusCode::OK);
    let now: i64 = sqlx::query_scalar("SELECT extract(epoch FROM NOW())::bigint")
        .fetch_one(&f.pool)
        .await?;
    Ok((body, now))
}

/// It is the time of the proof, never the later time of the session, and it is left out if nobody
/// knows it. A demand that was met always leads to one.
#[tokio::test]
async fn id_token_says_when_the_person_proved_who_they_are() -> Result<()> {
    let t = TokenFixture::new().await?;
    let keys = serde_json::to_value(t.f.state.oauth.jwks().await?)?;
    for (age, wish) in [
        (Some(3600), &[][..]),
        (Some(3600), &[("max_age", "4000")][..]),
        (None, &[][..]),
    ] {
        let (body, now) = issued(&t, age, wish).await?;
        let id = verify(body["id_token"].as_str().context("ID")?, &keys, "JWT")?;
        match age {
            Some(age) => {
                let said = id["auth_time"].as_i64().context("auth_time")?;
                assert!((now - age - 30..=now - age).contains(&said), "{said}");
            }
            None => assert!(id.get("auth_time").is_none()),
        }
        let access = verify(
            body["access_token"].as_str().context("access")?,
            &keys,
            "at+jwt",
        )?;
        for claim in ["auth_time", "acr", "amr"] {
            assert!(access.get(claim).is_none(), "{claim}");
        }
    }
    Ok(())
}

/// Introspection doesn't invent a time. A token of a later version, whose receipt has one, counts only
/// if both say the same.
#[tokio::test]
async fn access_token_and_receipt_must_agree_about_the_sign_in() -> Result<()> {
    let t = TokenFixture::new().await?;
    let f = &t.f;
    let api = introspection::Api::new(&t, f.application, "API").await?;
    let (body, _) = issued(&t, Some(60), &[]).await?;
    let token = body["access_token"].as_str().context("access")?;
    let answer = api.ask(&f.router, token).await?;
    assert_eq!(answer["active"], true);
    assert!(answer.get("auth_time").is_none() && answer.get("acr").is_none());

    let part = token.split('.').nth(1).context("claims")?;
    let signed: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part)?)?;
    for (receipt, claims, agree) in [
        ((None, None), json!({}), true),
        ((None, None), json!({"auth_time":1000}), false),
        ((None, None), json!({"acr":"x"}), false),
        ((None, None), json!({"auth_time":null}), false),
        ((None, None), json!({"acr":null}), false),
        ((Some(1000), None), json!({}), false),
        ((Some(1000), None), json!({"auth_time":1000}), true),
        ((Some(1000), None), json!({"auth_time":1001}), false),
        (
            (Some(1000), Some("x")),
            json!({"auth_time":1000,"acr":"x"}),
            true,
        ),
        (
            (Some(1000), Some("x")),
            json!({"auth_time":1000,"acr":"y"}),
            false,
        ),
    ] {
        let row = sqlx::query(
            "SELECT i.user_id,i.scope_names,i.access_jti,c.client_id AS public_client_id,
                 i.application_id,i.grant_id,i.issued_at,i.access_expires_at,
                 to_timestamp($1::bigint) AS proved_at,$2::text AS acr
             FROM oauth_token_issuances i JOIN oauth_clients c ON c.id=i.client_id",
        )
        .bind(receipt.0)
        .bind(receipt.1)
        .fetch_one(&f.pool)
        .await?;
        let mut all = signed.clone();
        all.as_object_mut()
            .context("claims")?
            .extend(claims.as_object().context("claims")?.clone());
        if claims
            .as_object()
            .context("claims")?
            .values()
            .any(Value::is_null)
        {
            assert!(
                serde_json::from_value::<AccessClaims>(all).is_err(),
                "{claims}"
            );
            continue;
        }
        let all: AccessClaims = serde_json::from_value(all)?;
        assert_eq!(
            check_receipt(&row, &all).is_ok(),
            agree,
            "{receipt:?} {claims}"
        );
    }
    Ok(())
}

/// The running service has fewer rights in the database than the owner that the other tests use.
#[tokio::test]
async fn demanded_sign_in_works_with_the_rights_of_the_service() -> Result<()> {
    let t = TokenFixture::new().await?;
    let f = &t.f;
    let service = runtime_router(f).await?;
    let call = async |method: &str, url: &str, form: Option<&str>| {
        f.call(
            &service,
            method,
            url,
            Some(&f.token),
            Some(&f.browser),
            form,
        )
        .await
    };
    sqlx::query("UPDATE user_sessions SET proved_at=NULL")
        .execute(&f.pool)
        .await?;
    let wish = [("prompt", Some("login".to_owned()))];
    let reply = call("GET", &f.url(&wish), None).await?;
    let login = reply.location.as_deref().context("sign-in page")?;
    let request = parameter(login, "oauth_request")?;
    let pending = format!("/v1/auth/authorization?request_id={request}");
    let reply = call("GET", &pending, None).await?;
    assert_eq!(reply.status, StatusCode::OK);
    let pending: Value = serde_json::from_str(&reply.body)?;
    assert_eq!(pending["state"], "sign_in");
    let resume = format!("/authorize/resume?request_id={request}");
    assert_eq!(
        call("GET", &resume, None).await?.status,
        StatusCode::SEE_OTHER
    );
    // A new sign-in, as far as this request can tell.
    sqlx::query("UPDATE user_sessions SET auth_time=NOW(),proved_at=NOW()")
        .execute(&f.pool)
        .await?;
    let page = call("GET", &resume, None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let form = format!(
        "request_id={request}&csrf={}&decision=allow",
        hidden(&page.body, "csrf")?
    );
    let reply = call("POST", "/authorize/consent", Some(&form)).await?;
    parameter(reply.location.as_deref().context("redirect")?, "code")?;
    Ok(())
}
