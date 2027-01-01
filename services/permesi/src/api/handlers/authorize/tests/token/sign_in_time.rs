//! `auth_time`: no access token claims one yet, and one that does must agree with its receipt.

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
        let all: AccessClaims = serde_json::from_value(all)?;
        assert_eq!(
            check_receipt(&row, &all).is_ok(),
            agree,
            "{receipt:?} {claims}"
        );
    }
    Ok(())
}
