//! The served router reads the form of `/token` once, before any budget, and loses no limit by it.
use super::*;

async fn send(app: &Router, body: &str) -> Result<(StatusCode, Value)> {
    let request = Request::post("/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), 65536).await?;
    Ok((status, serde_json::from_slice(&body)?))
}

#[tokio::test]
async fn token_form_that_cannot_be_read_still_costs_its_network() -> Result<()> {
    let t = TokenFixture::new().await?;
    let mut state = t.f.state.clone();
    let mut oauth = (*state.oauth).clone();
    oauth.config.tokens.ip_attempts = 6;
    oauth.config.tokens.max_body_bytes = 1024;
    state.oauth = Arc::new(oauth);
    state.auth = counting(&t.f, &t.f.pool)?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;

    let code = t.f.issue().await?;
    let client = t.f.client.to_string();
    let form = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields(&code, &client, REDIRECT, VERIFIER));
        form.finish()
    };
    let refused = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    for unreadable in [
        format!("{form}&grant_type=client_credentials"),
        format!("grant%5Ftype=client_credentials&{form}"),
        format!("{form}&extension={}", "a".repeat(1024)),
        String::new(),
        "%zz".to_owned(),
    ] {
        assert_eq!(send(&app, &unreadable).await?, refused, "{unreadable}");
    }
    let charged: i64 = sqlx::query_scalar(
        "SELECT sum(attempts)::bigint FROM auth_rate_limits WHERE dimension='ip' AND action='token_exchange'",
    )
    .fetch_one(&t.f.pool)
    .await?;
    assert_eq!(charged, 5);

    // None of them touched the code, and the last place of the network is as good as the first.
    let (status, issued) = send(&app, &form).await?;
    assert_eq!(status, StatusCode::OK);
    ensure!(issued["access_token"].is_string(), "no token");
    let (status, _) = send(&app, &form).await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}
