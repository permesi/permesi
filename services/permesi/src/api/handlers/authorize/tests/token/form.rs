//! The served router reads the form of `/token` once, before any budget, and loses no limit by it.
use super::*;

/// One request, always from the same address.
fn form(body: &str) -> Result<Request<Body>> {
    let peer = std::net::SocketAddr::from(([198, 51, 100, 7], 4444));
    Ok(Request::post("/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .extension(axum::extract::ConnectInfo(peer))
        .body(Body::from(body.to_owned()))?)
}

async fn send(app: &Router, body: &str) -> Result<(StatusCode, Value)> {
    let response = app.clone().oneshot(form(body)?).await?;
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

async fn attempts(t: &TokenFixture, action: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT coalesce(sum(attempts),0)::bigint FROM auth_rate_limits WHERE action=$1",
    )
    .bind(action)
    .fetch_one(&t.f.pool)
    .await?)
}

/// Agents and people often share one address, and each kind keeps its own attempts there.
#[tokio::test]
async fn machine_token_requests_cost_a_budget_of_their_own() -> Result<()> {
    let t = TokenFixture::new().await?;
    let mut state = t.f.state.clone();
    let mut oauth = (*state.oauth).clone();
    oauth.config.tokens.machine_ip_attempts = 2;
    oauth.config.tokens.ip_attempts = 1;
    state.oauth = Arc::new(oauth);
    state.auth = counting(&t.f, &t.f.pool)?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let machine = "grant_type=client_credentials&scope=read";
    for _ in 0..2 {
        assert_eq!(send(&app, machine).await?.0, StatusCode::BAD_REQUEST);
    }
    let limited = app.clone().oneshot(form(machine)?).await?;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let seconds: i64 = limited
        .headers()
        .get("retry-after")
        .context("no Retry-After")?
        .to_str()?
        .parse()?;
    ensure!((1..=60).contains(&seconds), "Retry-After is {seconds}");
    assert_eq!(attempts(&t, "machine_token").await?, 3);
    assert_eq!(attempts(&t, "token_exchange").await?, 0);

    // The people behind this address still have their only attempt.
    let code = t.f.issue().await?;
    let client = t.f.client.to_string();
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(fields(&code, &client, REDIRECT, VERIFIER));
    assert_eq!(send(&app, &form.finish()).await?.0, StatusCode::OK);
    Ok(())
}

/// Libraries try the form first, so those refusals must cost a good request nothing.
#[tokio::test]
async fn machine_secret_in_form_is_refused_from_memory() -> Result<()> {
    let t = TokenFixture::new().await?;
    let mut state = t.f.state.clone();
    state.auth = counting(&t.f, &t.f.pool)?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let work = &state.machine_budgets.work;
    let busy = [work.enter(), work.enter(), work.enter(), work.enter()];
    ensure!(busy.iter().all(Option::is_some) && work.enter().is_none());
    let refused_form = "grant_type=client_credentials&client_id=x&client_secret=y";
    let counted = crate::oauth::tokens::request::SECRETS_IN_FORM.value([]);
    let mut refused = 0;
    let mut limited = 0;
    for _ in 0..40 {
        match send(&app, refused_form).await? {
            (StatusCode::BAD_REQUEST, body) => {
                assert_eq!(body, json!({"error": "invalid_client"}));
                refused += 1;
            }
            (StatusCode::TOO_MANY_REQUESTS, body) => {
                assert_eq!(body, json!({"error": "temporarily_unavailable"}));
                limited += 1;
            }
            other => anyhow::bail!("unexpected answer {other:?}"),
        }
    }
    // One network has an eighth of the 128 each second.
    ensure!(
        refused >= 16 && limited > 0,
        "{refused} refused, {limited} limited"
    );
    assert_eq!(attempts(&t, "machine_token").await?, 0);
    assert_eq!(attempts(&t, "token_exchange").await?, 0);
    ensure!(crate::oauth::tokens::request::SECRETS_IN_FORM.value([]) >= counted + 40);
    // A request that could be good waits for a place of the machines instead.
    let (status, _) = send(&app, "grant_type=client_credentials&scope=read").await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // And a secret in the form of another grant stays charged to the network as before.
    let other = "grant_type=refresh_token&refresh_token=x&client_id=x&client_secret=y";
    assert_eq!(send(&app, other).await?.0, StatusCode::BAD_REQUEST);
    assert_eq!(attempts(&t, "token_exchange").await?, 1);
    Ok(())
}

/// PostgreSQL has no text with a NUL. Such a field is the fault of the request, not an outage, and
/// costs the code nothing.
#[tokio::test]
async fn token_form_with_a_nul_is_the_fault_of_the_request() -> Result<()> {
    let t = TokenFixture::new().await?;
    let app = crate::api::build_router(&t.f.state, crate::api::test_http_limits()?)?;
    let code = t.f.issue().await?;
    let client = t.f.client.to_string();
    let exchange = fields(&code, &client, REDIRECT, VERIFIER);
    let refresh = [
        ("grant_type", "refresh_token"),
        ("client_id", client.as_str()),
        ("refresh_token", "unknown"),
        ("scope", "openid"),
    ];
    for form in [&exchange[..], &refresh[..]] {
        for broken in 0..form.len() {
            let mut body = url::form_urlencoded::Serializer::new(String::new());
            for (index, (name, value)) in form.iter().enumerate() {
                let nul = if index == broken { "\0" } else { "" };
                body.append_pair(name, &format!("{value}{nul}"));
            }
            let body = body.finish();
            let (status, answer) = send(&app, &body).await?;
            ensure!(status.is_client_error(), "{body}: {status} {answer}");
        }
    }
    let mut body = url::form_urlencoded::Serializer::new(String::new());
    body.extend_pairs(exchange);
    assert_eq!(send(&app, &body.finish()).await?.0, StatusCode::OK);
    Ok(())
}
