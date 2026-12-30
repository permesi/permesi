//! Production-router checks of the read-only monitoring boundary and response privacy.

use super::admin_elevation::{Fixture, operator, send, user};
use super::*;
use axum::http::header::{ORIGIN, RETRY_AFTER};
use serde_json::Value;

const FLOW: &str = "/v1/auth/admin/flow-check";
const INFRA: &str = "/v1/auth/admin/infra";

/// Send a diagnostic request as a browser with the given full or limited session.
fn flow(cookie: Option<&str>, token: Option<&str>, origin: &str) -> Result<Request<Body>> {
    let mut request = Request::builder()
        .method("POST")
        .uri(FLOW)
        .header(ORIGIN, origin);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
    }
    if let Some(token) = token {
        request = request.header("x-permesi-zero-token", token);
    }
    Ok(request.body(Body::empty())?)
}

/// Rows a diagnostic must leave untouched even when it accepts a valid login admission.
async fn monitor_rows(pool: &PgPool) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_array(
            (SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM user_sessions s),
            (SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM spent_admissions s),
            (SELECT count(*) FROM admin_attempts),
            (SELECT count(*) FROM platform_operator_elevations),
            (SELECT count(*) FROM sign_in_activity))::text",
    )
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
async fn flow_check_requires_operator_and_keeps_admissions_and_storage_untouched() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_health(Duration::ZERO).await;
    let pool = &fixture.db.pool;
    let (op, cookie) = operator(pool).await?;
    let (_, second) = operator(pool).await?;
    let ordinary = user(pool).await?;
    let unauthorized = insert_session(pool, ordinary).await?;
    let limited = super::super::storage::insert_mfa_bootstrap_session(pool, op, 600).await?;
    let (mut state, _) = fixture.served_state()?;
    let (admission, signer, kid) = test_admission_context()?;
    let accepted = issue_zero_token(&signer, &kid, AdmissionPurpose::Login)?;
    let other = issue_zero_token(&signer, &kid, AdmissionPurpose::Account)?;
    state.admission = Arc::clone(&admission);
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let origin = "https://permesi.dev";
    let before = monitor_rows(pool).await?;

    for (cookie, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(limited.as_str()), StatusCode::UNAUTHORIZED),
        (Some(unauthorized.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            send(&app, flow(cookie, Some(&accepted), origin)?).await?.0,
            expected
        );
    }
    assert_eq!(
        send(
            &app,
            flow(Some(&cookie), Some(&accepted), "https://other.test")?
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(fixture.health_requests().await?, 0);

    for (operator, token, expected) in [
        (&cookie, Some(accepted.as_str()), "accepted"),
        (&cookie, Some(other.as_str()), "rejected"),
        (&cookie, Some("private-token@example.test"), "rejected"),
        (&second, None, "rejected"),
    ] {
        let (status, answer) = send(&app, flow(Some(operator), token, origin)?).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer.get("token").and_then(Value::as_str), Some(expected));
        assert_eq!(answer.pointer("/database/ok"), Some(&json!(true)));
        assert_eq!(answer.pointer("/openbao/ok"), Some(&json!(true)));
        for secret in [
            operator.as_str(),
            op.to_string().as_str(),
            "@",
            accepted.as_str(),
            other.as_str(),
        ] {
            assert!(!answer.to_string().contains(secret));
        }
    }

    let response = app
        .clone()
        .oneshot(flow(Some(&cookie), Some(&accepted), origin)?)
        .await?;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("60")
    );

    assert_eq!(admission.admissions(), 0);
    assert_eq!(monitor_rows(pool).await?, before);
    Ok(())
}

#[tokio::test]
async fn infra_reads_cached_probe_and_aggregate_attempts_without_personal_data() -> Result<()> {
    let fixture = Fixture::new().await?;
    let pool = &fixture.db.pool;
    let (op, cookie) = operator(pool).await?;
    sqlx::query(
        "INSERT INTO admin_attempts (user_id, ip_address, is_failure, created_at) VALUES
         ($1, '192.0.2.10', true, now()), ($1, '192.0.2.10', false, now()),
         ($1, '192.0.2.10', true, now() - interval '2 hours')",
    )
    .bind(op)
    .execute(pool)
    .await?;
    fixture.openbao_health(Duration::ZERO).await;
    let (state, app) = fixture.served_state()?;
    let (status, answer) = send(
        &app,
        Request::builder()
            .uri(INFRA)
            .header(COOKIE, format!("__Host-permesi_session={cookie}"))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer.pointer("/platform/recent_attempts_count"),
        Some(&json!(2))
    );
    assert_eq!(
        answer.pointer("/platform/failed_attempts_count"),
        Some(&json!(1))
    );
    assert_eq!(answer.pointer("/history/slot_seconds"), Some(&json!(30)));
    assert_eq!(
        answer
            .pointer("/history/slots")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(answer.pointer("/openbao/token_ending"), Some(&Value::Null));
    assert_eq!(fixture.health_requests().await?, 0);
    for secret in [
        op.to_string().as_str(),
        cookie.as_str(),
        "192.0.2.10",
        "@elevation.test",
    ] {
        assert!(!answer.to_string().contains(secret));
    }
    let stop = tokio_util::sync::CancellationToken::new();
    let _cancel_on_exit = stop.clone().drop_guard();
    let worker = state
        .traffic
        .clone()
        .spawn(state.admin.clone(), stop.child_token());
    super::admin_elevation::eventually("OpenBao health sample", || async {
        Ok(state.traffic.read().1.standby == Some(true))
    })
    .await?;
    for _ in 0..2 {
        let response = send(
            &app,
            Request::builder()
                .uri(INFRA)
                .header(COOKIE, format!("__Host-permesi_session={cookie}"))
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(response.0, StatusCode::OK);
        assert_eq!(
            response.1.pointer("/openbao/version"),
            Some(&json!("2.7.4"))
        );
        assert_eq!(response.1.pointer("/openbao/standby"), Some(&json!(true)));
        assert_eq!(
            response.1.pointer("/history/slots/0/openbao/ok"),
            Some(&json!(true))
        );
    }
    stop.cancel();
    worker.await?;
    assert_eq!(fixture.health_requests().await?, 1);
    Ok(())
}

#[tokio::test]
async fn flow_check_runs_only_one_probe_sequence_per_replica() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_health(Duration::from_millis(300)).await;
    let pool = &fixture.db.pool;
    let (_, first) = operator(pool).await?;
    let (_, second) = operator(pool).await?;
    let (_, app) = fixture.served_state()?;
    let first_request = flow(Some(&first), None, "https://permesi.dev")?;
    let serving = tokio::spawn(app.clone().oneshot(first_request));
    super::admin_elevation::eventually("OpenBao diagnostic to start", || async {
        Ok(fixture.health_requests().await? == 1)
    })
    .await?;
    let second_request = flow(Some(&second), None, "https://permesi.dev")?;
    let busy = app.oneshot(second_request).await?;
    assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        busy.headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(serving.await??.status(), StatusCode::OK);
    assert_eq!(fixture.health_requests().await?, 1);
    Ok(())
}
