//! Production-router and PostgreSQL regressions for live request limit changes.

use super::*;
use super::{
    admin_elevation::{Fixture, elevate, eventually, operator, send, user},
    opaque_exchange::{post, proof},
};
use axum::http::{Method, header::ORIGIN};
use serde_json::Value;
use service_utils::work_limit::Limits;
use tokio_util::sync::CancellationToken;

const PATH: &str = "/v1/auth/admin/request-limits";

/// Build the actual cookie-authenticated request, using an allowed origin for changes.
fn request(method: Method, cookie: Option<&str>, body: Option<Value>) -> Result<Request<Body>> {
    let mut request = Request::builder()
        .method(method)
        .uri(PATH)
        .header(ORIGIN, "https://permesi.dev");
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
    }
    let body = if let Some(body) = body {
        request = request.header(CONTENT_TYPE, "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    Ok(request.body(body)?)
}

/// Send a policy write through the served route and verify the shared response cache policy.
/// It decides about the limits that are stored now, as an operator with a fresh page does.
async fn put(
    app: &Router,
    cookie: &str,
    public: Option<i32>,
    protocol: Option<i32>,
) -> Result<(StatusCode, Value)> {
    let revision = get_limits(app, cookie).await?.1;
    let revision = revision.get("revision").cloned().unwrap_or_default();
    put_after(app, cookie, &revision, public, protocol).await
}

/// Send a policy write that was decided about the given revision.
async fn put_after(
    app: &Router,
    cookie: &str,
    revision: &Value,
    public: Option<i32>,
    protocol: Option<i32>,
) -> Result<(StatusCode, Value)> {
    send(
        app,
        request(
            Method::PUT,
            Some(cookie),
            Some(json!({"revision":revision,"public":public,"protocol":protocol})),
        )?,
    )
    .await
}

/// Read the policy through the served route and verify the shared response cache policy.
async fn get_limits(app: &Router, cookie: &str) -> Result<(StatusCode, Value)> {
    send(app, request(Method::GET, Some(cookie), None)?).await
}

/// Count persisted, committed policy changes.
async fn changes(pool: &PgPool) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM request_limit_events")
            .fetch_one(pool)
            .await?,
    )
}

#[tokio::test]
async fn request_limits_refuses_non_elevated_and_invalid_requests_without_writing() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_token(3600, Duration::ZERO).await;
    let pool = &fixture.db.pool;
    let (id, plain) = operator(pool).await?;
    let limited = super::super::storage::insert_mfa_challenge_session(pool, id, 600).await?;
    let other = insert_session(pool, user(pool).await?).await?;
    let (_, app) = fixture.served_state()?;
    for (cookie, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(limited.as_str()), StatusCode::UNAUTHORIZED),
        (Some(other.as_str()), StatusCode::FORBIDDEN),
        (Some(plain.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            send(&app, request(Method::GET, cookie, None)?).await?.0,
            expected
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::PUT,
                    cookie,
                    Some(json!({"revision":0,"public":64,"protocol":null}))
                )?
            )
            .await?
            .0,
            expected
        );
    }
    assert_eq!(elevate(&app, &plain).await?.0, StatusCode::OK);
    for body in [
        json!({"revision":0,"public":63,"protocol":null}),
        json!({"revision":0,"public":64,"protocol":1025}),
        json!({"revision":0,"public":null,"protocol":-1}),
        json!({"public":64,"protocol":null}),
        json!({"revision":0,"public":64,"protocol":null,"private-token@example.test":"s.secret"}),
        json!({"revision":0,"public":64}),
    ] {
        let (status, answer) = send(&app, request(Method::PUT, Some(&plain), Some(body))?).await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!answer.to_string().contains("private-token"));
        assert!(!answer.to_string().contains("s.secret"));
    }
    let mut cross_site = request(
        Method::PUT,
        Some(&plain),
        Some(json!({"revision":0,"public":64,"protocol":null})),
    )?;
    cross_site
        .headers_mut()
        .insert(ORIGIN, "https://other.test".parse()?);
    assert_eq!(send(&app, cross_site).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(changes(pool).await?, 0);
    assert_eq!(
        get_limits(&app, &plain)
            .await?
            .1
            .pointer("/public/requested"),
        Some(&Value::Null)
    );
    Ok(())
}

#[tokio::test]
async fn request_limits_rechecks_elevation_after_the_writer_lock() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_token(3600, Duration::ZERO).await;
    let pool = &fixture.db.pool;
    let (id, cookie) = operator(pool).await?;
    let (_, app) = fixture.served_state()?;
    assert_eq!(elevate(&app, &cookie).await?.0, StatusCode::OK);
    assert_eq!(get_limits(&app, &cookie).await?.0, StatusCode::OK);
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('permesi:request-limits:v1',0))")
        .execute(&mut *lock)
        .await?;
    let writing = tokio::spawn(async move { put(&app, &cookie, Some(64), None).await });
    eventually("limit writer waiting on the settings lock", || async {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE wait_event='advisory'
             AND query LIKE '%permesi:request-limits:v1%')",
        )
        .fetch_one(pool)
        .await?)
    })
    .await?;
    sqlx::query(
        "UPDATE platform_operator_elevations e
         SET created_at=now()-interval '2 hours', expires_at=now()-interval '1 second'
         FROM user_sessions s WHERE s.id=e.session_id AND s.user_id=$1",
    )
    .bind(id)
    .execute(pool)
    .await?;
    lock.rollback().await?;
    assert_eq!(writing.await??.0, StatusCode::FORBIDDEN);
    assert_eq!(changes(pool).await?, 0);
    Ok(())
}

#[tokio::test]
async fn request_limits_follows_concurrent_changes_and_applies_them_on_restart() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_token(3600, Duration::ZERO).await;
    let pool = &fixture.db.pool;
    let (actor_a, cookie_a) = operator(pool).await?;
    let (actor_b, cookie_b) = operator(pool).await?;
    let (first, app_a) = fixture.served_state()?;
    let (second, app_b) = fixture.served_state()?;
    let stop = CancellationToken::new();
    let _cancel_on_exit = stop.clone().drop_guard();
    Arc::clone(&first.request_limits).start(pool, &stop).await?;
    Arc::clone(&second.request_limits)
        .start(pool, &stop)
        .await?;
    assert_eq!(elevate(&app_a, &cookie_a).await?.0, StatusCode::OK);
    assert_eq!(elevate(&app_b, &cookie_b).await?.0, StatusCode::OK);

    // Both decided about the same numbers. Only one of them can be right about what is in force.
    let unchanged = json!(0);
    let (a, b) = tokio::try_join!(
        put_after(&app_a, &cookie_a, &unchanged, Some(64), None),
        put_after(&app_b, &cookie_b, &unchanged, None, Some(1024)),
    )?;
    let mut answers = [a.0, b.0];
    answers.sort_unstable();
    assert_eq!(answers, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(changes(pool).await?, 1);
    let (late, a_late) = if a.0 == StatusCode::OK {
        (&b, false)
    } else {
        (&a, true)
    };
    assert_eq!(late.1.pointer("/error/code"), Some(&json!("conflict")));
    let retried = if a_late {
        put(&app_a, &cookie_a, Some(64), None).await?
    } else {
        put(&app_b, &cookie_b, None, Some(1024)).await?
    };
    assert_eq!(retried.0, StatusCode::OK);
    for reply in [if a_late { b.1 } else { a.1 }, retried.1] {
        assert_eq!(reply.get("changed_by"), None);
        assert!(reply.get("changed_at").is_some_and(Value::is_string));
        let text = reply.to_string();
        for secret in [
            &cookie_a,
            &cookie_b,
            &actor_a.to_string(),
            &actor_b.to_string(),
        ] {
            assert!(!text.contains(secret));
        }
        assert!(!text.contains('@'));
    }
    let events: Vec<(Uuid, Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT actor_id,public_rate,protocol_rate FROM request_limit_events ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(events.len(), 2);
    assert!(events.contains(&(actor_a, Some(64), None)));
    assert!(events.contains(&(actor_b, None, Some(1024))));
    let (_, public, protocol) = *events.last().context("a committed event")?;

    let (mut restarted, _) = fixture.served_state()?;
    restarted.request_limits = crate::api::request_limits::RequestLimits::new(
        Limits::new(2048, 128, 1)?,
        Limits::new(12, 128, 1)?,
    )?;
    Arc::clone(&restarted.request_limits)
        .start(pool, &stop)
        .await?;
    let app_restarted = crate::api::build_router(&restarted, crate::api::test_http_limits()?)?;
    let (status, boot) = get_limits(&app_restarted, &cookie_a).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        boot.pointer("/public/effective"),
        Some(&json!(public.unwrap_or(2048)))
    );
    assert_eq!(
        boot.pointer("/protocol/effective"),
        Some(&json!(protocol.unwrap_or(12)))
    );

    eventually(
        "both replicas to follow the final committed revision",
        || async {
            let a = get_limits(&app_a, &cookie_a).await?.1;
            let b = get_limits(&app_b, &cookie_b).await?.1;
            Ok(a == b
                && a.pointer("/public/requested") == Some(&json!(public))
                && a.pointer("/protocol/requested") == Some(&json!(protocol)))
        },
    )
    .await?;

    let (status, reset) = put(&app_restarted, &cookie_a, None, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reset.pointer("/public/effective"), Some(&json!(2048)));
    assert_eq!(reset.pointer("/protocol/effective"), Some(&json!(12)));
    assert_eq!(reset.pointer("/public/requested"), Some(&Value::Null));
    assert_eq!(reset.pointer("/protocol/requested"), Some(&Value::Null));
    assert_eq!(changes(pool).await?, 3);
    Ok(())
}

#[tokio::test]
async fn request_limits_keeps_valid_rates_on_faults() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_token(3600, Duration::ZERO).await;
    let pool = &fixture.db.pool;
    let (actor_a, cookie_a) = operator(pool).await?;
    let (first, app_a) = fixture.served_state()?;
    assert_eq!(elevate(&app_a, &cookie_a).await?.0, StatusCode::OK);
    let public = Some(64);
    assert_eq!(
        put(&app_a, &cookie_a, public, None).await?.0,
        StatusCode::OK
    );
    sqlx::query("ALTER TABLE request_limit_events RENAME TO missing_request_limit_events")
        .execute(pool)
        .await?;
    assert!(first.request_limits.refresh(pool).await.is_err());
    assert_eq!(
        get_limits(&app_a, &cookie_a).await?.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "Numbers that could not be read are not shown as current"
    );
    assert_eq!(
        serde_json::to_value(first.request_limits.status())?.pointer("/public/requested"),
        Some(&json!(public)),
        "The replica keeps what it knows"
    );
    sqlx::query("ALTER TABLE missing_request_limit_events RENAME TO request_limit_events")
        .execute(pool)
        .await?;
    assert!(
        sqlx::query("INSERT INTO request_limit_events (actor_id,public_rate) VALUES ($1,63)")
            .bind(actor_a)
            .execute(pool)
            .await
            .is_err()
    );
    sqlx::raw_sql("ALTER TABLE request_limit_events DROP CONSTRAINT request_limit_public_bounds")
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO request_limit_events (actor_id,public_rate) VALUES ($1,63)")
        .bind(actor_a)
        .execute(pool)
        .await?;
    first.request_limits.refresh(pool).await?;
    assert_eq!(
        get_limits(&app_a, &cookie_a)
            .await?
            .1
            .pointer("/public/requested"),
        Some(&json!(public))
    );

    assert_eq!(put(&app_a, &cookie_a, None, None).await?.0, StatusCode::OK);
    assert_eq!(changes(pool).await?, 3);
    Ok(())
}

#[tokio::test]
async fn request_limits_lowest_rate_preserves_ordinary_sign_in_and_recovery() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.openbao_token(3600, Duration::ZERO).await;
    let pool = &fixture.db.pool;
    let (mut state, _) = fixture.served_state()?;
    state.admission = test_admission_context()?.0;
    let config = Limits::new(128, 128, 1)?;
    state.request_limits = crate::api::request_limits::RequestLimits::new(config, config)?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let email = "limit-recovery@example.com";
    let password = test_password();
    run_opaque_signup(
        &app,
        email,
        &password,
        &fitting_token("/signup/")?,
        [34; 32],
    )
    .await?;
    let account: Uuid = sqlx::query_scalar(
        "UPDATE users SET status='active',email_verified_at=now() WHERE email=$1 RETURNING id",
    )
    .bind(email)
    .fetch_one(pool)
    .await?;
    sqlx::query("INSERT INTO platform_operators (user_id) VALUES ($1)")
        .bind(account)
        .execute(pool)
        .await?;
    let initial = insert_session(pool, account).await?;
    assert_eq!(elevate(&app, &initial).await?.0, StatusCode::OK);
    let lowered = put(&app, &initial, Some(64), Some(64)).await?;
    assert_eq!(lowered.0, StatusCode::OK);
    assert_eq!(lowered.1.pointer("/public/effective"), Some(&json!(64)));
    assert_eq!(lowered.1.pointer("/protocol/effective"), Some(&json!(64)));

    let _public = state
        .request_limits
        .public
        .enter()
        .context("busy public budget")?;
    let _protocol = state
        .request_limits
        .protocol
        .enter()
        .context("busy protocol budget")?;
    let signup = Request::post("/v1/auth/opaque/signup/start").body(Body::empty())?;
    assert_eq!(
        app.clone().oneshot(signup).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let login = fitting_token("/login/")?;
    let proof = proof(&app, email, &password, &login, None).await?;
    let response = post(
        &app,
        "/v1/auth/opaque/login/finish",
        proof.payload(),
        &login,
        None,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let new_cookie = response
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_session_cookie_token)
        .context("full session issued by ordinary sign-in")?;
    let session = Request::get("/v1/auth/session")
        .header(COOKIE, format!("__Host-permesi_session={new_cookie}"))
        .body(Body::empty())?;
    assert_eq!(app.clone().oneshot(session).await?.status(), StatusCode::OK);
    assert_eq!(elevate(&app, &new_cookie).await?.0, StatusCode::OK);
    assert_eq!(
        put(&app, &new_cookie, None, None)
            .await?
            .1
            .pointer("/public/effective"),
        Some(&json!(128))
    );
    Ok(())
}
