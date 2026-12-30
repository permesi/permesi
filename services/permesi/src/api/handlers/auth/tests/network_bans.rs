//! Banned networks on the served routes: who may ban, what a ban reaches, and what it must not.

use super::{
    admin_elevation::{Fixture, elevate, operator, send, user},
    *,
};
use crate::api::handlers::auth::storage;
use serde_json::Value;

const LIMITS: &str = "/v1/auth/admin/network-limits";

/// Sends one operator change from `ip`, and returns the status with the bans in the answer.
async fn change(
    router: &Router,
    cookie: &str,
    ip: &str,
    body: Value,
) -> Result<(StatusCode, Value)> {
    let request = Request::builder()
        .method("POST")
        .uri(LIMITS)
        .header(CONTENT_TYPE, "application/json")
        .header("x-permesi-client-ip", ip)
        .header("x-permesi-client-asn", "64999")
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .body(Body::from(body.to_string()))?;
    let (status, body) = send(router, request).await?;
    Ok((status, body.get("banned").cloned().unwrap_or_default()))
}

fn ban(target: &str) -> Value {
    json!({"change":"ban","target":target,"days":7,"reason":"Script"})
}

/// The production order of layers, with a trusted proxy that reports address and provider.
async fn served(f: &Fixture) -> Result<(Router, Arc<AuthState>)> {
    let (state, router, _) = f.served_behind_proxy()?;
    state.network_bans().refresh(&f.db.pool).await?;
    Ok((router, state))
}

/// A request as the proxy forwards it.
async fn visit(
    router: &Router,
    method: &str,
    path: &str,
    ip: &str,
    asn: &str,
) -> Result<axum::response::Response> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("x-real-ip", ip)
        .header("cf-asn", asn)
        .header("origin", "https://permesi.dev")
        // A client can claim anything here; only the proxy's headers count.
        .header("x-permesi-client-ip", "192.0.2.99")
        .body(Body::empty())?;
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [10, 0, 0, 1],
            443,
        ))));
    Ok(router.clone().oneshot(request).await?)
}

async fn events(pool: &PgPool) -> Result<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT change FROM network_limit_events ORDER BY id")
            .fetch_all(pool)
            .await?,
    )
}

/// A browser shows the console the reason for a refusal only after its preflight passed.
#[tokio::test]
async fn a_banned_browser_gets_the_preflight_answer_but_nothing_behind_it() -> Result<()> {
    let f = Fixture::new().await?;
    let owner = user(&f.db.pool).await?;
    let (router, state) = served(&f).await?;
    sqlx::query(
        "INSERT INTO network_bans(network,reason,created_by,expires_at)
         VALUES('192.0.2.0/24'::inet,'Script',$1,clock_timestamp()+INTERVAL '1 day')",
    )
    .bind(owner)
    .execute(&f.db.pool)
    .await?;
    state.network_bans().refresh(&f.db.pool).await?;

    let mut preflight = Request::builder()
        .method("OPTIONS")
        .uri("/v1/me/avatar")
        .header("x-real-ip", "192.0.2.7")
        .header("origin", "https://permesi.dev")
        .header("access-control-request-method", "DELETE")
        .body(Body::empty())?;
    let proxy = std::net::SocketAddr::from(([10, 0, 0, 1], 443));
    preflight
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(proxy));
    let answer = router.clone().oneshot(preflight).await?;
    assert_eq!(answer.status(), StatusCode::OK);
    let body = to_bytes(answer.into_body(), 4096).await?;
    assert_eq!(body.len(), 0);

    let refused = visit(&router, "DELETE", "/v1/me/avatar", "192.0.2.7", "1").await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn a_ban_refuses_every_route_but_the_health_checks() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let owner = user(pool).await?;
    let (router, state) = served(&f).await?;
    for (target, asn) in [(Some("192.0.2.0/24"), None), (None, Some(64500_i64))] {
        sqlx::query(
            "INSERT INTO network_bans(network,asn,reason,created_by,expires_at)
             VALUES($1::inet,$2,'Script',$3,clock_timestamp()+INTERVAL '1 day')",
        )
        .bind(target)
        .bind(asn)
        .bind(owner)
        .execute(pool)
        .await?;
    }
    // Known to the database only, so still allowed.
    let status = visit(&router, "GET", "/v1/auth/session", "192.0.2.7", "1")
        .await?
        .status();
    assert_ne!(status, StatusCode::FORBIDDEN);
    state.network_bans().refresh(pool).await?;

    for (ip, asn) in [("192.0.2.7", "1"), ("198.51.100.7", "64500")] {
        for (method, path) in [
            ("GET", "/v1/auth/session"),
            ("GET", "/jwks.json"),
            ("GET", "/authorize"),
            ("GET", "/no-such-route"),
        ] {
            let response = visit(&router, method, path, ip, asn).await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get("cache-control")
                    .map(axum::http::HeaderValue::as_bytes),
                Some(&b"no-store"[..])
            );
            // The console can read the reason. No other script may read `/authorize`, as ever.
            assert_eq!(
                response
                    .headers()
                    .contains_key("access-control-allow-origin"),
                path != "/authorize",
                "{path}"
            );
            let body = to_bytes(response.into_body(), 4096).await?;
            let body: Value = serde_json::from_slice(&body)?;
            assert_eq!(body.pointer("/error/code"), Some(&json!("network_banned")));
        }
        for path in ["/token", "/revoke", "/introspect"] {
            let counted = || super::super::network_bans::BANNED_REQUESTS.value([]);
            let before = counted();
            let response = visit(&router, "POST", path, ip, asn).await?;
            assert!(counted() > before);
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = to_bytes(response.into_body(), 4096).await?;
            assert_eq!(
                serde_json::from_slice::<Value>(&body)?,
                json!({"error":"access_denied"})
            );
        }
        for path in ["/live", "/ready", "/health", "/"] {
            let status = visit(&router, "GET", path, ip, asn).await?.status();
            assert_ne!(status, StatusCode::FORBIDDEN, "{path}");
        }
    }
    // The address a client claims for itself is not the one that counts.
    let status = visit(&router, "GET", "/v1/auth/session", "198.51.100.7", "1")
        .await?
        .status();
    assert_ne!(status, StatusCode::FORBIDDEN);

    // Unreadable bans stay in force, and an ended one stops without a refresh.
    sqlx::query("ALTER TABLE network_bans RENAME TO unavailable")
        .execute(pool)
        .await?;
    assert!(state.network_bans().refresh(pool).await.is_err());
    let status = visit(&router, "GET", "/v1/auth/session", "192.0.2.7", "1")
        .await?
        .status();
    assert_eq!(status, StatusCode::FORBIDDEN);
    sqlx::query("ALTER TABLE unavailable RENAME TO network_bans")
        .execute(pool)
        .await?;
    sqlx::query("UPDATE network_bans SET expires_at=clock_timestamp()+INTERVAL '1 second'")
        .execute(pool)
        .await?;
    state.network_bans().refresh(pool).await?;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let status = visit(&router, "GET", "/v1/auth/session", "192.0.2.7", "1")
        .await?
        .status();
    assert_ne!(status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn only_an_elevated_operator_bans_and_never_themselves() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let (state, _, router) = f.served_behind_proxy()?;
    let (_, cookie) = operator(pool).await?;
    let ordinary = user(pool).await?;
    let ordinary = storage::insert_session(pool, ordinary, 3600).await?;
    let own = "203.0.113.5";
    for caller in [&ordinary, &cookie] {
        let (status, _) = change(&router, caller, own, ban("192.0.2.0/24")).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(events(pool).await?, Vec::<String>::new());
    elevate(&router, &cookie).await?;

    for (target, expected) in [
        (own, StatusCode::CONFLICT),
        ("203.0.0.0/16", StatusCode::CONFLICT),
        ("AS64999", StatusCode::CONFLICT),
        // The trusted proxy is 10.0.0.0/24: inside it, around it.
        ("10.0.0.7", StatusCode::CONFLICT),
        ("10.0.0.0/16", StatusCode::CONFLICT),
        ("192.0.0.0/8", StatusCode::UNPROCESSABLE_ENTITY),
        ("everyone", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let (status, _) = change(&router, &cookie, own, ban(target)).await?;
        assert_eq!(status, expected, "{target}");
    }
    for days in [0, 366] {
        let mut wrong = ban("192.0.2.0/24");
        if let Some(value) = wrong.get_mut("days") {
            *value = json!(days);
        }
        let (status, _) = change(&router, &cookie, own, wrong).await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(events(pool).await?.is_empty(), "a refused ban left a trace");

    // The replica that made the change enforces it at once, and lifts it at once.
    let client = crate::api::handlers::auth::Client::at("192.0.2.7");
    let (status, bans) = change(&router, &cookie, own, ban("192.0.2.9/24")).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bans.pointer("/0/target"), Some(&json!("192.0.2.0/24")));
    assert_eq!(bans.pointer("/0/reason"), Some(&json!("Script")));
    assert!(state.network_bans().covers(&client));
    // Again: replaced, not doubled.
    let (_, bans) = change(&router, &cookie, own, ban("192.0.2.0/24")).await?;
    assert_eq!(bans.as_array().map(Vec::len), Some(1));
    let lift = json!({"change":"lift_ban","target":"192.0.2.0/24"});
    let (status, bans) = change(&router, &cookie, own, lift.clone()).await?;
    assert_eq!((status, bans), (StatusCode::OK, json!([])));
    assert!(!state.network_bans().covers(&client));
    let (status, _) = change(&router, &cookie, own, lift).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(events(pool).await?, ["ban", "ban", "lift_ban"]);

    // A full list refuses one more and keeps what it has.
    sqlx::query(
        "INSERT INTO network_bans(asn,reason,created_by,expires_at)
         SELECT n,'Many',(SELECT user_id FROM platform_operators LIMIT 1),clock_timestamp()+INTERVAL '1 day'
         FROM generate_series(1,1000) n",
    )
    .execute(pool)
    .await?;
    let (status, _) = change(&router, &cookie, own, ban("192.0.2.0/24")).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = change(&router, &cookie, own, ban("AS7")).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "an existing ban can still be renewed"
    );
    Ok(())
}

#[tokio::test]
async fn cleanup_ends_bans_and_forgets_their_address() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let owner = user(pool).await?;
    sqlx::query(
        "INSERT INTO network_bans(network,reason,created_by,created_at,expires_at) VALUES
         ('192.0.2.0/24','Old',$1,NOW()-INTERVAL '2 days',NOW()-INTERVAL '1 day'),
         ('198.51.100.0/24','Now',$1,NOW(),NOW()+INTERVAL '1 day')",
    )
    .bind(owner)
    .execute(pool)
    .await?;
    // The raise that followed on the same network is not what ended the ban.
    sqlx::query(
        "INSERT INTO network_limit_events(change,network,ends_at,actor_id,created_at) VALUES
         ('ban','192.0.2.0/24',NOW()+INTERVAL '90 days',$1,NOW()-INTERVAL '60 days'),
         ('remove','192.0.2.0/24',NULL,$1,NOW()-INTERVAL '40 days'),
         ('ban','203.0.113.0/24',NOW()+INTERVAL '90 days',$1,NOW()-INTERVAL '60 days'),
         ('lift_ban','203.0.113.0/24',NULL,$1,NOW()-INTERVAL '40 days')",
    )
    .bind(owner)
    .execute(pool)
    .await?;
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(pool)
        .await?;
    let left: Vec<String> = sqlx::query_scalar("SELECT network::text FROM network_bans")
        .fetch_all(pool)
        .await?;
    assert_eq!(left, ["198.51.100.0/24"]);
    let readable: Vec<String> = sqlx::query_scalar(
        "SELECT change || ' ' || network FROM network_limit_events WHERE network IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(readable, ["ban 192.0.2.0/24"]);
    Ok(())
}
