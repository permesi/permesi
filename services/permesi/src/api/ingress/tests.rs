//! Slow, oversized and crowded bodies never reach a handler or occupy its work slot.

use super::{BodyReaders, READERS_PER_CLIENT, read_body_first};
use anyhow::Result;
use axum::{
    Router,
    body::{Body, Bytes, HttpBody},
    http::{Request, StatusCode},
    middleware::from_fn_with_state,
    routing::post,
};
use http_body::Frame;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tower::ServiceExt;

/// A client that sent its headers and then nothing.
struct Stalled;

impl HttpBody for Stalled {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Poll::Pending
    }
}

fn echo(readers: &Arc<BodyReaders>) -> Router {
    Router::new()
        .route("/", post(|body: Bytes| async move { body }))
        .route_layer(from_fn_with_state(Arc::clone(readers), read_body_first))
}

fn send(client: &str, body: Body) -> Result<Request<Body>> {
    Ok(Request::post("/")
        .header("x-permesi-client-ip", client)
        .body(body)?)
}

#[tokio::test]
async fn body_reader_passes_complete_bodies_and_refuses_large_or_stalled_ones() -> Result<()> {
    let readers = Arc::new(BodyReaders::new(8, 8, Duration::from_millis(50)));
    let app = echo(&readers);
    let response = app
        .clone()
        .oneshot(send("192.0.2.1", "12345678".into())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64).await?;
    assert_eq!(body.as_ref(), b"12345678");

    let response = app
        .clone()
        .oneshot(send("192.0.2.1", "123456789".into())?)
        .await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let announced = Request::post("/")
        .header("content-length", "9")
        .body(Body::new(Stalled))?;
    let response = app.clone().oneshot(announced).await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let response = app.oneshot(send("192.0.2.1", Body::new(Stalled))?).await?;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(readers.active.lock().is_ok_and(|active| active.is_empty()));
    Ok(())
}

#[tokio::test]
async fn body_reader_gives_one_client_only_its_share() -> Result<()> {
    let readers = Arc::new(BodyReaders::new(8, 8, Duration::from_mins(1)));
    let app = echo(&readers);
    let mut stalled = tokio::task::JoinSet::new();
    for _ in 0..READERS_PER_CLIENT {
        stalled.spawn(app.clone().oneshot(send("192.0.2.1", Body::new(Stalled))?));
    }
    while readers
        .active
        .lock()
        .is_ok_and(|active| active.values().sum::<usize>() != READERS_PER_CLIENT)
    {
        tokio::task::yield_now().await;
    }
    let crowded = app.clone().oneshot(send("192.0.2.1", "x".into())?).await?;
    assert_eq!(crowded.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(crowded.headers().contains_key("retry-after"));
    let other = app.clone().oneshot(send("192.0.2.2", "x".into())?).await?;
    assert_eq!(other.status(), StatusCode::OK);

    // Disconnected clients give their places back.
    stalled.shutdown().await;
    let after = app.oneshot(send("192.0.2.1", "x".into())?).await?;
    assert_eq!(after.status(), StatusCode::OK);
    Ok(())
}

/// Many client networks can take every place of one surface, but not those of the other.
#[tokio::test]
async fn body_readers_of_one_surface_leave_the_other_working() -> Result<()> {
    let readers = BodyReaders::new(8, 8, Duration::from_mins(1));
    let mut held = Vec::new();
    for client in 0..super::READERS {
        let mut headers = axum::http::HeaderMap::new();
        let address = format!("192.0.2.{}", client / READERS_PER_CLIENT);
        headers.insert("x-permesi-client-ip", address.parse()?);
        held.push(readers.admit(false, &headers));
    }
    assert!(held.iter().all(Option::is_some));
    let mut other = axum::http::HeaderMap::new();
    other.insert("x-permesi-client-ip", "198.51.100.7".parse()?);
    assert!(readers.admit(false, &other).is_none());
    assert!(readers.admit(true, &other).is_some());
    drop(held);
    assert!(readers.admit(false, &other).is_some());
    Ok(())
}

/// The served router with a single work slot: a sender that never finishes must not take it.
#[tokio::test]
async fn served_router_keeps_work_slots_free_of_stalled_bodies() -> Result<()> {
    use service_utils::work_limit::{Budget, Limits};
    let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    let mut state = crate::api::AppState::for_tests(pool)?;
    let single = Limits::new(1024, 1024, 1)?;
    state.management_budget = Arc::new(Budget::new(single));
    state.request_limits = crate::api::request_limits::RequestLimits::new(single, single)?;
    state.avatar_mutation_budget = Arc::new(Budget::new(single));
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let mut stalled = tokio::task::JoinSet::new();
    for path in [
        "/v1/applications",
        "/token",
        "/authorize/consent",
        "/v1/auth/opaque/login/start",
    ] {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::new(Stalled))?;
        stalled.spawn(app.clone().oneshot(request));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        stalled.try_join_next().is_none(),
        "a stalled request was answered"
    );
    for budget in [
        state.management_budget.as_ref(),
        &state.request_limits.protocol,
        &state.request_limits.public,
    ] {
        let slot = budget.enter();
        assert!(slot.is_some(), "a stalled body holds the only work slot");
    }
    // The token endpoints keep the OAuth error format for a body the router refused.
    let request = Request::post("/token")
        .header("content-length", "9999999")
        .body(Body::new(Stalled))?;
    let response = app.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), 1024).await?;
    let failure: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(
        failure.pointer("/error").and_then(|error| error.as_str()),
        Some("invalid_request")
    );
    // Uploads are not read ahead, so an anonymous one has to be refused without its body.
    let upload = Request::put("/v1/me/avatar").body(Body::new(Stalled))?;
    let response = tokio::time::timeout(Duration::from_secs(5), app.oneshot(upload)).await??;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

/// One peer stays one client, whatever address it claims in its own headers.
#[tokio::test]
async fn served_router_counts_body_readers_by_the_real_peer() -> Result<()> {
    let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    let state = crate::api::AppState::for_tests(pool)?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let request = |claimed: usize, peer: &str, body: Body| -> Result<Request<Body>> {
        let mut request = Request::post("/v1/applications")
            .header("x-permesi-client-ip", format!("198.51.100.{claimed}"))
            .header("x-real-ip", format!("198.51.100.{claimed}"))
            .body(body)?;
        let peer: std::net::SocketAddr = peer.parse()?;
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        Ok(request)
    };
    let mut stalled = tokio::task::JoinSet::new();
    for claimed in 0..READERS_PER_CLIENT {
        let request = request(claimed, "192.0.2.9:4000", Body::new(Stalled))?;
        stalled.spawn(app.clone().oneshot(request));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let crowded = request(99, "192.0.2.9:4001", "{}".into())?;
    let response = app.clone().oneshot(crowded).await?;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let other = request(99, "192.0.2.10:4000", "{}".into())?;
    let response = app.oneshot(other).await?;
    assert_ne!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

/// A flood from one client must leave sign-in and every other surface to the rest, whatever
/// address it claims in its own headers.
#[tokio::test]
async fn served_router_keeps_work_for_other_clients_during_a_flood() -> Result<()> {
    let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    // Closed, so that every query fails at once. Waiting for a database that isn't there would
    // slow the flood down until it stays under the limit.
    pool.close().await;
    let state = crate::api::AppState::for_tests(pool)?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let send = |method: &str, path: &str, peer: &str, claimed: usize| {
        let peer: std::net::SocketAddr = peer.parse()?;
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(
                "x-permesi-client-ip",
                format!("198.51.100.{}", claimed % 250),
            )
            .header("x-real-ip", format!("198.51.100.{}", claimed % 250))
            .header("content-type", "application/json")
            .body(Body::from("{}"))?;
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        Ok::<_, anyhow::Error>(app.clone().oneshot(request))
    };
    for (method, path) in [
        ("POST", "/v1/auth/opaque/login/start"),
        ("GET", "/v1/auth/session"),
        ("GET", "/v1/applications"),
        ("GET", "/alice/profile.json"),
        ("GET", "/a/00000000-0000-0000-0000-000000000001"),
        ("PUT", "/v1/me/avatar"),
    ] {
        let mut refused = 0;
        for claimed in 0..400 {
            let response = send(method, path, "192.0.2.1:4000", claimed)?.await?;
            refused += usize::from(response.status() == StatusCode::TOO_MANY_REQUESTS);
        }
        assert!(refused > 0, "{path}: one client was never limited");
        let other = send(method, path, "192.0.2.2:4000", 0)?.await?;
        assert_ne!(
            other.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{path}: one client used up the work of all"
        );
    }
    Ok(())
}
