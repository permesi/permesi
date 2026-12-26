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
    let readers = Arc::new(BodyReaders::new(8, Duration::from_millis(50)));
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
    let readers = Arc::new(BodyReaders::new(8, Duration::from_mins(1)));
    let app = echo(&readers);
    let mut stalled = tokio::task::JoinSet::new();
    for _ in 0..READERS_PER_CLIENT {
        stalled.spawn(app.clone().oneshot(send("192.0.2.1", Body::new(Stalled))?));
    }
    while readers
        .active
        .lock()
        .is_ok_and(|active| active.get("192.0.2.1") != Some(&READERS_PER_CLIENT))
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

/// The served router with a single work slot: a sender that never finishes must not take it.
#[tokio::test]
async fn served_router_keeps_work_slots_free_of_stalled_bodies() -> Result<()> {
    use service_utils::work_limit::{Budget, Limits};
    let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    let mut state = crate::api::AppState::for_tests(pool)?;
    let single = || Ok::<_, anyhow::Error>(Arc::new(Budget::new(Limits::new(1024, 1024, 1)?)));
    state.management_budget = single()?;
    state.protocol_budget = single()?;
    state.public_budget = single()?;
    state.avatar_mutation_budget = single()?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let mut stalled = tokio::task::JoinSet::new();
    for path in [
        "/v1/orgs",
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
        &state.management_budget,
        &state.protocol_budget,
        &state.public_budget,
    ] {
        let slot = budget.enter();
        assert!(slot.is_some(), "a stalled body holds the only work slot");
    }
    // Uploads are not read ahead, so an anonymous one has to be refused without its body.
    let upload = Request::put("/v1/me/avatar").body(Body::new(Stalled))?;
    let response = tokio::time::timeout(Duration::from_secs(5), app.oneshot(upload)).await??;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}
