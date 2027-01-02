//! The opt-in listener that Prometheus reads, separate from the public one.
//!
//! ## Flow Overview
//! 1. The deployment names an address and port. Without one, nothing listens.
//! 2. [`serve`] answers `GET /metrics` with what the service renders from memory, and nothing else.
//! 3. It ends with the service. A failure is logged and never stops the service.
//!
//! Security boundary: the listener has no TLS and asks nobody who they are, so whoever reaches it
//! reads operational numbers. The address must therefore be one that only the monitoring can
//! reach: loopback, or a Pod address behind a network policy. Never publish it. Rendering must not
//! use the database or `OpenBao`, so that reading the metrics cannot be used to cause load there.

use crate::shutdown::WORKER_STOP_TIMEOUT;
use axum::{
    Router,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use sqlx::PgPool;
use std::{
    fmt::{self, Write},
    net::SocketAddr,
    sync::Arc,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

/// An address the deployment chose for the metrics, with a fixed port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricsAddr(SocketAddr);

/// The metrics address has no usable port.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidMetricsAddr;

impl fmt::Display for InvalidMetricsAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("--metrics-addr needs an IP address and a port other than 0")
    }
}

impl std::error::Error for InvalidMetricsAddr {}

impl TryFrom<SocketAddr> for MetricsAddr {
    type Error = InvalidMetricsAddr;

    /// Refuses port 0: the system would pick a port that nobody knows.
    fn try_from(addr: SocketAddr) -> Result<Self, Self::Error> {
        if addr.port() == 0 {
            return Err(InvalidMetricsAddr);
        }
        Ok(Self(addr))
    }
}

/// Writes everything one service reports, in the Prometheus text format, from memory only.
pub type Render = Arc<dyn Fn(&mut String) -> fmt::Result + Send + Sync>;

/// The only route of the listener.
pub fn router(render: Render) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let render = Arc::clone(&render);
            async move { answer(&render) }
        }),
    )
}

fn answer(render: &Render) -> Response {
    let mut body = String::with_capacity(16 * 1024);
    if render(&mut body).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let kind = "text/plain; version=0.0.4; charset=utf-8";
    ([(header::CONTENT_TYPE, kind)], body).into_response()
}

/// Serve the metrics until `stop`. Returns early, with a log line, when it cannot listen.
pub async fn serve(addr: MetricsAddr, render: Render, stop: CancellationToken) {
    if let Err(failure) = listen(addr, render, stop).await {
        error!(address = %addr.0, error = %failure, "The metrics listener is not available");
    }
}

async fn listen(addr: MetricsAddr, render: Render, stop: CancellationToken) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr.0).await?.into_std()?;
    info!(address = %addr.0, "Serving metrics");
    let handle = axum_server::Handle::new();
    let serving = axum_server::from_tcp(listener)?
        .first_request_timeout(WORKER_STOP_TIMEOUT)
        .handle(handle.clone())
        .serve(router(render).into_make_service());
    tokio::pin!(serving);
    tokio::select! {
        biased;
        () = stop.cancelled() => {
            handle.graceful_shutdown(Some(WORKER_STOP_TIMEOUT));
            serving.await
        }
        result = &mut serving => result,
    }
}

/// Append how many database connections this replica holds, uses and may open. Asks only the pool.
///
/// # Errors
/// Fails only when `out` does.
pub fn render_pool(out: &mut impl Write, prefix: &str, pool: &PgPool) -> fmt::Result {
    let open = pool.size();
    let idle = u32::try_from(pool.num_idle()).unwrap_or(open);
    for (name, value) in [
        ("open", open),
        ("in_use", open.saturating_sub(idle)),
        ("max", pool.options().get_max_connections()),
    ] {
        writeln!(
            out,
            "# TYPE {prefix}_db_connections_{name} gauge\n{prefix}_db_connections_{name} {value}"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn metrics_addr_needs_a_port() -> Result<()> {
        assert_eq!(
            MetricsAddr::try_from("127.0.0.1:0".parse::<SocketAddr>()?),
            Err(InvalidMetricsAddr)
        );
        for good in ["127.0.0.1:9899", "[::1]:9899", "0.0.0.0:9899"] {
            assert!(MetricsAddr::try_from(good.parse::<SocketAddr>()?).is_ok());
        }
        Ok(())
    }

    #[tokio::test]
    async fn metrics_router_serves_one_route() -> Result<()> {
        let app = router(Arc::new(|out| out.write_str("up 1\n")));
        for (uri, status) in [("/metrics", 200), ("/", 404), ("/health", 404)] {
            let request = Request::builder().uri(uri).body(Body::empty())?;
            assert_eq!(app.clone().oneshot(request).await?.status(), status);
        }
        let request = Request::builder().uri("/metrics").body(Body::empty())?;
        let body = to_bytes(app.oneshot(request).await?.into_body(), 1024).await?;
        assert_eq!(&body[..], b"up 1\n");
        Ok(())
    }

    #[tokio::test]
    async fn metrics_pool_gauges_need_no_database() -> Result<()> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(7)
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")?;
        let mut out = String::new();
        render_pool(&mut out, "test", &pool)?;
        assert!(out.contains("\ntest_db_connections_in_use 0\n"), "{out}");
        assert!(out.contains("\ntest_db_connections_max 7\n"), "{out}");
        Ok(())
    }

    #[tokio::test]
    async fn metrics_listener_stops_with_the_service() -> Result<()> {
        let held = test_support::port::Held::reserve()?;
        let stop = CancellationToken::new();
        let addr = MetricsAddr::try_from(SocketAddr::from(([127, 0, 0, 1], held.number())))?;
        let running = tokio::spawn(serve(addr, Arc::new(|_| Ok(())), stop.clone()));
        stop.cancel();
        tokio::time::timeout(WORKER_STOP_TIMEOUT * 2, running).await??;
        Ok(())
    }
}
