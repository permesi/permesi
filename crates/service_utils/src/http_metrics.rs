//! Request counts and response times of one replica, in the Prometheus text format.
//!
//! ## Flow Overview
//! 1. [`HttpMetrics::observe`] wraps the fully routed router, so it also sees requests that an
//!    inner layer refused, for example a limit (`429`) or the request deadline (`503`).
//! 2. When the response is ready, it adds one to the series of the route, method and status class.
//! 3. [`HttpMetrics::render`] writes what was counted. It reads memory only.
//!
//! Security boundary: labels come from closed sets. The route is the template the router matched,
//! such as `/v1/applications/{app_id}`, never the path a caller sent, and everything unmatched
//! shares one value. A caller can therefore neither put text into the metrics nor add series. The
//! router that serves them must not be the public one.

use crate::request_id::method_name;
use axum::{
    Router,
    extract::{MatchedPath, Request, State},
    middleware::{self, Next},
    response::Response,
};
use std::{
    collections::BTreeMap,
    fmt::{self, Write},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// The route of every request that matched none.
const UNMATCHED: &str = "unmatched";
/// Upper bounds of the response times, with their labels in seconds.
const BUCKETS: [(Duration, &str); 9] = [
    (Duration::from_millis(5), "0.005"),
    (Duration::from_millis(10), "0.01"),
    (Duration::from_millis(25), "0.025"),
    (Duration::from_millis(50), "0.05"),
    (Duration::from_millis(100), "0.1"),
    (Duration::from_millis(250), "0.25"),
    (Duration::from_millis(500), "0.5"),
    (Duration::from_secs(1), "1"),
    (Duration::from_secs(5), "5"),
];

#[derive(Debug, Default)]
struct Route {
    /// Requests by method and first digit of the status.
    requests: BTreeMap<(&'static str, u16), u64>,
    /// How many took at most as long as each bound.
    buckets: [u64; BUCKETS.len()],
    count: u64,
    refused: u64,
    sum: Duration,
}

/// Replica totals without route or method labels. `within` uses [`HttpMetrics::bounds_ms`].
#[derive(Debug, Default)]
pub struct HttpSnapshot {
    /// Completed responses.
    pub requests: u64,
    /// Responses with status 5xx.
    pub failed: u64,
    /// Responses with status 429, a subset of 4xx.
    pub refused: u64,
    /// Cumulative response time buckets, excluding the implicit infinity bucket.
    pub within: [u64; BUCKETS.len()],
}

/// Counts of one replica since it started. The prefix names the service.
#[derive(Debug)]
pub struct HttpMetrics {
    prefix: &'static str,
    routes: Mutex<BTreeMap<String, Route>>,
}

impl HttpMetrics {
    /// Start with no series; a route appears with its first request.
    #[must_use]
    pub fn new(prefix: &'static str) -> Arc<Self> {
        Arc::new(Self {
            prefix,
            routes: Mutex::default(),
        })
    }

    /// Count every request of a fully routed router. Requests the client gave up on are not counted.
    pub fn observe(self: &Arc<Self>, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(Arc::clone(self), count))
    }

    /// Upper bounds of the exported histogram in milliseconds, in bucket order.
    #[must_use]
    pub fn bounds_ms() -> [u64; BUCKETS.len()] {
        BUCKETS.map(|(bound, _)| u64::try_from(bound.as_millis()).unwrap_or(u64::MAX))
    }

    /// Read aggregate totals from the same series used by the Prometheus renderer.
    #[must_use]
    pub fn snapshot(&self) -> HttpSnapshot {
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        let mut total = HttpSnapshot::default();
        for series in routes.values() {
            total.requests += series.count;
            total.failed += series
                .requests
                .iter()
                .filter_map(|((_, class), count)| (*class == 5).then_some(count))
                .sum::<u64>();
            total.refused += series.refused;
            for (bucket, count) in total.within.iter_mut().zip(series.buckets) {
                *bucket += count;
            }
        }
        total
    }

    fn record(&self, route: &str, method: &'static str, status: u16, elapsed: Duration) {
        let mut routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        if !routes.contains_key(route) {
            routes.insert(route.to_owned(), Route::default());
        }
        if let Some(series) = routes.get_mut(route) {
            // From zero, or Prometheus would not see the first errors as an increase.
            series.requests.entry((method, 5)).or_default();
            *series.requests.entry((method, status / 100)).or_default() += 1;
            series.count += 1;
            series.refused += u64::from(status == 429);
            series.sum = series.sum.saturating_add(elapsed);
            for ((bound, _), bucket) in BUCKETS.iter().zip(&mut series.buckets) {
                *bucket += u64::from(elapsed <= *bound);
            }
        }
    }

    /// Append the requests by route, method and status class, and the response times by route.
    ///
    /// # Errors
    /// Fails only when `out` does.
    pub fn render(&self, out: &mut impl Write) -> fmt::Result {
        let prefix = self.prefix;
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        writeln!(out, "# TYPE {prefix}_http_requests_total counter")?;
        for (route, series) in &*routes {
            for ((method, class), count) in &series.requests {
                writeln!(
                    out,
                    "{prefix}_http_requests_total{{route=\"{route}\",method=\"{method}\",status=\"{class}xx\"}} {count}"
                )?;
            }
        }
        writeln!(out, "# TYPE {prefix}_http_request_seconds histogram")?;
        for (route, series) in &*routes {
            let bounds = BUCKETS.iter().map(|(_, label)| *label).zip(series.buckets);
            for (le, count) in bounds.chain([("+Inf", series.count)]) {
                writeln!(
                    out,
                    "{prefix}_http_request_seconds_bucket{{route=\"{route}\",le=\"{le}\"}} {count}"
                )?;
            }
            writeln!(
                out,
                "{prefix}_http_request_seconds_sum{{route=\"{route}\"}} {}\n{prefix}_http_request_seconds_count{{route=\"{route}\"}} {}",
                series.sum.as_secs_f64(),
                series.count
            )?;
        }
        Ok(())
    }
}

async fn count(State(metrics): State<Arc<HttpMetrics>>, request: Request, next: Next) -> Response {
    let route = request.extensions().get::<MatchedPath>().cloned();
    let method = method_name(request.method());
    let started = Instant::now();
    let response = next.run(request).await;
    metrics.record(
        route.as_ref().map_or(UNMATCHED, MatchedPath::as_str),
        method,
        response.status().as_u16(),
        started.elapsed(),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use axum::{
        body::Body,
        http::{Method, StatusCode},
        routing::get,
    };
    use tower::ServiceExt;

    async fn refuse_limited(request: Request, next: Next) -> Response {
        if request.headers().contains_key("x-limited") {
            let mut refused = Response::new(Body::empty());
            *refused.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return refused;
        }
        next.run(request).await
    }

    fn app(metrics: &Arc<HttpMetrics>) -> Router {
        metrics.observe(
            Router::new()
                .route("/things/{id}", get(|| async { "ok" }))
                .route_layer(middleware::from_fn(refuse_limited)),
        )
    }

    async fn send(app: &Router, method: Method, uri: &str, limited: bool) -> Result<StatusCode> {
        let mut request = Request::builder().method(method).uri(uri);
        if limited {
            request = request.header("x-limited", "1");
        }
        Ok(app
            .clone()
            .oneshot(request.body(Body::empty())?)
            .await?
            .status())
    }

    fn rendered(metrics: &HttpMetrics) -> Result<String> {
        let mut out = String::new();
        metrics.render(&mut out)?;
        Ok(out)
    }

    #[tokio::test]
    async fn http_metrics_count_answers_and_refusals_of_inner_layers() -> Result<()> {
        let metrics = HttpMetrics::new("test");
        let app = app(&metrics);
        assert_eq!(send(&app, Method::GET, "/things/1", false).await?, 200);
        assert_eq!(send(&app, Method::GET, "/things/2", false).await?, 200);
        assert_eq!(send(&app, Method::GET, "/things/3", true).await?, 429);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.requests, 3);
        assert_eq!(snapshot.failed, 0);
        assert_eq!(snapshot.refused, 1);
        let text = rendered(&metrics)?;
        for line in [
            "test_http_requests_total{route=\"/things/{id}\",method=\"GET\",status=\"2xx\"} 2",
            "test_http_requests_total{route=\"/things/{id}\",method=\"GET\",status=\"4xx\"} 1",
            "test_http_requests_total{route=\"/things/{id}\",method=\"GET\",status=\"5xx\"} 0",
            "test_http_request_seconds_bucket{route=\"/things/{id}\",le=\"+Inf\"} 3",
            "test_http_request_seconds_count{route=\"/things/{id}\"} 3",
        ] {
            assert!(
                text.lines().any(|found| found == line),
                "no {line} in\n{text}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_metrics_take_no_text_from_callers() -> Result<()> {
        let metrics = HttpMetrics::new("test");
        let app = app(&metrics);
        let purge = Method::from_bytes(b"SECRETMETHOD")?;
        send(&app, purge.clone(), "/things/secret-id", false).await?;
        send(&app, purge, "/secret-path", false).await?;
        let before = rendered(&metrics)?;
        for number in 0..200 {
            let method = Method::from_bytes(format!("SECRET{number}").as_bytes())?;
            send(
                &app,
                method.clone(),
                &format!("/secret-{number}?token=secret"),
                false,
            )
            .await?;
            send(&app, method, &format!("/things/secret%22-{number}"), false).await?;
        }
        let after = rendered(&metrics)?;
        assert_eq!(after.lines().count(), before.lines().count());
        assert!(!after.to_ascii_lowercase().contains("secret"), "{after}");
        assert!(after.contains("route=\"unmatched\",method=\"_OTHER\""));
        Ok(())
    }

    #[test]
    fn http_metrics_buckets_are_cumulative() -> Result<()> {
        let metrics = HttpMetrics::new("test");
        for millis in [1, 5, 60, 60_000] {
            metrics.record("/a", "GET", 200, Duration::from_millis(millis));
        }
        let text = rendered(&metrics)?;
        for (le, count) in [("0.005", 2), ("0.05", 2), ("0.1", 3), ("5", 3), ("+Inf", 4)] {
            let line =
                format!("test_http_request_seconds_bucket{{route=\"/a\",le=\"{le}\"}} {count}");
            assert!(text.contains(&line), "no {line} in\n{text}");
        }
        Ok(())
    }
}
