//! API entrypoint and router configuration for Genesis.
//!
//! This module coordinates the server lifecycle, including database connectivity,
//! background task management (OpenBao renewals), and TLS serving.
//!
//! The server runs until SIGTERM/SIGINT or a fail-closed `ShutdownSignal` from
//! the OpenBao renewers starts a drain bounded by `shutdown::DRAIN_TIMEOUT`. A
//! platform-requested stop returns `Ok`; a fail-closed stop returns an error so
//! the supervisor restarts the process with fresh credentials.

use crate::{
    api::handlers::{health, root},
    cli::globals::GlobalArgs,
    openbao, tls,
};
use anyhow::{Context, Result};
use axum::{
    Router,
    http::Method,
    routing::{get, options},
};
use service_utils::{
    api_error, counters,
    database::{self, Logins, PoolConfig},
    http_limits::HttpLimits,
    http_metrics::HttpMetrics,
    metrics_listener,
    openbao::rotate::{self, Login, Rotation},
    request_id, shutdown,
};
use std::{future::IntoFuture, sync::Arc, time::Duration};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use tower_http::cors::{Any, CorsLayer};
use tracing::info;
use utoipa_axum::router::OpenApiRouter;

// OpenAPI router wiring and route registration live in openapi.rs.
mod admission;
mod handlers;
mod openapi;
pub mod peer;
mod signing;
mod state;

pub use openapi::openapi;
pub use state::AppState;

/// Build the API router with all documented routes registered.
///
/// The router still needs its [`AppState`]; `new` supplies it with `with_state`.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    openapi::api_router()
}

/// What the routes need beyond the listener and the database: all of it validated CLI
/// configuration, none of it read from the environment at request time.
pub struct Settings {
    /// Budget for each of the public `/token` and `/paserk.json` routes.
    pub public_limits: service_utils::work_limit::Limits,
    /// Published Transit version that signs new admission tokens.
    pub signing_version: u32,
    /// `iss` of every admission token.
    pub admission_issuer: String,
    /// `aud` of every admission token.
    pub admission_audience: String,
    /// Which peers may supply the forwarded client address and country.
    pub metadata: peer::RequestMetadataPolicy,
    /// Request, header-read and shutdown-drain deadlines.
    pub http: HttpLimits,
    /// Where Prometheus reads the metrics; nothing listens without it.
    pub metrics_addr: Option<metrics_listener::MetricsAddr>,
    /// How to get new OpenBao credentials while running.
    pub openbao_login: Login,
}

/// Initialize and start the Genesis server.
///
/// # Errors
/// Returns an error if database connectivity fails, OpenBao initialization fails,
/// or the TLS server fails to start.
pub async fn new(
    listen: tls::ListenAddr,
    socket_path: Option<String>,
    database: service_utils::database::ConnectionTarget,
    pool_config: PoolConfig,
    settings: Settings,
    globals: &GlobalArgs,
) -> Result<()> {
    let Settings {
        public_limits,
        signing_version,
        admission_issuer,
        admission_audience,
        metadata,
        http,
        metrics_addr,
        openbao_login,
    } = settings;
    let (shutdown_tx, rx) = mpsc::unbounded_channel();

    let logins = Logins::default();
    let pool = pool_config
        .connect_with_logins(database, env!("CARGO_PKG_NAME"), &logins)
        .await?;
    // Keep the OpenBao credentials valid; asks for a shutdown when that is impossible.
    rotate::keep(
        globals,
        shutdown_tx.clone(),
        Rotation {
            login: openbao_login,
            database_role: "genesis",
            pool: pool.clone(),
            logins,
        },
    )?;

    check_schema(&pool).await?;

    let admission = Arc::new(
        admission::AdmissionSigner::new(
            globals,
            signing_version,
            admission_issuer,
            admission_audience,
        )
        .await?,
    );

    let signer = Arc::clone(&admission);
    let observation =
        service_utils::health::Observation::monitor(pool.clone(), shutdown_tx.clone(), move || {
            let signer = Arc::clone(&signer);
            async move { signer.can_sign().await }
        });
    let metadata = Arc::new(metadata);
    let proxies = Arc::clone(&metadata);
    let requests = HttpMetrics::new("genesis");
    let app = requests.observe(build_router(
        AppState {
            public_budget: Arc::new(service_utils::work_limit::Budget::new(public_limits)),
            key_budget: Arc::new(service_utils::work_limit::Budget::new(public_limits)),
            observation,
            admission,
            metadata,
            shutdown: shutdown_tx,
            pool: pool.clone(),
        },
        http,
    ));
    let stop = CancellationToken::new();
    let reader = metrics_addr.map(|addr| {
        let pool = pool.clone();
        let render: metrics_listener::Render = Arc::new(move |out| {
            requests.render(out)?;
            metrics_listener::render_pool(out, "genesis", &pool)?;
            service_utils::work_limit::REQUEST_WAITS.render(out, "genesis")?;
            counters::render_openbao(out, "genesis")
        });
        tokio::spawn(metrics_listener::serve(addr, render, stop.child_token()))
    });

    let served = match socket_path {
        Some(path) => serve_socket(app, path, rx, http.drain_timeout()).await,
        None => serve_tls(app, listen, rx, http, proxies).await,
    };
    stop.cancel();
    if let Some(reader) = reader {
        shutdown::stop_worker("metrics", reader).await;
    }
    database::close(&pool).await;

    served
}

/// The revision `db/sql/01_genesis.sql` records. Raise both with the first schema change after a
/// release.
const SCHEMA_REVISION: i32 = 1;

/// Refuses a database whose schema is older than this version. Otherwise the service would report
/// ready and then fail to issue tokens.
async fn check_schema(pool: &sqlx::PgPool) -> Result<()> {
    let recorded: bool = sqlx::query_scalar(
        "SELECT COALESCE(has_table_privilege(to_regclass('public.schema_revisions'),'SELECT'),false)",
    )
    .fetch_one(pool)
    .await
    .context("Failed to read the schema revision")?;
    let revision: Option<i32> = if recorded {
        sqlx::query_scalar("SELECT max(revision) FROM public.schema_revisions")
            .fetch_one(pool)
            .await
            .context("Failed to read the schema revision")?
    } else {
        None
    };
    anyhow::ensure!(
        revision >= Some(SCHEMA_REVISION),
        "the database schema has revision {}, this version needs {SCHEMA_REVISION}: stop Genesis and apply db/sql/upgrade_genesis.sql, or db/sql/01_genesis.sql if the database is still empty",
        revision.map_or_else(|| "none".to_owned(), |revision| revision.to_string())
    );
    Ok(())
}

/// Assemble the served router: documented routes, `/`, `OPTIONS /health`, the JSON
/// error envelope, CORS, shared state, and request correlation (outermost).
///
/// Every route is registered before layering so `/` and `OPTIONS /health` get the
/// same layers as the documented routes, and error responses carry CORS headers. The
/// request deadline sits inside the envelope, so its `503` is a JSON error too.
fn build_router(state: AppState, http: HttpLimits) -> Router {
    let cors = CorsLayer::new()
        // allow `GET` and `POST` when accessing the resource
        .allow_methods([Method::GET, Method::POST])
        // allow requests from any origin
        .allow_origin(Any)
        // Tells the console how long to wait after a refusal.
        .expose_headers([axum::http::header::RETRY_AFTER]);

    let (router, _openapi) = router().split_for_parts();
    let app = api_error::with_error_envelope(
        http.bound_requests(
            router
                .route("/", get(root::root))
                .route("/health", options(health::health))
                .route_layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    limit_public_work,
                )),
        ),
    )
    .layer(cors)
    .with_state(state);
    request_id::with_request_correlation(app)
}

/// Shed work before invoking handlers, acquiring a database connection or signing.
/// Route selection uses the router's matched path, independent of caller headers.
async fn limit_public_work(
    axum::extract::State(state): axum::extract::State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or("", |p| p.as_str());
    let budget = match path {
        "/token" => &state.public_budget,
        // Permesi fetches the keys to verify tokens; minting must not be able to block that.
        "/paserk.json" => &state.key_budget,
        _ => return next.run(request).await,
    };
    let peer = peer::Peer::of(request.extensions());
    let client = state.metadata.client_address(peer, request.headers());
    // The request deadline ends a wait too, and usually so does a caller that goes away.
    let Some(_permit) = budget.enter_or_wait(client).await else {
        tracing::debug!(route = path, "public work rejected");
        return (
            [("Cache-Control", "no-store"), ("Retry-After", "1")],
            api_error::ApiError::from_status(axum::http::StatusCode::TOO_MANY_REQUESTS),
        )
            .into_response();
    };
    next.run(request).await
}

/// Serve the API over a Unix socket, cleaning up the socket file on shutdown.
///
/// SIGTERM/SIGINT and fail-closed signals both drain for at most `drain`, less if a
/// further signal arrives; only a fail-closed signal is returned as an error.
///
/// # Errors
/// Returns an error if the socket cannot be created, permissions cannot be set,
/// the server fails, or a fail-closed shutdown signal is received.
async fn serve_socket(
    app: Router,
    path: String,
    mut shutdown_rx: mpsc::UnboundedReceiver<openbao::renew::ShutdownSignal>,
    drain: Duration,
) -> Result<()> {
    let path = std::path::PathBuf::from(path);
    let (listener, socket_file) = service_utils::unix_socket::bind(&path).await?;

    let shutdown_reason = Arc::new(Mutex::new(None));
    let drain_started = CancellationToken::new();

    info!("Listening on unix:{}", path.display());
    // The marker tells the metadata policy this request came through the socket, whose
    // only possible peer is a same-host process allowed to open it.
    let cutoff = shutdown::Cutoff::new();
    let app = cutoff.guard(app.layer(axum::Extension(peer::UnixPeer)));
    let socket_server = axum::serve(listener, app).with_graceful_shutdown({
        let drain_started = drain_started.clone();
        async move { drain_started.cancelled().await }
    });
    // Start draining while keeping the renewal channel available for shorter deadlines.
    let drain_deadline = async {
        let reason = shutdown::requested(&mut shutdown_rx).await;
        *shutdown_reason.lock().await = reason;
        drain_started.cancel();
        let reason = shutdown::drain_ended(drain, &mut shutdown_rx, reason).await;
        *shutdown_reason.lock().await = reason;
    };
    let served = tokio::select! {
        result = socket_server.into_future() => result.context("Unix socket server failed"),
        () = drain_deadline => Ok(()),
    };
    // axum's connection tasks outlive the server future dropped above. Abandon the
    // requests still in a handler, so none runs on into worker and pool shutdown.
    cutoff.cut();

    socket_file.remove();
    served?;
    if let Some(signal) = shutdown_reason.lock().await.take() {
        return Err(signal.into());
    }
    Ok(())
}

/// Serve the API over TLS using OpenBao-issued certificates.
///
/// Without `--listen-addr` the listener prefers a dual-stack IPv6 socket so one bind can accept both
/// IPv6 and IPv4 traffic. Hosts without usable IPv6 support fall back to an
/// IPv4 wildcard listener.
///
/// SIGTERM/SIGINT and fail-closed signals both start a graceful drain bounded by the
/// configured drain time, and cut short by a further signal; only a fail-closed signal
/// is returned as an error. A connection that does not deliver a request within the
/// header read timeout is closed.
///
/// # Errors
/// Returns an error if TLS configuration or the server fails to start, or a
/// fail-closed shutdown signal is received.
async fn serve_tls(
    app: Router,
    listen: tls::ListenAddr,
    mut shutdown_rx: mpsc::UnboundedReceiver<openbao::renew::ShutdownSignal>,
    http: HttpLimits,
    proxies: Arc<peer::RequestMetadataPolicy>,
) -> Result<()> {
    let rustls_config = tls::load_server_config()?;
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(rustls_config));
    let (listener, listen_addr) = listen.bind()?;
    let handle = axum_server::Handle::new();

    let shutdown_reason = Arc::new(Mutex::new(None));
    let cutoff = shutdown::Cutoff::new();
    let app = cutoff.guard(app);

    tokio::spawn({
        let handle = handle.clone();
        let shutdown_reason = shutdown_reason.clone();
        async move {
            let reason = shutdown::requested(&mut shutdown_rx).await;
            *shutdown_reason.lock().await = reason;
            handle.graceful_shutdown(None);
            let reason =
                shutdown::drain_ended(http.drain_timeout(), &mut shutdown_rx, reason).await;
            *shutdown_reason.lock().await = reason;
            // The drain is over: abandon what is still in a handler, then close.
            cutoff.cut();
            handle.shutdown();
        }
    });

    let tls_paths = crate::tls::runtime_paths()?;
    info!(
        "TLS enabled; bundle loaded from {}",
        tls_paths.pem_bundle_path().display()
    );
    info!("Listening on https://{listen_addr}");

    let server = axum_server::from_tcp_rustls(listener, tls_config)
        .context("Failed to configure TLS server from pre-bound TCP listener")?;
    http.bound_connections(server, move |peer| {
        proxies.trusts(peer::Peer {
            address: Some(peer),
            unix: false,
        })
    })
    .handle(handle)
    // The peer address decides whether forwarded metadata is accepted.
    .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
    .await?;

    if let Some(signal) = shutdown_reason.lock().await.take() {
        return Err(signal.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::serve_socket;
    use crate::openbao::renew::ShutdownSignal;
    use anyhow::{Context, Result};
    use axum::Router;
    use std::fs;
    use tokio::{
        sync::mpsc,
        time::{Duration, sleep, timeout},
    };
    use ulid::Ulid;

    /// Tests that listen for OS signals share the process: a SIGTERM sent by one
    /// reaches every listener, so they must not overlap.
    static OS_SIGNAL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const DRAIN: Duration = Duration::from_secs(20);

    /// A request that never finishes holds its connection open. The drain then lasts as
    /// long as configured and no longer, where it used to be a fixed 30 seconds. When it
    /// ends the request is abandoned: its handler used to live on in the server's
    /// connection task and could finish, and answer, after the service had moved on to
    /// stopping its workers and closing the pool.
    #[tokio::test]
    async fn serve_socket_stops_waiting_for_a_stuck_request_at_the_drain_limit() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            sync::Notify,
        };
        struct OnDrop(Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let dir = std::env::temp_dir().join(format!("genesis-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("genesis.sock");
        let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (dropped, completed) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let app = Router::new().route(
            "/stuck",
            axum::routing::get({
                let (entered, release) = (entered.clone(), release.clone());
                let (dropped, completed) = (dropped.clone(), completed.clone());
                move || async move {
                    let _abandoned = OnDrop(dropped);
                    entered.notify_one();
                    release.notified().await;
                    completed.store(true, Ordering::SeqCst);
                    "done"
                }
            }),
        );

        let (tx, rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(serve_socket(
            app,
            socket_path.to_string_lossy().to_string(),
            rx,
            Duration::from_secs(1),
        ));
        timeout(Duration::from_secs(2), async {
            while !socket_path.exists() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("the socket never appeared")?;
        let mut client = tokio::net::UnixStream::connect(&socket_path).await?;
        client
            .write_all(b"GET /stuck HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .context("the request never reached its handler")?;

        let started = std::time::Instant::now();
        let expiry = tokio::time::Instant::now() + Duration::from_mins(1);
        let _ = tx.send(ShutdownSignal::TokenRenewalFailed(Some(expiry)));
        let result = timeout(Duration::from_secs(10), server)
            .await
            .context("the server kept draining past its limit")??;
        assert!(
            result.is_err(),
            "a fail-closed stop is reported as an error"
        );
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
            "the drain lasted {waited:?}"
        );

        // The handler is dropped at the cutoff. Letting it go on afterwards changes
        // nothing: it no longer exists, and the caller is not told it succeeded.
        timeout(Duration::from_secs(5), async {
            while !dropped.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("the handler outlived the drain limit")?;
        release.notify_one();
        let mut reply = Vec::new();
        let _ = timeout(Duration::from_secs(2), client.read_to_end(&mut reply)).await;
        let reply = String::from_utf8_lossy(&reply);
        assert!(!completed.load(Ordering::SeqCst), "the handler finished");
        assert!(
            !reply.contains("200 OK") && !reply.contains("done"),
            "the caller got the handler's answer: {reply}"
        );
        drop(client);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serve_socket_returns_error_on_shutdown_signal() -> Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let dir = std::env::temp_dir().join(format!("genesis-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("genesis.sock");

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            let _ = tx.send(ShutdownSignal::TokenRenewalFailed(None));
        });

        let result = serve_socket(
            Router::new(),
            socket_path.to_string_lossy().to_string(),
            rx,
            DRAIN,
        )
        .await;
        assert!(result.is_err(), "expected shutdown error");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serve_socket_exits_cleanly_on_sigterm() -> Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        // Hold a SIGTERM listener so the signal can never use the default action
        // and kill the test binary, even before the server installs its own.
        let _guard = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let dir = std::env::temp_dir().join(format!("genesis-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("genesis.sock");
        let socket_path_wait = socket_path.clone();

        let (_tx, rx) = mpsc::unbounded_channel::<ShutdownSignal>();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(1), async {
                while !socket_path_wait.exists() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            // Let the server poll its shutdown future so its handler is registered.
            sleep(Duration::from_millis(100)).await;
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &std::process::id().to_string()])
                .status();
        });

        let result = timeout(
            Duration::from_secs(5),
            serve_socket(
                Router::new(),
                socket_path.to_string_lossy().to_string(),
                rx,
                DRAIN,
            ),
        )
        .await
        .context("server did not stop after SIGTERM")?;
        assert!(
            result.is_ok(),
            "SIGTERM must be a clean shutdown: {result:?}"
        );
        assert!(
            !socket_path.exists(),
            "expected socket file to be removed on shutdown"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serve_socket_removes_file_on_shutdown() -> Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let dir = std::env::temp_dir().join(format!("genesis-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("genesis.sock");
        let socket_path_wait = socket_path.clone();

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(1), async {
                while !socket_path_wait.exists() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            let _ = tx.send(ShutdownSignal::TokenRenewalFailed(None));
        });

        let result = serve_socket(
            Router::new(),
            socket_path.to_string_lossy().to_string(),
            rx,
            DRAIN,
        )
        .await;
        assert!(result.is_err(), "expected shutdown error");
        assert!(
            !socket_path.exists(),
            "expected socket file to be removed on shutdown"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Neither minting nor key delivery can be used up from one address, and a forwarded
    /// address from a peer that is no trusted proxy brings no fresh share. The console may read
    /// how long to wait, and the metrics count the refusals.
    #[tokio::test]
    async fn served_router_keeps_both_routes_for_other_clients_during_a_flood() -> Result<()> {
        use service_utils::work_limit::{Budget, Limits};
        use std::{net::SocketAddr, sync::Arc};
        let budget = || Ok::<_, anyhow::Error>(Arc::new(Budget::new(Limits::new(16, 16, 16)?)));
        let (shutdown, _signals) = mpsc::unbounded_channel();
        let state = super::AppState {
            public_budget: budget()?,
            key_budget: budget()?,
            observation: service_utils::health::Observation::default(),
            admission: Arc::new(super::admission::tests::test_signer()?),
            metadata: Arc::new(super::peer::RequestMetadataPolicy::new(
                "x-forwarded-for",
                "x-country",
                Vec::new(),
                false,
            )?),
            shutdown,
            pool: sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://localhost/genesis")?,
        };
        let http = service_utils::http_limits::HttpLimits::new(
            Duration::from_mins(1),
            Duration::from_secs(10),
            DRAIN,
        )?;
        let metrics = super::HttpMetrics::new("genesis");
        let app = metrics
            .observe(super::build_router(state, http))
            .into_make_service_with_connect_info::<SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = |address: [u8; 4]| {
            reqwest::Client::builder()
                .no_proxy()
                .local_address(std::net::IpAddr::from(address))
                .build()
        };
        let (flood, other) = (client([127, 0, 0, 1])?, client([127, 0, 0, 2])?);
        // Without a client ID, minting stops before the database; both count all the same.
        for path in ["/token", "/paserk.json"] {
            let mut refused = 0;
            for claimed in 0..40 {
                let response = flood
                    .get(format!("{base}{path}"))
                    .header("x-forwarded-for", format!("198.51.100.{claimed}"))
                    .send()
                    .await?;
                if response.status() == 429 {
                    refused += 1;
                    let headers = response.headers();
                    assert!(headers.contains_key("retry-after"));
                    let readable = headers.get("access-control-expose-headers");
                    assert_eq!(
                        readable.map(axum::http::HeaderValue::as_bytes),
                        Some(&b"retry-after"[..])
                    );
                }
            }
            assert!(refused > 20, "{path}: only {refused} of 40 refused");
            let response = other.get(format!("{base}{path}")).send().await?;
            assert_ne!(response.status(), 429, "{path}: one client used it up");
            let mut counted = String::new();
            metrics.render(&mut counted)?;
            let line = format!(
                "genesis_http_requests_total{{route=\"{path}\",method=\"GET\",status=\"4xx\"}} "
            );
            assert!(counted.contains(&line), "{counted}");
        }
        server.abort();
        Ok(())
    }

    /// A token request gets the place that becomes free in time instead of a refusal.
    #[tokio::test]
    async fn saturated_minting_serves_a_request_that_waited() -> Result<()> {
        use service_utils::work_limit::{Budget, Limits};
        use std::sync::Arc;
        let limits = Limits::new(16, 16, 1)?.with_waiting(Duration::from_millis(500), 4)?;
        let budget = Arc::new(Budget::new(limits));
        let (shutdown, _signals) = mpsc::unbounded_channel();
        let state = super::AppState {
            public_budget: Arc::clone(&budget),
            key_budget: Arc::new(Budget::new(limits)),
            observation: service_utils::health::Observation::default(),
            admission: Arc::new(super::admission::tests::test_signer()?),
            metadata: Arc::new(super::peer::RequestMetadataPolicy::new(
                "x-forwarded-for",
                "x-country",
                Vec::new(),
                false,
            )?),
            shutdown,
            pool: sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://localhost/genesis")?,
        };
        let http = service_utils::http_limits::HttpLimits::new(
            Duration::from_mins(1),
            Duration::from_secs(10),
            DRAIN,
        )?;
        let app = super::build_router(state, http);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/token", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::builder().no_proxy().build()?;
        let busy = budget.enter().context("missing fixture permit")?;
        let waiter = tokio::spawn(client.get(&url).send());
        sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished(), "refused or served without a place");
        drop(busy);
        assert_ne!(waiter.await??.status(), 429);
        let _busy = budget.enter().context("missing fixture permit")?;
        assert_eq!(client.get(&url).send().await?.status(), 429);
        server.abort();
        Ok(())
    }

    /// 0.7.1 records no revision at all, which must lead to the same clear answer.
    #[tokio::test]
    async fn schema_without_the_current_revision_is_refused() -> Result<()> {
        let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        test_support::genesis::apply_genesis_schema(&postgres).await?;
        let pool = sqlx::PgPool::connect(&postgres.admin_dsn()).await?;
        super::check_schema(&pool).await?;
        for older in [
            "DELETE FROM schema_revisions",
            "DROP TABLE schema_revisions",
        ] {
            sqlx::query(older).execute(&pool).await?;
            let refused = super::check_schema(&pool)
                .await
                .err()
                .map(|e| e.to_string());
            assert!(
                refused.is_some_and(|text| text.contains("upgrade_genesis.sql")),
                "{older}"
            );
        }
        Ok(())
    }
}
