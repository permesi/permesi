//! Test-only HTTPS issuer gateway over real, private Unix-socket service listeners.
//!
//! The browser sees one stable issuer while the harness selects a bounded replica. This is
//! equivalent to a load balancer, not a product test hook. OPAQUE, OAuth and
//! management traffic all follow that selection and share PostgreSQL state.
//! Genesis admission has its own fixed backend. No request or callback URL is logged.

use crate::{
    error::{Result, Safe},
    tls::{Tls, listener},
    topology::Topology,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_server::{Handle, tls_rustls::RustlsConfig};
use serde_json::json;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;
use tower_http::services::ServeDir;

#[derive(Clone)]
struct Proxy {
    replicas: Vec<reqwest::Client>,
    genesis: reqwest::Client,
    replica: Arc<AtomicUsize>,
    config: Arc<String>,
    assets: Option<ServeDir<tower_http::services::ServeFile>>,
}

/// Owned gateway and callback listeners, with explicit shutdown after every outcome.
pub struct Gateway {
    token_clients: Vec<reqwest::Client>,
    pub origin: String,
    pub callback: String,
    replica: Arc<AtomicUsize>,
    handle: Handle<std::net::SocketAddr>,
    server: JoinHandle<std::io::Result<()>>,
    callback_server: JoinHandle<std::io::Result<()>>,
}

impl Gateway {
    /// Binds loopback once, verifies public TLS, and mounts only the selected compiled Web assets.
    pub async fn start(
        tls: &Tls,
        assets: Option<&Path>,
        topology: &Topology,
        seconds: u64,
    ) -> Result<Self> {
        let bound = listener()?;
        let origin = format!(
            "https://localhost:{}",
            bound.local_addr().safe("Cannot read issuer port.")?.port()
        );
        let callback_listener = listener()?;
        let callback = format!(
            "http://127.0.0.1:{}/callback",
            callback_listener
                .local_addr()
                .safe("Cannot read callback port.")?
                .port()
        );
        let replica = Arc::new(AtomicUsize::new(0));
        let client = |socket: &Path| {
            reqwest::Client::builder()
                .unix_socket(socket)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(seconds))
                .build()
                .safe("Cannot configure private service transport.")
        };
        let config = format!(
            "window.PERMESI_CONFIG = {};",
            json!({"api_base_url":origin,"token_base_url":format!("{origin}/admission"),"client_id":UuidString::ZERO,"opaque_server_id":"auth.permesi.dev"})
        );
        let token_clients = topology
            .replicas
            .iter()
            .map(|socket| client(socket))
            .collect::<Result<Vec<_>>>()?;
        let proxy = Proxy {
            replicas: token_clients.clone(),
            genesis: client(&topology.genesis)?,
            replica: replica.clone(),
            config: Arc::new(config),
            assets: assets.map(|path| {
                ServeDir::new(path).fallback(tower_http::services::ServeFile::new(
                    path.join("index.html"),
                ))
            }),
        };
        let app = Router::new().fallback(forward).with_state(proxy);
        let handle = Handle::new();
        let rustls = RustlsConfig::from_pem(tls.cert.clone(), tls.key.clone())
            .await
            .safe("Cannot configure issuer TLS.")?;
        let serve = axum_server::from_tcp_rustls(bound, rustls.clone())
            .safe("Cannot bind issuer TLS server.")?
            .handle(handle.clone())
            .serve(app.into_make_service());
        let server = tokio::spawn(serve);
        let callback_listener = tokio::net::TcpListener::from_std(callback_listener)
            .safe("Cannot configure callback listener.")?;
        let callback_server = tokio::spawn(async move {
            axum::serve(
                callback_listener,
                Router::new().route("/callback", axum::routing::get(callback_response)),
            )
            .await
        });
        Ok(Self {
            token_clients,
            origin,
            callback,
            replica,
            handle,
            server,
            callback_server,
        })
    }

    /// Restores all Permesi traffic, including password exchanges, to replica A.
    pub fn replica_a(&self) {
        self.replica.store(0, Ordering::SeqCst);
    }

    /// Switches all Permesi traffic; no browser-controlled input can select a replica.
    pub fn replica_b(&self) {
        self.replica.store(1, Ordering::SeqCst);
    }

    /// Selects the third independent runtime process under the same issuer.
    pub fn replica_c(&self) {
        self.replica.store(2, Ordering::SeqCst);
    }

    /// Reports the configured owned sockets, including deliberately unavailable replicas.
    pub fn replica_count(&self) -> usize {
        self.token_clients.len()
    }

    /// Pins a native auth probe to one owned socket, without adding a browser replica selector.
    pub fn replica_client(&self, index: usize) -> Result<&reqwest::Client> {
        self.token_clients
            .get(index)
            .ok_or_else(|| crate::error::Failure::harness("Missing replica client."))
    }

    /// Selects an owned backend; invalid indices fail without changing browser routing.
    pub fn select_replica(&self, index: usize) -> Result<()> {
        crate::error::check(index < self.replica_count(), "Unknown replica index.")?;
        self.replica.store(index, Ordering::SeqCst);
        Ok(())
    }

    /// Pins one native token request to an owned private service socket for a real A/B race.
    /// Browser traffic has no replica selector; issuer and delegated state remain shared.
    pub async fn token_replica(
        &self,
        second: bool,
        fields: &[(&str, &str)],
    ) -> Result<reqwest::Response> {
        self.token_on_replica(usize::from(second), fields).await
    }

    /// Pins a cookie-free request to one owned process; the browser has no selector.
    pub async fn token_on_replica(
        &self,
        replica: usize,
        fields: &[(&str, &str)],
    ) -> Result<reqwest::Response> {
        let client = self.replica_client(replica)?;
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields.iter().copied());
        token_request(client, form.finish()).await
    }

    /// Races exactly the distinct selected sockets and retains every protocol response.
    /// Validate the complete selection before any authority-bearing request is sent;
    /// dropping the join set aborts outstanding client tasks on cancellation or error.
    pub async fn race_tokens(
        &self,
        replicas: &[usize],
        fields: &[(&str, &str)],
    ) -> Result<Vec<reqwest::Response>> {
        let unique = replicas.iter().collect::<std::collections::HashSet<_>>();
        crate::error::check(
            replicas.len() >= 2 && unique.len() == replicas.len(),
            "Token race requires distinct replicas.",
        )?;
        let clients = replicas
            .iter()
            .map(|index| {
                self.token_clients
                    .get(*index)
                    .cloned()
                    .ok_or_else(|| crate::error::Failure::harness("Missing replica client."))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields.iter().copied());
        let body = form.finish();
        let mut tasks = tokio::task::JoinSet::new();
        let start = Arc::new(tokio::sync::Barrier::new(clients.len()));
        for client in clients {
            let body = body.clone();
            let start = start.clone();
            tasks.spawn(async move {
                start.wait().await;
                token_request(&client, body).await
            });
        }
        let mut responses = Vec::new();
        while let Some(response) = tasks.join_next().await {
            responses.push(response.safe("Owned token race task failed.")??);
        }
        Ok(responses)
    }

    /// Shuts down both listeners and waits for owned tasks; cancellation cannot leave detached servers.
    pub async fn stop(&mut self) -> Result<()> {
        self.handle.shutdown();
        self.callback_server.abort();
        (&mut self.server)
            .await
            .safe("Issuer task failed.")?
            .safe("Issuer shutdown failed.")?;
        let _ = (&mut self.callback_server).await;
        Ok(())
    }
}

/// Sends private form bytes without cookies, redirects, retries or diagnostic formatting.
async fn token_request(client: &reqwest::Client, body: String) -> Result<reqwest::Response> {
    client
        .post("http://localhost/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .safe("Owned replica token request failed.")
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.server.abort();
        self.callback_server.abort();
    }
}

struct UuidString;
impl UuidString {
    const ZERO: &'static str = "00000000-0000-0000-0000-000000000000";
}

/// Keeps callback output constant: codes/state are observed through private browser IPC only.
async fn callback_response() -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        "Authorization complete.",
    )
        .into_response()
}

/// Selects the Permesi backend routes; everything else is a frontend asset.
fn permesi_path(path: &str) -> bool {
    path.starts_with("/v1/")
        || path.starts_with("/authorize")
        || matches!(
            path,
            "/.well-known/openid-configuration"
                | "/.well-known/oauth-authorization-server"
                | "/.well-known/jwks.json"
                | "/jwks.json"
                | "/health"
                | "/token"
                | "/userinfo"
                | "/revoke"
                | "/introspect"
        )
}

/// Forwards controlled route prefixes without following Location or emitting access logs.
async fn forward(State(proxy): State<Proxy>, request: Request) -> Response {
    let path = request.uri().path();
    if path == "/client-callback" {
        return callback_response().await;
    }
    if path == "/config.js" {
        return (
            [
                (header::CONTENT_TYPE, "application/javascript"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            proxy.config.as_str().to_owned(),
        )
            .into_response();
    }
    let is_genesis = path.starts_with("/admission/");
    if !is_genesis && !permesi_path(path) {
        let Some(assets) = proxy.assets else {
            return StatusCode::NOT_FOUND.into_response();
        };
        return assets.oneshot(request).await.map_or_else(
            |_| StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            IntoResponse::into_response,
        );
    }
    let client = if is_genesis {
        &proxy.genesis
    } else {
        let Some(client) = proxy.replicas.get(proxy.replica.load(Ordering::SeqCst)) else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        client
    };
    let uri = request
        .uri()
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str);
    let uri = if is_genesis {
        uri.strip_prefix("/admission").unwrap_or("/")
    } else {
        uri
    };
    let destination = format!("http://localhost{uri}");
    let mut outbound = client.request(request.method().clone(), destination);
    // HTTP/2 may split Cookie into several fields. HTTP/1.1 backend adapters
    // must join them; forwarding duplicate fields loses one of the session/binding proofs.
    let cookies = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .map(|value| value.to_str())
        .collect::<std::result::Result<Vec<_>, _>>();
    let Ok(cookies) = cookies else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !cookies.is_empty() {
        outbound = outbound.header(header::COOKIE, cookies.join("; "));
    }
    for (name, value) in request.headers() {
        if !matches!(
            name.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding" | "cookie"
        ) {
            outbound = outbound.header(name, value);
        }
    }
    let Ok(body) = to_bytes(request.into_body(), 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Ok(response) = outbound.body(body).send().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let status = response.status();
    let headers = response.headers().clone();
    let Ok(bytes) = response.bytes().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    for (name, value) in &headers {
        if !matches!(
            name.as_str(),
            "connection" | "content-length" | "transfer-encoding"
        ) {
            response.headers_mut().append(name, value.clone());
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        error::{Result, check},
        files::PrivateDir,
    };

    /// Validate a complete race selection before sending anything, and reach each of five distinct sockets once.
    #[tokio::test]
    async fn native_races_validate_selection_and_reach_every_replica() -> Result<()> {
        let private = PrivateDir::new()?;
        let tls = Tls::new(&private)?;
        let topology = Topology::new(&private.0, 5)?;
        let counts = Arc::new((0..6).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
        let mut servers = Vec::new();
        for (index, socket) in topology
            .replicas
            .iter()
            .chain([&topology.genesis])
            .enumerate()
        {
            let listener =
                tokio::net::UnixListener::bind(socket).safe("Cannot bind race test backend.")?;
            let counts = counts.clone();
            servers.push(tokio::spawn(async move {
                axum::serve(
                    listener,
                    Router::new().fallback(move |request: Request| {
                        let counts = counts.clone();
                        async move {
                            if let Some(count) = counts.get(index) {
                                count.fetch_add(1, Ordering::SeqCst);
                            }
                            let status = if request.headers().contains_key(header::COOKIE)
                                || request.headers().contains_key(header::AUTHORIZATION)
                            {
                                StatusCode::BAD_REQUEST
                            } else {
                                StatusCode::OK
                            };
                            (status, index.to_string())
                        }
                    }),
                )
                .await
            }));
        }
        let mut gateway = Gateway::start(&tls, Some(&private.0), &topology, 2).await?;
        let input = [
            ("grant_type", "authorization_code"),
            ("code", "private-fixture"),
        ];
        for indices in [Vec::new(), vec![0], vec![0, 0], vec![0, 5]] {
            assert!(gateway.race_tokens(&indices, &input).await.is_err());
        }
        assert!(gateway.token_on_replica(5, &input).await.is_err());
        assert!(counts.iter().all(|count| count.load(Ordering::SeqCst) == 0));
        let responses = gateway.race_tokens(&[0, 1, 2, 3, 4], &input).await?;
        assert_eq!(responses.len(), 5);
        let mut labels = std::collections::HashSet::new();
        for response in responses {
            assert_eq!(response.status(), StatusCode::OK);
            labels.insert(
                response
                    .text()
                    .await
                    .safe("Cannot read race test response.")?,
            );
        }
        assert_eq!(labels, (0..5).map(|index| index.to_string()).collect());
        assert!(
            counts
                .iter()
                .take(5)
                .all(|count| count.load(Ordering::SeqCst) == 1)
        );
        assert_eq!(
            counts
                .last()
                .ok_or_else(|| crate::error::Failure::harness("Missing admission counter."))?
                .load(Ordering::SeqCst),
            0
        );
        gateway.select_replica(4)?;
        assert!(gateway.select_replica(5).is_err());
        let body = tls
            .client(2)?
            .get(format!("{}/v1/auth/session", gateway.origin))
            .header("x-replica-index", "0")
            .send()
            .await
            .safe("Cannot probe selected replica.")?
            .text()
            .await
            .safe("Cannot read selected replica response.")?;
        assert_eq!(body, "4");
        gateway.stop().await?;
        for server in servers {
            server.abort();
        }
        Ok(())
    }

    /// Real distinct backends must observe the selected replica for every OPAQUE phase.
    #[tokio::test]
    async fn proxy_routes_password_exchanges_to_selected_replica() -> Result<()> {
        let private = PrivateDir::new()?;
        let mut clients = Vec::new();
        let mut servers = Vec::new();
        for (index, label) in [
            "replica-a",
            "replica-b",
            "replica-c",
            "replica-d",
            "replica-e",
            "genesis",
        ]
        .into_iter()
        .enumerate()
        {
            let socket = private.0.join(index.to_string());
            let listener =
                tokio::net::UnixListener::bind(&socket).safe("Cannot bind test backend.")?;
            servers.push(tokio::spawn(async move {
                axum::serve(
                    listener,
                    Router::new().fallback(move || async move { label }),
                )
                .await
            }));
            clients.push(
                reqwest::Client::builder()
                    .unix_socket(socket)
                    .no_proxy()
                    .build()
                    .safe("Cannot build test transport.")?,
            );
        }
        let genesis = clients
            .pop()
            .ok_or_else(|| crate::error::Failure::harness("Missing test Genesis."))?;
        let proxy =
            Proxy {
                replicas: clients,
                genesis,
                replica: Arc::new(AtomicUsize::new(0)),
                config: Arc::new(String::new()),
                assets: Some(ServeDir::new(&private.0).fallback(
                    tower_http::services::ServeFile::new(private.0.join("index.html")),
                )),
            };
        let mut observed = Vec::new();
        for selected in 0..5 {
            proxy.replica.store(selected, Ordering::SeqCst);
            for path in [
                "/v1/auth/opaque/login/start",
                "/v1/auth/opaque/login/finish",
                "/v1/auth/opaque/reauth/start",
                "/v1/auth/opaque/reauth/finish",
                "/userinfo",
                "/revoke",
                "/introspect",
                "/admission/token",
            ] {
                let request = Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .safe("Cannot build test request.")?;
                let response = forward(State(proxy.clone()), request).await;
                let bytes = to_bytes(response.into_body(), 1024)
                    .await
                    .safe("Cannot read test response.")?;
                observed.push((selected, path, bytes));
            }
        }
        for server in servers {
            server.abort();
        }
        for (selected, path, bytes) in observed {
            let expected = if path.starts_with("/admission/") {
                "genesis"
            } else {
                match selected {
                    0 => "replica-a",
                    1 => "replica-b",
                    2 => "replica-c",
                    3 => "replica-d",
                    _ => "replica-e",
                }
            };
            assert_eq!(
                bytes.as_ref(),
                expected.as_bytes(),
                "Wrong backend for {path}."
            );
        }
        Ok(())
    }

    /// Exercises the actual proxy across HTTP/2-style split cookies and an HTTP/1 Unix backend.
    #[tokio::test]
    async fn proxy_preserves_session_and_binding_cookies() -> Result<()> {
        let private = PrivateDir::new()?;
        let socket = private.0.join("b");
        let listener = tokio::net::UnixListener::bind(&socket).safe("Cannot bind test backend.")?;
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().fallback(|request: Request| async move {
                    request
                        .headers()
                        .get(header::COOKIE)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned()
                }),
            )
            .await
        });
        let client = reqwest::Client::builder()
            .unix_socket(socket)
            .no_proxy()
            .build()
            .safe("Cannot build test transport.")?;
        let proxy =
            Proxy {
                replicas: vec![client.clone(); 3],
                genesis: client,
                replica: Arc::new(AtomicUsize::new(0)),
                config: Arc::new(String::new()),
                assets: Some(ServeDir::new(&private.0).fallback(
                    tower_http::services::ServeFile::new(private.0.join("index.html")),
                )),
            };
        let request = Request::builder()
            .uri("/v1/auth/session")
            .header(header::COOKIE, "__Host-permesi_session=session-proof")
            .header(header::COOKIE, "permesi_oauth_binding=binding-proof")
            .body(Body::empty())
            .safe("Cannot build test request.")?;
        let response = forward(State(proxy), request).await;
        server.abort();
        let bytes = to_bytes(response.into_body(), 1024)
            .await
            .safe("Cannot read test response.")?;
        check(
            bytes.as_ref()
                == b"__Host-permesi_session=session-proof; permesi_oauth_binding=binding-proof",
            "Proxy lost a cookie proof.",
        )
    }
}
