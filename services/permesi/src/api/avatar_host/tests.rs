use super::*;
use anyhow::{Context, Result};
use axum::{body::Body, http::Request as HttpRequest};
use service_utils::request_id::REQUEST_ID_HEADER;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const AVATARS: &str = "avatars.example.com";
const MAIN: &str = "auth.example.com";
const ID: &str = "6f1c2b7e-0a4d-4c55-9a53-1f2f3c4d5e6f";

/// Application state with a lazy pool: only routes that never reach PostgreSQL may succeed.
fn state(avatar_origin: Option<&str>) -> Result<crate::api::AppState> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://127.0.0.1:1/permesi")?;
    let mut state = crate::api::AppState::for_tests(pool)?;
    if let Some(origin) = avatar_origin {
        let config = crate::public_identity::PublicIdentityConfig::for_tests()
            .with_avatar_origin(AvatarOrigin::parse(origin)?)?;
        state.public_identity = Arc::new(config);
    }
    Ok(state)
}

fn served(avatar_origin: Option<&str>) -> Result<Router> {
    crate::api::build_router(&state(avatar_origin)?, crate::api::test_http_limits()?)
}

async fn status(app: &Router, method: Method, host: &str, path: &str) -> Result<StatusCode> {
    let request = HttpRequest::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host)
        .body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?.status())
}

#[tokio::test]
async fn avatar_host_serves_only_images_and_main_host_serves_none() -> Result<()> {
    let app = served(Some("https://avatars.example.com"))?;
    // An unparsable ID yields the generated image without a database lookup.
    for path in ["/a/x", "/a/x/avatar"] {
        for method in [Method::GET, Method::HEAD] {
            assert_eq!(
                status(&app, method.clone(), AVATARS, path).await?,
                StatusCode::OK,
                "{method} {path}"
            );
            assert_eq!(
                status(&app, method.clone(), MAIN, path).await?,
                StatusCode::NOT_FOUND,
                "{method} {path}"
            );
        }
    }
    for path in [
        "/",
        "/live",
        "/ready",
        "/health",
        "/token",
        "/authorize",
        "/userinfo",
        "/jwks.json",
        "/.well-known/openid-configuration",
        "/v1/auth/session",
        "/v1/me",
        "/v1/me/avatar",
        "/alice/avatar",
        "/alice/profile.json",
        "/alice/vcard",
        &format!("/{ID}/profile.json"),
        &format!("/{ID}/vcard"),
    ] {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ] {
            assert_eq!(
                status(&app, method.clone(), AVATARS, path).await?,
                StatusCode::NOT_FOUND,
                "{method} {path}"
            );
        }
    }
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        assert_eq!(
            status(&app, method, AVATARS, "/a/x").await?,
            StatusCode::NOT_FOUND
        );
    }
    // The main surface keeps its own routes, including for probes that use the pod address.
    assert_eq!(
        status(&app, Method::GET, "10.0.0.7:8443", "/live").await?,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, Method::GET, MAIN, "/v1/me/avatar").await?,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn avatar_host_unset_keeps_one_surface_for_every_host() -> Result<()> {
    let app = served(None)?;
    for host in [MAIN, AVATARS] {
        for path in ["/a/x", "/live"] {
            assert_eq!(
                status(&app, Method::GET, host, path).await?,
                StatusCode::OK,
                "{host} {path}"
            );
        }
    }
    let without_host = HttpRequest::get("/a/x").body(Body::empty())?;
    assert_eq!(app.oneshot(without_host).await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn avatar_host_refusals_are_correlated_and_never_cached() -> Result<()> {
    let app = served(Some("https://avatars.example.com"))?;
    for (host, expected) in [
        ("avatars.example.com:8443", StatusCode::MISDIRECTED_REQUEST),
        ("avatars.example.com.", StatusCode::BAD_REQUEST),
        (
            "avatars.example.com,auth.example.com",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let request = HttpRequest::get("/a/x")
            .header(header::HOST, host)
            .body(Body::empty())?;
        let response = app.clone().oneshot(request).await?;
        assert_eq!(response.status(), expected, "{host}");
        assert!(response.headers().contains_key(REQUEST_ID_HEADER));
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .context("cache policy")?,
            "no-store"
        );
    }
    Ok(())
}

#[test]
fn avatar_host_selection_uses_the_authority_the_protocol_defines() -> Result<()> {
    let origin = AvatarOrigin::parse("https://avatars.example.com")?;
    let choose = |version, uri: &str, hosts: &[&str]| -> Result<_> {
        let mut request = HttpRequest::builder()
            .version(version)
            .uri(uri)
            .header("x-forwarded-host", AVATARS)
            .header("forwarded", "host=avatars.example.com");
        for host in hosts {
            request = request.header(header::HOST, *host);
        }
        Ok(select(&origin, &request.body(Body::empty())?))
    };
    let bad = Err(StatusCode::BAD_REQUEST);
    let (h1, h2) = (Version::HTTP_11, Version::HTTP_2);
    let absolute = "https://avatars.example.com/a/x";

    assert_eq!(
        choose(h1, "/a/x", &["AVATARS.example.com:443"])?,
        Ok(Surface::Avatars)
    );
    // Forwarded host headers never select a surface.
    assert_eq!(choose(h1, "/a/x", &[MAIN])?, Ok(Surface::Main));
    assert_eq!(choose(h1, "/a/x", &[])?, bad);
    assert_eq!(choose(h1, "/a/x", &[AVATARS, AVATARS])?, bad);
    assert_eq!(choose(h1, "/a/x", &[MAIN, AVATARS])?, bad);
    // The absolute-form target wins, but HTTP/1.1 still requires a valid Host.
    assert_eq!(choose(h1, absolute, &[MAIN])?, Ok(Surface::Avatars));
    assert_eq!(choose(h1, absolute, &[])?, bad);
    // HTTP/1.0 has no such requirement, but split mode still needs one authority.
    let h10 = Version::HTTP_10;
    assert_eq!(choose(h10, absolute, &[])?, Ok(Surface::Avatars));
    assert_eq!(choose(h10, "/a/x", &[AVATARS])?, Ok(Surface::Avatars));
    assert_eq!(choose(h10, "/a/x", &[])?, bad);
    // A root dot stays valid for the main hosts and is refused for the avatar host.
    assert_eq!(
        choose(h1, "/live", &["auth.example.com."])?,
        Ok(Surface::Main)
    );
    assert_eq!(choose(h1, "/a/x", &["avatars.example.com."])?, bad);

    assert_eq!(choose(h2, absolute, &[])?, Ok(Surface::Avatars));
    assert_eq!(
        choose(h2, absolute, &["avatars.example.com:443"])?,
        Ok(Surface::Avatars)
    );
    assert_eq!(choose(h2, absolute, &[MAIN])?, bad);
    assert_eq!(choose(h2, "/a/x", &[AVATARS])?, bad);
    Ok(())
}

/// Images keep their public headers and never inherit the credentialed CORS policy.
#[tokio::test]
async fn avatar_host_images_use_public_cors_and_revalidate() -> Result<()> {
    let app = served(Some("https://avatars.example.com"))?;
    let send = |method: Method, etag: Option<header::HeaderValue>| {
        let app = app.clone();
        async move {
            let mut request = HttpRequest::builder()
                .method(method)
                .uri("/a/x")
                .header(header::HOST, AVATARS)
                .header(header::ORIGIN, "https://permesi.dev")
                .header("sec-fetch-site", "cross-site");
            if let Some(etag) = etag {
                request = request.header(header::IF_NONE_MATCH, etag);
            }
            anyhow::Ok(app.oneshot(request.body(Body::empty())?).await?)
        }
    };
    let image = send(Method::GET, None).await?;
    assert_eq!(image.status(), StatusCode::OK);
    let headers = image.headers();
    assert_eq!(
        headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .context("CORS")?,
        "*"
    );
    assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
    let etag = headers.get(header::ETAG).context("ETag")?.clone();
    assert_eq!(
        send(Method::GET, Some(etag)).await?.status(),
        StatusCode::NOT_MODIFIED
    );
    let head = send(Method::HEAD, None).await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert!(
        axum::body::to_bytes(head.into_body(), 1024)
            .await?
            .is_empty()
    );
    Ok(())
}

/// Image traffic exhausts only the avatar budget, and refused requests spend none of it.
#[tokio::test]
async fn avatar_host_keeps_the_avatar_work_budget() -> Result<()> {
    let mut state = state(Some("https://avatars.example.com"))?;
    let limits = service_utils::work_limit::Limits::new(1, 2, 1)?;
    let budget = Arc::new(service_utils::work_limit::Budget::new(limits));
    state.avatar_storage_budget = Arc::clone(&budget);
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    for (method, host, path) in [
        (Method::POST, AVATARS, "/a/x"),
        (Method::GET, AVATARS, "/live"),
        (Method::GET, MAIN, "/a/x"),
    ] {
        assert_eq!(
            status(&app, method, host, path).await?,
            StatusCode::NOT_FOUND
        );
    }
    let permit = budget
        .enter()
        .context("refused requests spent the budget")?;
    for path in ["/a/x", "/a/x/avatar"] {
        assert_eq!(
            status(&app, Method::GET, AVATARS, path).await?,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    assert_eq!(
        status(&app, Method::GET, MAIN, "/live").await?,
        StatusCode::OK
    );
    drop(permit);
    Ok(())
}

/// Requests keep their route on both surfaces, refusals included, and the public router never
/// serves what was counted.
#[tokio::test]
async fn avatar_host_requests_are_counted_by_route() -> Result<()> {
    let state = state(Some("https://avatars.example.com"))?;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    for (host, path) in [
        (MAIN, "/live"),
        (AVATARS, "/a/secret-id"),
        (AVATARS, "/secret-path"),
        (MAIN, "/metrics"),
        ("", "/live"),
    ] {
        status(&app, Method::GET, host, path).await?;
    }
    assert_eq!(
        status(&app, Method::GET, MAIN, "/metrics").await?,
        StatusCode::NOT_FOUND
    );
    let mut text = String::new();
    state.requests.render(&mut text)?;
    for line in [
        "permesi_http_requests_total{route=\"/live\",method=\"GET\",status=\"2xx\"} 1",
        "permesi_http_requests_total{route=\"/a/{public_id}\",method=\"GET\",status=\"2xx\"} 1",
        "permesi_http_requests_total{route=\"/{profile_file}\",method=\"GET\",status=\"4xx\"} 2",
        "permesi_http_requests_total{route=\"unmatched\",method=\"GET\",status=\"4xx\"} 2",
    ] {
        assert!(
            text.lines().any(|found| found == line),
            "no {line} in\n{text}"
        );
    }
    assert!(!text.contains("secret"), "{text}");
    Ok(())
}

/// Both surfaces share one HTTP/2 connection, selected by each request's `:authority`.
#[tokio::test]
async fn avatar_host_split_holds_on_one_http2_connection() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let port = address.port();
    let app = served(Some(&format!("https://{AVATARS}:{port}")))?;
    let server = tokio::spawn(axum_server::from_tcp(listener)?.serve(app.into_make_service()));
    // One handshake: a pooling client would open a connection per authority.
    let stream = tokio::net::TcpStream::connect(address).await?;
    let (mut client, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await?;
    let connection = tokio::spawn(connection);
    for (host, path, expected) in [
        (AVATARS, "/a/x", StatusCode::OK),
        (MAIN, "/a/x", StatusCode::NOT_FOUND),
        (AVATARS, "/live", StatusCode::NOT_FOUND),
        (MAIN, "/live", StatusCode::OK),
    ] {
        let request = HttpRequest::get(format!("http://{host}:{port}{path}")).body(Body::empty())?;
        client.ready().await?;
        let response = client.send_request(request).await?;
        assert_eq!(response.version(), Version::HTTP_2);
        assert_eq!(response.status(), expected, "{host} {path}");
    }
    connection.abort();
    server.abort();
    Ok(())
}

/// The HTTP/1 parser hands repeated and absolute-form authorities to the application.
#[tokio::test]
async fn avatar_host_split_holds_for_raw_http1_requests() -> Result<()> {
    let app = served(Some("https://avatars.example.com"))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    for (head, expected) in [
        ("GET /a/x HTTP/1.1\r\nHost: avatars.example.com", "200"),
        ("GET /a/x HTTP/1.1\r\nHost: auth.example.com", "404"),
        ("GET /live HTTP/1.1\r\nHost: avatars.example.com", "404"),
        ("GET /live HTTP/1.1\r\nHost: auth.example.com", "200"),
        (
            "GET /live HTTP/1.1\r\nHost: auth.example.com\r\nHost: avatars.example.com",
            "400",
        ),
        (
            "GET https://avatars.example.com/live HTTP/1.1\r\nHost: auth.example.com",
            "404",
        ),
        ("GET /live HTTP/1.1", "400"),
    ] {
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        stream
            .write_all(format!("{head}\r\nConnection: close\r\n\r\n").as_bytes())
            .await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        assert_eq!(response.split(' ').nth(1), Some(expected), "{head}");
    }
    server.abort();
    Ok(())
}
