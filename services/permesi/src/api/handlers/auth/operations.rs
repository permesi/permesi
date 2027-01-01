//! Shared authentication admission policy and verified transport metadata.
//!
//! Flow Overview: clap/dispatch validate independent flow and subject budgets.
//! The served router replaces incoming IP hints using the actual transport peer;
//! only explicitly trusted proxies may supply a single canonical `X-Real-IP`.
//! Missing transport identity shares a bounded unknown bucket. No header grants
//! proxy trust, and forwarded chains/Cloudflare claims are never used as identity.

use anyhow::{Context, Result, ensure};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::HeaderName,
    middleware::Next,
    response::Response,
};
use clap::ArgMatches;
use sqlx::types::ipnetwork::IpNetwork;
use std::net::{IpAddr, SocketAddr};

/// Cluster-wide admission budgets and explicitly configured transport trust.
#[derive(Clone, Debug)]
pub struct OperationsConfig {
    pub(crate) subject_limit: i64,
    pub(crate) login_limit: i64,
    pub(crate) reauth_limit: i64,
    pub(crate) registration_limit: i64,
    pub(crate) mfa_limit: i64,
    trusted_proxies: Vec<IpNetwork>,
    trust_unix_proxy: bool,
    country_header: HeaderName,
    asn_header: Option<HeaderName>,
}

impl OperationsConfig {
    /// Revalidates clap-defined policy before server construction; no environment fallback.
    pub(crate) fn from_matches(matches: &ArgMatches) -> Result<Self> {
        let value = |name| {
            matches
                .get_one::<i64>(name)
                .copied()
                .context("missing authentication budget")
        };
        let config = Self {
            subject_limit: value("auth-pending-subject-limit")?,
            login_limit: value("auth-pending-login-limit")?,
            reauth_limit: value("auth-pending-reauth-limit")?,
            registration_limit: value("auth-pending-registration-limit")?,
            mfa_limit: value("auth-pending-mfa-limit")?,
            trusted_proxies: matches
                .get_many::<IpNetwork>("auth-trusted-proxy")
                .map_or_else(Vec::new, |v| v.copied().collect()),
            trust_unix_proxy: matches.get_flag("auth-trust-unix-proxy"),
            country_header: matches
                .get_one::<String>("auth-client-country-header")
                .context("missing client country header")?
                .parse()
                .context("invalid client country header")?,
            asn_header: matches
                .get_one::<String>("auth-client-asn-header")
                .map(|name| name.parse())
                .transpose()
                .context("invalid client AS number header")?,
        };
        // Rechecked after clap: a range of every address trusts every caller.
        ensure!(
            config
                .trusted_proxies
                .iter()
                .all(|range| range.prefix() > 0),
            "--auth-trusted-proxy must not cover every address"
        );
        ensure!(
            [
                config.subject_limit,
                config.login_limit,
                config.reauth_limit,
                config.registration_limit,
                config.mfa_limit
            ]
            .iter()
            .all(|v| (1..=1_000_000).contains(v)),
            "invalid authentication admission limits"
        );
        Ok(config)
    }

    /// Inert constructor defaults are defined in the clap configuration module.
    pub(crate) fn defaults() -> Self {
        Self {
            subject_limit: crate::cli::commands::DEFAULT_AUTH_SUBJECT_LIMIT,
            login_limit: crate::cli::commands::DEFAULT_AUTH_LOGIN_LIMIT,
            reauth_limit: crate::cli::commands::DEFAULT_AUTH_REAUTH_LIMIT,
            registration_limit: crate::cli::commands::DEFAULT_AUTH_REGISTRATION_LIMIT,
            mfa_limit: crate::cli::commands::DEFAULT_AUTH_MFA_LIMIT,
            trusted_proxies: Vec::new(),
            trust_unix_proxy: false,
            country_header: HeaderName::from_static(
                crate::cli::commands::DEFAULT_CLIENT_COUNTRY_HEADER,
            ),
            asn_header: None,
        }
    }

    /// Trusts one proxy network, which reports the provider in `asn_header`.
    #[cfg(test)]
    pub(super) fn behind_proxy(network: IpNetwork, asn_header: &'static str) -> Self {
        Self {
            trusted_proxies: vec![network],
            asn_header: Some(HeaderName::from_static(asn_header)),
            ..Self::defaults()
        }
    }

    /// Whether a network overlaps a trusted proxy, whose address stands for all its clients when
    /// it sends none.
    pub(super) fn trusts_part_of(&self, network: IpNetwork) -> bool {
        self.trusted_proxies
            .iter()
            .any(|proxy| proxy.contains(network.network()) || network.contains(proxy.network()))
    }

    /// Authorizes forwarding metadata only for configured transport peers, never header claims.
    pub(crate) fn trusts(&self, peer: Option<IpAddr>, unix: bool) -> bool {
        (unix && self.trust_unix_proxy)
            || peer.is_some_and(|ip| {
                self.trusted_proxies
                    .iter()
                    .any(|network| network.contains(ip.to_canonical()))
            })
    }
}

/// Marker installed only by the Unix listener; absent TCP metadata does not grant trust.
#[derive(Clone, Copy)]
pub(crate) struct UnixPeer;

/// Adds a short retry hint to capacity denial; dependency responses expose no private cause.
pub(crate) fn failure(status: axum::http::StatusCode, message: String) -> Response {
    use axum::response::IntoResponse;
    let mut response = (status, message).into_response();
    if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
    }
    response
}

/// No transaction could be opened in time: the pool is busy or the database slow. The text may be
/// logged and holds nothing else.
#[derive(Debug, thiserror::Error)]
#[error("deadline exceeded after {timeout_ms} ms while getting a connection")]
pub(crate) struct BeginDeadline {
    timeout_ms: i64,
}

/// Bounds pool acquisition as well as SQL locks/statements; transaction-local policy resets on return.
pub(crate) async fn begin(
    pool: &sqlx::PgPool,
    timeout_ms: i64,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    ensure!(
        (1..=10000).contains(&timeout_ms),
        "invalid authentication database deadline"
    );
    let duration = std::time::Duration::from_millis(u64::try_from(timeout_ms)?);
    let mut transaction = tokio::time::timeout(duration, service_utils::database::begin(pool))
        .await
        .map_err(|_| BeginDeadline { timeout_ms })??;
    crate::oauth::locking::deadline(&mut transaction, timeout_ms).await?;
    Ok(transaction)
}

/// As [`begin`], for a transaction that only issues a session. The deadline covers all of it, the wait
/// for a connection included, so no sequence of short waits keeps a connection and an account for
/// longer.
pub(crate) async fn begin_issuance(
    pool: &sqlx::PgPool,
    timeout_ms: i64,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let started = std::time::Instant::now();
    let mut transaction = begin(pool, timeout_ms).await?;
    let spent = i64::try_from(started.elapsed().as_millis())?;
    end_within(&mut transaction, timeout_ms.saturating_sub(spent)).await?;
    Ok(transaction)
}

/// PostgreSQL ends the transaction and its connection if it isn't over after `remaining_ms`. Only the
/// first call in a transaction counts.
pub(crate) async fn end_within(
    connection: &mut sqlx::PgConnection,
    remaining_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('transaction_timeout',$1,true)")
        .bind(format!("{}ms", remaining_ms.max(1)))
        .execute(connection)
        .await?;
    Ok(())
}

/// Fails closed before factor work with separate shared IP/account action budgets.
pub(crate) async fn factor_admission(
    auth: &super::AuthState,
    headers: &axum::http::HeaderMap,
    email: &str,
    action: super::RateLimitAction,
) -> Result<(), super::rate_limit::Refusal> {
    if let Some(refused) = auth
        .rate_limiter()
        .check_client(&super::utils::Client::of(headers), action)
        .await
    {
        return Err(refused);
    }
    if let Some(refused) = auth
        .rate_limiter()
        .check_email(email, action)
        .await
        .refusal()
    {
        return Err(refused);
    }
    Ok(())
}

/// Fixed-cardinality outcome/timing event emitted even when a storage future is canceled.
pub(crate) struct Observation {
    flow: &'static str,
    operation: &'static str,
    started: std::time::Instant,
    pub(crate) outcome: &'static str,
}
impl Observation {
    /// Starts a value-free storage observation; errors default to dependency unavailability.
    pub(crate) fn new(flow: &'static str, operation: &'static str) -> Self {
        Self {
            flow,
            operation,
            started: std::time::Instant::now(),
            outcome: "unavailable",
        }
    }
}
impl Drop for Observation {
    fn drop(&mut self) {
        tracing::info!(
            flow = self.flow,
            operation = self.operation,
            outcome = self.outcome,
            elapsed_ms = self.started.elapsed().as_secs_f64() * 1000.0,
            "authentication exchange outcome"
        );
    }
}

/// Removes spoofable forwarding headers before handlers, audit and throttling read them.
pub(crate) async fn verified_peer(
    State(config): State<OperationsConfig>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_canonical());
    let trusted = config.trusts(peer, request.extensions().get::<UnixPeer>().is_some());
    let asn = config
        .asn_header
        .as_ref()
        .filter(|_| trusted)
        .and_then(|name| client_asn(request.headers(), name));
    sanitize(
        request.headers_mut(),
        peer,
        trusted.then_some(&config.country_header),
    );
    if let Some(asn) = asn {
        request.headers_mut().insert(CLIENT_ASN, asn.into());
    }
    next.run(request).await
}

/// Internal header with the client's country, installed only by [`verified_peer`].
pub(crate) const CLIENT_COUNTRY: &str = "x-permesi-client-country";

/// Internal header with the AS number of the client's provider, installed only by
/// [`verified_peer`].
pub(crate) const CLIENT_ASN: &str = "x-permesi-client-asn";

/// Reads the AS number a trusted proxy sent, as `64500` or `AS64500`. As for the country, two
/// values don't count.
fn client_asn(headers: &axum::http::HeaderMap, name: &HeaderName) -> Option<u32> {
    let mut values = headers.get_all(name).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    super::network_limits::as_number(value.to_str().ok()?)
}

/// Accepts exactly one edge-overwritten address after verifying the transport peer, and the
/// same for the country. `trusted` is the country header a trusted peer may send. Two values
/// mean a proxy appended its own to one the caller sent, so neither counts.
fn sanitize(
    headers: &mut axum::http::HeaderMap,
    peer: Option<IpAddr>,
    trusted: Option<&HeaderName>,
) {
    let country = trusted
        .filter(|name| headers.get_all(*name).iter().count() == 1)
        .and_then(|name| headers.get(name))
        .and_then(|value| value.to_str().ok())
        .and_then(country_code);
    let forwarded = if trusted.is_some() && headers.get_all("x-real-ip").iter().count() == 1 {
        headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
    } else {
        None
    };
    for name in [
        "x-permesi-client-ip",
        CLIENT_COUNTRY,
        CLIENT_ASN,
        "cf-connecting-ip",
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
    ] {
        headers.remove(name);
    }
    if let Some(value) = country.and_then(|code| code.parse().ok()) {
        headers.insert(CLIENT_COUNTRY, value);
    }
    if let Some(ip) = forwarded.or(peer)
        && let Ok(value) = ip.to_string().parse()
    {
        headers.insert("x-permesi-client-ip", value);
    }
}

/// An ISO 3166-1 alpha-2 code or an edge marker such as `XX` (unknown) or `T1` (Tor), in upper
/// case. Anything else counts as absent.
fn country_code(value: &str) -> Option<String> {
    let value = value.trim();
    (value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        .then(|| value.to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Only a trusted proxy names the country, under the configured header and once.
    #[test]
    fn country_comes_only_from_the_trusted_proxy() -> Result<()> {
        let configured = HeaderName::from_static("x-geo");
        for (trusted, sent, stored) in [
            (true, vec!["es"], Some("ES")),
            (true, vec!["T1"], Some("T1")),
            (true, vec!["ESP"], None),
            (true, vec!["ES", "FR"], None),
            (true, vec![], None),
            (false, vec!["ES"], None),
        ] {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(CLIENT_COUNTRY, "RU".parse()?);
            headers.insert("cf-ipcountry", "RU".parse()?);
            for value in &sent {
                headers.append("x-geo", value.parse()?);
            }
            sanitize(&mut headers, None, trusted.then_some(&configured));
            let country = headers.get(CLIENT_COUNTRY).and_then(|v| v.to_str().ok());
            assert_eq!(country, stored, "{trusted} {sent:?}");
        }
        Ok(())
    }
    #[test]
    fn client_asn_counts_one_value_only() -> Result<()> {
        let name = HeaderName::from_static("x-asn");
        for (sent, expected) in [
            (vec!["AS64500"], Some(64500)),
            (vec!["64500", "64501"], None),
            (vec!["unknown"], None),
            (vec![], None),
        ] {
            let mut headers = axum::http::HeaderMap::new();
            for value in &sent {
                headers.append(&name, value.parse()?);
            }
            assert_eq!(client_asn(&headers, &name), expected, "{sent:?}");
        }
        // The internal header never comes from outside.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(CLIENT_ASN, "64500".parse()?);
        sanitize(&mut headers, None, Some(&name));
        assert!(!headers.contains_key(CLIENT_ASN));
        Ok(())
    }
    #[test]
    fn untrusted_headers_cannot_replace_transport_peer() -> Result<()> {
        let mut headers = axum::http::HeaderMap::new();
        for name in ["x-real-ip", "cf-connecting-ip", "x-permesi-client-ip"] {
            headers.insert(name, "198.51.100.1".parse()?);
        }
        sanitize(&mut headers, Some("192.0.2.1".parse()?), None);
        assert_eq!(
            headers
                .get("x-permesi-client-ip")
                .and_then(|v| v.to_str().ok()),
            Some("192.0.2.1")
        );
        assert!(!headers.contains_key("x-real-ip"));
        sanitize(&mut headers, None, None);
        assert!(!headers.contains_key("x-permesi-client-ip"));
        Ok(())
    }
    #[test]
    fn explicit_proxy_accepts_only_one_valid_canonical_ip() -> Result<()> {
        let mut config = OperationsConfig::defaults();
        config.trusted_proxies.push("192.0.2.0/24".parse()?);
        assert!(config.trusts(Some("192.0.2.1".parse()?), false));
        assert!(config.trusts(Some("::ffff:192.0.2.1".parse()?), false));
        assert!(!config.trusts(Some("198.51.100.1".parse()?), false));
        assert!(!config.trusts(None, true));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-real-ip", "2001:db8::1".parse()?);
        sanitize(
            &mut headers,
            Some("192.0.2.1".parse()?),
            Some(&HeaderName::from_static("cf-ipcountry")),
        );
        assert_eq!(
            headers
                .get("x-permesi-client-ip")
                .and_then(|v| v.to_str().ok()),
            Some("2001:db8::1")
        );
        headers.append("x-real-ip", "198.51.100.1".parse()?);
        headers.append("x-real-ip", "198.51.100.2".parse()?);
        sanitize(
            &mut headers,
            Some("192.0.2.1".parse()?),
            Some(&HeaderName::from_static("cf-ipcountry")),
        );
        assert_eq!(
            headers
                .get("x-permesi-client-ip")
                .and_then(|v| v.to_str().ok()),
            Some("192.0.2.1")
        );
        Ok(())
    }

    #[test]
    fn admission_cli_rejects_zero_limits_and_invalid_proxy_networks() {
        for args in [
            ["test", "--auth-pending-subject-limit", "0"],
            ["test", "--auth-pending-login-limit", "1000001"],
            ["test", "--auth-trusted-proxy", "attacker"],
            ["test", "--auth-trusted-proxy", "0.0.0.0/0"],
        ] {
            assert!(
                crate::cli::commands::with_operations_args(clap::Command::new("test"))
                    .try_get_matches_from(args)
                    .is_err()
            );
        }
    }

    /// The settings are checked again where they are used, without the parser of the option.
    #[test]
    fn admission_dispatch_refuses_a_proxy_range_of_every_address() -> Result<()> {
        let command = crate::cli::commands::with_operations_args(clap::Command::new("test"))
            .mut_arg("auth-trusted-proxy", |arg| {
                arg.value_parser(clap::value_parser!(IpNetwork))
            });
        let matches = command.try_get_matches_from(["test", "--auth-trusted-proxy", "::/0"])?;
        assert!(OperationsConfig::from_matches(&matches).is_err());
        Ok(())
    }

    #[test]
    fn admission_dispatch_preserves_explicit_flow_and_proxy_policy() -> Result<()> {
        let matches = crate::cli::commands::with_operations_args(clap::Command::new("test"))
            .try_get_matches_from([
                "test",
                "--auth-pending-subject-limit",
                "2",
                "--auth-pending-login-limit",
                "3",
                "--auth-trusted-proxy",
                "192.0.2.0/24",
                "--auth-trust-unix-proxy",
            ])?;
        let config = OperationsConfig::from_matches(&matches)?;
        assert_eq!(config.subject_limit, 2);
        assert_eq!(config.login_limit, 3);
        assert!(config.trusts(None, true));
        assert!(config.trusts(Some("192.0.2.7".parse()?), false));
        Ok(())
    }
    /// Exercises the actual middleware trust decision, rather than only its pure helpers.
    #[tokio::test]
    async fn verified_peer_router_accepts_forwarding_only_from_explicit_transport() -> Result<()> {
        use axum::{
            Router,
            body::{Body, to_bytes},
            http::{HeaderMap, Request as HttpRequest},
            middleware,
            routing::get,
        };
        use tower::ServiceExt;
        for (trusted, peer, unix, forwarded, expected) in [
            (
                false,
                Some("192.0.2.1:443"),
                false,
                "198.51.100.1",
                "192.0.2.1",
            ),
            (
                true,
                Some("192.0.2.1:443"),
                false,
                "198.51.100.1",
                "198.51.100.1",
            ),
            (
                true,
                Some("203.0.113.1:443"),
                false,
                "198.51.100.1",
                "203.0.113.1",
            ),
            (true, None, false, "198.51.100.1", ""),
            (true, None, true, "198.51.100.1", ""),
            (
                true,
                Some("[::ffff:192.0.2.1]:443"),
                false,
                "::ffff:198.51.100.1",
                "198.51.100.1",
            ),
            (
                false,
                Some("[::ffff:192.0.2.1]:443"),
                false,
                "198.51.100.1",
                "192.0.2.1",
            ),
        ] {
            let mut config = OperationsConfig::defaults();
            if trusted {
                config.trusted_proxies.push("192.0.2.0/24".parse()?);
            }
            let router = Router::new()
                .route(
                    "/",
                    get(|headers: HeaderMap| async move {
                        headers
                            .get("x-permesi-client-ip")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned()
                    }),
                )
                .layer(middleware::from_fn_with_state(config, verified_peer));
            let mut request = HttpRequest::builder()
                .uri("/")
                .header("x-real-ip", forwarded)
                .header("x-permesi-client-ip", "198.51.100.200")
                .body(Body::empty())?;
            if let Some(peer) = peer {
                request
                    .extensions_mut()
                    .insert(ConnectInfo(peer.parse::<SocketAddr>()?));
            }
            if unix {
                request.extensions_mut().insert(UnixPeer);
            }
            let response = router.oneshot(request).await?;
            assert_eq!(
                to_bytes(response.into_body(), 1024).await?.as_ref(),
                expected.as_bytes()
            );
        }
        Ok(())
    }

    /// Exercises IPv4 connect metadata from the same dual-stack listener used by production TLS.
    #[tokio::test]
    async fn verified_peer_dual_stack_listener_matches_ipv4_proxy_cidrs() -> Result<()> {
        use axum::{Router, http::HeaderMap, middleware, routing::get};
        for trusted in [false, true] {
            let mut config = OperationsConfig::defaults();
            if trusted {
                config.trusted_proxies.push("127.0.0.0/8".parse()?);
            }
            let app = Router::new()
                .route(
                    "/",
                    get(|headers: HeaderMap| async move {
                        headers
                            .get("x-permesi-client-ip")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned()
                    }),
                )
                .layer(middleware::from_fn_with_state(config, verified_peer));
            let (listener, _) = service_utils::tls::bind_dual_stack_listener(0)?;
            let port = listener.local_addr()?.port();
            let listener = tokio::net::TcpListener::from_std(listener)?;
            let server = tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            });
            let result = async {
                reqwest::Client::new()
                    .get(format!("http://127.0.0.1:{port}/"))
                    .header("X-Real-IP", "::ffff:203.0.113.9")
                    .send()
                    .await?
                    .text()
                    .await
            }
            .await;
            server.abort();
            let body = result?;
            assert_eq!(body, if trusted { "203.0.113.9" } else { "127.0.0.1" });
        }
        Ok(())
    }
}
