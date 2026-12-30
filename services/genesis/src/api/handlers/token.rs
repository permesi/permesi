//! Admission token issuance and persistence.
//!
//! This module handles the creation of short-lived admission tokens for clients.
//! It verifies the client identity in the database, records the request metadata,
//! and signs the token using OpenBao Transit.

use admission_token::{AdmissionPurpose, AdmissionTokenClaims};
use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use service_utils::database::safe_error_summary;
use sqlx::{PgPool, Row, postgres::PgDatabaseError};
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tracing::{Instrument, debug, error, info_span, instrument, warn};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    api::{
        admission::AdmissionSigner,
        peer::{Peer, RequestMetadataPolicy},
    },
    openbao::renew::ShutdownSignal,
};
use tokio::sync::mpsc;

pub const TOKEN_EXPIRATION: i64 = 120; // 2 minutes

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct Token {
    token: String,
}

#[derive(IntoParams, Debug, Deserialize, Default)]
#[into_params(parameter_in = Query)]
pub struct ClientArgs {
    // uuid of the client
    client_id: String,
    /// What the token is for: `signup`, `login`, `reset`, `account` or `limit`. Permesi refuses it
    /// for anything else. Without a purpose the token still fits every step, which a later version
    /// ends.
    #[param(example = "login")]
    purpose: Option<String>,
}

#[derive(Debug)]
struct RequestMetadata {
    ip_address: Option<IpAddr>,
    country: Option<String>,
    user_agent: Option<String>,
}

type TokenResponse = Result<(StatusCode, HeaderMap, Json<Token>), (StatusCode, String)>;

trait AdmissionSignerLike {
    fn make_claims(
        &self,
        now: i64,
        exp: i64,
        jti: String,
        sub: Option<String>,
        purpose: Option<AdmissionPurpose>,
    ) -> anyhow::Result<AdmissionTokenClaims>;
    fn sign<'a>(
        &'a self,
        claims: &'a AdmissionTokenClaims,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + 'a>>;
}

impl AdmissionSignerLike for AdmissionSigner {
    fn make_claims(
        &self,
        now: i64,
        exp: i64,
        jti: String,
        sub: Option<String>,
        purpose: Option<AdmissionPurpose>,
    ) -> anyhow::Result<AdmissionTokenClaims> {
        self.make_claims(now, exp, jti, sub, purpose)
    }

    fn sign<'a>(
        &'a self,
        claims: &'a AdmissionTokenClaims,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + 'a>> {
        Box::pin(self.sign(claims))
    }
}

#[utoipa::path(
    get,
    path= "/token",
    params(ClientArgs),
    responses (
        (status = 200, description = "Return token", body = Token),
        (status = 400, description = "Missing or invalid client ID, or unknown purpose", body = String),
        (status = 429, description = "Public work capacity exceeded"),
        (status = 500, description = "Error creating the token", body = String),
        (status = 503, description = "Database credentials lost their privileges; the service is restarting", body = String)
    ),
    tag = "token",
)]
#[instrument(skip(pool, admission, shutdown, policy, peer, headers, query))]
pub async fn token(
    State(pool): State<PgPool>,
    State(admission): State<Arc<AdmissionSigner>>,
    State(shutdown): State<mpsc::UnboundedSender<ShutdownSignal>>,
    State(policy): State<Arc<RequestMetadataPolicy>>,
    peer: Peer,
    headers: HeaderMap,
    query: Result<Query<ClientArgs>, QueryRejection>,
) -> TokenResponse {
    let args = parse_client_args(query)?;
    let client_uuid = parse_client_uuid(&args.client_id)?;
    let purpose = parse_purpose(args.purpose.as_deref())?;

    debug!("Client UUID: {}", client_uuid);

    let metadata = extract_metadata(&policy, peer, &headers);

    // get client id from the payload
    let client_id = fetch_client_id(&pool, &shutdown, client_uuid).await?;
    let client_id = client_id.ok_or_else(|| {
        refuse_unknown_client(&UNKNOWN_CLIENT_WARNINGS, client_uuid, metadata.ip_address)
    })?;

    debug!("Client ID: {}", client_id);

    let token_id = insert_token_and_metadata(&pool, client_id, &metadata).await?;
    let token = issue_admission_token(&*admission, token_id, client_uuid, purpose).await?;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((StatusCode::OK, response_headers, Json(token)))
}

/// Anyone can send unknown IDs, so they must not be able to fill the log.
static UNKNOWN_CLIENT_WARNINGS: WarningLimit = WarningLimit::new(10, Duration::from_secs(60));

/// Allows a number of warnings per window and counts the ones it held back.
struct WarningLimit {
    allowed: u32,
    window: Duration,
    state: Mutex<WarningWindow>,
}

struct WarningWindow {
    started: Option<Instant>,
    seen: u32,
}

impl WarningLimit {
    const fn new(allowed: u32, window: Duration) -> Self {
        Self {
            allowed,
            window,
            state: Mutex::new(WarningWindow {
                started: None,
                seen: 0,
            }),
        }
    }

    /// Returns how many warnings the previous window held back if this one may be logged.
    fn admit(&self, now: Instant) -> Option<u32> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current = state
            .started
            .is_some_and(|started| now.saturating_duration_since(started) < self.window);
        let held_back = if current {
            0
        } else {
            state.started = Some(now);
            std::mem::take(&mut state.seen).saturating_sub(self.allowed)
        };
        state.seen = state.seen.saturating_add(1);
        (state.seen <= self.allowed).then_some(held_back)
    }
}

/// Refuses an ID that is not registered, or is reserved. A console built for another environment
/// ends here on every sign-in, so operators get to see it. Only the parsed ID and the client
/// address are logged, never the text the caller sent.
fn refuse_unknown_client(
    limit: &WarningLimit,
    client_uuid: Uuid,
    client_address: Option<IpAddr>,
) -> (StatusCode, String) {
    if let Some(held_back) = limit.admit(Instant::now()) {
        let client_address = client_address.map(tracing::field::display);
        warn!(client_id = %client_uuid, client_address, held_back, "Unknown client ID refused");
    }
    (StatusCode::BAD_REQUEST, "Invalid Client ID".to_string())
}

fn parse_client_args(
    query: Result<Query<ClientArgs>, QueryRejection>,
) -> Result<ClientArgs, (StatusCode, String)> {
    if let Ok(Query(args)) = query {
        Ok(args)
    } else {
        debug!("Failed to parse query parameters");
        Err((StatusCode::BAD_REQUEST, "Missing Client ID".to_string()))
    }
}

fn parse_client_uuid(client_id: &str) -> Result<Uuid, (StatusCode, String)> {
    client_id.parse::<Uuid>().map_err(|err| {
        debug!("Failed to parse uuid: {}", err);
        (
            StatusCode::BAD_REQUEST,
            "Invalid Client ID format".to_string(),
        )
    })
}

/// Signs only purposes this version knows, so that a typo doesn't become a token that nothing accepts.
fn parse_purpose(purpose: Option<&str>) -> Result<Option<AdmissionPurpose>, (StatusCode, String)> {
    purpose
        .map(str::parse)
        .transpose()
        .map_err(|_| (StatusCode::BAD_REQUEST, "Unknown purpose".to_string()))
}

/// Longest `User-Agent` kept with a token record. The header is caller-controlled and is
/// stored only for audit, so the rest is dropped instead of filling the table.
const MAX_STORED_USER_AGENT_CHARS: usize = 512;

/// Accept a country header only as a two-character code and store it upper-cased: an
/// ISO 3166-1 alpha-2 code, or an edge marker such as `XX` (unknown) or `T1` (Tor).
/// The header is caller-controlled when Genesis is reachable without the edge that sets
/// it, and the column is `CHAR(2)`; any other value is treated as absent, as an invalid
/// address is, instead of failing the insert and the request with it.
fn country_code(value: &str) -> Option<String> {
    (value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        .then(|| value.to_ascii_uppercase())
}

/// Audit metadata for a token, never trusted for a decision. The address and country
/// headers count only when `policy` trusts the transport peer that sent them; from any
/// other peer the peer's own address is recorded and no country. Malformed or oversized
/// values are dropped or shortened, never rejected.
fn extract_metadata(
    policy: &RequestMetadataPolicy,
    peer: Peer,
    headers: &HeaderMap,
) -> RequestMetadata {
    let ip_address = policy.client_address(peer, headers);
    let country = policy.client_country(peer, headers).and_then(country_code);
    let user_agent = headers
        .get("User-Agent")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(MAX_STORED_USER_AGENT_CHARS).collect());

    RequestMetadata {
        ip_address,
        country,
        user_agent,
    }
}

async fn fetch_client_id(
    pool: &PgPool,
    shutdown: &mpsc::UnboundedSender<ShutdownSignal>,
    client_uuid: Uuid,
) -> Result<Option<i16>, (StatusCode, String)> {
    let query = "SELECT id, is_reserved FROM clients WHERE uuid = $1";
    let span = info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = match sqlx::query(query)
        .bind(client_uuid)
        .fetch_optional(pool)
        .instrument(span)
        .await
    {
        Ok(row) => row,
        Err(err) => match err {
            sqlx::Error::Database(db_err)
                if db_err
                    .as_error()
                    .downcast_ref::<PgDatabaseError>()
                    .map(PgDatabaseError::code)
                    == Some("42501") =>
            {
                // The leased role lost its grants (revoked or dropped lease). Ask
                // for the normal fail-closed shutdown so in-flight requests drain
                // and the pool closes, instead of killing the process mid-request.
                error!(
                    sqlstate = "42501",
                    "Database grants refused the client lookup"
                );
                let _ = shutdown.send(ShutdownSignal::DatabaseHealthcheckFailed);
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Service unavailable".to_string(),
                ));
            }
            _ => {
                error!(reason = %safe_error_summary(&err), "Failed to retrieve client ID");
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to retrieve client ID".to_string(),
                ));
            }
        },
    };

    let Some(row) = row else {
        return Ok(None);
    };

    let client_id: i16 = row.try_get("id").map_err(|err| {
        error!(reason = %safe_error_summary(&err), "Failed to read client ID");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to retrieve client ID".to_string(),
        )
    })?;

    let is_reserved: bool = row.try_get("is_reserved").map_err(|err| {
        error!(reason = %safe_error_summary(&err), "Failed to read client reservation flag");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to retrieve client ID".to_string(),
        )
    })?;

    if is_reserved {
        debug!("Reserved client UUID refused: {}", client_uuid);
        return Ok(None);
    }

    Ok(Some(client_id))
}

async fn insert_token_and_metadata(
    pool: &PgPool,
    client_id: i16,
    metadata: &RequestMetadata,
) -> Result<Uuid, (StatusCode, String)> {
    let query = "INSERT INTO tokens (client_id, ip_address, country, user_agent) VALUES ($1, $2, $3, $4) RETURNING id";
    let span = info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "INSERT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(client_id)
        .bind(metadata.ip_address)
        .bind(metadata.country.as_deref())
        .bind(metadata.user_agent.as_deref())
        .fetch_one(pool)
        .instrument(span)
        .await
        .map_err(|err| {
            error!(reason = %safe_error_summary(&err), "Failed to insert token");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to persist token".to_string(),
            )
        })?;
    let token_id: Uuid = row.get("id");
    Ok(token_id)
}

async fn issue_admission_token<S: AdmissionSignerLike>(
    admission: &S,
    token_id: Uuid,
    client_uuid: Uuid,
    purpose: Option<AdmissionPurpose>,
) -> Result<Token, (StatusCode, String)> {
    let now = Timestamp::now().as_second();
    let exp = now + TOKEN_EXPIRATION;

    let claims = admission
        .make_claims(
            now,
            exp,
            token_id.to_string(),
            Some(client_uuid.to_string()),
            purpose,
        )
        .map_err(|err| {
            error!("Failed to build admission claims: {err:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to build token claims".to_string(),
            )
        })?;

    let token_paseto = admission.sign(&claims).await.map_err(|err| {
        error!("Failed to sign admission token: {err:#}");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to sign token".to_string(),
        )
    })?;

    Ok(Token {
        token: token_paseto,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, anyhow};
    use axum::extract::Query;
    use axum::http::HeaderValue;
    use axum::http::Uri;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

    #[test]
    fn token_serializes_without_expires() -> Result<(), serde_json::Error> {
        let token = Token {
            token: "test-token".to_string(),
        };
        let value = serde_json::to_value(token)?;
        assert_eq!(value, serde_json::json!({ "token": "test-token" }));
        Ok(())
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut buffer) = self.0.lock() {
                buffer.extend_from_slice(bytes);
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn unknown_client_is_warned_about_a_limited_number_of_times() -> Result<()> {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        let limit = WarningLimit::new(3, Duration::from_secs(60));
        let (unknown, address) = (Uuid::new_v4(), IpAddr::from([203, 0, 113, 10]));
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..50 {
                let refused = refuse_unknown_client(&limit, unknown, Some(address));
                assert_eq!(
                    refused,
                    (StatusCode::BAD_REQUEST, "Invalid Client ID".to_owned())
                );
            }
        });
        let bytes = captured
            .0
            .lock()
            .map_or_else(|_| Vec::new(), |buffer| buffer.clone());
        let lines = String::from_utf8(bytes)?;
        assert_eq!(lines.lines().count(), 3, "{lines}");
        for line in lines.lines() {
            let entry: serde_json::Value = serde_json::from_str(line)?;
            assert_eq!(entry.get("level"), Some(&serde_json::json!("WARN")));
            assert_eq!(
                entry.get("fields"),
                Some(&serde_json::json!({
                    "message": "Unknown client ID refused",
                    "client_id": unknown.to_string(),
                    "client_address": address.to_string(),
                    "held_back": 0,
                }))
            );
        }
        Ok(())
    }

    #[test]
    fn warning_limit_reports_what_it_held_back_in_the_next_window() {
        let limit = WarningLimit::new(2, Duration::from_secs(60));
        let start = Instant::now();
        let admitted: Vec<_> = (0..5).map(|_| limit.admit(start)).collect();
        assert_eq!(admitted, [Some(0), Some(0), None, None, None]);
        assert_eq!(limit.admit(start + Duration::from_secs(59)), None);
        assert_eq!(limit.admit(start + Duration::from_secs(60)), Some(4));
        assert_eq!(limit.admit(start + Duration::from_secs(61)), Some(0));
    }

    #[test]
    fn parse_client_args_accepts_valid_query() {
        let query = Ok(Query(ClientArgs {
            client_id: "client-123".to_string(),
            purpose: None,
        }));
        let parsed = parse_client_args(query);
        assert!(matches!(parsed, Ok(args) if args.client_id == "client-123"));
    }

    #[test]
    fn parse_client_args_rejects_missing_client_id() -> Result<()> {
        let uri: Uri = "http://example.com/token".parse()?;
        let rejection = Query::<ClientArgs>::try_from_uri(&uri)
            .err()
            .ok_or_else(|| anyhow!("expected query rejection"))?;
        let parsed = parse_client_args(Err(rejection));
        assert!(matches!(
            parsed,
            Err((StatusCode::BAD_REQUEST, msg)) if msg == "Missing Client ID"
        ));
        Ok(())
    }

    #[test]
    fn parse_purpose_accepts_only_known_ones() {
        assert_eq!(parse_purpose(None), Ok(None));
        assert_eq!(
            parse_purpose(Some("reset")),
            Ok(Some(AdmissionPurpose::Reset))
        );
        for unknown in ["", "admission", "RESET"] {
            assert_eq!(
                parse_purpose(Some(unknown)),
                Err((StatusCode::BAD_REQUEST, "Unknown purpose".to_string()))
            );
        }
    }

    #[test]
    fn parse_client_uuid_accepts_valid_uuid() {
        let uuid = Uuid::new_v4();
        let parsed = parse_client_uuid(&uuid.to_string());
        assert!(matches!(parsed, Ok(value) if value == uuid));
    }

    #[test]
    fn parse_client_uuid_rejects_invalid_uuid() {
        let parsed = parse_client_uuid("not-a-uuid");
        assert!(matches!(
            parsed,
            Err((StatusCode::BAD_REQUEST, msg)) if msg == "Invalid Client ID format"
        ));
    }

    fn default_policy(proxies: &[&str]) -> anyhow::Result<RequestMetadataPolicy> {
        RequestMetadataPolicy::new(
            "CF-Connecting-IP",
            "CF-IPCountry",
            proxies
                .iter()
                .map(|range| range.parse())
                .collect::<Result<_, _>>()?,
            false,
        )
    }

    fn peer(address: &str) -> anyhow::Result<Peer> {
        Ok(Peer {
            address: Some(address.parse()?),
            unix: false,
        })
    }

    /// The country and user agent come from the caller. Whatever they hold, the values
    /// handed to the insert fit the columns, so a hostile header cannot fail the request.
    #[test]
    fn extract_metadata_bounds_caller_controlled_values() -> anyhow::Result<()> {
        let policy = default_policy(&["192.0.2.0/24"])?;
        let proxy = peer("192.0.2.10")?;
        for (sent, stored) in [
            ("US", Some("US")),
            ("us", Some("US")),
            ("T1", Some("T1")),
            ("XX", Some("XX")),
            ("USA", None),
            ("U", None),
            ("", None),
            ("U ", None),
            ("'\"", None),
            ("United States of America", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("CF-IPCountry", HeaderValue::from_static(sent));
            let metadata = extract_metadata(&policy, proxy, &headers);
            assert_eq!(metadata.country.as_deref(), stored, "{sent:?}");
        }
        let mut headers = HeaderMap::new();
        headers.insert("User-Agent", HeaderValue::from_str(&"a".repeat(8_000))?);
        let stored = extract_metadata(&policy, proxy, &headers)
            .user_agent
            .unwrap_or_default();
        assert_eq!(stored.len(), MAX_STORED_USER_AGENT_CHARS);
        let mut headers = HeaderMap::new();
        headers.insert("User-Agent", HeaderValue::from_static("curl/8.5.0"));
        assert_eq!(
            extract_metadata(&policy, proxy, &headers)
                .user_agent
                .as_deref(),
            Some("curl/8.5.0")
        );
        Ok(())
    }

    #[test]
    fn extract_metadata_takes_forwarded_values_from_a_trusted_proxy() -> anyhow::Result<()> {
        let mut headers = HeaderMap::new();
        headers.insert("CF-Connecting-IP", HeaderValue::from_static("203.0.113.10"));
        headers.insert("CF-IPCountry", HeaderValue::from_static("US"));
        headers.insert("User-Agent", HeaderValue::from_static("agent"));

        let metadata = extract_metadata(
            &default_policy(&["192.0.2.0/24"])?,
            peer("192.0.2.10")?,
            &headers,
        );
        assert_eq!(metadata.ip_address, Some(IpAddr::from([203, 0, 113, 10])));
        assert_eq!(metadata.country.as_deref(), Some("US"));
        assert_eq!(metadata.user_agent.as_deref(), Some("agent"));
        Ok(())
    }

    /// A caller that reaches Genesis without the edge sends the same headers the edge
    /// would. The audit record then holds the caller's own address and no country.
    #[test]
    fn extract_metadata_ignores_forwarded_values_from_any_other_peer() -> anyhow::Result<()> {
        let mut headers = HeaderMap::new();
        headers.insert("CF-Connecting-IP", HeaderValue::from_static("203.0.113.10"));
        headers.insert("CF-IPCountry", HeaderValue::from_static("US"));
        headers.insert("User-Agent", HeaderValue::from_static("agent"));

        for policy in [default_policy(&[])?, default_policy(&["192.0.2.0/24"])?] {
            let metadata = extract_metadata(&policy, peer("198.51.100.66")?, &headers);
            assert_eq!(metadata.ip_address, Some(IpAddr::from([198, 51, 100, 66])));
            assert_eq!(metadata.country, None);
            assert_eq!(metadata.user_agent.as_deref(), Some("agent"));
        }
        Ok(())
    }

    fn unreachable_pool() -> PgPool {
        let options = PgConnectOptions::new()
            .host("127.0.0.1")
            .port(1)
            .username("invalid")
            .database("invalid")
            .ssl_mode(PgSslMode::Disable);
        PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy_with(options)
    }

    /// A leased role that lost its grants answers 42501. The handler must ask for
    /// the draining shutdown and report 503 instead of exiting the process.
    #[tokio::test]
    async fn fetch_client_id_requests_shutdown_when_privileges_are_gone() -> anyhow::Result<()> {
        if let Err(err) = test_support::runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(());
        }
        let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        let admin = PgPool::connect(&postgres.admin_dsn()).await?;
        sqlx::raw_sql(
            "CREATE TABLE clients (id SMALLINT PRIMARY KEY, uuid UUID NOT NULL, is_reserved BOOLEAN NOT NULL);
             CREATE ROLE revoked_runtime LOGIN PASSWORD 'revoked-runtime';",
        )
        .execute(&admin)
        .await?;
        let options = PgConnectOptions::new()
            .host("127.0.0.1")
            .port(postgres.host_port())
            .database("postgres")
            .username("revoked_runtime")
            .password("revoked-runtime")
            .ssl_mode(PgSslMode::Disable);
        let pool = PgPoolOptions::new().connect_with(options).await?;
        let (shutdown, mut shutdown_rx) = tokio::sync::mpsc::unbounded_channel();

        let result = fetch_client_id(&pool, &shutdown, Uuid::new_v4()).await;

        assert!(matches!(result, Err((StatusCode::SERVICE_UNAVAILABLE, _))));
        assert_eq!(
            shutdown_rx.try_recv().ok(),
            Some(ShutdownSignal::DatabaseHealthcheckFailed)
        );
        Ok(())
    }

    #[tokio::test]
    async fn fetch_client_id_returns_error_on_db_failure() {
        let pool = unreachable_pool();
        let (shutdown, _shutdown_rx) = tokio::sync::mpsc::unbounded_channel();
        let result = fetch_client_id(&pool, &shutdown, Uuid::new_v4()).await;
        assert!(matches!(
            result,
            Err((StatusCode::INTERNAL_SERVER_ERROR, _))
        ));
    }

    #[tokio::test]
    async fn insert_token_and_metadata_fails_without_db() {
        let pool = unreachable_pool();
        let metadata = RequestMetadata {
            ip_address: Some(IpAddr::from([203, 0, 113, 10])),
            country: Some("US".to_string()),
            user_agent: Some("agent".to_string()),
        };

        let result = insert_token_and_metadata(&pool, 1, &metadata).await;
        assert!(matches!(
            result,
            Err((StatusCode::INTERNAL_SERVER_ERROR, _))
        ));
    }

    #[derive(Debug)]
    struct TestSigner {
        expected_jti: String,
        expected_sub: String,
        token: String,
        fail_claims: bool,
        fail_sign: bool,
    }

    impl AdmissionSignerLike for TestSigner {
        fn make_claims(
            &self,
            now: i64,
            exp: i64,
            jti: String,
            sub: Option<String>,
            purpose: Option<AdmissionPurpose>,
        ) -> anyhow::Result<AdmissionTokenClaims> {
            if self.fail_claims {
                return Err(anyhow!("claims error"));
            }
            if jti != self.expected_jti {
                return Err(anyhow!("unexpected jti"));
            }
            let sub = sub.ok_or_else(|| anyhow!("missing sub"))?;
            if sub != self.expected_sub {
                return Err(anyhow!("unexpected sub"));
            }
            Ok(AdmissionTokenClaims {
                iss: "issuer".to_string(),
                aud: "permesi".to_string(),
                exp: exp.to_string(),
                iat: now.to_string(),
                jti,
                action: "admission".to_string(),
                sub: Some(sub),
                purpose,
            })
        }

        fn sign<'a>(
            &'a self,
            _claims: &'a AdmissionTokenClaims,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + 'a>> {
            Box::pin(async move {
                if self.fail_sign {
                    Err(anyhow!("sign error"))
                } else {
                    Ok(self.token.clone())
                }
            })
        }
    }

    #[tokio::test]
    async fn issue_admission_token_returns_signed_token() -> Result<()> {
        let token_id = Uuid::new_v4();
        let client_uuid = Uuid::new_v4();
        let signer = TestSigner {
            expected_jti: token_id.to_string(),
            expected_sub: client_uuid.to_string(),
            token: "signed-token".to_string(),
            fail_claims: false,
            fail_sign: false,
        };

        let token = issue_admission_token(&signer, token_id, client_uuid, None)
            .await
            .map_err(|err| anyhow!("issue_admission_token failed: {err:?}"))?;
        assert_eq!(token.token, "signed-token");
        Ok(())
    }

    #[tokio::test]
    async fn issue_admission_token_handles_claims_error() {
        let token_id = Uuid::new_v4();
        let client_uuid = Uuid::new_v4();
        let signer = TestSigner {
            expected_jti: token_id.to_string(),
            expected_sub: client_uuid.to_string(),
            token: "signed-token".to_string(),
            fail_claims: true,
            fail_sign: false,
        };

        let result = issue_admission_token(&signer, token_id, client_uuid, None).await;
        assert!(matches!(
            result,
            Err((StatusCode::INTERNAL_SERVER_ERROR, msg)) if msg == "Failed to build token claims"
        ));
    }

    #[tokio::test]
    async fn issue_admission_token_handles_sign_error() {
        let token_id = Uuid::new_v4();
        let client_uuid = Uuid::new_v4();
        let signer = TestSigner {
            expected_jti: token_id.to_string(),
            expected_sub: client_uuid.to_string(),
            token: "signed-token".to_string(),
            fail_claims: false,
            fail_sign: true,
        };

        let result = issue_admission_token(&signer, token_id, client_uuid, None).await;
        assert!(matches!(
            result,
            Err((StatusCode::INTERNAL_SERVER_ERROR, msg)) if msg == "Failed to sign token"
        ));
    }
}
