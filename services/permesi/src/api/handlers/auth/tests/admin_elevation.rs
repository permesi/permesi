//! Production-router regressions for operator elevation held in PostgreSQL.
//!
//! Every test drives the real routes with a real database and a stub OpenBao. A
//! "replica" is a separate application state on the shared database, which is all two
//! Permesi processes have in common.

use super::*;
use crate::api::handlers::auth::{
    AdminConfig, AdminState,
    admin_elevation::{clock, grant, openbao_deadline},
    authority_guard::{AuthorityGuard, Policy},
    storage,
};
use axum::http::{HeaderMap, header::AUTHORIZATION};
use jiff::SignedDuration;
use jiff_sqlx::ToSqlx;
use serde_json::Value;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const ELEVATE: &str = "/v1/auth/admin/elevate";
const INFRA: &str = "/v1/auth/admin/infra";
const DEFAULT_TTL: i64 = 43_200;

pub(super) struct Fixture {
    pub(super) db: TestDb,
    openbao: MockServer,
}

impl Fixture {
    /// A skipped database would leave every security assertion below unexercised.
    pub(super) async fn new() -> Result<Self> {
        let db = TestDb::new()
            .await?
            .context("Elevation regressions require PostgreSQL; a skip is not coverage")?;
        Ok(Self {
            db,
            openbao: MockServer::start().await,
        })
    }

    /// A harmless health response from the local stub.
    pub(super) async fn openbao_health(&self, delay: Duration) {
        Mock::given(method("GET"))
            .and(path("/v1/sys/health"))
            .respond_with(
                ResponseTemplate::new(429)
                    .set_delay(delay)
                    .set_body_json(json!({
                        "version": "2.7.4+private-build-metadata",
                        "sealed": false,
                        "standby": true
                    })),
            )
            .mount(&self.openbao)
            .await;
    }

    /// Number of local health requests received by this fixture.
    pub(super) async fn health_requests(&self) -> Result<usize> {
        Ok(self
            .openbao
            .received_requests()
            .await
            .context("recorded OpenBao requests")?
            .iter()
            .filter(|request| request.url.path() == "/v1/sys/health")
            .count())
    }

    /// Makes OpenBao report an operator token with `ttl` seconds left, after `delay`.
    pub(super) async fn openbao_token(&self, ttl: i64, delay: Duration) {
        stub_openbao(&self.openbao, ttl, delay).await;
    }

    pub(super) fn replica(&self, ttl: i64) -> Result<Router> {
        replica(&self.db.pool, &self.openbao, ttl)
    }

    /// As [`Self::replica`], with real limits and admission tokens a test can issue.
    pub(super) fn limited_replica(&self, limiter: RateLimiter) -> Result<Router> {
        let mut state = state(&self.db.pool, &self.openbao, 3600)?;
        state.auth = auth_with(AuthConfig::new("https://permesi.dev".to_string()), limiter);
        state.admission = test_admission_context()?.0;
        Ok(router(state))
    }

    /// As [`Self::limited_replica`], with a configured human check and mail for development
    /// domains. Also returns the state behind it.
    pub(super) fn checked_replica(
        &self,
        limiter: RateLimiter,
        check: crate::api::handlers::auth::human_check::HumanCheck,
        admission: Arc<crate::api::handlers::AdmissionVerifier>,
    ) -> Result<(Arc<AuthState>, Router)> {
        let mut config = auth_config();
        config.password_reset = Some(crate::api::handlers::auth::state::ResetWindow {
            ttl: 600,
            cooldown: 60,
            quota: config.registration().mail_quota,
        });
        let opaque = OpaqueState::from_seed(
            [1u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_secs(30),
            10_000,
        );
        let auth = AuthState::new(config, opaque, Arc::new(limiter), MfaConfig::new())
            .with_human_check(Some(check));
        let mut state = state(&self.db.pool, &self.openbao, 3600)?;
        state.auth = Arc::new(auth);
        state.admission = admission;
        Ok((Arc::clone(&state.auth), router(state)))
    }

    /// The server as it is served, together with its state, for tests that need its services.
    pub(super) fn served_state(&self) -> Result<(crate::api::AppState, Router)> {
        self.served_as(&self.db.pool)
    }

    /// The same server on another database login.
    pub(super) fn served_as(&self, pool: &PgPool) -> Result<(crate::api::AppState, Router)> {
        let mut state = state(pool, &self.openbao, 3600)?;
        state.auth = auth_with(
            AuthConfig::new("https://permesi.dev".to_owned()),
            RateLimiter::noop(),
        );
        let served = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
        Ok((state, served))
    }

    /// As [`Self::served_state`], for a real browser that opens the web app at `origin`.
    pub(super) fn served_at(
        &self,
        origin: &str,
        admission: Arc<crate::api::handlers::AdmissionVerifier>,
    ) -> Result<Router> {
        let mut state = state(&self.db.pool, &self.openbao, 3600)?;
        state.admission = admission;
        // The web app is configured with an HTTPS address; the browser's one is allowed beside it.
        let config = AuthConfig::new("https://permesi.dev".to_owned())
            .with_cors_allowed_origins(vec![origin.to_owned()]);
        state.auth = auth_with(config, RateLimiter::noop());
        state.passkeys = Arc::new(crate::webauthn::PasskeyService::new(
            crate::webauthn::PasskeyConfig::new(
                "localhost".to_owned(),
                "Permesi".to_owned(),
                vec![origin.to_owned()],
                Duration::from_mins(5),
                false,
            )?,
            100,
            self.db.pool.clone(),
            &[1; 32],
            1000,
        )?);
        crate::api::build_router(&state, crate::api::test_http_limits()?)
    }

    /// One replica behind the trusted proxy 10.0.0.0/24, which reports the provider in `cf-asn`:
    /// its state, the router as it is served, and the routes alone for tests that set the
    /// verified address themselves.
    pub(super) fn served_behind_proxy(&self) -> Result<(Arc<AuthState>, Router, Router)> {
        let proxy = "10.0.0.0/24".parse()?;
        let config = AuthConfig::new("https://permesi.dev".to_string()).with_operations(
            crate::api::handlers::auth::operations::OperationsConfig::behind_proxy(proxy, "cf-asn"),
        );
        let mut state = state(&self.db.pool, &self.openbao, 3600)?;
        state.auth = auth_with(config, RateLimiter::noop());
        let served = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
        Ok((Arc::clone(&state.auth), served, router(state)))
    }
}

async fn stub_openbao(openbao: &MockServer, ttl: i64, delay: Duration) {
    openbao.reset().await;
    Mock::given(method("GET"))
        .and(path("/v1/auth/token/lookup-self"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(delay)
                .set_body_json(json!({"data":{"policies":["permesi-operators"],"ttl":ttl}})),
        )
        .mount(openbao)
        .await;
}

/// The production router over its own state: nothing is shared with another replica
/// except the database and OpenBao.
fn replica(pool: &PgPool, openbao: &MockServer, ttl: i64) -> Result<Router> {
    replica_with_deadline(pool, openbao, ttl, None)
}

/// As [`replica`], with the lock and statement deadline of the authentication
/// transactions set explicitly, for tests that hold a lock on purpose.
fn replica_with_deadline(
    pool: &PgPool,
    openbao: &MockServer,
    ttl: i64,
    deadline_ms: Option<i64>,
) -> Result<Router> {
    let mut state = state(pool, openbao, ttl)?;
    if let Some(deadline_ms) = deadline_ms {
        state.auth = auth_with(
            AuthConfig::new("https://permesi.dev".to_string())
                .with_opaque_exchange_timeout_ms(deadline_ms),
            RateLimiter::noop(),
        );
    }
    Ok(router(state))
}

fn auth_with(mut config: AuthConfig, limiter: RateLimiter) -> Arc<AuthState> {
    config.mail_writer = Some(crate::api::email::fixtures::writer());
    let config =
        config.with_registration(crate::api::handlers::auth::registration::Policy::development());
    Arc::new(AuthState::new(
        config,
        OpaqueState::from_seed(
            [1u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_secs(30),
            10_000,
        ),
        Arc::new(limiter),
        MfaConfig::new(),
    ))
}

fn router(state: crate::api::AppState) -> Router {
    crate::api::with_response_policy(crate::api::router().split_for_parts().0.with_state(state))
}

fn state(pool: &PgPool, openbao: &MockServer, ttl: i64) -> Result<crate::api::AppState> {
    let transport = openbao_client::OpenBaoTransport::from_target(
        crate::APP_USER_AGENT,
        openbao_client::OpenBaoTarget::Tcp {
            base_url: openbao.uri(),
        },
    )?;
    let mut state = crate::api::AppState::for_tests(pool.clone())?;
    state.admin = Arc::new(AdminState::new(
        AdminConfig::new(openbao.uri()).with_admin_ttl_seconds(ttl),
        pool.clone(),
        transport,
    )?);
    Ok(state)
}

pub(super) async fn user(pool: &PgPool) -> Result<Uuid> {
    Ok(sqlx::query_scalar(
        "INSERT INTO users(email,opaque_registration_record,status) VALUES($1,$2,'active') RETURNING id",
    )
    .bind(format!("{}@elevation.test", Uuid::new_v4()))
    .bind(vec![1_u8; 16])
    .fetch_one(pool)
    .await?)
}

/// An enabled operator and the cookie of one full session.
pub(super) async fn operator(pool: &PgPool) -> Result<(Uuid, String)> {
    let user = user(pool).await?;
    sqlx::query("INSERT INTO platform_operators(user_id) VALUES($1)")
        .bind(user)
        .execute(pool)
        .await?;
    Ok((user, storage::insert_session(pool, user, 3600).await?))
}

pub(super) async fn send(router: &Router, request: Request<Body>) -> Result<(StatusCode, Value)> {
    let response = router.clone().oneshot(request).await?;
    let status = response.status();
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "operator responses must not be cached ({status})"
    );
    let body = to_bytes(response.into_body(), 64 * 1024).await?;
    Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
}

pub(super) async fn elevate(router: &Router, cookie: &str) -> Result<(StatusCode, Value)> {
    send(
        router,
        Request::builder()
            .method("POST")
            .uri(ELEVATE)
            .header(COOKIE, format!("__Host-permesi_session={cookie}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"openbao_token":"s.operator"}).to_string(),
            ))?,
    )
    .await
}

async fn infra(router: &Router, cookie: Option<&str>) -> Result<StatusCode> {
    let mut request = Request::builder().uri(INFRA);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
    }
    let (status, body) = send(router, request.body(Body::empty())?).await?;
    // The size is that of the connected database, whatever its instance calls it.
    assert_eq!(
        status == StatusCode::OK,
        body.pointer("/database/permesi_size_bytes")
            .is_some_and(Value::is_i64)
    );
    // Only an enabled operator sees which Genesis keys are accepted, and only their public IDs.
    let key_ids = body.pointer("/admission_key_ids").and_then(Value::as_array);
    assert_eq!(status == StatusCode::OK, key_ids.is_some());
    assert!(key_ids.is_none_or(|ids| {
        !ids.is_empty()
            && ids
                .iter()
                .all(|id| id.as_str().is_some_and(|id| id.starts_with("k4.pid.")))
    }));
    Ok(status)
}

/// A settings read still proves that this exact session holds a current grant.
pub(super) async fn settings(router: &Router, cookie: &str) -> Result<StatusCode> {
    let request = Request::builder()
        .uri("/v1/auth/admin/user-images")
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .body(Body::empty())?;
    Ok(send(router, request).await?.0)
}

/// A status read must confer no authority to read or change any dashboard setting.
async fn settings_forbidden(router: &Router, cookie: &str) -> Result<()> {
    for (name, change) in [
        ("email-registration", json!({"enabled":false})),
        ("human-check", json!({"mode":"always"})),
        ("user-images", json!({"enabled":false})),
    ] {
        for method in ["GET", "PUT"] {
            let request = Request::builder()
                .method(method)
                .uri(format!("/v1/auth/admin/{name}"))
                .header(COOKIE, format!("__Host-permesi_session={cookie}"))
                .header(CONTENT_TYPE, "application/json")
                .body(if method == "GET" {
                    Body::empty()
                } else {
                    Body::from(change.to_string())
                })?;
            assert_eq!(
                send(router, request).await?.0,
                StatusCode::FORBIDDEN,
                "{method} {name}"
            );
        }
    }
    Ok(())
}

/// Status observes the designation on each request, without renewing the session or a grant.
#[tokio::test]
async fn infra_requires_operator_and_leaves_session_and_settings_untouched() -> Result<()> {
    let f = Fixture::new().await?;
    let router = f.replica(DEFAULT_TTL)?;
    let pool = &f.db.pool;
    let id = user(pool).await?;
    let cookie = storage::insert_session(pool, id, 3600).await?;
    assert_eq!(infra(&router, Some(&cookie)).await?, StatusCode::FORBIDDEN);
    sqlx::query("INSERT INTO user_roles(user_id,role) VALUES($1,'owner')")
        .bind(id)
        .execute(pool)
        .await?;
    assert_eq!(infra(&router, Some(&cookie)).await?, StatusCode::FORBIDDEN);

    let (operator_id, full) = operator(pool).await?;
    let times = async || {
        sqlx::query_as::<_, (jiff_sqlx::Timestamp, Option<jiff_sqlx::Timestamp>)>(
            "SELECT expires_at,last_seen_at FROM user_sessions WHERE session_hash=$1",
        )
        .bind(hash_session_token(&full))
        .fetch_one(pool)
        .await
    };
    let before = times().await?;
    assert_eq!(infra(&router, Some(&full)).await?, StatusCode::OK);
    assert_eq!(times().await?, before);
    settings_forbidden(&router, &full).await?;
    assert_eq!(grants(pool).await?, 0);
    for limited in [
        storage::insert_mfa_bootstrap_session(pool, operator_id, 600).await?,
        storage::insert_mfa_challenge_session(pool, operator_id, 600).await?,
    ] {
        assert_eq!(
            infra(&router, Some(&limited)).await?,
            StatusCode::UNAUTHORIZED
        );
    }
    sqlx::query("UPDATE platform_operators SET enabled=FALSE WHERE user_id=$1")
        .bind(operator_id)
        .execute(pool)
        .await?;
    assert_eq!(infra(&router, Some(&full)).await?, StatusCode::FORBIDDEN);
    Ok(())
}

pub(super) async fn logout(router: &Router, cookie: &str) -> Result<StatusCode> {
    Ok(router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/logout")
                .header(COOKIE, format!("__Host-permesi_session={cookie}"))
                .body(Body::empty())?,
        )
        .await?
        .status())
}

/// Polls `ready` until it holds, so a test acts on an observed state and not on a guess
/// about how long another task needs to reach it.
pub(super) async fn eventually<F, Fut>(what: &str, mut ready: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    for _ in 0..200 {
        if ready().await? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(anyhow!("timed out waiting until {what}"))
}

/// Whether a backend is blocked on a lock held by backend `blocker`, as the elevation
/// is while that lifecycle transaction holds the account.
pub(super) async fn waits_for(pool: &PgPool, blocker: i32) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_stat_activity a
                       WHERE a.wait_event_type='Lock' AND pg_blocking_pids(a.pid) @> ARRAY[$1])",
    )
    .bind(blocker)
    .fetch_one(pool)
    .await?)
}

/// Whether every attempt the limiter registered for `user` ended as a success.
async fn attempts_succeeded(pool: &PgPool, user: Uuid) -> Result<Option<bool>> {
    Ok(
        sqlx::query_scalar("SELECT bool_and(NOT is_failure) FROM admin_attempts WHERE user_id=$1")
            .bind(user)
            .fetch_one(pool)
            .await?,
    )
}

async fn grants(pool: &PgPool) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT COUNT(*) FROM platform_operator_elevations")
            .fetch_one(pool)
            .await?,
    )
}

/// The defect that made the status page unusable behind two replicas: the elevation was
/// a token signed with a key only the issuing process had. It is now a row every
/// replica reads, so it also survives a restart of the replica that recorded it.
#[tokio::test]
async fn elevation_recorded_by_one_replica_authorizes_settings_on_another() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let (first, second) = (f.replica(DEFAULT_TTL)?, f.replica(DEFAULT_TTL)?);
    let (_, cookie) = operator(&f.db.pool).await?;

    assert_eq!(infra(&first, None).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(infra(&second, Some(&cookie)).await?, StatusCode::OK);
    settings_forbidden(&second, &cookie).await?;

    let (status, body) = elevate(&first, &cookie).await?;
    assert_eq!(status, StatusCode::OK);
    let fields = body.as_object().context("elevation response")?;
    assert_eq!(
        fields.keys().map(String::as_str).collect::<Vec<_>>(),
        ["expires_at"],
        "the response carries no credential"
    );
    // PostgreSQL parses the response itself: the browser is told the stored instant, to
    // the microsecond, and not a rounded one it would act on early.
    let reported = body
        .pointer("/expires_at")
        .and_then(Value::as_str)
        .context("expires_at")?;
    let exact: bool =
        sqlx::query_scalar("SELECT expires_at=$1::timestamptz FROM platform_operator_elevations")
            .bind(reported)
            .fetch_one(&f.db.pool)
            .await?;
    assert!(exact, "{reported} is not the stored expiry");

    assert_eq!(infra(&second, Some(&cookie)).await?, StatusCode::OK);
    assert_eq!(infra(&first, Some(&cookie)).await?, StatusCode::OK);
    let restarted = f.replica(DEFAULT_TTL)?;
    assert_eq!(infra(&restarted, Some(&cookie)).await?, StatusCode::OK);
    assert_eq!(settings(&second, &cookie).await?, StatusCode::OK);
    assert_eq!(settings(&restarted, &cookie).await?, StatusCode::OK);
    // The cookie is the only credential; nothing a caller puts in a header elevates.
    assert_eq!(infra(&second, None).await?, StatusCode::UNAUTHORIZED);
    let (_, plain) = operator(&f.db.pool).await?;
    for (cookie, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(plain.as_str()), StatusCode::FORBIDDEN),
    ] {
        let mut request = Request::builder()
            .uri("/v1/auth/admin/user-images")
            .header(AUTHORIZATION, format!("Bearer {reported}"));
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
        }
        let (status, _) = send(&second, request.body(Body::empty())?).await?;
        assert_eq!(status, expected, "a bearer header carries no authority");
    }
    Ok(())
}

/// The elevation used to be a bearer token that kept working after logout. It now
/// belongs to the session that stepped up and to no other, and ends with it.
/// The activity time is written at most once a minute, while the session itself is still
/// checked on every request.
#[tokio::test]
async fn session_activity_is_recorded_once_a_minute_and_logout_stays_immediate() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let get = async || {
        let request = Request::builder()
            .uri("/v1/me")
            .header(COOKIE, format!("__Host-permesi_session={cookie}"))
            .body(Body::empty())?;
        anyhow::Ok(router.clone().oneshot(request).await?.status())
    };
    // Seconds since the recorded activity, and the row version, which any write changes.
    let activity = async || {
        sqlx::query_as::<_, (Option<f64>, String)>(
            "SELECT EXTRACT(EPOCH FROM clock_timestamp()-last_seen_at)::float8, xmin::text
             FROM user_sessions",
        )
        .fetch_one(pool)
        .await
    };
    let age = async |seconds: f64| {
        sqlx::query(
            "UPDATE user_sessions SET created_at=NOW()-INTERVAL '1 hour',
                 last_seen_at=NOW()-$1*INTERVAL '1 second'",
        )
        .bind(seconds)
        .execute(pool)
        .await
    };

    assert_eq!(activity().await?.0, None);
    assert_eq!(get().await?, StatusCode::OK);
    assert!(activity().await?.0.is_some(), "the first request counts");

    age(30.0).await?;
    let before = activity().await?.1;
    assert_eq!(get().await?, StatusCode::OK);
    assert_eq!(
        activity().await?.1,
        before,
        "a recent activity is not rewritten"
    );

    age(61.0).await?;
    assert_eq!(get().await?, StatusCode::OK);
    assert!(activity().await?.0.is_some_and(|seconds| seconds < 30.0));

    assert_eq!(logout(&router, &cookie).await?, StatusCode::NO_CONTENT);
    assert_eq!(get().await?, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn elevation_belongs_to_one_session_and_ends_at_logout() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(DEFAULT_TTL)?;
    let pool = &f.db.pool;
    let (operator_id, elevated) = operator(pool).await?;
    let same_user = storage::insert_session(pool, operator_id, 3600).await?;
    let (_, other_operator) = operator(pool).await?;
    let ordinary = storage::insert_session(pool, user(pool).await?, 3600).await?;

    assert_eq!(elevate(&router, &ordinary).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(elevate(&router, &elevated).await?.0, StatusCode::OK);
    assert_eq!(grants(pool).await?, 1);
    assert_eq!(attempts_succeeded(pool, operator_id).await?, Some(true));
    assert_eq!(infra(&router, Some(&elevated)).await?, StatusCode::OK);
    for (cookie, expected) in [
        (same_user.clone(), StatusCode::OK),
        (other_operator, StatusCode::OK),
        (ordinary, StatusCode::FORBIDDEN),
        // A limited-session prefix on the elevated cookie is not a full session.
        (format!("mfa_setup_{elevated}"), StatusCode::UNAUTHORIZED),
        (
            format!("mfa_challenge_{elevated}"),
            StatusCode::UNAUTHORIZED,
        ),
        ("unknown".to_string(), StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(infra(&router, Some(&cookie)).await?, expected, "{cookie}");
    }

    settings_forbidden(&router, &same_user).await?;
    assert_eq!(logout(&router, &elevated).await?, StatusCode::NO_CONTENT);
    assert_eq!(
        infra(&router, Some(&elevated)).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        grants(pool).await?,
        0,
        "the grant is deleted with its session"
    );
    // The user's other session, and a later login, start without elevation.
    assert_eq!(settings(&router, &same_user).await?, StatusCode::FORBIDDEN);
    let later = storage::insert_session(pool, operator_id, 3600).await?;
    assert_eq!(settings(&router, &later).await?, StatusCode::FORBIDDEN);
    Ok(())
}

/// A password change revokes every session of the account, and the elevation with them.
#[tokio::test]
async fn password_rotation_ends_the_elevation() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(DEFAULT_TTL)?;
    let pool = &f.db.pool;
    let (operator_id, cookie) = operator(pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    assert_eq!(infra(&router, Some(&cookie)).await?, StatusCode::OK);

    assert!(storage::rotate_password_and_clear_sessions(pool, operator_id, &[2_u8; 16]).await?);

    assert_eq!(
        infra(&router, Some(&cookie)).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(grants(pool).await?, 0);
    let after_login = storage::insert_session(pool, operator_id, 3600).await?;
    assert_eq!(
        settings(&router, &after_login).await?,
        StatusCode::FORBIDDEN
    );
    Ok(())
}

/// A grant that survives in the table is still refused once the designation, the
/// account, the session or the grant's own lifetime no longer supports it.
#[tokio::test]
async fn elevation_stops_with_the_designation_the_account_or_its_lifetime() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(DEFAULT_TTL)?;
    let pool = &f.db.pool;
    for (change, expected) in [
        (
            "UPDATE platform_operators SET token_revision=uuidv4() WHERE user_id=$1",
            StatusCode::OK,
        ),
        (
            "UPDATE platform_operators SET enabled=FALSE WHERE user_id=$1",
            StatusCode::FORBIDDEN,
        ),
        (
            "DELETE FROM platform_operators WHERE user_id=$1",
            StatusCode::FORBIDDEN,
        ),
        (
            "UPDATE platform_operator_elevations e
             SET created_at=NOW()-INTERVAL '2 hours',
                 expires_at=NOW()-INTERVAL '1 millisecond'
             FROM user_sessions s WHERE s.id=e.session_id AND s.user_id=$1",
            StatusCode::OK,
        ),
        (
            "UPDATE users SET status='disabled' WHERE id=$1",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "UPDATE user_sessions
             SET created_at=NOW()-INTERVAL '2 hours',
                 proved_at=NULL, auth_time=NOW()-INTERVAL '2 hours', local_auth_at=NOW()-INTERVAL '2 hours',
                 expires_at=NOW()-INTERVAL '1 millisecond'
             WHERE user_id=$1",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let (operator_id, cookie) = operator(pool).await?;
        assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
        assert_eq!(infra(&router, Some(&cookie)).await?, StatusCode::OK);
        let changed = sqlx::query(change).bind(operator_id).execute(pool).await?;
        assert_eq!(changed.rows_affected(), 1, "{change}");
        assert_eq!(infra(&router, Some(&cookie)).await?, expected, "{change}");
        if expected == StatusCode::OK {
            settings_forbidden(&router, &cookie).await?;
        } else {
            assert_eq!(settings(&router, &cookie).await?, expected, "{change}");
        }
    }
    Ok(())
}

/// Seconds left on the only grant of `cookie`'s session.
async fn remaining_seconds(pool: &PgPool, cookie: &str) -> Result<f64> {
    Ok(sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM e.expires_at-clock_timestamp())::float8
         FROM platform_operator_elevations e JOIN user_sessions s ON s.id=e.session_id
         WHERE s.session_hash=$1",
    )
    .bind(hash_session_token(cookie))
    .fetch_one(pool)
    .await?)
}

/// The grant lasts no longer than the configured lifetime, the OpenBao token that
/// earned it or the session that holds it; a repeated step-up replaces it.
#[tokio::test]
async fn elevation_lifetime_is_the_smallest_of_configuration_openbao_and_session() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    for (configured, openbao, session, bound) in [
        (DEFAULT_TTL, 120, 3600, 120.0),
        (60, 3600, 3600, 60.0),
        (DEFAULT_TTL, 3600, 30, 30.0),
    ] {
        f.openbao_token(openbao, Duration::ZERO).await;
        let router = f.replica(configured)?;
        let (_, cookie) = operator(pool).await?;
        sqlx::query(
            "UPDATE user_sessions SET expires_at=clock_timestamp()+$2::bigint*INTERVAL '1 second'
             WHERE session_hash=$1",
        )
        .bind(hash_session_token(&cookie))
        .bind(session)
        .execute(pool)
        .await?;
        assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
        let left = remaining_seconds(pool, &cookie).await?;
        assert!(
            left <= bound && left > bound - 10.0,
            "{configured}/{openbao}/{session}: {left} seconds left"
        );
    }

    // A second step-up on the same session leaves one row, with the newer lifetime.
    f.openbao_token(3600, Duration::ZERO).await;
    let (_, cookie) = operator(pool).await?;
    assert_eq!(elevate(&f.replica(600)?, &cookie).await?.0, StatusCode::OK);
    assert_eq!(elevate(&f.replica(60)?, &cookie).await?.0, StatusCode::OK);
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM platform_operator_elevations e JOIN user_sessions s ON s.id=e.session_id
         WHERE s.session_hash=$1",
    )
    .bind(hash_session_token(&cookie))
    .fetch_one(pool)
    .await?;
    assert_eq!(rows, 1);
    assert!(remaining_seconds(pool, &cookie).await? <= 60.0);
    Ok(())
}

/// An OpenBao token with no time left used to produce a `500`; it is now refused, and
/// nothing is recorded. The second it takes to ask is charged against the token.
#[tokio::test]
async fn openbao_token_without_remaining_lifetime_grants_nothing() -> Result<()> {
    let f = Fixture::new().await?;
    let router = f.replica(DEFAULT_TTL)?;
    for ttl in [-5, 0, 1] {
        f.openbao_token(ttl, Duration::ZERO).await;
        let (_, cookie) = operator(&f.db.pool).await?;
        assert_eq!(
            elevate(&router, &cookie).await?.0,
            StatusCode::FORBIDDEN,
            "ttl {ttl}"
        );
        assert_eq!(settings(&router, &cookie).await?, StatusCode::FORBIDDEN);
    }
    assert_eq!(grants(&f.db.pool).await?, 0);
    Ok(())
}

/// A deadline `seconds` from the database's present.
async fn deadline_in(pool: &PgPool, seconds: i64) -> Result<jiff_sqlx::Timestamp> {
    Ok(clock(pool)
        .await?
        .to_jiff()
        .checked_add(SignedDuration::from_secs(seconds))?
        .to_sqlx())
}

/// The statement itself writes nothing for a lifetime that is not positive, for a session
/// of another user, or for a session, account or designation that no longer qualifies.
#[tokio::test]
async fn grant_statement_stands_on_its_own_checks() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let (operator_id, cookie) = operator(pool).await?;
    let (other_operator, _) = operator(pool).await?;
    let hash = hash_session_token(&cookie);
    let far = deadline_in(pool, 3600).await?;
    let mut connection = pool.acquire().await?;
    for ttl in [i64::MIN, -1, 0] {
        let refused = grant(&mut connection, operator_id, &hash, ttl, far).await?;
        assert!(refused.is_none(), "lifetime {ttl}");
    }
    let foreign = grant(&mut connection, other_operator, &hash, 60, far).await?;
    assert!(foreign.is_none(), "another user's session");
    assert_eq!(grants(pool).await?, 0);
    assert!(
        grant(&mut connection, operator_id, &hash, 1, far)
            .await?
            .is_some()
    );
    assert_eq!(grants(pool).await?, 1);

    // The statement does not depend on what its caller checked: an expired session, a
    // suspended account and a disabled designation each write nothing.
    for change in [
        "UPDATE user_sessions
         SET created_at=NOW()-INTERVAL '2 hours',
             proved_at=NULL, auth_time=NOW()-INTERVAL '2 hours', local_auth_at=NOW()-INTERVAL '2 hours',
             expires_at=NOW()-INTERVAL '1 millisecond'
         WHERE user_id=$1",
        "UPDATE users SET status='disabled' WHERE id=$1",
        "UPDATE platform_operators SET enabled=FALSE WHERE user_id=$1",
    ] {
        let (user, cookie) = operator(pool).await?;
        let changed = sqlx::query(change).bind(user).execute(pool).await?;
        assert_eq!(changed.rows_affected(), 1, "{change}");
        let hash = hash_session_token(&cookie);
        let refused = grant(&mut connection, user, &hash, 60, far).await?;
        assert!(refused.is_none(), "{change}");
    }
    assert_eq!(grants(pool).await?, 1);
    Ok(())
}

/// The OpenBao bound is an instant, not a duration added when the row is written: the
/// grant ends exactly at the deadline however late the statement runs, and a deadline
/// that has passed writes nothing. Before, the remaining seconds were added to a later
/// clock reading, so any wait in between extended the elevation past the token.
#[tokio::test]
async fn grant_ends_at_the_deadline_fixed_before_the_openbao_lookup() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let (operator_id, cookie) = operator(pool).await?;
    let hash = hash_session_token(&cookie);
    let mut connection = pool.acquire().await?;

    let deadline = deadline_in(pool, 5).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let expires = grant(&mut connection, operator_id, &hash, 3600, deadline)
        .await?
        .context("a live deadline grants")?;
    assert_eq!(expires.to_jiff(), deadline.to_jiff());

    for past in [0, -1, -3600] {
        let deadline = deadline_in(pool, past).await?;
        let refused = grant(&mut connection, operator_id, &hash, 3600, deadline).await?;
        assert!(refused.is_none(), "deadline {past} seconds from now");
    }
    // A token that bounds nothing leaves the configured lifetime as the limit.
    let (unbounded_user, unbounded) = operator(pool).await?;
    let latest = jiff::Timestamp::MAX.to_sqlx();
    let hash_unbounded = hash_session_token(&unbounded);
    assert!(
        grant(&mut connection, unbounded_user, &hash_unbounded, 60, latest)
            .await?
            .is_some()
    );
    let left = remaining_seconds(pool, &unbounded).await?;
    assert!(left > 50.0 && left <= 60.0, "{left} seconds left");

    // The refused renewals left the earlier grant and its deadline as they were.
    let stored: jiff_sqlx::Timestamp = sqlx::query_scalar(
        "SELECT e.expires_at FROM platform_operator_elevations e
         JOIN user_sessions s ON s.id=e.session_id WHERE s.session_hash=$1",
    )
    .bind(&hash)
    .fetch_one(pool)
    .await?;
    assert_eq!(stored.to_jiff(), expires.to_jiff());
    Ok(())
}

/// OpenBao reports whole seconds, rounded, so one second is given up, and a token with
/// a second or less grants nothing. The deadline depends on the token alone, and one too
/// far away for the calendar becomes the latest instant instead of wrapping or failing.
#[test]
fn openbao_deadline_gives_up_one_second_and_never_overflows() -> Result<()> {
    let anchor: jiff::Timestamp = "2026-01-02T03:04:05.250Z".parse()?;
    for ttl in [i64::MIN, -1, 0, 1] {
        assert!(openbao_deadline(anchor.to_sqlx(), ttl).is_none(), "{ttl}");
    }
    for (ttl, expected) in [(2, 1), (120, 119), (DEFAULT_TTL, DEFAULT_TTL - 1)] {
        assert_eq!(
            openbao_deadline(anchor.to_sqlx(), ttl).map(jiff_sqlx::Timestamp::to_jiff),
            Some(anchor.checked_add(SignedDuration::from_secs(expected))?),
            "{ttl}"
        );
    }
    assert_eq!(
        openbao_deadline(anchor.to_sqlx(), i64::MAX).map(jiff_sqlx::Timestamp::to_jiff),
        Some(jiff::Timestamp::MAX)
    );
    Ok(())
}

/// Time OpenBao takes to answer comes out of the elevation. The stub answers after two
/// seconds for a token with six left, so at most about three remain when the grant is
/// written; anchoring the deadline after the lookup would leave five.
#[tokio::test]
async fn slow_openbao_lookup_shortens_the_elevation() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(6, Duration::from_secs(2)).await;
    let router = f.replica(DEFAULT_TTL)?;
    let (operator_id, cookie) = operator(&f.db.pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let left = remaining_seconds(&f.db.pool, &cookie).await?;
    assert!(left > 1.0 && left <= 3.0, "{left} seconds left");
    assert_eq!(
        attempts_succeeded(&f.db.pool, operator_id).await?,
        Some(true)
    );
    Ok(())
}

/// A slow lookup costs only what the token requires. With a token good for an hour and
/// the shortest lifetime that can be configured, a lookup that takes longer than that
/// lifetime still elevates, for the full configured second from the moment of writing.
/// Charging the wait against the configured lifetime refused this valid step-up and
/// counted it as a failed attempt.
#[tokio::test]
async fn slow_lookup_with_a_long_lived_token_keeps_the_configured_lifetime() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::from_millis(1200)).await;
    let router = f.replica(1)?;
    let pool = &f.db.pool;
    let (operator_id, cookie) = operator(pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let lifetime: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expires_at-created_at)::float8 FROM platform_operator_elevations",
    )
    .fetch_one(pool)
    .await?;
    assert!((lifetime - 1.0).abs() < 0.001, "{lifetime} second lifetime");
    assert_eq!(attempts_succeeded(pool, operator_id).await?, Some(true));
    Ok(())
}

/// A step-up after the designation revision changed replaces the unusable grant with a
/// current one, in the same row.
#[tokio::test]
async fn renewed_step_up_replaces_a_grant_from_an_earlier_revision() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(DEFAULT_TTL)?;
    let pool = &f.db.pool;
    let (operator_id, cookie) = operator(pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let first: (Uuid, jiff_sqlx::Timestamp) =
        sqlx::query_as("SELECT operator_revision,created_at FROM platform_operator_elevations")
            .fetch_one(pool)
            .await?;

    sqlx::query("UPDATE platform_operators SET token_revision=uuidv4() WHERE user_id=$1")
        .bind(operator_id)
        .execute(pool)
        .await?;
    assert_eq!(settings(&router, &cookie).await?, StatusCode::FORBIDDEN);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    assert_eq!(settings(&router, &cookie).await?, StatusCode::OK);

    let second: (Uuid, jiff_sqlx::Timestamp) =
        sqlx::query_as("SELECT operator_revision,created_at FROM platform_operator_elevations")
            .fetch_one(pool)
            .await?;
    assert_ne!(second.0, first.0, "the grant carries the current revision");
    assert!(
        second.1.to_jiff() > first.1.to_jiff(),
        "the grant records when it was renewed"
    );
    assert_eq!(grants(pool).await?, 1);
    // The grant ends with the session; the record of both step-ups stays.
    sqlx::query("DELETE FROM user_sessions")
        .execute(pool)
        .await?;
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_operator_audit_log WHERE action='elevate' AND actor_id=$1",
    )
    .bind(operator_id)
    .fetch_one(pool)
    .await?;
    assert_eq!((grants(pool).await?, recorded), (0, 2));
    Ok(())
}

/// Reauthentication that issues a new session consumes the old one, and the elevation
/// does not follow to the replacement.
#[tokio::test]
async fn replaced_session_does_not_inherit_the_elevation() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(DEFAULT_TTL)?;
    let pool = &f.db.pool;
    let (operator_id, cookie) = operator(pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, format!("__Host-permesi_session={cookie}").parse()?);
    let auth = crate::api::AppState::for_tests(pool.clone())?.auth;
    let issued = AuthorityGuard::acquire(pool, &headers, operator_id, Policy::Full, 1000)
        .await
        .map_err(|status| anyhow!("acquire: {status}"))?
        .issue_full(
            &auth,
            crate::api::handlers::auth::activity::Attempt::new(
                crate::api::handlers::auth::activity::Method::Totp,
                &crate::api::handlers::auth::Client::default(),
            ),
            crate::api::handlers::auth::storage::ProvedAt::Now,
        )
        .await
        .map_err(|status| anyhow!("issue: {status}"))?;
    let replacement = issued
        .get(axum::http::header::SET_COOKIE)
        .context("session cookie")?
        .to_str()?
        .split(';')
        .next()
        .and_then(|pair| pair.strip_prefix("__Host-permesi_session="))
        .context("replacement cookie")?
        .to_string();
    assert_ne!(replacement, cookie);

    assert_eq!(
        infra(&router, Some(&cookie)).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        settings(&router, &replacement).await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(grants(pool).await?, 0);
    Ok(())
}

/// An OpenBao stub that reports each lookup it receives and answers only when released,
/// so a test decides what happens while the service is waiting on OpenBao.
struct HeldLookup {
    received: tokio::sync::mpsc::UnboundedSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl wiremock::Respond for HeldLookup {
    fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
        let _ = self.received.send(());
        if let Ok(release) = self.release.lock() {
            // Bounded, so a failing test cannot hang the stub.
            let _ = release.recv_timeout(std::time::Duration::from_secs(30));
        }
        ResponseTemplate::new(200)
            .set_body_json(json!({"data":{"policies":["permesi-operators"],"ttl":3600}}))
    }
}

/// Elevation authenticated the session, waited for OpenBao, then issued without looking
/// at the session again, so a logout during the wait still produced a usable elevation.
#[tokio::test]
async fn session_that_ended_during_the_openbao_call_gets_no_elevation() -> Result<()> {
    let f = Fixture::new().await?;
    let (received, mut lookups) = tokio::sync::mpsc::unbounded_channel();
    let (release, held) = std::sync::mpsc::channel();
    Mock::given(method("GET"))
        .and(path("/v1/auth/token/lookup-self"))
        .respond_with(HeldLookup {
            received,
            release: std::sync::Mutex::new(held),
        })
        .mount(&f.openbao)
        .await;
    let router = f.replica(DEFAULT_TTL)?;
    let (operator_id, cookie) = operator(&f.db.pool).await?;

    let pending = tokio::spawn({
        let (router, cookie) = (router.clone(), cookie.clone());
        async move { elevate(&router, &cookie).await.map(|(status, _)| status) }
    });
    // OpenBao has the lookup and holds its answer: the session was valid until here.
    tokio::time::timeout(Duration::from_secs(30), lookups.recv())
        .await?
        .context("OpenBao received the lookup")?;
    assert!(!pending.is_finished(), "the request is waiting on OpenBao");
    assert_eq!(logout(&router, &cookie).await?, StatusCode::NO_CONTENT);
    // Only now may OpenBao answer, with a token that is perfectly valid.
    release.send(())?;

    assert_eq!(pending.await??, StatusCode::UNAUTHORIZED);
    assert_eq!(grants(&f.db.pool).await?, 0);
    assert_eq!(
        attempts_succeeded(&f.db.pool, operator_id).await?,
        Some(false),
        "an elevation that was not recorded is not counted as a success"
    );
    Ok(())
}

/// Starts an elevation while a transaction holds the account's lifecycle lock, waits
/// until the elevation is blocked on exactly that transaction, runs `change` there and
/// commits, and returns the elevation's status. Without a change the lock is held until
/// the elevation gives up at its one-second database deadline.
async fn elevate_against(f: &Fixture, change: Option<&'static str>) -> Result<StatusCode> {
    // With a change to apply, the elevation gets ample time to wait for it.
    let deadline_ms = change.map(|_| 10_000);
    let router = replica_with_deadline(&f.db.pool, &f.openbao, DEFAULT_TTL, deadline_ms)?;
    let (operator_id, cookie) = operator(&f.db.pool).await?;
    let mut lifecycle = f.db.pool.begin().await?;
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM users WHERE id=$1 FOR NO KEY UPDATE")
            .bind(operator_id)
            .fetch_one(&mut *lifecycle)
            .await?;
    let pending = tokio::spawn(async move { elevate(&router, &cookie).await.map(|(s, _)| s) });
    eventually("the elevation waits for the account lock", || {
        waits_for(&f.db.pool, blocker)
    })
    .await?;
    let Some(change) = change else {
        let status = pending.await??;
        lifecycle.rollback().await?;
        return Ok(status);
    };
    assert!(!pending.is_finished(), "the elevation waits for the lock");
    let changed = sqlx::query(change)
        .bind(operator_id)
        .execute(&mut *lifecycle)
        .await?;
    assert_eq!(changed.rows_affected(), 1, "{change}");
    lifecycle.commit().await?;
    pending.await?
}

/// The grant is written under the lock every lifecycle change takes first, so a change
/// that got there earlier decides the outcome, and a lock that is not released in time
/// refuses the elevation instead of letting it through. The limiter's reservation is
/// marked successful in the same transaction: without it there is no grant either.
#[tokio::test]
async fn elevation_waits_for_a_lifecycle_change_and_honours_its_outcome() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    for (change, expected) in [
        (
            "DELETE FROM user_sessions WHERE user_id=$1",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "UPDATE users SET status='disabled' WHERE id=$1",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "UPDATE platform_operators SET enabled=FALSE,token_revision=uuidv4() WHERE user_id=$1",
            StatusCode::FORBIDDEN,
        ),
        (
            "DELETE FROM admin_attempts WHERE user_id=$1",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        assert_eq!(
            elevate_against(&f, Some(change)).await?,
            expected,
            "{change}"
        );
    }
    // Held past the one-second database deadline of the test configuration.
    assert_eq!(
        elevate_against(&f, None).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(grants(&f.db.pool).await?, 0);
    Ok(())
}

/// When the elevation cannot be looked up the read is refused; a storage failure is
/// never read as "elevated".
#[tokio::test]
async fn status_read_is_refused_when_the_elevation_cannot_be_looked_up() -> Result<()> {
    let unreachable = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://invalid@127.0.0.1:1/invalid?sslmode=disable")?;
    let openbao = MockServer::start().await;
    let router = replica(&unreachable, &openbao, DEFAULT_TTL)?;
    let cookie = generate_session_token()?;
    assert_eq!(
        infra(&router, Some(&cookie)).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}

/// The tests above connect as the database owner. The service does not: it holds only
/// the grants of `permesi_runtime`, which must be enough to record and replace a grant
/// and to lose it through the session cascade, and not enough to move or delete one.
#[tokio::test]
async fn runtime_role_can_record_and_replace_a_grant_but_not_move_or_delete_one() -> Result<()> {
    runtime::ensure_container_runtime()
        .context("Elevation privileges require PostgreSQL; a skip is not coverage")?;
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let owner = PgPoolOptions::new()
        .max_connections(2)
        .connect(&postgres.admin_dsn_for_db("permesi"))
        .await?;
    let name = format!("elevation_test_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT permesi_runtime TO {name};"
    )))
    .execute(&owner)
    .await?;
    let service = PgPoolOptions::new()
        .max_connections(5)
        .connect(&format!(
            "postgres://{name}:{password}@127.0.0.1:{}/permesi?sslmode=disable",
            postgres.host_port()
        ))
        .await?;
    let openbao = MockServer::start().await;
    stub_openbao(&openbao, 3600, Duration::ZERO).await;
    let router = replica(&service, &openbao, DEFAULT_TTL)?;
    let (_, cookie) = operator(&owner).await?;
    let (_, kept) = operator(&owner).await?;

    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    assert_eq!(elevate(&router, &kept).await?.0, StatusCode::OK);
    assert_eq!(infra(&router, Some(&cookie)).await?, StatusCode::OK);
    assert_eq!(grants(&owner).await?, 2);
    // The user image switch: the runtime role appends and reads events, nothing more.
    let switch = |enabled: bool| {
        Request::builder()
            .method("PUT")
            .uri("/v1/auth/admin/user-images")
            .header(COOKIE, format!("__Host-permesi_session={cookie}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"enabled": enabled}).to_string()))
    };
    assert_eq!(send(&router, switch(false)?).await?.0, StatusCode::OK);
    assert_eq!(send(&router, switch(true)?).await?.0, StatusCode::OK);

    let limits = Request::put("/v1/auth/admin/request-limits")
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"revision":0,"public":64,"protocol":null}"#))?;
    assert_eq!(send(&router, limits).await?.0, StatusCode::OK);
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT public_rate FROM request_limit_events")
            .fetch_one(&service)
            .await?,
        64
    );

    for forbidden in [
        "UPDATE request_limit_events SET public_rate=128",
        "DELETE FROM request_limit_events",
        "TRUNCATE request_limit_events",
        "INSERT INTO request_limit_events (id, actor_id) OVERRIDING SYSTEM VALUE VALUES (20000, uuidv4())",
        "INSERT INTO request_limit_events (actor_id, created_at) VALUES (uuidv4(), now())",
        "DELETE FROM email_registration_events",
        "UPDATE email_registration_events SET enabled=TRUE",
        "DELETE FROM user_image_switch_events",
        "UPDATE human_check_events SET mode='off'",
        "DELETE FROM human_check_events",
        "UPDATE user_image_switch_events SET enabled=TRUE",
        "DELETE FROM avatar_moderation_events",
        "UPDATE avatar_moderation_events SET action='allow_uploads'",
        "DELETE FROM username_withdrawal_events",
        "UPDATE username_withdrawal_events SET reason='other'",
        "DELETE FROM platform_operator_elevations",
        "UPDATE platform_operator_elevations SET session_id=session_id",
    ] {
        let refused = sqlx::query(forbidden).execute(&service).await;
        let code = refused
            .err()
            .and_then(|error| error.as_database_error()?.code().map(|c| c.to_string()));
        assert_eq!(code.as_deref(), Some("42501"), "{forbidden}");
    }

    assert_eq!(logout(&router, &cookie).await?, StatusCode::NO_CONTENT);
    assert_eq!(
        infra(&router, Some(&cookie)).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        grants(&owner).await?,
        1,
        "only the other session's grant remains"
    );
    assert_eq!(infra(&router, Some(&kept)).await?, StatusCode::OK);
    Ok(())
}

/// Whoever is signed out or suspended while OpenBao checks the token does not become operator.
#[tokio::test]
async fn token_claim_rechecks_account_and_session_after_openbao() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::from_millis(700)).await;
    let app = f.replica(DEFAULT_TTL)?;
    for sql in [
        "DELETE FROM user_sessions WHERE user_id=$1",
        "UPDATE users SET status='disabled' WHERE id=$1",
    ] {
        let id = user(&f.db.pool).await?;
        let cookie = storage::insert_session(&f.db.pool, id, 3600).await?;
        let request = Request::builder()
            .method("POST")
            .uri("/v1/auth/admin/bootstrap")
            .header(COOKIE, format!("__Host-permesi_session={cookie}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"openbao_token":"s.operator"}).to_string(),
            ))?;
        let meanwhile = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            sqlx::query(sql).bind(id).execute(&f.db.pool).await
        };
        let (answer, ended) = tokio::join!(app.clone().oneshot(request), meanwhile);
        assert_eq!(ended?.rows_affected(), 1);
        assert_eq!(answer?.status(), StatusCode::UNAUTHORIZED, "{sql}");
        let operators: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_operators")
            .fetch_one(&f.db.pool)
            .await?;
        assert_eq!(operators, 0, "{sql}");
    }
    Ok(())
}
