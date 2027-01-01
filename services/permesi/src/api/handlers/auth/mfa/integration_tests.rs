#![allow(clippy::expect_used)]

use crate::{
    api::handlers::auth::{
        AuthConfig, AuthState, OpaqueState,
        mfa::{MfaConfig, MfaState},
        utils::{generate_session_token, hash_session_token},
    },
    cli::globals::GlobalArgs,
    totp::{DekManager, TotpService},
};
use anyhow::{Context, Result, anyhow};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::FromRef,
    http::{
        Request, StatusCode,
        header::{COOKIE, SET_COOKIE},
    },
    routing::{delete, get, post},
};
use secrecy::SecretString;
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use std::{sync::Arc, time::Duration};
use test_support::{TestNetwork, openbao::OpenBaoContainer, postgres::PostgresContainer, runtime};
use tower::ServiceExt;
use uuid::Uuid;

const PERMESI_SCHEMA_SQL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/sql/02_permesi.sql"
));

struct TestContext {
    _postgres: PostgresContainer,
    _openbao: OpenBaoContainer,
    pool: PgPool,
    totp_service: TotpService,
}

impl TestContext {
    /// Returns `None` only when no container runtime is available; any other setup
    /// failure is an error so a broken fixture fails the test instead of skipping it.
    async fn new() -> Result<Option<Self>> {
        Self::with_capacity(5).await
    }

    /// Exercises guarded factor SQL even on a single shared connection.
    async fn with_capacity(capacity: u32) -> Result<Option<Self>> {
        if let Err(err) = runtime::ensure_container_runtime() {
            eprintln!("Skipping integration test: {err}");
            return Ok(None);
        }

        let network = TestNetwork::new("permesi-mfa");

        // Start OpenBao
        let openbao = OpenBaoContainer::start(network.name()).await?;
        openbao
            .enable_secrets_engine("transit/permesi", "transit")
            .await?;
        openbao
            .create_transit_key("transit/permesi", "totp", "chacha20-poly1305")
            .await?;

        // OpenBao dev mode already mounts KV v2 at `secret/`, so a nested `secret/permesi`
        // mount is rejected; store the config under the existing mount instead.
        openbao
            .write_kv_v2(
                "secret",
                "permesi/config",
                json!({
                    "opaque_server_seed": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
                    "mfa_recovery_pepper": "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI="
                }),
            )
            .await?;

        // Start Postgres
        let postgres = PostgresContainer::start(network.name()).await?;
        postgres.wait_until_ready().await?;
        apply_schema(&postgres).await?;

        let pool = PgPoolOptions::new()
            .max_connections(capacity)
            .connect(&postgres.admin_dsn())
            .await
            .context("failed to connect test pool")?;

        // Initialize DEK Manager
        let vurl = openbao.base_url().to_string();
        let target =
            openbao_client::OpenBaoTarget::parse(&vurl).expect("test openbao URL is valid");
        let transport = openbao_client::OpenBaoTransport::from_target("test", target)
            .expect("test transport built");
        let mut globals = GlobalArgs::new(vurl, transport);
        globals.set_token(SecretString::from("root-token".to_string()));
        globals.openbao_transit_mount = "transit/permesi".to_string();

        let dek_manager = DekManager::new(globals);

        dek_manager.init(&pool).await?;

        let totp_service = TotpService::new(dek_manager, pool.clone(), "Permesi".to_string());

        Ok(Some(Self {
            _postgres: postgres,
            _openbao: openbao,
            pool,
            totp_service,
        }))
    }
}

async fn apply_schema(postgres: &PostgresContainer) -> Result<()> {
    let mut connection = PgConnection::connect(&postgres.admin_dsn())
        .await
        .context("failed to connect for schema setup")?;

    // Apply Base Schema
    test_support::sql::execute_script(&mut connection, "02_permesi.sql", PERMESI_SCHEMA_SQL)
        .await?;

    Ok(())
}

fn auth_state() -> AuthState {
    let config = AuthConfig::new("https://permesi.dev".to_string())
        .with_email_token_ttl_seconds(60)
        .with_resend_cooldown_seconds(300);
    let opaque_state = OpaqueState::from_seed(
        [0u8; 32],
        "auth.permesi.dev".to_string(),
        Duration::from_mins(5),
        10_000,
    );
    AuthState::new(
        config,
        opaque_state,
        std::sync::Arc::new(crate::api::handlers::auth::RateLimiter::noop()),
        MfaConfig::new().with_recovery_pepper(Arc::from(vec![1, 2, 3, 4])),
    )
}

async fn insert_active_user(pool: &PgPool, email: &str) -> Result<Uuid> {
    let user_id = Uuid::new_v4();
    let query = r"
        INSERT INTO users (id, email, opaque_registration_record, status)
        VALUES ($1, $2, $3, 'active')
    ";
    sqlx::query(query)
        .bind(user_id)
        .bind(email)
        .bind(vec![0u8; 16])
        .execute(pool)
        .await
        .context("insert active user")?;
    Ok(user_id)
}

async fn insert_session(pool: &PgPool, user_id: Uuid) -> Result<String> {
    let token = generate_session_token()?;
    let hash = hash_session_token(&token);
    let query = r"
        INSERT INTO user_sessions (user_id, session_hash, expires_at)
        VALUES ($1, $2, NOW() + INTERVAL '1 hour')
    ";
    sqlx::query(query)
        .bind(user_id)
        .bind(hash)
        .execute(pool)
        .await
        .context("insert session")?;
    Ok(token)
}

/// Router state for the MFA handlers; `FromRef` hands each handler the parts it extracts.
#[derive(Clone, FromRef)]
struct MfaTestState {
    auth: std::sync::Arc<AuthState>,
    pool: PgPool,
    totp: TotpService,
}

/// Router state for the session handler.
#[derive(Clone, FromRef)]
struct SessionTestState {
    auth: std::sync::Arc<AuthState>,
    pool: PgPool,
}

fn app_router(auth_state: AuthState, pool: PgPool, totp_service: TotpService) -> Router {
    Router::new()
        .route(
            "/v1/auth/mfa/totp/enroll/start",
            post(super::totp_enroll_start),
        )
        .route(
            "/v1/auth/mfa/totp/enroll/finish",
            post(super::totp_enroll_finish),
        )
        .route("/v1/auth/mfa/totp/verify", post(super::totp_verify))
        .route("/v1/auth/mfa/recovery", post(super::mfa_recovery))
        .route(
            "/v1/me/mfa/webauthn/{credential_id}",
            delete(super::webauthn::delete_key),
        )
        .route(
            "/v1/me/mfa/totp",
            delete(crate::api::handlers::me::disable_totp),
        )
        .route("/v1/me", get(crate::api::handlers::me::get_me))
        .route(
            "/v1/auth/session",
            get(crate::api::handlers::auth::session::session),
        )
        .with_state(MfaTestState {
            auth: std::sync::Arc::new(auth_state),
            pool,
            totp: totp_service,
        })
}

fn get_request(token: &str, path: &str) -> Result<Request<Body>> {
    Ok(Request::builder()
        .uri(path)
        .header(COOKIE, format!("__Host-permesi_session={token}"))
        .body(Body::empty())?)
}

/// Reads one JSON resource that the signed-in person owns.
async fn get_json(app: &Router, token: &str, path: &str) -> Result<serde_json::Value> {
    let response = app.clone().oneshot(get_request(token, path)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(serde_json::from_slice(
        &to_bytes(response.into_body(), usize::MAX).await?,
    )?)
}

/// Builds one cookie-bound MFA proof request for cross-instance HTTP regressions.
fn challenge_request(token: &str, path: &str, body: String) -> Result<Request<Body>> {
    Ok(Request::builder()
        .method("POST")
        .uri(path)
        .header(COOKIE, format!("__Host-permesi_session={token}"))
        .header("x-permesi-client-ip", "203.0.113.5")
        .header("Content-Type", "application/json")
        .body(Body::from(body))?)
}

/// Counts unused recovery codes so rejected proofs cannot silently consume a factor.
async fn unused_recovery_codes(pool: &PgPool, user: Uuid) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_mfa_recovery_codes WHERE user_id=$1 AND used_at IS NULL",
    )
    .bind(user)
    .fetch_one(pool)
    .await?)
}

/// Uses the real shared limiter while preserving the normal session, factor and OpenBao dependencies.
fn limited_auth(limiter: crate::api::handlers::auth::RateLimiter) -> AuthState {
    let base = auth_state();
    AuthState::new(
        base.config().clone(),
        OpaqueState::from_seed(
            [0; 32],
            "auth.permesi.dev".into(),
            Duration::from_secs(300),
            10000,
        ),
        Arc::new(limiter),
        base.mfa().clone(),
    )
}

/// Both factor routes enforce independent account/IP budgets and distinguish dependency failures.
#[tokio::test]
async fn mfa_http_verification_and_enrollment_enforce_shared_admission() -> Result<()> {
    use crate::api::handlers::auth::{RateLimitConfig, RateLimiter, SubjectKey, storage};
    let ctx = TestContext::new()
        .await?
        .context("MFA admission integration requires a container runtime")?;
    for (ip_limit, account_limit) in [(100, 1), (1, 100)] {
        for enrolling in [false, true] {
            sqlx::query("TRUNCATE auth_rate_limits")
                .execute(&ctx.pool)
                .await?;
            let email = format!("{}@example.com", Uuid::new_v4());
            let user = insert_active_user(&ctx.pool, &email).await?;
            let token = if enrolling {
                insert_session(&ctx.pool, user).await?
            } else {
                super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::Enabled, None).await?;
                storage::insert_mfa_challenge_session(&ctx.pool, user, 300).await?
            };
            let app = app_router(
                limited_auth(RateLimiter::postgres(
                    ctx.pool.clone(),
                    RateLimitConfig::new(600, ip_limit, account_limit),
                    SubjectKey::derive(&[1; 32])?,
                )),
                ctx.pool.clone(),
                ctx.totp_service.clone(),
            );
            let uri = if enrolling {
                "/v1/auth/mfa/totp/enroll/start"
            } else {
                "/v1/auth/mfa/totp/verify"
            };
            let request = || {
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(COOKIE, format!("__Host-permesi_session={token}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"code":"bogus"}).to_string()))
            };
            let first = app.clone().oneshot(request()?).await?;
            assert_eq!(
                first.status(),
                if enrolling {
                    StatusCode::OK
                } else {
                    StatusCode::BAD_REQUEST
                }
            );
            let rejected = app.oneshot(request()?).await?;
            assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(rejected.headers().get(SET_COOKIE).is_none());
            let unavailable = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(ctx.pool.connect_options().as_ref().clone())
                .await?;
            unavailable.close().await;
            let app = app_router(
                limited_auth(RateLimiter::postgres(
                    unavailable,
                    RateLimitConfig::new(600, 100, 100),
                    SubjectKey::derive(&[1; 32])?,
                )),
                ctx.pool.clone(),
                ctx.totp_service.clone(),
            );
            let response = app.oneshot(request()?).await?;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(response.headers().get(SET_COOKIE).is_none());
        }
    }
    Ok(())
}

#[tokio::test]
async fn mfa_enrollment_flow() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };

    let email = "mfa@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;

    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());

    // 1. Start Enrollment
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/mfa/totp/enroll/start")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let start_data: crate::api::handlers::auth::types::MfaTotpEnrollStartResponse =
        serde_json::from_slice(&body)?;

    // The secret is unpadded RFC 4648 base32 (`TotpService::enroll_start`). Do not try
    // base64 first: base32 text is often valid base64 too and would decode to the wrong key.
    let secret_bytes = base32::RFC4648_NOPAD
        .decode(&start_data.secret)
        .map_err(|_| anyhow!("Invalid base32 secret"))?;

    // 2. Generate Code
    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret_bytes)
        .with_issuer(Some("Permesi"))
        .with_account_name(email)
        .build()
        .map_err(|e| anyhow!("Failed to create TOTP: {e}"))?;
    let code = totp.generate_current().to_string();

    // 3. Finish Enrollment
    let payload = serde_json::to_string(
        &crate::api::handlers::auth::types::MfaTotpEnrollFinishRequest {
            code,
            credential_id: start_data.credential_id.clone(),
        },
    )?;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/mfa/totp/enroll/finish")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(payload))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);

    let cookie = response
        .headers()
        .get(SET_COOKIE)
        .context("replacement session cookie")?
        .to_str()?
        .split(';')
        .next()
        .context("cookie pair")?
        .to_string();
    // Enrollment consumes the original authority; only the replacement can access the profile.
    let stale = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
    // 4. Verify Profile State
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/me")
                .header(COOKIE, &cookie)
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let me: crate::api::handlers::me::MeResponse = serde_json::from_slice(&body)?;
    assert!(me.mfa_enabled, "MFA should be enabled in profile");

    Ok(())
}

/// TOTP enrollment must reject a stale full session before writing even pending factor state.
#[tokio::test]
async fn mfa_totp_enroll_start_rejects_stale_full_session() -> Result<()> {
    let ctx = TestContext::new()
        .await?
        .context("TOTP recency integration requires a container runtime")?;
    let user = insert_active_user(&ctx.pool, "stale-enrollment@example.com").await?;
    let token = insert_session(&ctx.pool, user).await?;
    let session_hash = hash_session_token(&token);
    sqlx::query(
        "UPDATE user_sessions SET created_at=statement_timestamp()-INTERVAL '11 minutes', proved_at=NULL, auth_time=statement_timestamp()-INTERVAL '11 minutes', local_auth_at=statement_timestamp()-INTERVAL '11 minutes' WHERE session_hash=$1",
    )
    .bind(&session_hash)
    .execute(&ctx.pool)
    .await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/v1/auth/mfa/totp/enroll/start")
            .header(COOKIE, format!("__Host-permesi_session={token}"))
            .body(Body::empty())
    };
    let rejected = app.clone().oneshot(request()?).await?;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert!(rejected.headers().get(SET_COOKIE).is_none());
    let body = axum::body::to_bytes(rejected.into_body(), 4096).await?;
    assert!(String::from_utf8_lossy(&body).contains("reauthentication_required"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM totp_credentials WHERE user_id=$1")
            .bind(user)
            .fetch_one(&ctx.pool)
            .await?,
        0
    );
    sqlx::query("UPDATE user_sessions SET auth_time=clock_timestamp(), local_auth_at=clock_timestamp() WHERE session_hash=$1")
        .bind(&session_hash)
        .execute(&ctx.pool)
        .await?;
    let accepted = app.oneshot(request()?).await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM totp_credentials WHERE user_id=$1")
            .bind(user)
            .fetch_one(&ctx.pool)
            .await?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn security_key_deletion_disables_mfa() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };

    let email = "keyonly@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;

    // Insert fake security key
    let cred_id = vec![1, 2, 3, 4];
    let cred_id_hex = hex::encode(&cred_id);
    sqlx::query(
        "INSERT INTO security_keys (credential_id, user_id, label, public_key, sign_count) VALUES ($1, $2, 'test', $3, 0)"
    )
    .bind(&cred_id)
    .bind(user_id)
    .bind(vec![0u8; 32])
    .execute(&ctx.pool)
    .await?;

    // Enable MFA
    super::storage::upsert_mfa_state(&ctx.pool, user_id, MfaState::Enabled, None).await?;

    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());

    // Call Delete
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/me/mfa/webauthn/{cred_id_hex}"))
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Verify MFA disabled
    let state = super::storage::load_mfa_state(&ctx.pool, user_id)
        .await?
        .ok_or_else(|| anyhow!("MFA state not found"))?;
    assert_eq!(state.state, MfaState::Disabled);

    Ok(())
}

#[tokio::test]
async fn security_key_preserves_totp() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };

    let email = "both@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;

    // Insert fake security key
    let cred_id = vec![5, 6, 7, 8];
    let cred_id_hex = hex::encode(&cred_id);
    sqlx::query(
        "INSERT INTO security_keys (credential_id, user_id, label, public_key, sign_count) VALUES ($1, $2, 'test', $3, 0)"
    )
    .bind(&cred_id)
    .bind(user_id)
    .bind(vec![0u8; 32])
    .execute(&ctx.pool)
    .await?;

    // A recovery batch alone is not a factor: persist an actual confirmed TOTP credential.
    let (_, _, totp_id) = ctx.totp_service.enroll_begin(user_id, email, None).await?;
    crate::totp::repo::TotpRepo::confirm_credential(&ctx.pool, user_id, totp_id).await?;
    let batch_id = Uuid::new_v4();
    super::storage::upsert_mfa_state(&ctx.pool, user_id, MfaState::Enabled, Some(batch_id)).await?;

    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());

    // Call Delete
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/me/mfa/webauthn/{cred_id_hex}"))
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Verify MFA STILL enabled
    let state = super::storage::load_mfa_state(&ctx.pool, user_id)
        .await?
        .ok_or_else(|| anyhow!("MFA state not found"))?;
    assert_eq!(state.state, MfaState::Enabled);
    assert_eq!(state.recovery_batch_id, Some(batch_id));

    Ok(())
}

#[tokio::test]
async fn security_key_delete_rejects_invalid_hex_credential_id() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };

    let email = "invalid-key-id@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;

    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/me/mfa/webauthn/0")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn totp_deletion_preserves_security_key() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };

    let email = "totp_del@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;

    // 1. Insert fake security key
    let cred_id = vec![9u8, 10, 11, 12];
    sqlx::query(
        "INSERT INTO security_keys (credential_id, user_id, label, public_key, sign_count) VALUES ($1, $2, 'test', $3, 0)"
    )
    .bind(&cred_id)
    .bind(user_id)
    .bind(vec![0u8; 32])
    .execute(&ctx.pool)
    .await?;

    // 2. Enable MFA with TOTP (recovery batch)
    let batch_id = Uuid::new_v4();
    super::storage::upsert_mfa_state(&ctx.pool, user_id, MfaState::Enabled, Some(batch_id)).await?;
    // One unused code of this batch, and one of a batch that a newer one replaced.
    sqlx::query(
        "INSERT INTO user_mfa_recovery_codes(user_id,batch_id,code_hash)
         VALUES($1,$2,'current'),($1,uuidv4(),'replaced')",
    )
    .bind(user_id)
    .bind(batch_id)
    .execute(&ctx.pool)
    .await?;

    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());

    // 3. Call disable_totp
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/me/mfa/totp")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // 4. Verify MFA STILL enabled (because of security key)
    let state = super::storage::load_mfa_state(&ctx.pool, user_id)
        .await?
        .ok_or_else(|| anyhow!("MFA state not found"))?;
    assert_eq!(state.state, MfaState::Enabled);
    // The person can still lose the remaining key, so the codes stay valid.
    assert_eq!(state.recovery_batch_id, Some(batch_id));
    let me = get_json(&app, &token, "/v1/me").await?;
    assert_eq!(me.pointer("/mfa_enabled"), Some(&json!(true)));
    assert_eq!(me.pointer("/totp_enabled"), Some(&json!(false)));
    assert_eq!(me.pointer("/recovery_codes_left"), Some(&json!(1)));

    Ok(())
}

#[tokio::test]
async fn totp_deletion_disables_mfa_when_no_keys() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };

    let email = "totp_only@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;

    // 1. Enable MFA with TOTP only
    let batch_id = Uuid::new_v4();
    super::storage::upsert_mfa_state(&ctx.pool, user_id, MfaState::Enabled, Some(batch_id)).await?;

    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());

    // 2. Call disable_totp
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/me/mfa/totp")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let recorded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM totp_audit_log WHERE user_id=$1 AND action='disable'",
    )
    .bind(user_id)
    .fetch_one(&ctx.pool)
    .await?;
    assert_eq!(recorded, 1);

    // 3. Verify MFA IS disabled
    let state = super::storage::load_mfa_state(&ctx.pool, user_id)
        .await?
        .ok_or_else(|| anyhow!("MFA state not found"))?;
    assert_eq!(state.state, MfaState::Disabled);

    Ok(())
}

/// The sign-in page offers exactly the factors that exist: recovery codes are not an app, and an
/// enrollment that was never finished is not one either.
#[tokio::test]
async fn session_response_names_only_existing_factors() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };
    let email = "flags@example.com";
    let user_id = insert_active_user(&ctx.pool, email).await?;
    let token = insert_session(&ctx.pool, user_id).await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());

    super::storage::upsert_mfa_state(&ctx.pool, user_id, MfaState::Enabled, Some(Uuid::new_v4()))
        .await?;
    sqlx::query(
        "INSERT INTO security_keys (credential_id, user_id, label, public_key, sign_count) VALUES ($1, $2, 'test', $3, 0)"
    )
    .bind(vec![1u8, 3, 3, 7])
    .bind(user_id)
    .bind(vec![0u8; 32])
    .execute(&ctx.pool)
    .await?;
    let (_, _, credential) = ctx.totp_service.enroll_begin(user_id, email, None).await?;
    let session = get_json(&app, &token, "/v1/auth/session").await?;
    assert_eq!(session.pointer("/totp_enabled"), Some(&json!(false)));
    assert_eq!(session.pointer("/webauthn_enabled"), Some(&json!(true)));

    crate::totp::repo::TotpRepo::confirm_credential(&ctx.pool, user_id, credential).await?;
    let session = get_json(&app, &token, "/v1/auth/session").await?;
    assert_eq!(session.pointer("/totp_enabled"), Some(&json!(true)));
    Ok(())
}

/// Factors that cannot be read are an outage, never "this account has none".
#[tokio::test]
async fn session_response_reports_unreadable_factors() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };
    let user_id = insert_active_user(&ctx.pool, "unreadable@example.com").await?;
    let token = insert_session(&ctx.pool, user_id).await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    sqlx::query("ALTER TABLE security_keys RENAME TO security_keys_gone")
        .execute(&ctx.pool)
        .await?;
    let response = app
        .oneshot(get_request(&token, "/v1/auth/session")?)
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

/// A stored confirmed credential is never accepted as new proof, even with a valid bootstrap cookie.
#[tokio::test]
async fn mfa_enrollment_rejects_confirmed_credential_without_fresh_proof() -> Result<()> {
    let Some(ctx) = TestContext::with_capacity(1).await? else {
        return Ok(());
    };
    let user = insert_active_user(&ctx.pool, "confirmed@example.com").await?;
    let (secret, _qr, credential) = ctx
        .totp_service
        .enroll_begin(user, "confirmed@example.com", None)
        .await?;
    crate::totp::repo::TotpRepo::confirm_credential(&ctx.pool, user, credential).await?;
    super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::RequiredUnenrolled, None).await?;
    let bootstrap =
        crate::api::handlers::auth::storage::insert_mfa_bootstrap_session(&ctx.pool, user, 300)
            .await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    for code in [
        "bogus".to_owned(),
        current_totp(&secret, "confirmed@example.com")?,
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/mfa/totp/enroll/finish")
                    .header(COOKIE, format!("__Host-permesi_session={bootstrap}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_vec(
                        &json!({"credential_id":credential,"code":code}),
                    )?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get(SET_COOKIE).is_none());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
                .bind(user)
                .fetch_one(&ctx.pool)
                .await?,
            0
        );
    }
    Ok(())
}

/// Rejected codes retain durable failure audit without consuming or upgrading the original session.
#[tokio::test]
async fn mfa_rejected_totp_proofs_commit_failure_audits_without_authority() -> Result<()> {
    let Some(ctx) = TestContext::with_capacity(1).await? else {
        return Ok(());
    };
    let user = insert_active_user(&ctx.pool, "audit@example.com").await?;
    let (_, _, credential) = ctx
        .totp_service
        .enroll_begin(user, "audit@example.com", None)
        .await?;
    super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::RequiredUnenrolled, None).await?;
    let bootstrap =
        crate::api::handlers::auth::storage::insert_mfa_bootstrap_session(&ctx.pool, user, 300)
            .await?;
    let challenge =
        crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
            .await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/mfa/totp/enroll/finish")
                .header(COOKIE, format!("__Host-permesi_session={bootstrap}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"credential_id":credential,"code":"bogus"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM totp_audit_log WHERE user_id=$1 AND action='confirm_fail'"
        )
        .bind(user)
        .fetch_one(&ctx.pool)
        .await?,
        1
    );
    crate::totp::repo::TotpRepo::confirm_credential(&ctx.pool, user, credential).await?;
    crate::api::handlers::auth::mfa::storage::upsert_mfa_state(
        &ctx.pool,
        user,
        crate::api::handlers::auth::mfa::MfaState::Enabled,
        None,
    )
    .await?;
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/mfa/totp/verify")
                .header(COOKIE, format!("__Host-permesi_session={challenge}"))
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"code":"bogus"}).to_string()))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM totp_audit_log WHERE user_id=$1 AND action='verify_failure'"
        )
        .bind(user)
        .fetch_one(&ctx.pool)
        .await?,
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&ctx.pool)
            .await?,
        0
    );
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT last_login_at IS NULL FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&ctx.pool)
            .await?
    );
    Ok(())
}

/// TOTP, malformed proofs and recovery share one terminal budget across independent API states.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mfa_challenge_mixed_failures_lock_out_all_factor_routes() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };
    let email = format!("{}@example.com", Uuid::new_v4());
    let user = insert_active_user(&ctx.pool, &email).await?;
    let (secret, _, credential) = ctx.totp_service.enroll_begin(user, &email, None).await?;
    crate::totp::repo::TotpRepo::confirm_credential(&ctx.pool, user, credential).await?;
    let batch = super::recovery::RecoveryCodeBatch::generate(&[1, 2, 3, 4])?;
    for hash in &batch.code_hashes {
        sqlx::query(
            "INSERT INTO user_mfa_recovery_codes (user_id,batch_id,code_hash) VALUES ($1,$2,$3)",
        )
        .bind(user)
        .bind(batch.batch_id)
        .bind(hash)
        .execute(&ctx.pool)
        .await?;
    }
    super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::Enabled, Some(batch.batch_id))
        .await?;
    let challenge =
        crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
            .await?;
    let hash = hash_session_token(&challenge);
    sqlx::query("UPDATE user_mfa_challenge_sessions SET max_attempts=3 WHERE session_hash=$1")
        .bind(&hash)
        .execute(&ctx.pool)
        .await?;
    let second_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(ctx.pool.connect_options().as_ref().clone())
        .await?;
    let a = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    let b = app_router(auth_state(), second_pool, ctx.totp_service.clone());
    let first = a
        .clone()
        .oneshot(challenge_request(
            &challenge,
            "/v1/auth/mfa/totp/verify",
            json!({"code":"invalid"}).to_string(),
        )?)
        .await?;
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);
    let second = b
        .clone()
        .oneshot(challenge_request(
            &challenge,
            "/v1/auth/mfa/totp/verify",
            "{}".to_string(),
        )?)
        .await?;
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    let terminal = b
        .oneshot(challenge_request(
            &challenge,
            "/v1/auth/mfa/recovery",
            json!({"code":"wrong"}).to_string(),
        )?)
        .await?;
    assert_eq!(terminal.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(terminal.headers().get(SET_COOKIE).is_none());
    let body = to_bytes(terminal.into_body(), usize::MAX).await?;
    let envelope: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(|value| value.as_str()),
        Some("mfa_challenge_exhausted")
    );
    let valid = current_totp(&secret, &email)?;
    let replay = a
        .oneshot(challenge_request(
            &challenge,
            "/v1/auth/mfa/totp/verify",
            json!({"code":valid}).to_string(),
        )?)
        .await?;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        sqlx::query_scalar::<_, i32>(
            "SELECT failed_attempts FROM user_mfa_challenge_sessions WHERE session_hash=$1"
        )
        .bind(&hash)
        .fetch_one(&ctx.pool)
        .await?,
        3
    );
    assert_eq!(
        unused_recovery_codes(&ctx.pool, user).await?,
        i64::try_from(batch.code_hashes.len())?
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&ctx.pool)
            .await?,
        0
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&ctx.pool, user, "login").await?,
        [
            "failed recovery_code x1 203.0.113.5",
            "failed totp x2 203.0.113.5"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn password_rotation_blocks_revoked_mfa_routes_and_removes_unconfirmed_totp() -> Result<()> {
    let Some(ctx) = TestContext::with_capacity(1).await? else {
        return Ok(());
    };
    let user = insert_active_user(&ctx.pool, "rotation@example.com").await?;
    super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::RequiredUnenrolled, None).await?;
    let bootstrap =
        crate::api::handlers::auth::storage::insert_mfa_bootstrap_session(&ctx.pool, user, 300)
            .await?;
    let challenge =
        crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
            .await?;
    let (_secret, _qr, credential) = ctx
        .totp_service
        .enroll_begin(user, "rotation@example.com", None)
        .await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    crate::api::handlers::auth::storage::rotate_password_and_clear_sessions(
        &ctx.pool, user, &[2; 32],
    )
    .await?;
    for (path, token, body) in [
        ("/v1/auth/mfa/totp/enroll/start", &bootstrap, json!({})),
        (
            "/v1/auth/mfa/totp/enroll/finish",
            &bootstrap,
            json!({"credential_id":credential,"code":"123456"}),
        ),
        (
            "/v1/auth/mfa/totp/verify",
            &challenge,
            json!({"code":"123456"}),
        ),
        (
            "/v1/auth/mfa/recovery",
            &challenge,
            json!({"code":"old-code"}),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(COOKIE, format!("__Host-permesi_session={token}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body)?))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert!(response.headers().get(SET_COOKIE).is_none());
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM totp_credentials WHERE user_id=$1")
            .bind(user)
            .fetch_one(&ctx.pool)
            .await?,
        0
    );
    Ok(())
}

/// Generates real proof from the server's returned enrollment secret, including confirmed-row probes.
fn current_totp(secret: &str, email: &str) -> Result<String> {
    let secret = base32::RFC4648_NOPAD
        .decode(secret)
        .map_err(|_| anyhow!("invalid TOTP secret"))?;
    Ok(totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("Permesi"))
        .with_account_name(email)
        .build()
        .map_err(|_| anyhow!("invalid test TOTP"))?
        .generate_current()
        .to_string())
}

/// Real proof for an explicit Unix time, to reach a time step other than the current one.
fn totp_at(secret: &str, email: &str, unix_time: u64) -> Result<String> {
    let secret = base32::RFC4648_NOPAD
        .decode(secret)
        .map_err(|_| anyhow!("invalid TOTP secret"))?;
    Ok(totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("Permesi"))
        .with_account_name(email)
        .build()
        .map_err(|_| anyhow!("invalid test TOTP"))?
        .generate(unix_time)
        .to_string())
}

/// RFC 6238 section 5.2: a code is accepted once. That covers the enrolment code,
/// an immediate replay, and an older step presented after a newer one.
#[tokio::test]
async fn totp_code_is_accepted_only_once() -> Result<()> {
    let Some(ctx) = TestContext::with_capacity(1).await? else {
        return Ok(());
    };
    let email = "totp-replay@example.com";
    let user = insert_active_user(&ctx.pool, email).await?;
    let (secret, _, credential) = ctx.totp_service.enroll_begin(user, email, None).await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    let enrolment_code = totp_at(&secret, email, now)?;
    assert!(
        ctx.totp_service
            .enroll_confirm(user, credential, &enrolment_code, None, None)
            .await?
    );
    assert!(
        !ctx.totp_service
            .verify(user, &enrolment_code, None, None)
            .await?,
        "the enrolment code must not double as a login code"
    );

    // The next step's code is inside the accepted skew and has not been used.
    let next_code = totp_at(&secret, email, now + 30)?;
    assert!(
        ctx.totp_service
            .verify(user, &next_code, None, None)
            .await?
    );
    assert!(
        !ctx.totp_service
            .verify(user, &next_code, None, None)
            .await?,
        "a code must not be accepted twice"
    );
    assert!(
        !ctx.totp_service
            .verify(user, &enrolment_code, None, None)
            .await?,
        "an earlier step must stay refused after a later one"
    );

    let (last_step, successes): (i64, i64) = sqlx::query_as(
        "SELECT c.last_step,
                (SELECT count(*) FROM totp_audit_log a
                  WHERE a.user_id = c.user_id AND a.action = 'verify_success')
           FROM totp_credentials c WHERE c.user_id = $1",
    )
    .bind(user)
    .fetch_one(&ctx.pool)
    .await?;
    assert_eq!(u64::try_from(last_step)?, (now + 30) / 30);
    assert_eq!(successes, 1);
    Ok(())
}

/// Completing one enrollment revokes every earlier bootstrap and its in-flight factor authority.
#[tokio::test]
async fn mfa_totp_completion_revokes_other_bootstraps_and_pending_enrollment() -> Result<()> {
    let Some(ctx) = TestContext::with_capacity(1).await? else {
        return Ok(());
    };
    let email = "bootstrap-revocation@example.com";
    let user = insert_active_user(&ctx.pool, email).await?;
    super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::RequiredUnenrolled, None).await?;
    let first =
        crate::api::handlers::auth::storage::insert_mfa_bootstrap_session(&ctx.pool, user, 300)
            .await?;
    let stale =
        crate::api::handlers::auth::storage::insert_mfa_bootstrap_session(&ctx.pool, user, 300)
            .await?;
    let (secret, _, credential) = ctx.totp_service.enroll_begin(user, email, None).await?;
    let app = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    let payload =
        json!({"credential_id":credential,"code":current_totp(&secret,email)?}).to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/mfa/totp/enroll/finish")
                .header(COOKIE, format!("__Host-permesi_session={first}"))
                .header("Content-Type", "application/json")
                .body(Body::from(payload.clone()))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(SET_COOKIE).is_some());
    for (method, path, body) in [
        (
            "POST",
            "/v1/auth/mfa/totp/enroll/start".to_owned(),
            "{}".to_owned(),
        ),
        (
            "POST",
            "/v1/auth/mfa/totp/enroll/finish".to_owned(),
            payload,
        ),
        (
            "DELETE",
            format!("/v1/me/mfa/webauthn/{}", Uuid::new_v4()),
            String::new(),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(COOKIE, format!("__Host-permesi_session={stale}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(body))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(SET_COOKIE).is_none());
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM user_mfa_bootstrap_sessions WHERE user_id=$1"
        )
        .bind(user)
        .fetch_one(&ctx.pool)
        .await?,
        0
    );
    Ok(())
}

/// After a sign-in that began with an outside provider a recovery code is not even looked at.
async fn refuse_code_after_a_provider(
    pool: &PgPool,
    app: &Router,
    request: Request<Body>,
) -> Result<()> {
    sqlx::query("UPDATE user_mfa_challenge_sessions SET local_auth=false")
        .execute(pool)
        .await?;
    let refused = app.clone().oneshot(request).await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let spent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM user_mfa_recovery_codes WHERE used_at IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(spent, 0);
    sqlx::query("UPDATE user_mfa_challenge_sessions SET local_auth=true")
        .execute(pool)
        .await?;
    Ok(())
}

/// For somebody who came in with a provider and has nothing of their own, the recovery code is the
/// first proof. It waits for a place to be checked, and a demand may arrive meanwhile.
#[tokio::test]
async fn recovery_code_is_dated_before_its_check() -> Result<()> {
    let ctx = TestContext::new().await?.context("PostgreSQL")?;
    let user = insert_active_user(&ctx.pool, "recovery@example.com").await?;
    let auth = auth_state();
    let batch = super::recovery::RecoveryCodeBatch::generate(
        auth.mfa().recovery_pepper().context("pepper")?,
    )?;
    let mut tx = ctx.pool.begin().await?;
    super::storage::insert_recovery_codes_on(&mut tx, user, batch.batch_id, &batch.code_hashes)
        .await?;
    super::storage::upsert_mfa_state(&mut *tx, user, MfaState::Enabled, Some(batch.batch_id))
        .await?;
    sqlx::raw_sql(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,new_people)
             VALUES ('google','client','vault:v1:x',TRUE,'anyone');
         UPDATE users SET opaque_registration_record=NULL;
         INSERT INTO user_origins (user_id,provider,subject,address,company)
             SELECT id,'google',id::text,email,FALSE FROM users",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let challenge =
        crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
            .await?;
    sqlx::query(
        "UPDATE user_mfa_challenge_sessions SET local_auth=FALSE,from_origin=TRUE,proved_at=NULL",
    )
    .execute(&ctx.pool)
    .await?;
    crate::api::handlers::auth::tests::only_with_deadline(&ctx.pool, "user_mfa_bootstrap_sessions")
        .await?;
    let app = app_router(auth, ctx.pool.clone(), ctx.totp_service.clone());
    let code = batch.codes.first().context("recovery code")?;
    let request = Request::builder()
        .method("POST")
        .uri("/v1/auth/mfa/recovery")
        .header(COOKIE, format!("__Host-permesi_session={challenge}"))
        .header("Content-Type", "application/json")
        .header("x-permesi-client-ip", "203.0.113.5")
        .body(Body::from(json!({"code":code}).to_string()))?;
    let places = (
        super::recovery::hashing_place().await?,
        super::recovery::hashing_place().await?,
    );
    let mut answer = std::pin::pin!(app.oneshot(request));
    let early = tokio::time::timeout(Duration::from_secs(2), &mut answer).await;
    assert!(early.is_err(), "hashed without a place");
    let demanded = crate::api::handlers::auth::storage::clock(&ctx.pool).await?;
    drop(places);
    assert_eq!(answer.await?.status(), StatusCode::NO_CONTENT);
    let proved: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT proved_at FROM user_mfa_bootstrap_sessions")
            .fetch_one(&ctx.pool)
            .await?;
    assert!(proved.to_jiff() < demanded.to_jiff());
    Ok(())
}

/// Real recovery proof revokes full, challenge and previous bootstrap authority in one commit.
#[tokio::test]
async fn mfa_recovery_revokes_all_previous_sessions_and_consumes_its_code() -> Result<()> {
    let ctx = TestContext::with_capacity(1)
        .await?
        .context("recovery revocation requires PostgreSQL and OpenBao")?;
    let user = insert_active_user(&ctx.pool, "recovery@example.com").await?;
    sqlx::query("UPDATE users SET email_verified_at=now() WHERE id=$1")
        .bind(user)
        .execute(&ctx.pool)
        .await?;
    let reset = crate::api::email::fixtures::pending_reset(&ctx.pool, user).await?;
    let auth = auth_state();
    let batch = super::recovery::RecoveryCodeBatch::generate(
        auth.mfa().recovery_pepper().context("pepper")?,
    )?;
    let mut tx = ctx.pool.begin().await?;
    super::storage::insert_recovery_codes_on(&mut tx, user, batch.batch_id, &batch.code_hashes)
        .await?;
    super::storage::upsert_mfa_state(&mut *tx, user, MfaState::Enabled, Some(batch.batch_id))
        .await?;
    tx.commit().await?;
    let _full = insert_session(&ctx.pool, user).await?;
    let challenge =
        crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
            .await?;
    let _other =
        crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
            .await?;
    let _bootstrap =
        crate::api::handlers::auth::storage::insert_mfa_bootstrap_session(&ctx.pool, user, 300)
            .await?;
    let app = app_router(auth, ctx.pool.clone(), ctx.totp_service.clone());
    let code = batch.codes.first().context("recovery code")?;
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/v1/auth/mfa/recovery")
            .header(COOKIE, format!("__Host-permesi_session={challenge}"))
            .header("Content-Type", "application/json")
            .header("x-permesi-client-ip", "203.0.113.5")
            .body(Body::from(json!({"code":code}).to_string()))
    };
    refuse_code_after_a_provider(&ctx.pool, &app, request()?).await?;
    // Checking a code costs as much memory as making a batch, so it waits for a free place.
    let places = (
        super::recovery::hashing_place().await?,
        super::recovery::hashing_place().await?,
    );
    let mut answer = std::pin::pin!(app.clone().oneshot(request()?));
    let early = tokio::time::timeout(Duration::from_secs(2), &mut answer).await;
    assert!(early.is_err(), "hashed without a place");
    drop(places);
    let response = answer.await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let cookie = response
        .headers()
        .get(SET_COOKIE)
        .context("bootstrap cookie")?
        .to_str()?;
    let token = cookie
        .split(';')
        .next()
        .context("cookie pair")?
        .strip_prefix("__Host-permesi_session=")
        .context("cookie token")?;
    assert_eq!(
        crate::api::handlers::auth::session_kind::SessionKind::from_token(token),
        crate::api::handlers::auth::session_kind::SessionKind::MfaBootstrap
    );
    let row: (i64,i64,i64,i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM user_sessions WHERE user_id=$1),(SELECT COUNT(*) FROM user_mfa_challenge_sessions WHERE user_id=$1),(SELECT COUNT(*) FROM user_mfa_bootstrap_sessions WHERE user_id=$1),(SELECT COUNT(*) FROM user_mfa_recovery_codes WHERE user_id=$1 AND used_at IS NOT NULL)").bind(user).fetch_one(&ctx.pool).await?;
    assert_eq!(row, (0, 0, 1, 1));
    let local: bool = sqlx::query_scalar("SELECT local_auth FROM user_mfa_bootstrap_sessions")
        .fetch_one(&ctx.pool)
        .await?;
    assert!(local, "the password proof before the code is kept");
    crate::api::email::fixtures::assert_reset_retired(&ctx.pool, reset).await?;
    assert_eq!(
        super::storage::load_mfa_state(&ctx.pool, user)
            .await?
            .context("state")?
            .state,
        MfaState::RequiredUnenrolled
    );
    assert_eq!(
        app.oneshot(request()?).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&ctx.pool, user, "login").await?,
        ["second_factor_required recovery_code x1 203.0.113.5"]
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&ctx.pool, user, "session_ended")
            .await?,
        ["success recovery_code x1 203.0.113.5"]
    );
    Ok(())
}

/// Guessing goes on over many sign-ins, so the count belongs to the authenticator.
#[tokio::test]
async fn totp_codes_are_locked_for_longer_after_many_wrong_ones() -> Result<()> {
    let Some(ctx) = TestContext::new().await? else {
        return Ok(());
    };
    let email = "totp-lock@example.com";
    let user = insert_active_user(&ctx.pool, email).await?;
    let (secret, _, credential) = ctx.totp_service.enroll_begin(user, email, None).await?;
    crate::totp::repo::TotpRepo::confirm_credential(&ctx.pool, user, credential).await?;
    super::storage::upsert_mfa_state(&ctx.pool, user, MfaState::Enabled, None).await?;
    let router = app_router(auth_state(), ctx.pool.clone(), ctx.totp_service.clone());
    // A new sign-in for every code, as somebody with the password would do.
    let attempt = async |code: &str| -> Result<(StatusCode, Option<i64>)> {
        let challenge =
            crate::api::handlers::auth::storage::insert_mfa_challenge_session(&ctx.pool, user, 300)
                .await?;
        let request = challenge_request(
            &challenge,
            "/v1/auth/mfa/totp/verify",
            json!({"code": code}).to_string(),
        )?;
        let response = router.clone().oneshot(request).await?;
        let wait = response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.parse().ok());
        Ok((response.status(), wait))
    };
    let end_lock = async || -> Result<()> {
        sqlx::query("UPDATE totp_credentials SET locked_until=clock_timestamp()")
            .execute(&ctx.pool)
            .await?;
        Ok(())
    };
    for hours in [1, 4, 24, 24] {
        for _ in 0..10 {
            assert_eq!(attempt("wrong").await?, (StatusCode::BAD_REQUEST, None));
        }
        // Even the right code is refused, and trying does not make the wait longer.
        let right = current_totp(&secret, email)?;
        for _ in 0..2 {
            let (status, wait) = attempt(&right).await?;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            let wait = wait.context("no waiting time")?;
            assert!((hours * 3600 - 60..=hours * 3600).contains(&wait), "{wait}");
        }
        end_lock().await?;
    }
    // The right code starts the count again.
    let (status, _) = attempt(&current_totp(&secret, email)?).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for _ in 0..10 {
        assert_eq!(attempt("wrong").await?.0, StatusCode::BAD_REQUEST);
    }
    let (_, wait) = attempt("wrong").await?;
    assert!(wait.is_some_and(|wait| wait <= 3600), "{wait:?}");
    Ok(())
}
