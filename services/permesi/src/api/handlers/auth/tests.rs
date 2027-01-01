//! Unit and integration tests for the auth module.

mod account_deletion;
mod activity;
mod admin_avatar_moderation;
mod admin_elevation;
mod admin_monitor;
mod admin_network_limits;
mod admin_passkey;
mod admin_passkey_trust;
mod admin_request_limits;
mod admin_user_images;
mod admin_username;
mod admission_purpose;
mod application_deletion;
mod human_check;
mod local_proof;
mod mfa_lifecycle;
mod network_bans;
mod opaque_exchange;
mod passkey_reauth;
mod password_lifecycle;
mod password_reset;
mod producer_job_linkage;
mod providers;
mod registration;
mod replaced_session;
mod session_limit;
mod single_use;
mod user_profile;
mod webauthn_exchange;

use super::{
    AuthConfig, AuthState, OpaqueState,
    mfa::MfaConfig,
    rate_limit::{RateLimitAction, RateLimitConfig, RateLimitDecision, RateLimiter},
    state::OpaqueSuite,
    storage::{
        ResendOutcome, SignupOutcome, VerificationOutcome, consume_verification_token,
        enqueue_resend_verification, insert_user_and_verification, insert_verification_records,
    },
    utils::{
        decode_base64_field, generate_session_token, generate_verification_token,
        hash_session_token, hash_verification_token, normalize_email, valid_email,
    },
    zero_token::{Admission, ZeroTokenError, zero_token_error_response},
};
use admission_token::AdmissionPurpose;
use anyhow::{Context, Result, anyhow};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::FromRef,
    http::{
        Request, StatusCode,
        header::{CONTENT_TYPE, COOKIE, SET_COOKIE},
    },
    routing::{delete, get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    ServerRegistration, ServerSetup, errors::ProtocolError,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool, Row, postgres::PgPoolOptions};
use std::sync::Arc;
use test_support::{postgres::PostgresContainer, runtime};
use tokio::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const PERMESI_SCHEMA_SQL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/sql/02_permesi.sql"
));

/// Sessions of 300 seconds.
fn five_minutes() -> AuthConfig {
    AuthConfig::new("https://permesi.dev".to_owned()).with_session_ttl_seconds(300)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

/// A fresh random password per test; OPAQUE only needs the bytes to match between
/// signup and login inside one test, and distinct calls never collide.
fn test_password() -> Vec<u8> {
    Uuid::new_v4().to_string().into_bytes()
}

/// A well-formed `CredentialFinalization` (the 64-byte KE3 MAC for this suite) that
/// matches no server login state, so the server gets as far as MAC verification.
fn bogus_credential_finalization() -> String {
    STANDARD.encode([0u8; 64])
}

fn identifiers<'a>(client: &'a [u8], server: &'a [u8]) -> Identifiers<'a> {
    Identifiers {
        client: Some(client),
        server: Some(server),
    }
}

/// Makes every look for operators wait for the advisory lock 114, so that a test can change accounts
/// between the moment a statement began and the moment it answers.
const SLOW_OPERATORS: &str = "
    ALTER TABLE platform_operators RENAME TO operators_stored;
    CREATE FUNCTION wait_for_the_test() RETURNS BOOLEAN LANGUAGE plpgsql AS
        'BEGIN PERFORM pg_advisory_xact_lock_shared(114); RETURN TRUE; END';
    CREATE VIEW platform_operators AS
        SELECT stored.* FROM (SELECT wait_for_the_test() AS waited OFFSET 0) AS turn
        LEFT JOIN operators_stored AS stored ON waited WHERE user_id IS NOT NULL";

struct TestDb {
    _postgres: PostgresContainer,
    pool: PgPool,
}

impl TestDb {
    async fn new() -> Result<Option<Self>> {
        Self::with_connections(5).await.map(Some)
    }

    /// Pin pool size when a test observes per-session state rather than database-wide state.
    async fn with_connections(connections: u32) -> Result<Self> {
        runtime::ensure_container_runtime()?;

        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        apply_schema(&postgres).await?;

        let pool = PgPoolOptions::new()
            .max_connections(connections)
            .connect(&postgres.admin_dsn())
            .await
            .context("failed to connect test pool")?;

        crate::api::email::fixtures::initialize(&pool).await?;
        Ok(Self {
            _postgres: postgres,
            pool,
        })
    }
}

/// From now on `table` takes no session from a transaction without a deadline for all of it.
pub(super) async fn only_with_deadline(pool: &PgPool, table: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE OR REPLACE FUNCTION only_with_deadline() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF current_setting('transaction_timeout')='0' THEN
                 RAISE EXCEPTION 'issued without a deadline';
             END IF;
             RETURN NEW;
         END $$;
         CREATE TRIGGER only_with_deadline BEFORE INSERT ON {table}
             FOR EACH ROW EXECUTE FUNCTION only_with_deadline()"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

/// Runs `request` on the only connection of `pool`, in turns with a look at the clock. Returns the last
/// time of the database at which `table` had no proved session yet. Its transaction began after that,
/// while whatever it checked before its last turn is older.
async fn last_moment_before<T>(
    pool: &PgPool,
    table: &str,
    request: impl Future<Output = Result<T>>,
) -> Result<(T, jiff_sqlx::Timestamp)> {
    let look = async {
        let mut last = None;
        loop {
            let (now, issued): (jiff_sqlx::Timestamp, bool) =
                sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT clock_timestamp(),EXISTS(SELECT FROM {table} WHERE proved_at IS NOT NULL)"
                )))
                .fetch_one(pool)
                .await?;
            if issued {
                return last.context("issued before the first look");
            }
            last = Some(now);
        }
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(request, look)
    })
    .await
    .context("nothing was issued")?
}

async fn apply_schema(postgres: &PostgresContainer) -> Result<()> {
    let mut connection = PgConnection::connect(&postgres.admin_dsn())
        .await
        .context("failed to connect for schema setup")?;

    test_support::sql::execute_script(&mut connection, "02_permesi.sql", PERMESI_SCHEMA_SQL)
        .await?;

    Ok(())
}

fn auth_config() -> AuthConfig {
    let mut config = AuthConfig::new("https://permesi.dev".to_string());
    config.mail_writer = Some(crate::api::email::fixtures::writer());
    config
        .with_registration(super::registration::Policy::development())
        .with_email_token_ttl_seconds(60)
        .with_resend_cooldown_seconds(300)
}

#[test]
fn normalize_email_trims_and_lowercases() {
    assert_eq!(normalize_email(" Alice@Example.COM "), "alice@example.com");
}

#[test]
fn valid_email_accepts_basic_format() {
    assert!(valid_email("a@example.com"));
    assert!(!valid_email("not-an-email"));
}

#[test]
fn decode_base64_field_rejects_empty() {
    assert!(decode_base64_field(" ").is_err());
}

#[test]
fn decode_base64_field_rejects_invalid() {
    assert!(decode_base64_field("not-base64").is_err());
}

#[test]
fn decode_base64_field_accepts_valid() -> Result<()> {
    let payload = b"hello";
    let encoded = STANDARD.encode(payload);
    let decoded = decode_base64_field(&encoded).map_err(anyhow::Error::msg)?;
    assert_eq!(decoded, payload);
    Ok(())
}

#[test]
fn generate_verification_token_round_trip() -> Result<()> {
    let token = generate_verification_token()?;
    let decoded = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .context("decode verification token")?;
    assert_eq!(decoded.len(), 32);
    Ok(())
}

#[test]
fn hash_verification_token_stable() {
    let first = hash_verification_token("token");
    let second = hash_verification_token("token");
    let different = hash_verification_token("other");
    assert_eq!(first, second);
    assert_ne!(first, different);
}

#[test]
fn zero_token_error_response_maps_status() {
    let (status, message) = zero_token_error_response(&ZeroTokenError::Missing);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(message, "Missing zero token");

    let (status, message) = zero_token_error_response(&ZeroTokenError::Invalid);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(message, "Invalid token");
}

fn opaque_test_record() -> Result<Vec<u8>> {
    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    let server_setup = ServerSetup::<OpaqueSuite>::new(&mut rng);
    let password = b"CorrectHorseBatteryStaple";
    let client_start = ClientRegistration::<OpaqueSuite>::start(&mut rng, password)?;
    let server_start =
        ServerRegistration::start(&server_setup, client_start.message, b"test@example.com")?;
    let ksf = argon2::Argon2::default();
    let params = ClientRegistrationFinishParameters::new(
        Identifiers {
            client: Some(b"test@example.com"),
            server: Some(b"auth.permesi.dev"),
        },
        Some(&ksf),
    );
    let client_finish =
        client_start
            .state
            .finish(&mut rng, password, server_start.message, params)?;
    let record = ServerRegistration::finish(client_finish.message);
    Ok(record.serialize().to_vec())
}

async fn lookup_user_id(pool: &PgPool, email: &str) -> Result<Uuid> {
    let row = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(pool)
        .await
        .context("failed to lookup user id")?;
    Ok(row.get("id"))
}

/// The `OpaqueState` seed every auth test state uses, so bindings match across helpers.
fn binding_state() -> OpaqueState {
    OpaqueState::from_seed(
        [0u8; 32],
        "auth.permesi.dev".to_string(),
        Duration::from_mins(5),
        100,
    )
}

/// The cookie the registering browser holds for the account's current pending record.
async fn signup_cookie(pool: &PgPool, user_id: Uuid) -> Result<String> {
    let record: Vec<u8> =
        sqlx::query_scalar("SELECT opaque_registration_record FROM users WHERE id=$1")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    let binding = binding_state().signup_binding(user_id, &record)?;
    Ok(format!(
        "__Host-permesi_signup={}",
        URL_SAFE_NO_PAD.encode(binding)
    ))
}

/// Presents a link together with the binding of the browser that registered the record,
/// as the legitimate signup flow does; true only when the account was activated.
async fn consume_bound(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    token_hash: &[u8],
) -> Result<bool> {
    let row: Option<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT u.id,u.opaque_registration_record FROM email_verification_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1",
    )
    .bind(token_hash)
    .fetch_optional(&mut **tx)
    .await?;
    let opaque = binding_state();
    let binding = match row {
        Some((user_id, record)) => Some(opaque.signup_binding(user_id, &record)?),
        None => None,
    };
    let outcome = consume_verification_token(
        tx,
        token_hash,
        &opaque,
        binding.as_ref().map(<[u8; 32]>::as_slice),
    )
    .await?;
    Ok(matches!(outcome, VerificationOutcome::Activated(_)))
}

async fn issue_verification_token(
    pool: &PgPool,
    user_id: Uuid,
    email: &str,
    config: &AuthConfig,
) -> Result<String> {
    let mut tx = pool.begin().await.context("begin token transaction")?;
    let slots = crate::api::email::producer::Slots::reserve(
        &mut tx,
        crate::api::email::payload::Purpose::Verification,
    )
    .await?;
    let (token, _) = insert_verification_records(&mut tx, user_id, email, config, slots).await?;
    tx.commit().await.context("commit token transaction")?;
    Ok(token)
}

#[tokio::test]
async fn signup_concurrent_email_unique() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let config = auth_config();
    let opaque_record = opaque_test_record()?;
    let email = "alice@example.com";
    let email_normalized = normalize_email(email);

    let task_one = insert_user_and_verification(
        &db.pool,
        &email_normalized,
        &opaque_record,
        &config,
        Admission::fresh(),
    );
    let task_two = insert_user_and_verification(
        &db.pool,
        &email_normalized,
        &opaque_record,
        &config,
        Admission::fresh(),
    );

    let (result_one, result_two) = tokio::join!(task_one, task_two);
    let outcomes = [result_one?, result_two?];
    // The loser replaces the winner's still-pending record instead of conflicting, so both
    // settle on one account with exactly one live link.
    let user_id = lookup_user_id(&db.pool, &email_normalized).await?;
    for outcome in &outcomes {
        assert!(matches!(outcome, SignupOutcome::Pending(id) if *id == user_id));
    }
    let (users, live): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users WHERE email=$1),(SELECT count(*) FROM email_verification_tokens WHERE user_id=$2 AND consumed_at IS NULL)",
    )
    .bind(&email_normalized)
    .bind(user_id)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!((users, live), (1, 1));

    Ok(())
}

#[tokio::test]
async fn rate_limiter_enforces_shared_ip_and_account_limits() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let limiter = RateLimiter::postgres(
        db.pool.clone(),
        RateLimitConfig::new(600, 2, 1),
        super::SubjectKey::derive(&[3u8; 32])?,
    );
    assert_eq!(
        limiter
            .check_ip(Some("192.0.2.10"), RateLimitAction::Login)
            .await,
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter
            .check_ip(Some("192.0.2.10"), RateLimitAction::Login)
            .await,
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter
            .check_ip(Some("192.0.2.10"), RateLimitAction::Login)
            .await,
        RateLimitDecision::Limited(0)
    );

    assert_eq!(
        limiter
            .check_email("alice@example.com", RateLimitAction::Login)
            .await,
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter
            .check_email("alice@example.com", RateLimitAction::Login)
            .await,
        RateLimitDecision::Limited(0)
    );
    assert_eq!(
        limiter
            .check_email("bob@example.com", RateLimitAction::Login)
            .await,
        RateLimitDecision::Allowed
    );

    Ok(())
}

/// The database lists the actions it counts. One that the service knows and the database does not
/// would answer every request with 503.
#[tokio::test]
async fn rate_limiter_counts_every_action() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let limiter = RateLimiter::postgres(
        db.pool.clone(),
        RateLimitConfig::new(600, 1, 1),
        super::SubjectKey::derive(&[3u8; 32])?,
    );
    let mut action = Some(RateLimitAction::Reauthenticate);
    let mut counted = 0;
    while let Some(current) = action {
        for spent in [false, true] {
            for decision in [
                limiter.check_ip(Some("192.0.2.10"), current).await,
                limiter.check_email("alice@example.com", current).await,
            ] {
                let expected = if spent {
                    RateLimitDecision::Limited(0)
                } else {
                    RateLimitDecision::Allowed
                };
                assert_eq!(decision, expected, "{current:?}");
            }
        }
        counted += 1;
        action = next_action(current);
    }
    let actions: i64 = sqlx::query_scalar("SELECT count(DISTINCT action) FROM auth_rate_limits")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(actions, counted);
    Ok(())
}

/// Leads through all actions. A new one doesn't compile until it has a place here.
const fn next_action(action: RateLimitAction) -> Option<RateLimitAction> {
    use RateLimitAction as A;
    Some(match action {
        A::Reauthenticate => A::PasskeyLogin,
        A::PasskeyLogin => A::ProviderLogin,
        A::ProviderLogin => A::WebauthnEnrollment,
        A::WebauthnEnrollment => A::MfaVerification,
        A::MfaVerification => A::Signup,
        A::Signup => A::Login,
        A::Login => A::VerifyEmail,
        A::VerifyEmail => A::ResendVerification,
        A::ResendVerification => A::PasswordResetRequest,
        A::PasswordResetRequest => A::PasswordResetStart,
        A::PasswordResetStart => A::PasswordResetFinish,
        A::PasswordResetFinish => A::MfaRecovery,
        A::MfaRecovery => A::Authorize,
        A::Authorize => A::TokenExchange,
        A::TokenExchange => A::MachineToken,
        A::MachineToken => A::MachineTokenClient,
        A::MachineTokenClient => A::TokenRevocation,
        A::TokenRevocation => A::Introspection,
        A::Introspection => A::IntrospectionProof,
        A::IntrospectionProof => A::UserInfo,
        A::UserInfo => A::JwksRefresh,
        A::JwksRefresh => A::ClientCredentials,
        A::ClientCredentials => A::ClientCredentialRevocation,
        A::ClientCredentialRevocation => A::AvatarUpload,
        A::AvatarUpload => A::ProviderCheck,
        A::ProviderCheck => return None,
    })
}

/// A spent budget comes back when its fixed window ends, and only then: rejected attempts
/// inside the window neither extend it nor reset the count. Sustained legitimate use at a
/// pace under the limit is therefore never throttled across a window boundary.
#[tokio::test]
async fn rate_limiter_window_rollover_restores_the_budget_without_extending_it() -> Result<()> {
    let db = TestDb::new()
        .await?
        .context("rate-limit rollover regression requires PostgreSQL")?;
    let limiter = RateLimiter::postgres(
        db.pool.clone(),
        RateLimitConfig::new(1, 2, 2),
        super::SubjectKey::derive(&[3u8; 32])?,
    );
    for (address, expected) in [
        ("2001:db8:0:1::1", RateLimitDecision::Allowed),
        ("2001:db8:0:1:ffff::2", RateLimitDecision::Allowed),
        ("2001:db8:0:1:1:2:3:4", RateLimitDecision::Limited(0)),
        ("2001:db8:0:2::1", RateLimitDecision::Allowed),
    ] {
        let decision = limiter
            .check_ip(Some(address), RateLimitAction::Login)
            .await;
        assert_eq!(decision, expected, "{address}");
    }
    let attempt = || limiter.check_ip(Some("192.0.2.20"), RateLimitAction::Authorize);
    let window = || {
        sqlx::query_as::<_, (i64, jiff_sqlx::Timestamp)>(
            "SELECT attempts,expires_at FROM auth_rate_limits WHERE action=$1",
        )
        .bind("authorize")
        .fetch_one(&db.pool)
    };

    assert_eq!(attempt().await, RateLimitDecision::Allowed);
    assert_eq!(attempt().await, RateLimitDecision::Allowed);
    let (_, opened) = window().await?;
    assert_eq!(attempt().await, RateLimitDecision::Limited(0));
    assert_eq!(attempt().await, RateLimitDecision::Limited(0));
    let (attempts, still) = window().await?;
    assert_eq!(
        attempts, 3,
        "only the attempt that reached the limit is written"
    );
    assert_eq!(
        still.to_jiff(),
        opened.to_jiff(),
        "a rejected attempt must not extend the window"
    );

    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(attempt().await, RateLimitDecision::Allowed);
    let (attempts, reopened) = window().await?;
    assert_eq!(attempts, 1, "the new window starts a fresh count");
    assert!(reopened.to_jiff() > opened.to_jiff());
    assert_eq!(attempt().await, RateLimitDecision::Allowed);
    assert_eq!(attempt().await, RateLimitDecision::Limited(0));
    Ok(())
}

/// A script that runs all night waits longer after each round. Asking during a block changes
/// nothing, a quiet day clears the record, and an account is never blocked for longer.
#[tokio::test]
async fn network_blocks_grow_until_a_quiet_day() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let limiter = |longest| -> Result<RateLimiter> {
        Ok(RateLimiter::postgres(
            db.pool.clone(),
            RateLimitConfig::new(600, 2, 2).with_longest_block(longest),
            super::SubjectKey::derive(&[3u8; 32])?,
        ))
    };
    let later = async |interval: &str| {
        sqlx::query(
            "UPDATE auth_rate_limits SET expires_at=expires_at-$1::text::interval,
                 blocked_until=blocked_until-$1::text::interval",
        )
        .bind(interval)
        .execute(&db.pool)
        .await
    };
    let own = limiter(14_400)?;
    let blocked = async |limiter: &RateLimiter, ip: Option<&str>, action| -> Result<i64> {
        for _ in 0..2 {
            let decision = limiter.check_ip(ip, action).await;
            anyhow::ensure!(decision == RateLimitDecision::Allowed, "blocked too early");
        }
        let RateLimitDecision::Limited(seconds) = limiter.check_ip(ip, action).await else {
            anyhow::bail!("not blocked");
        };
        for _ in 0..5 {
            let RateLimitDecision::Limited(again) = limiter.check_ip(ip, action).await else {
                anyhow::bail!("the block ended early");
            };
            anyhow::ensure!(
                (seconds - 5..=seconds).contains(&again),
                "asking moved the end"
            );
        }
        Ok(seconds)
    };
    let (ip, login) = (Some("192.0.2.30"), RateLimitAction::Login);
    for expected in [600, 1_800, 3_600, 7_200, 14_400, 14_400] {
        let seconds = blocked(&own, ip, login).await?;
        assert!(
            (expected - 5..=expected).contains(&seconds),
            "{expected}: {seconds}"
        );
        // The block ends, and some ordinary use follows before the next round.
        later("4 hours 1 second").await?;
        assert_eq!(own.check_ip(ip, login).await, RateLimitDecision::Allowed);
        later("601 seconds").await?;
    }
    later("24 hours").await?;
    assert!(blocked(&own, ip, login).await? <= 600);

    // Twice in a row, without growing: what ends with a live code or link, OAuth, clients without an address, accounts,
    // and a server whose longest block is the window.
    for _ in 0..2 {
        later("5 hours").await?;
        for action in [
            RateLimitAction::TokenExchange,
            RateLimitAction::Authorize,
            RateLimitAction::MfaVerification,
            RateLimitAction::MfaRecovery,
            RateLimitAction::VerifyEmail,
            RateLimitAction::PasswordResetStart,
            RateLimitAction::PasswordResetFinish,
        ] {
            assert!(blocked(&own, ip, action).await? <= 600);
        }
        assert!(blocked(&own, None, login).await? <= 600);
        assert!(blocked(&limiter(600)?, Some("192.0.2.31"), login).await? <= 600);
        for _ in 0..2 {
            let decision = own.check_email("alice@example.com", login).await;
            assert_eq!(decision, RateLimitDecision::Allowed);
        }
        let refused = own.check_email("alice@example.com", login).await;
        assert!(matches!(refused, RateLimitDecision::Limited(1..=600)));
    }
    Ok(())
}

#[tokio::test]
async fn login_mfa_resolution_fails_closed_on_storage_error() -> Result<()> {
    let pool = PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    pool.close().await;
    let result =
        super::mfa::resolve_login_mfa_state(&pool, Uuid::new_v4(), &MfaConfig::new()).await;
    assert!(result.is_err());
    Ok(())
}

/// Logout clears the browser cookie but cannot claim durable revocation during a database outage.
#[tokio::test]
async fn logout_storage_failure_returns_503_and_clears_cookie() -> Result<()> {
    let pool = PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    pool.close().await;
    let app = Router::new()
        .route("/v1/auth/logout", post(super::session::logout))
        .with_state(SessionTestState {
            auth: auth_state(),
            pool,
        });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/logout")
                .header(COOKIE, "__Host-permesi_session=previous-authority")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("Max-Age=0"))
    );
    Ok(())
}

#[tokio::test]
async fn verify_token_reuse_rejected() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let config = auth_config();
    let opaque_record = opaque_test_record()?;
    let email_normalized = normalize_email("bob@example.com");
    let outcome = insert_user_and_verification(
        &db.pool,
        &email_normalized,
        &opaque_record,
        &config,
        Admission::fresh(),
    )
    .await?;

    match outcome {
        SignupOutcome::Pending(_) => {}
        SignupOutcome::Conflict | SignupOutcome::Rejected | SignupOutcome::AdmissionUsed => {
            return Err(anyhow!("unexpected conflict"));
        }
    }
    let user_id = lookup_user_id(&db.pool, &email_normalized).await?;
    let token = issue_verification_token(&db.pool, user_id, &email_normalized, &config).await?;
    let token_hash = hash_verification_token(&token);

    let mut tx = db.pool.begin().await?;
    let first = consume_bound(&mut tx, &token_hash).await?;
    tx.commit().await?;
    assert!(first);

    let mut tx = db.pool.begin().await?;
    let second = consume_bound(&mut tx, &token_hash).await?;
    tx.commit().await?;
    assert!(!second);

    Ok(())
}

#[tokio::test]
async fn verify_token_expired_rejected() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let config = auth_config();
    let opaque_record = opaque_test_record()?;
    let email_normalized = normalize_email("carol@example.com");
    let outcome = insert_user_and_verification(
        &db.pool,
        &email_normalized,
        &opaque_record,
        &config,
        Admission::fresh(),
    )
    .await?;
    match outcome {
        SignupOutcome::Pending(_) => {}
        SignupOutcome::Conflict | SignupOutcome::Rejected | SignupOutcome::AdmissionUsed => {
            return Err(anyhow!("unexpected conflict"));
        }
    }
    let user_id = lookup_user_id(&db.pool, &email_normalized).await?;
    let token = issue_verification_token(&db.pool, user_id, &email_normalized, &config).await?;
    let token_hash = hash_verification_token(&token);

    sqlx::query(
        "UPDATE email_verification_tokens SET created_at = NOW() - INTERVAL '1 hour', expires_at = NOW() - INTERVAL '1 second' WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .execute(&db.pool)
    .await
    .context("failed to expire token")?;

    let mut tx = db.pool.begin().await?;
    let verified = consume_bound(&mut tx, &token_hash).await?;
    tx.commit().await?;
    assert!(!verified);

    Ok(())
}

#[tokio::test]
async fn resend_verification_respects_cooldown() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let config = auth_config();
    let opaque_record = opaque_test_record()?;
    let email_normalized = normalize_email("dora@example.com");
    let _ = insert_user_and_verification(
        &db.pool,
        &email_normalized,
        &opaque_record,
        &config,
        Admission::fresh(),
    )
    .await?;

    let first =
        enqueue_resend_verification(&db.pool, "dora@example.com", &config, Admission::fresh())
            .await?;
    assert!(matches!(
        first,
        ResendOutcome::Cooldown | ResendOutcome::Queued
    ));

    let second =
        enqueue_resend_verification(&db.pool, "dora@example.com", &config, Admission::fresh())
            .await?;
    assert!(matches!(second, ResendOutcome::Cooldown));

    Ok(())
}

pub(super) fn auth_state() -> Arc<AuthState> {
    auth_state_with_pending_limit(10_000)
}

fn auth_state_with_pending_limit(max_pending_logins: usize) -> Arc<AuthState> {
    let config = auth_config();
    let opaque_state = OpaqueState::from_seed(
        [0u8; 32],
        "auth.permesi.dev".to_string(),
        Duration::from_mins(5),
        max_pending_logins,
    );
    Arc::new(AuthState::new(
        config,
        opaque_state,
        Arc::new(RateLimiter::noop()),
        MfaConfig::new(),
    ))
}

/// Router state for the OPAQUE and password handlers; `FromRef` hands each handler
/// only the parts it extracts.
#[derive(Clone, FromRef)]
struct OpaqueTestState {
    auth: Arc<AuthState>,
    admission: Arc<crate::api::handlers::AdmissionVerifier>,
    pool: PgPool,
}

/// Router state for the `/v1/me` session handlers.
#[derive(Clone, FromRef)]
struct SessionTestState {
    auth: Arc<AuthState>,
    pool: PgPool,
}

fn opaque_router(
    auth_state: Arc<AuthState>,
    admission: Arc<crate::api::handlers::AdmissionVerifier>,
    pool: PgPool,
) -> Router {
    Router::new()
        .route(
            "/v1/auth/opaque/signup/start",
            post(super::opaque::signup::opaque_signup_start),
        )
        .route(
            "/v1/auth/opaque/signup/finish",
            post(super::opaque::signup::opaque_signup_finish),
        )
        .route(
            "/v1/auth/opaque/login/start",
            post(super::opaque::login::opaque_login_start),
        )
        .route(
            "/v1/auth/opaque/login/finish",
            post(super::opaque::login::opaque_login_finish),
        )
        .route(
            "/v1/auth/verify-email",
            post(super::verification::verify_email),
        )
        .route(
            "/v1/auth/resend-verification",
            post(super::verification::resend_verification),
        )
        .route(
            "/v1/auth/opaque/reauth/start",
            post(super::opaque::reauth::opaque_reauth_start),
        )
        .route(
            "/v1/auth/opaque/password-reset/request",
            post(super::opaque::reset::request),
        )
        .route(
            "/v1/auth/opaque/password-reset/start",
            post(super::opaque::reset::start),
        )
        .route(
            "/v1/auth/opaque/password-reset/finish",
            post(super::opaque::reset::finish),
        )
        .route(
            "/v1/auth/opaque/password/finish",
            post(super::opaque::password::opaque_password_finish),
        )
        .route(
            "/v1/auth/opaque/reauth/finish",
            post(super::opaque::reauth::opaque_reauth_finish),
        )
        .with_state(OpaqueTestState {
            auth: auth_state,
            admission,
            pool,
        })
}

/// Build a verifier/signer pair so tests can mint valid zero-tokens accepted by handlers.
fn test_admission_context() -> Result<(
    Arc<crate::api::handlers::AdmissionVerifier>,
    ed25519_dalek::SigningKey,
    String,
)> {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let key = admission_token::PaserkKey::from_ed25519_public_key_bytes(&verifying_key.to_bytes())?;
    let keyset = admission_token::PaserkKeySet {
        version: "v4".to_string(),
        purpose: "public".to_string(),
        active_kid: key.kid.clone(),
        keys: vec![key.clone()],
    };
    let verifier = Arc::new(crate::api::handlers::AdmissionVerifier::new(
        keyset,
        "https://genesis.test".to_string(),
        "permesi".to_string(),
    ));
    Ok((verifier, signing_key, key.kid))
}

/// Mint a short-lived admission token for the steps of one purpose.
fn issue_zero_token(
    signing_key: &ed25519_dalek::SigningKey,
    kid: &str,
    purpose: AdmissionPurpose,
) -> Result<String> {
    issue_zero_token_for(signing_key, kid, Some(purpose))
}

/// The same, or without a purpose, as a Genesis before 0.7.3 issued it.
fn issue_zero_token_for(
    signing_key: &ed25519_dalek::SigningKey,
    kid: &str,
    purpose: Option<AdmissionPurpose>,
) -> Result<String> {
    use admission_token::{
        AdmissionTokenClaims, AdmissionTokenFooter, build_token, encode_signing_input,
        rfc3339_from_unix,
    };
    use ed25519_dalek::Signer;

    let now_unix = unix_now();
    let claims = AdmissionTokenClaims {
        iss: "https://genesis.test".to_string(),
        aud: "permesi".to_string(),
        iat: rfc3339_from_unix(now_unix)?,
        exp: rfc3339_from_unix(now_unix + 120)?,
        jti: Uuid::new_v4().to_string(),
        sub: None,
        purpose,
        action: "admission".to_string(),
    };
    let footer = AdmissionTokenFooter {
        kid: kid.to_string(),
    };
    let signing_input = encode_signing_input(&claims, &footer)?;
    let signature = signing_key.sign(&signing_input.pre_auth);
    Ok(build_token(
        &signing_input.payload,
        &signing_input.footer,
        &signature.to_bytes(),
    ))
}

/// Given to `post` instead of a token: the request gets a new one for the purpose of its path.
const FITTING: &str = "a token for this step";

/// A new admission token that names the purpose of `path`, as the web app asks for it. For tests
/// about something else; `admission_purpose.rs` checks which purpose each path accepts.
fn fitting_token(path: &str) -> Result<String> {
    let purpose = if path.contains("/password-reset/") {
        AdmissionPurpose::Reset
    } else if path.contains("/signup/") || path.contains("verif") {
        AdmissionPurpose::Signup
    } else if path.contains("login") {
        AdmissionPurpose::Login
    } else {
        AdmissionPurpose::Account
    };
    let (_, key, kid) = test_admission_context()?;
    issue_zero_token(&key, &kid, purpose)
}

/// Run OPAQUE signup start+finish through HTTP handlers to populate registration records.
/// Returns the signup-binding cookie pair the registering browser would keep.
async fn run_opaque_signup(
    app: &Router,
    email: &str,
    password: &[u8],
    zero_token: &str,
    seed: [u8; 32],
) -> Result<String> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let ksf = argon2::Argon2::default();
    let client_start = ClientRegistration::<OpaqueSuite>::start(&mut rng, password)?;

    let start_payload = json!({
        "email": email,
        "registration_request": STANDARD.encode(client_start.message.serialize())
    });
    let start_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/signup/start")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", zero_token)
                .body(Body::from(start_payload.to_string()))?,
        )
        .await?;
    assert_eq!(start_response.status(), StatusCode::OK);

    let start_body = to_bytes(start_response.into_body(), usize::MAX).await?;
    let start_json: serde_json::Value = serde_json::from_slice(&start_body)?;
    let registration_response = start_json
        .get("registration_response")
        .and_then(serde_json::Value::as_str)
        .context("missing registration_response")?;
    let response_bytes = STANDARD.decode(registration_response)?;
    let response = RegistrationResponse::<OpaqueSuite>::deserialize(&response_bytes)?;

    let finish_params = ClientRegistrationFinishParameters::new(
        identifiers(email.as_bytes(), b"auth.permesi.dev"),
        Some(&ksf),
    );
    let client_finish = client_start
        .state
        .finish(&mut rng, password, response, finish_params)?;

    let finish_payload = json!({
        "email": email,
        "registration_record": STANDARD.encode(client_finish.message.serialize())
    });
    let finish_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/signup/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", zero_token)
                .body(Body::from(finish_payload.to_string()))?,
        )
        .await?;

    assert_eq!(finish_response.status(), StatusCode::CREATED);
    let set_cookie = finish_response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .context("signup finish must set the binding cookie")?;
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Lax"));
    let pair = set_cookie.split(';').next().context("cookie pair")?;
    assert!(pair.starts_with("__Host-permesi_signup="));
    Ok(pair.to_owned())
}

/// The newest undelivered verification link for an address, as the mailbox would receive it.
async fn latest_verification_token(pool: &PgPool, email: &str) -> Result<String> {
    crate::api::email::fixtures::captured_token(pool, email).await
}

/// Opens a verification link in a browser holding `cookie` (or none).
async fn open_verification_link(
    app: &Router,
    token: &str,
    zero_token: &str,
    cookie: Option<&str>,
) -> Result<axum::response::Response> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/auth/verify-email")
        .header(CONTENT_TYPE, "application/json")
        .header("X-Permesi-Zero-Token", zero_token);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, cookie);
    }
    Ok(app
        .clone()
        .oneshot(request.body(Body::from(json!({"token": token}).to_string()))?)
        .await?)
}

fn extract_session_cookie_token(set_cookie: &str) -> Option<String> {
    let cookie_name = "__Host-permesi_session=";
    set_cookie
        .split(';')
        .next()
        .and_then(|part| part.trim().strip_prefix(cookie_name))
        .map(str::to_string)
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

fn app_router(auth_state: Arc<AuthState>, pool: PgPool) -> Router {
    Router::new()
        .route(
            "/v1/me",
            get(crate::api::handlers::me::get_me).patch(crate::api::handlers::me::patch_me),
        )
        .route(
            "/v1/me/sessions",
            get(crate::api::handlers::me::list_sessions),
        )
        .route(
            "/v1/me/sessions/{sid}",
            delete(crate::api::handlers::me::revoke_session),
        )
        .with_state(SessionTestState {
            auth: auth_state,
            pool,
        })
}

/// The requesting session is the oldest here, yet it leads the first page and appears once.
#[tokio::test]
async fn session_listing_is_paged_with_the_current_session_first() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_active_user(&db.pool, "many-sessions@example.com").await?;
    let token = insert_session(&db.pool, user).await?;
    let other = insert_active_user(&db.pool, "other-sessions@example.com").await?;
    sqlx::query("UPDATE user_sessions SET created_at = NOW() - INTERVAL '1 minute'")
        .execute(&db.pool)
        .await?;
    sqlx::query("INSERT INTO user_sessions (user_id, session_hash, created_at, expires_at) SELECT $1, sha256(convert_to('s'||n,'UTF8')), NOW(), NOW() + INTERVAL '1 hour' FROM generate_series(1,60) n")
        .bind(user)
        .execute(&db.pool)
        .await?;
    insert_session(&db.pool, other).await?;
    let foreign: Uuid = sqlx::query_scalar("SELECT id FROM user_sessions WHERE user_id = $1")
        .bind(other)
        .fetch_one(&db.pool)
        .await?;
    let app = app_router(auth_state(), db.pool.clone());
    let get = async |after: Option<String>| -> Result<(StatusCode, serde_json::Value)> {
        let query = after.map_or_else(String::new, |after| format!("?after={after}"));
        let request = Request::builder()
            .uri(format!("/v1/me/sessions{query}"))
            .header(COOKIE, format!("__Host-permesi_session={token}"))
            .body(Body::empty())?;
        let response = app.clone().oneshot(request).await?;
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await?;
        Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
    };
    let (_, first) = get(None).await?;
    let cursor = first
        .get("next_cursor")
        .and_then(serde_json::Value::as_str)
        .context("cursor")?
        .to_owned();
    let (_, second) = get(Some(cursor)).await?;
    assert!(
        second
            .get("next_cursor")
            .is_some_and(serde_json::Value::is_null)
    );
    let pages = [&first, &second].map(|page| {
        page.get("items")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default()
    });
    assert_eq!(pages.each_ref().map(Vec::len), [50, 11]);
    assert_eq!(first.pointer("/items/0/current"), Some(&json!(true)));
    let rows = pages.concat();
    assert_eq!(
        rows.iter()
            .filter(|row| row.get("current") == Some(&json!(true)))
            .count(),
        1
    );
    let ids: std::collections::BTreeSet<_> = rows
        .iter()
        .filter_map(|row| row.get("id")?.as_str())
        .collect();
    assert_eq!(ids.len(), 61);
    let (status, _) = get(Some(foreign.to_string())).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn me_requires_auth() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let app = app_router(auth_state(), db.pool.clone());

    let response = app
        .oneshot(Request::builder().uri("/v1/me").body(Body::empty())?)
        .await?;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn me_returns_current_user() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let email = "me@example.com";
    let user_id = insert_active_user(&db.pool, email).await?;
    let token = insert_session(&db.pool, user_id).await?;

    let app = app_router(auth_state(), db.pool.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    let json_email = json
        .get("email")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let json_id = json
        .get("id")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    assert_eq!(json_email, email);
    assert_eq!(json_id, user_id.to_string());
    Ok(())
}

#[tokio::test]
async fn me_patch_updates_allowed_fields() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let email = "patch@example.com";
    let user_id = insert_active_user(&db.pool, email).await?;
    let token = insert_session(&db.pool, user_id).await?;

    let app = app_router(auth_state(), db.pool.clone());
    let payload = json!({ "display_name": "Patchy" });
    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);

    let row = sqlx::query("SELECT display_name FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&db.pool)
        .await?;
    let display_name: Option<String> = row.get("display_name");
    assert_eq!(display_name.as_deref(), Some("Patchy"));
    Ok(())
}

#[tokio::test]
async fn me_ignores_other_user_ids() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let user_a = insert_active_user(&db.pool, "a@example.com").await?;
    let user_b = insert_active_user(&db.pool, "b@example.com").await?;
    let token = insert_session(&db.pool, user_a).await?;

    let app = app_router(auth_state(), db.pool.clone());
    let payload = json!({ "display_name": "User A" });
    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);

    let row_a = sqlx::query("SELECT display_name FROM users WHERE id = $1")
        .bind(user_a)
        .fetch_one(&db.pool)
        .await?;
    let row_b = sqlx::query("SELECT display_name FROM users WHERE id = $1")
        .bind(user_b)
        .fetch_one(&db.pool)
        .await?;
    let name_a: Option<String> = row_a.get("display_name");
    let name_b: Option<String> = row_b.get("display_name");
    assert_eq!(name_a.as_deref(), Some("User A"));
    assert_eq!(name_b.as_deref(), None);
    Ok(())
}

#[tokio::test]
async fn me_revoke_session_rejects_invalid_session_id() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let email = "revoke-invalid@example.com";
    let user_id = insert_active_user(&db.pool, email).await?;
    let token = insert_session(&db.pool, user_id).await?;

    let app = app_router(auth_state(), db.pool.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/me/sessions/0")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .body(Body::empty())?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn me_patch_clears_profile_fields() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let user_id = insert_active_user(&db.pool, "clear-me@example.com").await?;
    let token = insert_session(&db.pool, user_id).await?;
    let app = app_router(auth_state(), db.pool.clone());

    let set_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "Ada Lovelace", "locale": "en-US" }).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(set_response.status(), StatusCode::OK);

    let clear_response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "display_name": "", "locale": "   " }).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(clear_response.status(), StatusCode::OK);

    let row = sqlx::query("SELECT display_name, locale FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&db.pool)
        .await?;
    let display_name: Option<String> = row.get("display_name");
    let locale: Option<String> = row.get("locale");
    assert_eq!(display_name, None);
    assert_eq!(locale, None);
    Ok(())
}

#[tokio::test]
async fn me_sessions_marks_current_and_isolates_revocation() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let user_a = insert_active_user(&db.pool, "sessions-a@example.com").await?;
    let user_b = insert_active_user(&db.pool, "sessions-b@example.com").await?;
    let token_a1 = insert_session(&db.pool, user_a).await?;
    let _token_a2 = insert_session(&db.pool, user_a).await?;
    let _token_b = insert_session(&db.pool, user_b).await?;

    let foreign_session_id: Uuid =
        sqlx::query_scalar("SELECT id FROM user_sessions WHERE user_id = $1 LIMIT 1")
            .bind(user_b)
            .fetch_one(&db.pool)
            .await?;

    let app = app_router(auth_state(), db.pool.clone());
    let list_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/me/sessions")
                .header(COOKIE, format!("__Host-permesi_session={token_a1}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(list_response.status(), StatusCode::OK);
    let body = to_bytes(list_response.into_body(), usize::MAX).await?;
    let page: serde_json::Value = serde_json::from_slice(&body)?;
    let sessions = page
        .get("items")
        .and_then(serde_json::Value::as_array)
        .context("session page")?;
    assert_eq!(sessions.len(), 2);
    assert_eq!(
        sessions.first().and_then(|value| value.get("current")),
        Some(&json!(true))
    );
    assert_eq!(
        sessions.get(1).and_then(|value| value.get("current")),
        Some(&json!(false))
    );
    let other_session_id = sessions
        .get(1)
        .and_then(|value| value.get("id"))
        .and_then(|value| value.as_str())
        .ok_or_else(|| anyhow!("missing other session id"))?
        .to_owned();

    // Cross-user revocation must return 404 and leave the foreign session intact.
    let foreign_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/me/sessions/{foreign_session_id}"))
                .header(COOKIE, format!("__Host-permesi_session={token_a1}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(foreign_revoke.status(), StatusCode::NOT_FOUND);
    let foreign_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_sessions WHERE id = $1)")
            .bind(foreign_session_id)
            .fetch_one(&db.pool)
            .await?;
    assert!(foreign_exists);

    // Revoking own secondary session succeeds and leaves the current session active.
    let own_revoke = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .header("x-permesi-client-ip", "203.0.113.5")
                .uri(format!("/v1/me/sessions/{other_session_id}"))
                .header(COOKIE, format!("__Host-permesi_session={token_a1}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(own_revoke.status(), StatusCode::NO_CONTENT);
    let remaining_a: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE user_id = $1")
            .bind(user_a)
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(remaining_a, 1);
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&db.pool, user_a, "session_ended")
            .await?,
        ["success user x1 203.0.113.5"]
    );
    let foreign =
        crate::api::handlers::auth::activity::fixtures::recorded(&db.pool, user_b, "session_ended")
            .await?;
    assert_eq!(foreign, [""; 0]);
    Ok(())
}

#[tokio::test]
async fn opaque_signup_login_flow_success() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let (admission, _, _) = test_admission_context()?;
    let (signup, zero_token) = (fitting_token("/signup/")?, fitting_token("/login/")?);
    let app = opaque_router(auth_state(), admission, db.pool.clone());

    let email = "opaque-flow@example.com";
    let password = test_password();
    let password = password.as_slice();
    run_opaque_signup(&app, email, password, &signup, [11u8; 32]).await?;

    let row = sqlx::query("SELECT id, status::text FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(&db.pool)
        .await?;
    let user_id: Uuid = row.get("id");
    let status: String = row.get("status");
    assert_eq!(status, "pending_verification");

    sqlx::query("UPDATE users SET status = 'active', email_verified_at = NOW() WHERE id = $1")
        .bind(user_id)
        .execute(&db.pool)
        .await?;

    // Other tests of this process count as well.
    let counted = |result| super::activity::SIGN_INS.value(["password", result]);
    let before = (counted("started"), counted("success"));
    let mut rng = ChaCha20Rng::from_seed([12u8; 32]);
    let ksf = argon2::Argon2::default();
    let login_start = ClientLogin::<OpaqueSuite>::start(&mut rng, password)?;

    let login_start_payload = json!({
        "email": email,
        "credential_request": STANDARD.encode(login_start.message.serialize())
    });
    let start_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/login/start")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", &zero_token)
                .body(Body::from(login_start_payload.to_string()))?,
        )
        .await?;
    assert_eq!(start_response.status(), StatusCode::OK);

    let start_body = to_bytes(start_response.into_body(), usize::MAX).await?;
    let start_json: serde_json::Value = serde_json::from_slice(&start_body)?;
    let login_id = start_json
        .get("login_id")
        .and_then(serde_json::Value::as_str)
        .context("missing login_id")?
        .to_string();
    let credential_response = start_json
        .get("credential_response")
        .and_then(serde_json::Value::as_str)
        .context("missing credential_response")?;
    let credential_response_bytes = STANDARD.decode(credential_response)?;
    let credential_response =
        CredentialResponse::<OpaqueSuite>::deserialize(&credential_response_bytes)?;

    let login_finish_params = ClientLoginFinishParameters::new(
        None,
        identifiers(email.as_bytes(), b"auth.permesi.dev"),
        Some(&ksf),
    );
    let login_finish =
        login_start
            .state
            .finish(&mut rng, password, credential_response, login_finish_params)?;

    let login_finish_payload = json!({
        "login_id": login_id,
        "email": email,
        "credential_finalization": STANDARD.encode(login_finish.message.serialize())
    });
    let finish_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", &zero_token)
                .body(Body::from(login_finish_payload.to_string()))?,
        )
        .await?;
    assert_eq!(finish_response.status(), StatusCode::NO_CONTENT);

    let set_cookie = finish_response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .context("missing set-cookie header")?;
    let session_token =
        extract_session_cookie_token(set_cookie).context("missing session token")?;

    let session_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_sessions WHERE user_id = $1 AND session_hash = $2)",
    )
    .bind(user_id)
    .bind(hash_session_token(&session_token))
    .fetch_one(&db.pool)
    .await?;
    assert!(session_exists);

    activity::assert_password_login(&db.pool, user_id).await?;
    assert!(counted("started") > before.0 && counted("success") > before.1);
    Ok(())
}

#[tokio::test]
async fn opaque_login_finish_rejects_wrong_password() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let (admission, signing_key, kid) = test_admission_context()?;
    let zero_token = issue_zero_token(&signing_key, &kid, AdmissionPurpose::Signup)?;
    let app = opaque_router(auth_state(), admission, db.pool.clone());

    let email = "opaque-wrong-password@example.com";
    let real_password = test_password();
    let real_password = real_password.as_slice();
    let wrong_password = test_password();
    let wrong_password = wrong_password.as_slice();
    run_opaque_signup(&app, email, real_password, &zero_token, [13u8; 32]).await?;
    let zero_token = issue_zero_token(&signing_key, &kid, AdmissionPurpose::Login)?;

    sqlx::query("UPDATE users SET status = 'active', email_verified_at = NOW() WHERE email = $1")
        .bind(email)
        .execute(&db.pool)
        .await?;

    let mut rng = ChaCha20Rng::from_seed([14u8; 32]);
    let ksf = argon2::Argon2::default();
    let login_start = ClientLogin::<OpaqueSuite>::start(&mut rng, wrong_password)?;

    let login_start_payload = json!({
        "email": email,
        "credential_request": STANDARD.encode(login_start.message.serialize())
    });
    let start_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/login/start")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", &zero_token)
                .header("x-permesi-client-ip", "203.0.113.5")
                .body(Body::from(login_start_payload.to_string()))?,
        )
        .await?;
    assert_eq!(start_response.status(), StatusCode::OK);

    let start_body = to_bytes(start_response.into_body(), usize::MAX).await?;
    let start_json: serde_json::Value = serde_json::from_slice(&start_body)?;
    let login_id = start_json
        .get("login_id")
        .and_then(serde_json::Value::as_str)
        .context("missing login_id")?
        .to_string();
    let credential_response = start_json
        .get("credential_response")
        .and_then(serde_json::Value::as_str)
        .context("missing credential_response")?;
    let credential_response_bytes = STANDARD.decode(credential_response)?;
    let credential_response =
        CredentialResponse::<OpaqueSuite>::deserialize(&credential_response_bytes)?;

    let login_finish_params = ClientLoginFinishParameters::new(
        None,
        identifiers(email.as_bytes(), b"auth.permesi.dev"),
        Some(&ksf),
    );
    // opaque-ke detects the wrong password on the client: the envelope cannot be
    // opened, so no finalization is produced.
    let client_result = login_start.state.finish(
        &mut rng,
        wrong_password,
        credential_response,
        login_finish_params,
    );
    assert!(matches!(
        client_result,
        Err(ProtocolError::InvalidLoginError)
    ));

    // A client that sends a finalization anyway must not get a session.
    let login_finish_payload = json!({
        "login_id": login_id,
        "email": email,
        "credential_finalization": bogus_credential_finalization(),
    });
    let finish_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", &zero_token)
                .header("x-permesi-client-ip", "203.0.113.5")
                .body(Body::from(login_finish_payload.to_string()))?,
        )
        .await?;

    assert_eq!(finish_response.status(), StatusCode::UNAUTHORIZED);
    assert!(finish_response.headers().get(SET_COOKIE).is_none());
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT last_login_at IS NULL FROM users WHERE email=$1")
            .bind(email)
            .fetch_one(&db.pool)
            .await?
    );
    let user = lookup_user_id(&db.pool, email).await?;
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&db.pool, user, "login").await?,
        ["incomplete password x1 203.0.113.5"]
    );
    activity::assert_never_stored(&db.pool, email).await?;
    Ok(())
}

#[tokio::test]
async fn opaque_login_finish_rejects_unknown_user_after_dummy_flow() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    let (admission, signing_key, kid) = test_admission_context()?;
    let zero_token = issue_zero_token(&signing_key, &kid, AdmissionPurpose::Login)?;
    let app = opaque_router(auth_state(), admission, db.pool.clone());

    let email = "opaque-unknown-user@example.com";
    let password = test_password();
    let password = password.as_slice();

    let mut rng = ChaCha20Rng::from_seed([15u8; 32]);
    let ksf = argon2::Argon2::default();
    let login_start = ClientLogin::<OpaqueSuite>::start(&mut rng, password)?;

    let login_start_payload = json!({
        "email": email,
        "credential_request": STANDARD.encode(login_start.message.serialize())
    });
    let start_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/login/start")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", &zero_token)
                .body(Body::from(login_start_payload.to_string()))?,
        )
        .await?;
    assert_eq!(start_response.status(), StatusCode::OK);

    let start_body = to_bytes(start_response.into_body(), usize::MAX).await?;
    let start_json: serde_json::Value = serde_json::from_slice(&start_body)?;
    let login_id = start_json
        .get("login_id")
        .and_then(serde_json::Value::as_str)
        .context("missing login_id")?
        .to_string();
    let credential_response = start_json
        .get("credential_response")
        .and_then(serde_json::Value::as_str)
        .context("missing credential_response")?;
    let credential_response_bytes = STANDARD.decode(credential_response)?;
    let credential_response =
        CredentialResponse::<OpaqueSuite>::deserialize(&credential_response_bytes)?;

    let login_finish_params = ClientLoginFinishParameters::new(
        None,
        identifiers(email.as_bytes(), b"auth.permesi.dev"),
        Some(&ksf),
    );
    // The server answered with a dummy record, which the client cannot open: an
    // unknown user fails exactly like a wrong password, without revealing which.
    let client_result =
        login_start
            .state
            .finish(&mut rng, password, credential_response, login_finish_params);
    assert!(matches!(
        client_result,
        Err(ProtocolError::InvalidLoginError)
    ));

    let login_finish_payload = json!({
        "login_id": login_id,
        "email": email,
        "credential_finalization": bogus_credential_finalization(),
    });
    let finish_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/login/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", &zero_token)
                .body(Body::from(login_finish_payload.to_string()))?,
        )
        .await?;

    assert_eq!(finish_response.status(), StatusCode::UNAUTHORIZED);
    assert!(finish_response.headers().get(SET_COOKIE).is_none());
    // The same outcome and count as a wrong password; only the operator's record says unknown.
    activity::assert_rows(&db.pool, &[("incomplete", "password", None, 1)]).await?;
    activity::assert_never_stored(&db.pool, email).await?;
    Ok(())
}

/// Verifies the full OPAQUE password rotation flow.
///
/// This test executes the "4-step handshake" where the client:
/// 1. Proves knowledge of the old password via a secure re-auth flow.
/// 2. Performs a new OPAQUE registration using the new password.
/// 3. Commits the change, resulting in session revocation and a updated DB record.
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::unwrap_used, clippy::indexing_slicing)]
async fn password_change_flow() -> Result<()> {
    use super::state::{AuthState, OpaqueSuite};
    use crate::api::handlers::AdmissionVerifier;
    use admission_token::{
        AdmissionTokenFooter, PaserkKey, PaserkKeySet, build_token, encode_signing_input,
    };
    use ed25519_dalek::Signer;
    use opaque_ke::{ClientRegistration, RegistrationResponse};

    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    // 1. Setup user with known password
    let email = "change@example.com";
    let old_password = test_password();
    let old_password = old_password.as_slice();
    let new_password = test_password();
    let new_password = new_password.as_slice();

    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let server_setup = ServerSetup::<OpaqueSuite>::new(&mut rng);
    let client_reg_start = ClientRegistration::<OpaqueSuite>::start(&mut rng, old_password)?;
    let server_reg_start =
        ServerRegistration::start(&server_setup, client_reg_start.message, email.as_bytes())?;

    let ksf = argon2::Argon2::default();
    let reg_params = ClientRegistrationFinishParameters::new(
        Identifiers {
            client: Some(email.as_bytes()),
            server: Some(b"auth.permesi.dev"),
        },
        Some(&ksf),
    );
    let client_reg_finish = client_reg_start.state.finish(
        &mut rng,
        old_password,
        server_reg_start.message,
        reg_params,
    )?;
    let record = ServerRegistration::finish(client_reg_finish.message);
    let record_bytes = record.serialize().to_vec();

    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, email, opaque_registration_record, status) VALUES ($1, $2, $3, 'active')")
        .bind(user_id)
        .bind(email)
        .bind(&record_bytes)
        .execute(&db.pool)
        .await?;

    // 2. Create an elevated session (recent_auth_ok = true)
    let token = generate_session_token()?;
    let hash = hash_session_token(&token);
    let now_unix = unix_now();
    sqlx::query("INSERT INTO user_sessions (user_id, session_hash, expires_at, auth_time) VALUES ($1, $2, NOW() + INTERVAL '1 hour', NOW())")
        .bind(user_id)
        .bind(hash)
        .execute(&db.pool)
        .await?;

    let auth_state = Arc::new(AuthState::new(
        auth_config(),
        super::state::OpaqueState::from_seed(
            [0u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_mins(5),
            10_000,
        ),
        Arc::new(super::RateLimiter::noop()),
        super::mfa::MfaConfig::new(),
    ));

    // Setup Admission Verifier for test
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let key = PaserkKey::from_ed25519_public_key_bytes(&verifying_key.to_bytes())?;
    let keyset = PaserkKeySet {
        version: "v4".to_string(),
        purpose: "public".to_string(),
        active_kid: key.kid.clone(),
        keys: vec![key.clone()],
    };
    let admission = Arc::new(AdmissionVerifier::new(
        keyset,
        "https://genesis.test".to_string(),
        "permesi".to_string(),
    ));

    let app = Router::new()
        .route(
            "/v1/auth/opaque/password/start",
            axum::routing::post(super::opaque::password::opaque_password_start),
        )
        .route(
            "/v1/auth/opaque/password/finish",
            axum::routing::post(super::opaque::password::opaque_password_finish),
        )
        .with_state(OpaqueTestState {
            auth: auth_state.clone(),
            admission: admission.clone(),
            pool: db.pool.clone(),
        });

    // 3. Start Password Change
    let client_reg_new = ClientRegistration::<OpaqueSuite>::start(&mut rng, new_password)?;
    let start_payload = json!({
        "registration_request": STANDARD.encode(client_reg_new.message.serialize())
    });

    // Generate a valid admission token for the test
    let admission_claims = admission_token::AdmissionTokenClaims {
        iss: "https://genesis.test".to_string(),
        aud: "permesi".to_string(),
        iat: admission_token::rfc3339_from_unix(now_unix)?,
        exp: admission_token::rfc3339_from_unix(now_unix + 120)?,
        jti: "test".to_string(),
        sub: None,
        purpose: Some(AdmissionPurpose::Account),
        action: "admission".to_string(),
    };
    let footer = AdmissionTokenFooter {
        kid: key.kid.clone(),
    };
    let si = encode_signing_input(&admission_claims, &footer)?;
    let signature = signing_key.sign(&si.pre_auth);
    let verified_token = build_token(&si.payload, &si.footer, &signature.to_bytes());

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/password/start")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", verified_token.clone())
                .body(Body::from(start_payload.to_string()))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let start_res: serde_json::Value = serde_json::from_slice(&body)?;
    let reg_res_bytes = STANDARD.decode(start_res["registration_response"].as_str().unwrap())?;
    let reg_res = RegistrationResponse::<OpaqueSuite>::deserialize(&reg_res_bytes)?;

    // 4. Finish Password Change
    let reg_finish_params = ClientRegistrationFinishParameters::new(
        Identifiers {
            client: Some(email.as_bytes()),
            server: Some(b"auth.permesi.dev"),
        },
        Some(&ksf),
    );
    let client_reg_final =
        client_reg_new
            .state
            .finish(&mut rng, new_password, reg_res, reg_finish_params)?;
    let finish_payload = json!({
        "registration_record": STANDARD.encode(client_reg_final.message.serialize())
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/password/finish")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", verified_token)
                .body(Body::from(finish_payload.to_string()))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // 5. Verify old password fails login (session was cleared)
    let session_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_sessions WHERE session_hash = $1)")
            .bind(hash_session_token(&token))
            .fetch_one(&db.pool)
            .await?;
    assert!(!session_exists);

    // 6. Verify record changed
    let new_record: Vec<u8> =
        sqlx::query_scalar("SELECT opaque_registration_record FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await?;
    assert_ne!(new_record, record_bytes);

    Ok(())
}

/// Verifies that the password change flow correctly rejects an invalid current password.
///
/// This reproduces the "Unable to complete secure re-auth" error by intentionally
/// providing an incorrect password during the re-authentication phase of the handshake.
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::unwrap_used, clippy::indexing_slicing)]
async fn password_change_fails_with_invalid_reauth() -> Result<()> {
    use super::state::{AuthState, OpaqueSuite};
    use crate::api::handlers::AdmissionVerifier;
    use admission_token::{
        AdmissionTokenFooter, PaserkKey, PaserkKeySet, build_token, encode_signing_input,
    };
    use ed25519_dalek::Signer;
    use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};

    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };

    // 1. Setup user
    let email = "fail@example.com";
    let real_password = test_password();
    let real_password = real_password.as_slice();
    let wrong_password = test_password();
    let wrong_password = wrong_password.as_slice();

    let mut rng = ChaCha20Rng::from_seed([2u8; 32]);
    let server_setup = ServerSetup::<OpaqueSuite>::new(&mut rng);
    let client_reg_start = ClientRegistration::<OpaqueSuite>::start(&mut rng, real_password)?;
    let server_reg_start =
        ServerRegistration::start(&server_setup, client_reg_start.message, email.as_bytes())?;
    let ksf = argon2::Argon2::default();
    let reg_params = ClientRegistrationFinishParameters::new(
        Identifiers {
            client: Some(email.as_bytes()),
            server: Some(b"auth.permesi.dev"),
        },
        Some(&ksf),
    );
    let client_reg_finish = client_reg_start.state.finish(
        &mut rng,
        real_password,
        server_reg_start.message,
        reg_params,
    )?;
    let record = ServerRegistration::finish(client_reg_finish.message);
    let record_bytes = record.serialize().to_vec();

    sqlx::query("INSERT INTO users (id, email, opaque_registration_record, status) VALUES ($1, $2, $3, 'active')")
        .bind(Uuid::new_v4())
        .bind(email)
        .bind(&record_bytes)
        .execute(&db.pool)
        .await?;

    // 2. Create session
    let token = generate_session_token()?;
    sqlx::query("INSERT INTO user_sessions (user_id, session_hash, expires_at) VALUES ((SELECT id FROM users WHERE email = $1), $2, NOW() + INTERVAL '1 hour')")
        .bind(email)
        .bind(hash_session_token(&token))
        .execute(&db.pool)
        .await?;

    let auth_state = Arc::new(AuthState::new(
        auth_config(),
        super::state::OpaqueState::from_seed(
            [0u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_mins(5),
            10_000,
        ),
        Arc::new(super::RateLimiter::noop()),
        super::mfa::MfaConfig::new(),
    ));

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let key = PaserkKey::from_ed25519_public_key_bytes(&signing_key.verifying_key().to_bytes())?;
    let keyset = PaserkKeySet {
        version: "v4".to_string(),
        purpose: "public".to_string(),
        active_kid: key.kid.clone(),
        keys: vec![key.clone()],
    };
    let admission = Arc::new(AdmissionVerifier::new(
        keyset,
        "https://genesis.test".to_string(),
        "permesi".to_string(),
    ));

    let app = Router::new()
        .route(
            "/v1/auth/opaque/reauth/start",
            axum::routing::post(super::opaque::reauth::opaque_reauth_start),
        )
        .route(
            "/v1/auth/opaque/reauth/finish",
            axum::routing::post(super::opaque::reauth::opaque_reauth_finish),
        )
        .with_state(OpaqueTestState {
            auth: auth_state.clone(),
            admission: admission.clone(),
            pool: db.pool.clone(),
        });

    // 3. Start Re-auth with WRONG password
    let client_login_start = ClientLogin::<OpaqueSuite>::start(&mut rng, wrong_password)?;
    let start_payload = json!({
        "credential_request": STANDARD.encode(client_login_start.message.serialize())
    });

    let now_unix = unix_now();
    let admission_claims = admission_token::AdmissionTokenClaims {
        iss: "https://genesis.test".to_string(),
        aud: "permesi".to_string(),
        iat: admission_token::rfc3339_from_unix(now_unix)?,
        exp: admission_token::rfc3339_from_unix(now_unix + 120)?,
        jti: "test".to_string(),
        sub: None,
        purpose: Some(AdmissionPurpose::Account),
        action: "admission".to_string(),
    };
    let si = encode_signing_input(
        &admission_claims,
        &AdmissionTokenFooter {
            kid: key.kid.clone(),
        },
    )?;
    let verified_token = build_token(
        &si.payload,
        &si.footer,
        &signing_key.sign(&si.pre_auth).to_bytes(),
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/reauth/start")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", verified_token.clone())
                .body(Body::from(start_payload.to_string()))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let start_res: serde_json::Value = serde_json::from_slice(&body)?;
    let cred_res_bytes = STANDARD.decode(start_res["credential_response"].as_str().unwrap())?;
    let cred_res = CredentialResponse::<OpaqueSuite>::deserialize(&cred_res_bytes)?;

    // 4. Finish Re-auth (Generation of proof with wrong password should lead to failure at server)
    let login_params = ClientLoginFinishParameters::new(
        None,
        identifiers(email.as_bytes(), b"auth.permesi.dev"),
        Some(&ksf),
    );

    // With the wrong password the OPAQUE client cannot open the envelope, so it refuses
    // to produce a proof at all.
    let client_result =
        client_login_start
            .state
            .finish(&mut rng, wrong_password, cred_res, login_params);
    assert!(matches!(
        client_result,
        Err(ProtocolError::InvalidLoginError)
    ));
    let finish_payload = json!({
        "login_id": start_res["login_id"],
        "credential_finalization": bogus_credential_finalization(),
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/opaque/reauth/finish")
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", verified_token)
                .body(Body::from(finish_payload.to_string()))?,
        )
        .await?;

    // A proof that does not match the server's login state is rejected as unauthorized.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}

/// An older transaction finishing later cannot replace a newer login; aborted issuance is invisible.
#[tokio::test]
async fn login_tracking_preserves_newer_timestamp_and_rolls_back_failed_issuance() -> Result<()> {
    let db = TestDb::new()
        .await?
        .context("Login tracking regression requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "login-history@example.test").await?;
    let mut older = db.pool.begin().await?;
    let old_time: jiff_sqlx::Timestamp = sqlx::query_scalar("SELECT NOW()")
        .fetch_one(&mut *older)
        .await?;
    let mut newer = db.pool.begin().await?;
    let (_, owed) = super::storage::insert_login_session_on(
        &mut newer,
        user,
        &five_minutes(),
        super::activity::Attempt::new(
            super::activity::Method::Password,
            &crate::api::handlers::auth::Client::default(),
        ),
        super::storage::SignIn::begun(super::storage::FirstFactor::Local),
    )
    .await?;
    owed.commit(newer, &db.pool).await?;
    let recorded: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT last_login_at FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?;
    assert!(recorded > old_time);
    let (_, owed) = super::storage::insert_login_session_on(
        &mut older,
        user,
        &five_minutes(),
        super::activity::Attempt::new(
            super::activity::Method::Password,
            &crate::api::handlers::auth::Client::default(),
        ),
        super::storage::SignIn::begun(super::storage::FirstFactor::Local),
    )
    .await?;
    owed.commit(older, &db.pool).await?;
    assert_eq!(
        sqlx::query_scalar::<_, jiff_sqlx::Timestamp>(
            "SELECT last_login_at FROM users WHERE id=$1"
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?,
        recorded
    );
    let other = insert_active_user(&db.pool, "aborted-login@example.test").await?;
    let mut aborted = db.pool.begin().await?;
    let (_, _owed) = super::storage::insert_login_session_on(
        &mut aborted,
        other,
        &five_minutes(),
        super::activity::Attempt::new(
            super::activity::Method::Password,
            &crate::api::handlers::auth::Client::default(),
        ),
        super::storage::SignIn::begun(super::storage::FirstFactor::Local),
    )
    .await?;
    aborted.rollback().await?;
    let state: (bool, i64) = sqlx::query_as("SELECT last_login_at IS NULL,(SELECT COUNT(*) FROM user_sessions WHERE user_id=$1) FROM users WHERE id=$1")
        .bind(other).fetch_one(&db.pool).await?;
    assert_eq!(state, (true, 0));
    Ok(())
}
