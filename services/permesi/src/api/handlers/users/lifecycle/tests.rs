//! Actual HTTP, runtime-role privileges, rollback and identity-lock ordering regressions.
use super::*;
use crate::api::email::metrics::EmailMetrics;
use anyhow::{Context as _, Result};
use axum::{
    Router,
    body::Body,
    extract::FromRef,
    http::Request,
    routing::{delete, post},
};
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgPoolOptions;
use test_support::{postgres::PostgresContainer, runtime};
use tower::ServiceExt as _;

#[derive(Clone, FromRef)]
struct TestState {
    pool: PgPool,
    auth: Arc<AuthState>,
}

struct Fixture {
    _postgres: PostgresContainer,
    admin: PgPool,
    pool: PgPool,
    router: Router,
    metrics: Arc<EmailMetrics>,
    actor: Uuid,
    target: Uuid,
    cookie: String,
}

impl Fixture {
    /// Uses a non-superuser runtime login and real cookie; no principal is forged.
    async fn new() -> Result<Self> {
        Self::with_deadline(crate::cli::commands::PATIENT_TIMEOUT_MS).await
    }

    /// The deadline is that of each transaction behind the routes.
    async fn with_deadline(milliseconds: i64) -> Result<Self> {
        use crate::api::handlers::auth::{AuthConfig, OpaqueState, RateLimiter, mfa::MfaConfig};
        runtime::ensure_container_runtime()?;
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let admin = PgPoolOptions::new()
            .max_connections(6)
            .connect(&postgres.admin_dsn_for_db("permesi"))
            .await?;
        let actor = account(&admin, true).await?;
        let target = account(&admin, true).await?;
        sqlx::query("INSERT INTO platform_operators(user_id) VALUES($1)")
            .bind(actor)
            .execute(&admin)
            .await?;
        let cookie = Uuid::new_v4().to_string();
        session(&admin, actor, &cookie).await?;
        let name = format!("containment_{}", Uuid::new_v4().simple());
        let password = Uuid::new_v4().simple().to_string();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT permesi_runtime TO {name};"
        )))
        .execute(&admin)
        .await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!(
                "postgres://{name}:{password}@127.0.0.1:{}/permesi?sslmode=disable",
                postgres.host_port()
            ))
            .await?;
        let metrics = Arc::new(EmailMetrics::default());
        let mut config = AuthConfig::new("https://permesi.test".into())
            .with_opaque_exchange_timeout_ms(milliseconds);
        config.email_metrics = Some(Arc::clone(&metrics));
        let auth = Arc::new(AuthState::new(
            config,
            OpaqueState::from_seed(
                [31; 32],
                "permesi.test".into(),
                std::time::Duration::from_secs(300),
                100,
            ),
            Arc::new(RateLimiter::noop()),
            MfaConfig::new(),
        ));
        let router = Router::new()
            .route("/v1/users/{id}/suspend", post(suspend))
            .route("/v1/users/{id}/reactivate", post(reactivate))
            .route("/v1/users/{id}/sessions", delete(sign_out_person))
            .with_state(TestState {
                pool: pool.clone(),
                auth,
            });
        Ok(Self {
            _postgres: postgres,
            admin,
            pool,
            router,
            metrics,
            actor,
            target,
            cookie,
        })
    }

    /// Exercises JSON extraction and the actual handler, without diagnostic body disclosure.
    async fn call(&self, target: Uuid, action: &str, cookie: &str) -> Result<Response> {
        Ok(self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/users/{target}/{action}"))
                    .header("cookie", format!("__Host-permesi_session={cookie}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"administrative"}"#))?,
            )
            .await?)
    }

    async fn sign_out(&self, target: &str, cookie: &str) -> Result<StatusCode> {
        let request = Request::delete(format!("/v1/users/{target}/sessions"))
            .header("cookie", format!("__Host-permesi_session={cookie}"))
            .body(Body::empty())?;
        Ok(self.router.clone().oneshot(request).await?.status())
    }

    /// Checks both exported cancellation counters on the fixture's real metrics route.
    async fn assert_mail_cancellations(&self, expected: u64) -> Result<()> {
        let response = self
            .metrics
            .router()
            .oneshot(Request::get("/metrics").body(Body::empty())?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 32_768).await?;
        let text = std::str::from_utf8(&body)?;
        for purpose in ["verify_email", "password_reset"] {
            let sample = format!(
                r#"permesi_email_events_total{{purpose="{purpose}",event="cancelled"}} {expected}"#
            );
            assert!(text.lines().any(|line| line == sample), "missing {sample}");
        }
        Ok(())
    }

    /// A status/revision/audit snapshot proves rejected requests did not mutate protected state.
    async fn snapshot(&self) -> Result<(String, Uuid, i64)> {
        Ok(sqlx::query_as("SELECT status::text,authorization_revision,(SELECT count(*) FROM user_lifecycle_audit_log) FROM users WHERE id=$1")
            .bind(self.target).fetch_one(&self.admin).await?)
    }
}

/// Creates either a verified active identity or an unverified pending identity.
async fn account(pool: &PgPool, verified: bool) -> Result<Uuid> {
    Ok(sqlx::query_scalar("INSERT INTO users(email,opaque_registration_record,status,email_verified_at) VALUES($1,$2,CASE WHEN $3 THEN 'active'::user_status ELSE 'pending_verification'::user_status END,CASE WHEN $3 THEN clock_timestamp() ELSE NULL END) RETURNING id")
        .bind(format!("{}@example.test",Uuid::new_v4())).bind(vec![1_u8]).bind(verified).fetch_one(pool).await?)
}

/// Inserts a hashed full-session cookie with current recent authentication.
async fn session(pool: &PgPool, user: Uuid, cookie: &str) -> Result<()> {
    sqlx::query("INSERT INTO user_sessions(user_id,session_hash,expires_at,auth_time) VALUES($1,$2,clock_timestamp()+INTERVAL '1 hour',clock_timestamp())")
        .bind(user).bind(Sha256::digest(cookie.as_bytes()).to_vec()).execute(pool).await?;
    Ok(())
}

/// Seeds limited sessions, opaque ciphertext and a verifier with its bound mail for retirement.
/// Cryptographic issuance/cutoff behavior is exercised separately with genuine proofs.
async fn pending_authority(f: &Fixture) -> Result<()> {
    for query in [
        "INSERT INTO user_mfa_bootstrap_sessions(user_id,session_hash,expires_at) VALUES($1,$2,clock_timestamp()+INTERVAL '1 hour')",
        "INSERT INTO user_mfa_challenge_sessions(user_id,session_hash,expires_at) VALUES($1,$2,clock_timestamp()+INTERVAL '1 hour')",
    ] {
        sqlx::query(query)
            .bind(f.target)
            .bind(vec![7_u8; 32])
            .execute(&f.admin)
            .await?;
    }
    sqlx::query("INSERT INTO opaque_exchanges(id_hash,purpose,user_id,credential_hash,sealed_state,created_at,expires_at) VALUES($2,'login',$1,$2,$3,clock_timestamp(),clock_timestamp()+INTERVAL '5 minutes')")
        .bind(f.target).bind(vec![7_u8;32]).bind(vec![0_u8;41]).execute(&f.admin).await?;
    sqlx::query("INSERT INTO webauthn_exchanges(id_hash,purpose,origin,rp_id,user_id,session_hash,sealed_state,created_at,expires_at) VALUES($2,'passkey_registration','https://permesi.test','permesi.test',$1,$2,$3,clock_timestamp(),clock_timestamp()+INTERVAL '5 minutes')")
        .bind(f.target).bind(vec![7_u8;32]).bind(vec![0_u8;41]).execute(&f.admin).await?;
    sqlx::query(
        "WITH verifier AS (
            INSERT INTO email_verification_tokens(user_id,token_hash,expires_at)
            VALUES($1,$2,clock_timestamp()+INTERVAL '1 hour') RETURNING id,user_id,expires_at
         )
         INSERT INTO email_outbox(id,to_email,purpose,user_id,user_revision,verification_id,deliver_by,message_id,key_id,sealed_payload)
         SELECT uuidv4(),u.email,'verify_email',u.id,u.authorization_revision,v.id,v.expires_at,
                '<'||uuidv4()||'@fixture.test>','fixture',decode(repeat('00',42),'hex')
         FROM verifier v JOIN users u ON u.id=v.user_id",
    )
    .bind(f.target)
    .bind(vec![9_u8; 32])
    .execute(&f.admin)
    .await?;
    Ok(())
}

/// Queries the exact retired rows; zero is meaningful because each table was seeded above.
async fn assert_pending_retired(f: &Fixture) -> Result<()> {
    for query in [
        "SELECT count(*) FROM user_mfa_bootstrap_sessions WHERE user_id=$1",
        "SELECT count(*) FROM user_mfa_challenge_sessions WHERE user_id=$1",
        "SELECT count(*) FROM opaque_exchanges WHERE user_id=$1",
        "SELECT count(*) FROM webauthn_exchanges WHERE user_id=$1",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(query)
                .bind(f.target)
                .fetch_one(&f.admin)
                .await?,
            0
        );
    }
    let retired: bool=sqlx::query_scalar("SELECT status='failed' AND outcome='cancelled' AND sealed_payload IS NULL AND key_id IS NULL AND verification_id IS NULL AND claim_id IS NULL AND claim_expires_at IS NULL FROM email_outbox WHERE purpose='verify_email' AND to_email=(SELECT email FROM users WHERE id=$1)")
        .bind(f.target).fetch_one(&f.admin).await?;
    assert!(retired);
    Ok(())
}

#[tokio::test]
async fn lifecycle_retires_sessions_verifiers_and_pending_proofs_with_runtime_privileges()
-> Result<()> {
    let f = Fixture::new().await?;
    session(&f.admin, f.target, "target-cookie").await?;
    pending_authority(&f).await?;
    let reset = crate::api::email::fixtures::pending_reset(&f.admin, f.target).await?;
    let before = f.snapshot().await?;
    assert_eq!(
        f.call(f.target, "suspend", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    f.assert_mail_cancellations(1).await?;
    let after = f.snapshot().await?;
    assert_eq!(after.0, "disabled");
    assert_ne!(before.1, after.1);
    assert_eq!(after.2, 1);
    let remaining: (i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM user_sessions WHERE user_id=$1),(SELECT count(*) FROM email_verification_tokens WHERE user_id=$1 AND consumed_at IS NULL)")
        .bind(f.target).fetch_one(&f.admin).await?;
    assert_eq!(remaining, (0, 0));
    assert_pending_retired(&f).await?;
    crate::api::email::fixtures::assert_reset_retired(&f.admin, reset).await?;
    assert_eq!(
        f.call(f.target, "suspend", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.call(f.target, "reactivate", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(f.snapshot().await?.0, "active");
    f.assert_mail_cancellations(1).await?;
    let retained: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions WHERE user_id=$1")
        .bind(f.target)
        .fetch_one(&f.admin)
        .await?;
    assert_eq!(retained, 0);
    let outcomes: Vec<String> =
        sqlx::query_scalar("SELECT outcome FROM user_lifecycle_audit_log ORDER BY created_at")
            .fetch_all(&f.admin)
            .await?;
    assert_eq!(outcomes, ["changed", "unchanged", "changed"]);
    assert!(
        sqlx::query("DELETE FROM user_lifecycle_audit_log")
            .execute(&f.pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE user_lifecycle_audit_log SET reason='abuse'")
            .execute(&f.pool)
            .await
            .is_err()
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(
            &f.admin,
            f.target,
            "session_ended"
        )
        .await?,
        ["success operator x1 -"]
    );
    Ok(())
}

/// Only an operator with a recent proof signs out one other person, who stays able to sign in.
#[tokio::test]
async fn sign_out_person_ends_sessions_and_keeps_the_account() -> Result<()> {
    let f = Fixture::new().await?;
    session(&f.admin, f.target, "target-cookie").await?;
    let reset = crate::api::email::fixtures::pending_reset(&f.admin, f.target).await?;
    let (target, actor) = (f.target.to_string(), f.actor.to_string());
    let missing = Uuid::new_v4().to_string();
    let before = f.snapshot().await?;
    for (id, cookie, expected) in [
        (&target, "target-cookie", StatusCode::FORBIDDEN),
        (&target, "unknown", StatusCode::UNAUTHORIZED),
        (&actor, f.cookie.as_str(), StatusCode::CONFLICT),
        (&missing, f.cookie.as_str(), StatusCode::NOT_FOUND),
        (&"x".to_owned(), f.cookie.as_str(), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(f.sign_out(id, cookie).await?, expected, "{id} {cookie}");
    }
    sqlx::query(
        "UPDATE user_sessions SET local_auth_at=NOW()-INTERVAL '11 minutes' WHERE user_id=$1",
    )
    .bind(f.actor)
    .execute(&f.admin)
    .await?;
    assert_eq!(
        f.sign_out(&target, &f.cookie).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.snapshot().await?, before, "a refusal changes nothing");
    sqlx::query("UPDATE user_sessions SET local_auth_at=NOW() WHERE user_id=$1")
        .bind(f.actor)
        .execute(&f.admin)
        .await?;

    assert_eq!(
        f.sign_out(&target, &f.cookie).await?,
        StatusCode::NO_CONTENT
    );
    let after = f.snapshot().await?;
    assert_eq!((after.0.as_str(), after.2), ("active", 0));
    assert_ne!(after.1, before.1, "tokens of applications end too");
    crate::api::email::fixtures::assert_reset_retired(&f.admin, reset).await?;
    let sessions: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM user_sessions")
        .fetch_all(&f.admin)
        .await?;
    assert_eq!(sessions, [f.actor], "nobody else is signed out");
    let event: (Uuid, Option<Uuid>, i64, i64) =
        sqlx::query_as("SELECT actor_id,target_id,accounts,sessions FROM sign_out_events")
            .fetch_one(&f.admin)
            .await?;
    assert_eq!(event, (f.actor, Some(f.target), 1, 1));
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(
            &f.admin,
            f.target,
            "session_ended"
        )
        .await?,
        ["success operator x1 -"]
    );
    Ok(())
}

#[tokio::test]
async fn lifecycle_suspension_and_reactivation_retire_old_admin_revisions() -> Result<()> {
    let f = Fixture::new().await?;
    let before: Uuid = sqlx::query_scalar(
        "INSERT INTO platform_operators(user_id) VALUES($1) RETURNING token_revision",
    )
    .bind(f.target)
    .fetch_one(&f.admin)
    .await?;
    assert_eq!(
        f.call(f.target, "suspend", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    let suspended: (bool, Uuid) =
        sqlx::query_as("SELECT enabled,token_revision FROM platform_operators WHERE user_id=$1")
            .bind(f.target)
            .fetch_one(&f.admin)
            .await?;
    assert!(suspended.0);
    assert_ne!(suspended.1, before);
    assert_eq!(
        f.call(f.target, "reactivate", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    let restored: Uuid =
        sqlx::query_scalar("SELECT token_revision FROM platform_operators WHERE user_id=$1")
            .bind(f.target)
            .fetch_one(&f.admin)
            .await?;
    assert_ne!(restored, suspended.1);
    assert_ne!(restored, before);
    Ok(())
}

#[tokio::test]
async fn lifecycle_reactivation_never_bypasses_mailbox_verification() -> Result<()> {
    let f = Fixture::new().await?;
    let pending = account(&f.admin, false).await?;
    assert_eq!(
        f.call(pending, "suspend", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.call(pending, "reactivate", &f.cookie).await?.status(),
        StatusCode::NO_CONTENT
    );
    let status: String = sqlx::query_scalar("SELECT status::text FROM users WHERE id=$1")
        .bind(pending)
        .fetch_one(&f.admin)
        .await?;
    assert_eq!(status, "pending_verification");
    Ok(())
}

#[tokio::test]
async fn lifecycle_denies_nonoperators_stale_sessions_and_self_containment_without_changes()
-> Result<()> {
    let f = Fixture::new().await?;
    let before = f.snapshot().await?;
    assert_eq!(
        f.call(f.target, "suspend", "unknown").await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.call(f.actor, "suspend", &f.cookie).await?.status(),
        StatusCode::CONFLICT
    );
    sqlx::query("UPDATE user_sessions SET created_at=clock_timestamp()-INTERVAL '20 minutes',proved_at=NULL, auth_time=clock_timestamp()-INTERVAL '11 minutes', local_auth_at=clock_timestamp()-INTERVAL '11 minutes' WHERE user_id=$1")
        .bind(f.actor).execute(&f.admin).await?;
    assert_eq!(
        f.call(f.target, "suspend", &f.cookie).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    sqlx::query("UPDATE user_sessions SET auth_time=clock_timestamp(), local_auth_at=clock_timestamp() WHERE user_id=$1")
        .bind(f.actor)
        .execute(&f.admin)
        .await?;
    sqlx::query("UPDATE platform_operators SET enabled=FALSE WHERE user_id=$1")
        .bind(f.actor)
        .execute(&f.admin)
        .await?;
    for role in ["owner", "admin", "editor", "member"] {
        sqlx::query("INSERT INTO user_roles(user_id,role) VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET role=EXCLUDED.role")
            .bind(f.actor).bind(role).execute(&f.admin).await?;
        for target in [f.target, Uuid::new_v4()] {
            assert_eq!(
                f.call(target, "suspend", &f.cookie).await?.status(),
                StatusCode::FORBIDDEN
            );
        }
    }
    assert_eq!(f.snapshot().await?, before);
    Ok(())
}

#[tokio::test]
async fn lifecycle_audit_failure_rolls_back_status_and_revocation() -> Result<()> {
    let f = Fixture::new().await?;
    session(&f.admin, f.target, "target-cookie").await?;
    pending_authority(&f).await?;
    crate::api::email::fixtures::pending_reset(&f.admin, f.target).await?;
    sqlx::raw_sql("CREATE FUNCTION fail_containment_audit() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END $$; CREATE CONSTRAINT TRIGGER fail_containment_audit AFTER INSERT ON user_lifecycle_audit_log DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_containment_audit();")
        .execute(&f.admin).await?;
    let before = f.snapshot().await?;
    let response = f.call(f.target, "suspend", &f.cookie).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(f.snapshot().await?, before);
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_outbox WHERE user_id=$1 AND status='pending'",
    )
    .bind(f.target)
    .fetch_one(&f.admin)
    .await?;
    assert_eq!(pending, 2);
    f.assert_mail_cancellations(0).await?;
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions WHERE user_id=$1")
        .bind(f.target)
        .fetch_one(&f.admin)
        .await?;
    assert_eq!(sessions, 1);
    Ok(())
}

/// Observes a real lock waiter; no sleep is treated as proof of ordering.
async fn wait_for_containment(pool: &PgPool) -> Result<()> {
    tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN,async {
        loop {
            let blocked: bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT id,status::text FROM users WHERE id=ANY%')").fetch_one(pool).await?;
            if blocked {return Ok::<_,anyhow::Error>(());}
            tokio::task::yield_now().await;
        }
    }).await.context("Containment did not wait on the held identity")?
}

#[tokio::test]
async fn lifecycle_rechecks_operator_and_exact_session_after_lock_wait() -> Result<()> {
    for mutation in [
        "UPDATE platform_operators SET enabled=FALSE WHERE user_id=$1",
        "DELETE FROM user_sessions WHERE user_id=$1",
        "UPDATE user_sessions SET created_at=clock_timestamp()-INTERVAL '20 minutes',proved_at=NULL, auth_time=clock_timestamp()-INTERVAL '11 minutes', local_auth_at=clock_timestamp()-INTERVAL '11 minutes' WHERE user_id=$1",
    ] {
        let f = Fixture::new().await?;
        let mut lock = f.admin.begin().await?;
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE")
            .bind(f.target)
            .execute(&mut *lock)
            .await?;
        let before = f.snapshot().await?;
        let router = f.router.clone();
        let actor_cookie = f.cookie.clone();
        let target = f.target;
        let task = tokio::spawn(async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/v1/users/{target}/suspend"))
                        .header("cookie", format!("__Host-permesi_session={actor_cookie}"))
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"reason":"abuse"}"#))?,
                )
                .await
                .map_err(anyhow::Error::from)
        });
        wait_for_containment(&f.admin).await?;
        sqlx::query(mutation)
            .bind(f.actor)
            .execute(&f.admin)
            .await?;
        lock.rollback().await?;
        let response = task.await??;
        assert!(matches!(
            response.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
        assert_eq!(f.snapshot().await?, before);
    }
    Ok(())
}

#[test]
fn lifecycle_payload_rejects_arbitrary_fields_and_free_text_reasons() {
    for invalid in [
        r#"{"reason":"password-secret"}"#,
        r#"{"reason":"abuse","role":"admin"}"#,
        r"{}",
    ] {
        assert!(serde_json::from_str::<LifecycleRequest>(invalid).is_err());
    }
}

/// Platform operators cannot discover missing IDs until their own current authority is checked.
#[tokio::test]
async fn lifecycle_unknown_target_and_bounded_wait_leave_protected_state_unchanged() -> Result<()> {
    let f = Fixture::with_deadline(1000).await?;
    let before = f.snapshot().await?;
    assert_eq!(
        f.call(Uuid::new_v4(), "suspend", &f.cookie).await?.status(),
        StatusCode::NOT_FOUND
    );
    let mut blocker = f.admin.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE")
        .bind(f.target)
        .execute(&mut *blocker)
        .await?;
    let response = test_support::deadline::lock_wait_ends_at(
        &f.admin,
        &mut blocker,
        std::time::Duration::from_secs(1),
        f.call(f.target, "suspend", &f.cookie),
    )
    .await??;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    blocker.rollback().await?;
    assert_eq!(f.snapshot().await?, before);
    Ok(())
}
