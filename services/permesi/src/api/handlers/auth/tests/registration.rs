//! Registration regressions exercise the real PostgreSQL activation boundary.

use super::*;
use axum::response::IntoResponse as _;

/// A verification capability proves email possession, never permission to undo suspension.
#[tokio::test]
async fn verification_never_reactivates_disabled_account() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let email = "disabled@example.com";
    insert_user_and_verification(
        &db.pool,
        email,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    let user = lookup_user_id(&db.pool, email).await?;
    let token = issue_verification_token(&db.pool, user, email, &config).await?;
    sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
        .bind(user)
        .execute(&db.pool)
        .await?;
    let mut tx = db.pool.begin().await?;
    let accepted = consume_bound(&mut tx, &hash_verification_token(&token)).await?;
    tx.commit().await?;
    assert!(!accepted, "verification must not override disabled status");
    let protected: (String, bool) =
        sqlx::query_as("SELECT status::text,email_verified_at IS NULL FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(protected, ("disabled".to_owned(), true));
    Ok(())
}

/// Activation with the original live link retires every sibling and erases pending mail.
#[tokio::test]
async fn verification_invalidates_sibling_links() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let email = "siblings@example.com";
    insert_user_and_verification(
        &db.pool,
        email,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    let user = lookup_user_id(&db.pool, email).await?;
    let (first, second) = (
        issue_verification_token(&db.pool, user, email, &config).await?,
        issue_verification_token(&db.pool, user, email, &config).await?,
    );
    let mut tx = db.pool.begin().await?;
    assert!(consume_bound(&mut tx, &hash_verification_token(&first)).await?);
    tx.commit().await?;
    let jobs: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE status='failed' AND outcome='cancelled'
            AND terminal_at IS NOT NULL AND verification_id IS NULL AND sealed_payload IS NULL
            AND key_id IS NULL AND claim_id IS NULL AND claim_expires_at IS NULL)
         FROM email_outbox WHERE user_id=$1",
    )
    .bind(user)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(
        jobs,
        (3, 3),
        "activation must retire and erase pending mail at commit"
    );
    let mut tx = db.pool.begin().await?;
    assert!(!consume_bound(&mut tx, &hash_verification_token(&second)).await?);
    tx.commit().await?;
    Ok(())
}

/// Independent HTTP endpoints and persistence each reject synthetic reserved identities.
#[tokio::test]
async fn signup_rejects_ninety_two_synthetic_accounts_without_side_effects() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = AuthConfig::new("https://permesi.dev".into());
    let state = Arc::new(AuthState::new(
        config.clone(),
        OpaqueState::from_seed(
            [0; 32],
            "auth.permesi.dev".into(),
            Duration::from_secs(300),
            1000,
        ),
        Arc::new(RateLimiter::noop()),
        MfaConfig::new(),
    ));
    let (admission, key, kid) = test_admission_context()?;
    let zero = issue_zero_token(&key, &kid, AdmissionPurpose::Signup)?;
    let app = opaque_router(state, admission, db.pool.clone());
    let record = opaque_test_record()?;
    for index in 0..92 {
        let email = format!("synthetic-{index}@example.com");
        for (path, payload) in [
            (
                "start",
                json!({"email":email,"registration_request":STANDARD.encode(&record)}),
            ),
            (
                "finish",
                json!({"email":email,"registration_record":STANDARD.encode(&record)}),
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/v1/auth/opaque/signup/{path}"))
                        .header(CONTENT_TYPE, "application/json")
                        .header("X-Permesi-Zero-Token", &zero)
                        .body(Body::from(payload.to_string()))?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        assert!(matches!(
            insert_user_and_verification(&db.pool, &email, &record, &config, Admission::fresh())
                .await?,
            SignupOutcome::Rejected
        ));
    }
    let counts: (i64,i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM email_verification_tokens),(SELECT count(*) FROM email_outbox)").fetch_one(&db.pool).await?;
    assert_eq!(counts, (0, 0, 0));
    Ok(())
}

/// A syntactically invalid SMTP local part must never acquire a verifier or an outbox slot.
#[tokio::test]
async fn signup_rejects_unrenderable_recipient_before_persistence() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let recipient = "name..withdots@example.test";
    assert!(recipient.parse::<lettre::Address>().is_err());
    let result = insert_user_and_verification(
        &db.pool,
        recipient,
        &opaque_test_record()?,
        &auth_config(),
        Admission::fresh(),
    )
    .await?;
    assert!(matches!(result, SignupOutcome::Rejected));
    let changed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM users) OR EXISTS(SELECT FROM email_verification_tokens)
         OR EXISTS(SELECT FROM email_outbox) OR EXISTS(SELECT FROM email_outbox_slot WHERE holder IS NOT NULL)"
    ).fetch_one(&db.pool).await?;
    assert!(!changed);
    Ok(())
}

/// Same-user resends serialize while unrelated accounts still activate and deadlines roll back.
#[tokio::test]
async fn verification_lock_wait_is_bounded_and_other_accounts_progress() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let record = opaque_test_record()?;
    for email in ["locked@example.com", "other@example.com"] {
        insert_user_and_verification(&db.pool, email, &record, &config, Admission::fresh()).await?;
    }
    let user = lookup_user_id(&db.pool, "locked@example.com").await?;
    let mut blocker = db.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut *blocker)
        .await?;
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM email_outbox WHERE to_email='locked@example.com'")
            .fetch_one(&db.pool)
            .await?;
    let waiting =
        enqueue_resend_verification(&db.pool, "locked@example.com", &config, Admission::fresh());
    let other =
        enqueue_resend_verification(&db.pool, "other@example.com", &config, Admission::fresh());
    let started = std::time::Instant::now();
    let (waiting, other) = tokio::join!(waiting, other);
    assert!(waiting.is_err());
    assert!(matches!(other?, ResendOutcome::Cooldown));
    assert!(started.elapsed() < Duration::from_secs(3));
    blocker.rollback().await?;
    let after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM email_outbox WHERE to_email='locked@example.com'")
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(before, after);
    let status: String = sqlx::query_scalar("SELECT status::text FROM users WHERE id=$1")
        .bind(user)
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(status, "pending_verification");
    Ok(())
}

/// Locked first-cap slots must reject all otherwise admissible identities before user locks.
#[tokio::test]
async fn held_capacity_is_uniform_and_failed_commit_rolls_back_all_effects() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let record = opaque_test_record()?;
    sqlx::query("UPDATE email_outbox_policy SET retained_cap=2,pending_cap=2")
        .execute(&db.pool)
        .await?;
    for (email, status) in [
        ("pending@example.com", "pending_verification"),
        ("disabled@example.com", "disabled"),
        ("enabled@example.com", "active"),
    ] {
        sqlx::query("INSERT INTO users(email,opaque_registration_record,status,email_verified_at) VALUES($1,$2,$3::user_status,CASE WHEN $3='active' THEN now() END)").bind(email).bind(&record).bind(status).execute(&db.pool).await?;
    }
    let mut blocker = db.pool.begin().await?;
    crate::api::email::producer::Slots::reserve(
        &mut blocker,
        crate::api::email::payload::Purpose::Verification,
    )
    .await?;
    sqlx::query("SELECT id FROM users FOR UPDATE")
        .execute(&mut *blocker)
        .await?;
    for email in [
        "pending@example.com",
        "disabled@example.com",
        "enabled@example.com",
        "unknown@example.com",
    ] {
        let (signup, resend) = tokio::join!(
            insert_user_and_verification(&db.pool, email, &record, &config, Admission::fresh()),
            enqueue_resend_verification(&db.pool, email, &config, Admission::fresh())
        );
        for error in [signup.err(), resend.err()] {
            let err = error.context("expected capacity refusal")?;
            let db_error = err
                .downcast_ref::<sqlx::Error>()
                .and_then(sqlx::Error::as_database_error)
                .context("expected a database capacity rejection, not a timeout")?;
            assert_eq!(db_error.message(), "Email admission unavailable");
        }
    }
    blocker.rollback().await?;
    sqlx::raw_sql("CREATE FUNCTION fail_email_commit() RETURNS trigger LANGUAGE plpgsql AS $fixture$ BEGIN RAISE EXCEPTION 'fixture commit failure'; END $fixture$; CREATE CONSTRAINT TRIGGER email_commit AFTER INSERT ON email_outbox DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_email_commit()").execute(&db.pool).await?;
    let err = insert_user_and_verification(
        &db.pool,
        "unknown@example.com",
        &record,
        &config,
        Admission::fresh(),
    )
    .await
    .err()
    .context("expected commit rejection")?;
    assert_eq!(
        err.downcast_ref::<sqlx::Error>()
            .and_then(sqlx::Error::as_database_error)
            .context("expected deferred rejection")?
            .message(),
        "fixture commit failure"
    );
    let counts:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM email_verification_tokens),(SELECT count(*) FROM email_outbox),(SELECT count(*) FROM email_outbox_slot WHERE holder IS NOT NULL)").fetch_one(&db.pool).await?;
    assert_eq!(counts, (3, 0, 0, 0));
    Ok(())
}

/// Signup mail can fill its own share only; the rest stays free for password resets.
#[tokio::test]
async fn signup_mail_leaves_capacity_for_password_resets() -> Result<()> {
    // Once the pending slots run out first, once the retained ones.
    for (retained, pending) in [(10, 5), (5, 5)] {
        check_reset_share(retained, pending).await?;
    }
    Ok(())
}

async fn check_reset_share(retained: i32, pending: i32) -> Result<()> {
    use crate::api::email::{payload::Purpose, producer::Slots};
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let record = opaque_test_record()?;
    sqlx::query("UPDATE email_outbox_policy SET retained_cap=$1,pending_cap=$2")
        .bind(retained)
        .bind(pending)
        .execute(&db.pool)
        .await?;
    for n in 0..4 {
        let email = format!("new-{n}@example.com");
        insert_user_and_verification(&db.pool, &email, &record, &config, Admission::fresh())
            .await?;
    }
    if retained == pending {
        // Delivered mail frees its pending slot at once and keeps the retained one for days.
        sqlx::query("UPDATE email_outbox_slot SET holder=NULL WHERE kind='pending'")
            .execute(&db.pool)
            .await?;
    }
    let refused = insert_user_and_verification(
        &db.pool,
        "one-more@example.com",
        &record,
        &config,
        Admission::fresh(),
    )
    .await;
    assert!(refused.is_err(), "signup used the reserved share");
    let mut tx = db.pool.begin().await?;
    assert!(
        Slots::reserve(&mut tx, Purpose::Verification)
            .await
            .is_err()
    );
    tx.rollback().await?;
    let mut tx = db.pool.begin().await?;
    Slots::reserve(&mut tx, Purpose::PasswordReset).await?;
    Ok(())
}

/// Separate replicas cannot each queue an email after observing the same expired cooldown.
#[tokio::test]
async fn resend_concurrent_requests_queue_only_one_message() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let email = "resend-race@example.com";
    insert_user_and_verification(
        &db.pool,
        email,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    sqlx::query(
        "UPDATE email_verification_tokens SET created_at=clock_timestamp()-INTERVAL '1 hour'",
    )
    .execute(&db.pool)
    .await?;
    let (a, b) = tokio::join!(
        enqueue_resend_verification(&db.pool, email, &config, Admission::fresh()),
        enqueue_resend_verification(&db.pool, email, &config, Admission::fresh())
    );
    let outcomes = [a?, b?];
    assert_eq!(
        outcomes
            .iter()
            .filter(|v| matches!(v, ResendOutcome::Queued))
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|v| matches!(v, ResendOutcome::Cooldown))
            .count(),
        1
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM email_outbox")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(count, 2);
    Ok(())
}

/// Active authority is never issued before possession of the mailbox capability is proved.
#[tokio::test]
async fn pending_signup_password_cannot_obtain_session() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (admission, key, kid) = test_admission_context()?;
    let signup = issue_zero_token(&key, &kid, AdmissionPurpose::Signup)?;
    let zero = issue_zero_token(&key, &kid, AdmissionPurpose::Login)?;
    let app = opaque_router(auth_state(), admission, db.pool.clone());
    let email = "pending@example.com";
    let password = test_password();
    run_opaque_signup(&app, email, &password, &signup, [31; 32]).await?;
    let mut rng = ChaCha20Rng::from_seed([32; 32]);
    let start = ClientLogin::<OpaqueSuite>::start(&mut rng, &password)?;
    let response = app.clone().oneshot(Request::builder().method("POST").uri("/v1/auth/opaque/login/start").header(CONTENT_TYPE,"application/json").header("X-Permesi-Zero-Token",&zero).body(Body::from(json!({"email":email,"credential_request":STANDARD.encode(start.message.serialize())}).to_string()))?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(SET_COOKIE).is_none());
    let payload: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await?)?;
    let proof = CredentialResponse::<OpaqueSuite>::deserialize(
        &STANDARD.decode(
            payload
                .get("credential_response")
                .context("credential response")?
                .as_str()
                .context("credential response")?,
        )?,
    )?;
    let ksf = argon2::Argon2::default();
    assert!(
        start
            .state
            .finish(
                &mut rng,
                &password,
                proof,
                ClientLoginFinishParameters::new(
                    None,
                    identifiers(email.as_bytes(), b"auth.permesi.dev"),
                    Some(&ksf)
                )
            )
            .is_err()
    );
    let response = app.clone().oneshot(Request::builder().method("POST").uri("/v1/auth/opaque/login/finish").header(CONTENT_TYPE,"application/json").header("X-Permesi-Zero-Token",&zero).body(Body::from(json!({"email":email,"login_id":payload.get("login_id").context("login id")?,"credential_finalization":bogus_credential_finalization()}).to_string()))?).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(SET_COOKIE).is_none());
    let protected: (String,bool,i64) = sqlx::query_as("SELECT status::text,email_verified_at IS NULL,(SELECT count(*) FROM user_sessions) FROM users WHERE email=$1").bind(email).fetch_one(&db.pool).await?;
    assert_eq!(protected, ("pending_verification".into(), true, 0));
    Ok(())
}

/// Two different live links on independent connections have exactly one activation winner.
#[tokio::test]
async fn verification_concurrent_sibling_links_have_one_winner() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let email = "activation-race@example.com";
    insert_user_and_verification(
        &db.pool,
        email,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    let user = lookup_user_id(&db.pool, email).await?;
    let first = issue_verification_token(&db.pool, user, email, &config).await?;
    let second = issue_verification_token(&db.pool, user, email, &config).await?;
    let activate = async |hash: Vec<u8>| {
        let mut tx = super::super::operations::begin(&db.pool, 1000).await?;
        let accepted = consume_bound(&mut tx, &hash).await?;
        tx.commit().await?;
        anyhow::Ok(accepted)
    };
    let (a, b) = tokio::join!(
        activate(hash_verification_token(&first)),
        activate(hash_verification_token(&second))
    );
    assert_eq!(usize::from(a?) + usize::from(b?), 1);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_verification_tokens WHERE user_id=$1 AND consumed_at IS NULL",
    )
    .bind(user)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(live, 0);
    Ok(())
}

/// Expiry uses wall-clock database time after waiting, not the transaction's start timestamp.
#[tokio::test]
async fn verification_expiring_during_lock_wait_fails_closed() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let email = "lock-expiry@example.com";
    insert_user_and_verification(
        &db.pool,
        email,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    let user = lookup_user_id(&db.pool, email).await?;
    let token = issue_verification_token(&db.pool, user, email, &config).await?;
    let hash = hash_verification_token(&token);
    let mut holder = db.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut *holder)
        .await?;
    sqlx::query("UPDATE email_verification_tokens SET expires_at=clock_timestamp()+INTERVAL '100 milliseconds' WHERE token_hash=$1").bind(&hash).execute(&db.pool).await?;
    let mut waiter = db.pool.begin().await?;
    let release = async {
        tokio::time::sleep(Duration::from_millis(180)).await;
        holder.commit().await
    };
    let (accepted, release) = tokio::join!(consume_bound(&mut waiter, &hash), release);
    release?;
    assert!(!accepted?);
    waiter.commit().await?;
    let state: (String, bool) =
        sqlx::query_as("SELECT status::text,email_verified_at IS NULL FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(state, ("pending_verification".into(), true));
    Ok(())
}

/// Rejects browser-supplied status, verification, roles, scopes and an unknown field.
#[test]
fn signup_dtos_reject_browser_supplied_authority() {
    for field in [
        "status",
        "email_verified",
        "email_verified_at",
        "role",
        "organization_id",
        "scopes",
    ] {
        let mut start = json!({"email":"a@permesi.dev","registration_request":"opaque"});
        let mut finish = json!({"email":"a@permesi.dev","registration_record":"opaque"});
        if let Some(object) = start.as_object_mut() {
            object.insert(field.into(), json!(true));
        }
        if let Some(object) = finish.as_object_mut() {
            object.insert(field.into(), json!(true));
        }
        assert!(
            serde_json::from_value::<super::super::types::OpaqueSignupStartRequest>(start).is_err()
        );
        assert!(
            serde_json::from_value::<super::super::types::OpaqueSignupFinishRequest>(finish)
                .is_err()
        );
    }
}

/// A valid verification uses one pooled connection at a time, including shared account limits.
#[tokio::test]
async fn verification_succeeds_with_single_connection_pool() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let config = auth_config();
    let email = "single-connection@example.com";
    insert_user_and_verification(
        &db.pool,
        email,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    let user = lookup_user_id(&db.pool, email).await?;
    let token = issue_verification_token(&db.pool, user, email, &config).await?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*db.pool.connect_options()).clone())
        .await?;
    let limiter = RateLimiter::postgres(
        pool.clone(),
        RateLimitConfig::new(600, 100, 10),
        super::super::SubjectKey::derive(&[4; 32])?,
    );
    let state = Arc::new(AuthState::new(
        config,
        OpaqueState::from_seed(
            [0; 32],
            "auth.permesi.dev".into(),
            Duration::from_secs(300),
            100,
        ),
        Arc::new(limiter),
        MfaConfig::new(),
    ));
    let (admission, key, kid) = test_admission_context()?;
    let zero = issue_zero_token(&key, &kid, AdmissionPurpose::Signup)?;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("X-Permesi-Zero-Token", zero.parse()?);
    headers.insert(COOKIE, signup_cookie(&db.pool, user).await?.parse()?);
    let response = super::super::verification::verify_email(
        headers,
        axum::extract::State(pool),
        axum::extract::State(state),
        axum::extract::State(admission),
        Some(axum::Json(super::super::types::VerifyEmailRequest {
            token,
        })),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let state: (String, bool) =
        sqlx::query_as("SELECT status::text,email_verified_at IS NOT NULL FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(state, ("active".into(), true));
    Ok(())
}

/// Pre-registering somebody else's address, or re-registering it right after they do,
/// never lets the mailbox owner's click activate the other party's password.
#[tokio::test]
async fn signup_link_activates_only_the_record_its_browser_registered() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (admission, key, kid) = test_admission_context()?;
    let zero = || issue_zero_token(&key, &kid, AdmissionPurpose::Signup);
    // Without a cooldown every signup replaces the link; the cooldown has its own test below.
    let state = Arc::new(AuthState::new(
        auth_config().with_resend_cooldown_seconds(0),
        binding_state(),
        Arc::new(RateLimiter::noop()),
        MfaConfig::new(),
    ));
    let app = opaque_router(state, admission, db.pool.clone());
    let email = "owner@example.com";
    let record = || {
        sqlx::query_as::<_, (Uuid, Vec<u8>, String)>(
            "SELECT id,opaque_registration_record,status::text FROM users WHERE email=$1",
        )
        .bind(email)
        .fetch_one(&db.pool)
    };

    // The attacker registers the owner's address first; the owner's own signup replaces it.
    let attacker = run_opaque_signup(&app, email, b"attacker password", &zero()?, [41; 32]).await?;
    let squatted_link = latest_verification_token(&db.pool, email).await?;
    let (user, squatted_record, _) = record().await?;
    let owner = run_opaque_signup(&app, email, b"owner password", &zero()?, [42; 32]).await?;
    let (same_user, owner_record, status) = record().await?;
    assert_eq!((same_user, status.as_str()), (user, "pending_verification"));
    assert_ne!(owner_record, squatted_record);
    assert_ne!(owner, attacker);
    let retired: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM email_verification_tokens WHERE user_id=$1 AND consumed_at IS NULL),(SELECT count(*) FROM email_outbox WHERE to_email=$2 AND status='pending')",
    )
    .bind(user)
    .bind(email)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(retired, (1, 1), "only the newest link and mail stay live");
    // The superseded link is dead in every browser, including the attacker's.
    for cookie in [Some(attacker.as_str()), Some(owner.as_str()), None] {
        let response = open_verification_link(&app, &squatted_link, &zero()?, cookie).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // The attacker registers again, so the newest mail in the owner's inbox now leads to
    // the attacker's record. The owner opening it, in any browser the attacker does not
    // control, activates nothing and does not burn the link.
    let attacker = run_opaque_signup(&app, email, b"attacker password", &zero()?, [43; 32]).await?;
    let hostile_link = latest_verification_token(&db.pool, email).await?;
    let forged = format!(
        "__Host-permesi_signup={}",
        URL_SAFE_NO_PAD.encode([9u8; 32])
    );
    for cookie in [Some(owner.as_str()), Some(forged.as_str()), None] {
        let response = open_verification_link(&app, &hostile_link, &zero()?, cookie).await?;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(response.headers().get(SET_COOKIE).is_none());
    }
    let (_, _, status) = record().await?;
    assert_eq!(status, "pending_verification");
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_verification_tokens WHERE user_id=$1 AND consumed_at IS NULL",
    )
    .bind(user)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(live, 1, "a mismatched browser must not consume the link");
    // The attacker holds the matching cookie but not the mailbox, so has no link to open.
    assert_ne!(attacker, owner);

    // The owner signs up once more and opens their own link in their own browser.
    let owner = run_opaque_signup(&app, email, b"owner password", &zero()?, [44; 32]).await?;
    let (_, final_record, _) = record().await?;
    let own_link = latest_verification_token(&db.pool, email).await?;
    let response = open_verification_link(&app, &hostile_link, &zero()?, Some(&attacker)).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "superseded");
    let response = open_verification_link(&app, &own_link, &zero()?, Some(&owner)).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let cleared = response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .context("activation clears the binding cookie")?;
    assert!(cleared.starts_with("__Host-permesi_signup=;") && cleared.contains("Max-Age=0"));
    let (_, active_record, status) = record().await?;
    assert_eq!(status, "active");
    assert_eq!(
        active_record, final_record,
        "the owner's record is the active one"
    );

    // Once active, a further signup changes nothing and still answers with a cookie that
    // matches no record, so the response does not reveal that the address is taken.
    let decoy = run_opaque_signup(&app, email, b"attacker password", &zero()?, [45; 32]).await?;
    let (_, after, status) = record().await?;
    assert_eq!((after, status.as_str()), (final_record, "active"));
    assert_ne!(decoy, signup_cookie(&db.pool, user).await?);
    let mail: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_outbox WHERE to_email=$1 AND status='pending'",
    )
    .bind(email)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(
        mail, 0,
        "the prior message was captured; an active account must not enqueue another"
    );
    Ok(())
}

/// The cleanup can delete an abandoned account while its address signs up again. The signup
/// must then create the account instead of answering as if the address were taken.
#[tokio::test]
async fn signup_survives_the_deletion_of_the_account_in_its_way() -> Result<()> {
    let db = TestDb::new()
        .await?
        .context("signup race regression requires PostgreSQL")?;
    // This is about the order of the locks, so a slow machine gets more than the usual second.
    let mut policy = super::super::registration::Policy::development();
    policy.timeout_ms = 10_000;
    let config = auth_config().with_registration(policy);
    let email = "again@example.com";
    insert_user_and_verification(&db.pool, email, b"old", &config, Admission::fresh()).await?;
    // Like the cleanup: lock first, delete later. The signup waits for the lock in between.
    let mut cleanup = db.pool.begin().await?;
    sqlx::query("SELECT 1 FROM users WHERE email=$1 FOR UPDATE")
        .bind(email)
        .execute(&mut *cleanup)
        .await?;
    let (outcome, committed) =
        tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
            tokio::join!(
                insert_user_and_verification(&db.pool, email, b"new", &config, Admission::fresh()),
                async {
                    loop {
                        let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event_type='Lock'
                        AND datname=current_database())",
                )
                .fetch_one(&db.pool)
                .await?;
                        if waiting {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    sqlx::query("DELETE FROM users WHERE email=$1")
                        .bind(email)
                        .execute(&mut *cleanup)
                        .await?;
                    cleanup.commit().await
                }
            )
        })
        .await?;
    committed?;
    assert!(matches!(outcome?, SignupOutcome::Pending(_)));
    let record: Vec<u8> =
        sqlx::query_scalar("SELECT opaque_registration_record FROM users WHERE email=$1")
            .bind(email)
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(record, b"new");
    Ok(())
}

/// Router over the real limiter; `closed` is the policy after an operator closed registration.
fn limited_router(pool: &PgPool, closed: bool) -> Result<(Router, impl Fn() -> Result<String>)> {
    let mut policy = super::super::registration::Policy::development();
    policy.timeout_ms = crate::cli::commands::PATIENT_TIMEOUT_MS;
    policy_router(pool, if closed { policy.closed() } else { policy })
}

fn policy_router(
    pool: &PgPool,
    policy: super::super::registration::Policy,
) -> Result<(Router, impl Fn() -> Result<String>)> {
    let config = auth_config().with_registration(policy);
    let state = Arc::new(AuthState::new(
        config,
        binding_state(),
        Arc::new(RateLimiter::postgres(
            pool.clone(),
            RateLimitConfig::new(600, 100, 10),
            super::super::rate_limit::SubjectKey::derive(&[0; 32])?,
        )),
        MfaConfig::new(),
    ));
    let (admission, signer, kid) = test_admission_context()?;
    let zero = move || issue_zero_token(&signer, &kid, AdmissionPurpose::Signup);
    Ok((opaque_router(state, admission, pool.clone()), zero))
}

async fn finish_signup(
    app: &Router,
    zero: &str,
    email: &str,
    ip: &str,
) -> Result<axum::response::Response> {
    let body = json!({"email":email,"registration_record":STANDARD.encode(opaque_test_record()?)});
    let request = Request::post("/v1/auth/opaque/signup/finish")
        .header(CONTENT_TYPE, "application/json")
        .header("x-permesi-client-ip", ip)
        .header("X-Permesi-Zero-Token", zero)
        .body(Body::from(body.to_string()))?;
    Ok(app.clone().oneshot(request).await?)
}

fn binding_cookie(response: &axum::response::Response) -> Result<String> {
    response
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok()?.split(';').next())
        .map(str::to_owned)
        .context("signup binding")
}

/// Closing registration also ends the signups that were waiting for confirmation.
#[tokio::test]
async fn closed_registration_activates_and_mails_nobody() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let email = "waiting@example.com";
    let (open, zero) = limited_router(&db.pool, false)?;
    let signup = finish_signup(&open, &zero()?, email, "192.0.2.1").await?;
    assert_eq!(signup.status(), StatusCode::CREATED);
    let cookie = binding_cookie(&signup)?;
    let token = crate::api::email::fixtures::captured_token(&db.pool, email).await?;

    let (closed, zero) = limited_router(&db.pool, true)?;
    let refused = open_verification_link(&closed, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let elsewhere = open_verification_link(&closed, &token, &zero()?, None).await?;
    assert_eq!(elsewhere.status(), StatusCode::CONFLICT);
    sqlx::query("UPDATE email_verification_tokens SET created_at=created_at-INTERVAL '1 hour'")
        .execute(&db.pool)
        .await?;
    let config =
        auth_config().with_registration(super::super::registration::Policy::development().closed());
    let resent = enqueue_resend_verification(&db.pool, email, &config, Admission::fresh()).await?;
    assert!(matches!(resent, ResendOutcome::Noop));
    let state: (String, i64) = sqlx::query_as(
        "SELECT (SELECT status::text FROM users),(SELECT count(*) FROM email_outbox)",
    )
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(state, ("pending_verification".to_owned(), 1));

    // Reopening gives the same link back to the person who signed up.
    let (open, zero) = limited_router(&db.pool, false)?;
    let accepted = open_verification_link(&open, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
    // A used link is as unknown as an invented one, also while registration is closed.
    let (closed, zero) = limited_router(&db.pool, true)?;
    let used = open_verification_link(&closed, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(used.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

/// The operators' switch stops the same things as closing registration, on every replica from the next
/// request, and an account being stored either commits before the switch or not at all.
#[tokio::test]
async fn email_registration_turned_off_stores_activates_and_mails_nobody() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let turn = |enabled: bool| {
        sqlx::query("INSERT INTO email_registration_events(actor_id,enabled) VALUES(uuidv4(),$1)")
            .bind(enabled)
            .execute(&db.pool)
    };
    let email = "waiting@example.com";
    let (app, zero) = limited_router(&db.pool, false)?;
    let signup = finish_signup(&app, &zero()?, email, "192.0.2.1").await?;
    let cookie = binding_cookie(&signup)?;
    let token = crate::api::email::fixtures::captured_token(&db.pool, email).await?;
    turn(false).await?;

    let start = Request::post("/v1/auth/opaque/signup/start")
        .header(CONTENT_TYPE, "application/json")
        .header("X-Permesi-Zero-Token", &zero()?)
        .body(Body::from(
            json!({"email":"new@example.com","registration_request":"AA=="}).to_string(),
        ))?;
    assert_eq!(
        app.clone().oneshot(start).await?.status(),
        StatusCode::FORBIDDEN
    );
    let finish = finish_signup(&app, &zero()?, "new@example.com", "192.0.2.1").await?;
    assert_eq!(finish.status(), StatusCode::FORBIDDEN);
    let link = open_verification_link(&app, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(link.status(), StatusCode::FORBIDDEN);
    sqlx::query("UPDATE email_verification_tokens SET created_at=created_at-INTERVAL '1 hour'")
        .execute(&db.pool)
        .await?;
    let config = auth_config().with_registration(super::super::registration::Policy::development());
    let resent = enqueue_resend_verification(&db.pool, email, &config, Admission::fresh()).await?;
    assert!(matches!(resent, ResendOutcome::Noop));
    let state: (i64, String, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users),(SELECT status::text FROM users),
                (SELECT count(*) FROM email_outbox)",
    )
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(state, (1, "pending_verification".to_owned(), 1));

    // A signup that already read "on" holds the switch until it is stored.
    turn(true).await?;
    let mut storing = db.pool.begin().await?;
    assert!(super::super::email_registration::enabled_until_commit(&mut storing).await?);
    let mut operator = db.pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='200ms'")
        .execute(&mut *operator)
        .await?;
    assert!(
        super::super::email_registration::lock(&mut operator)
            .await
            .is_err()
    );
    drop((storing, operator));

    // Turned on again, the same link still works.
    let accepted = open_verification_link(&app, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);

    // A state that cannot be read is never "on".
    sqlx::query("ALTER FUNCTION email_registration_enabled() RENAME TO away")
        .execute(&db.pool)
        .await?;
    let unread = finish_signup(&app, &zero()?, "new@example.com", "192.0.2.1").await?;
    assert!(unread.status().is_server_error(), "{}", unread.status());
    Ok(())
}

/// A domain the operator refuses gets no account and no mail, and asking for it costs the
/// network nothing. Accounts that are already active there are not affected.
#[tokio::test]
async fn refused_domain_gets_no_signup_and_no_mail() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let email = "waiting@example.com";
    let (open, zero) = limited_router(&db.pool, false)?;
    let signup = finish_signup(&open, &zero()?, email, "192.0.2.1").await?;
    let cookie = binding_cookie(&signup)?;
    let token = crate::api::email::fixtures::captured_token(&db.pool, email).await?;
    sqlx::query("DELETE FROM auth_rate_limits")
        .execute(&db.pool)
        .await?;

    let policy = super::super::registration::Policy::development().refusing(&["example.com"]);
    let (app, zero) = policy_router(&db.pool, policy)?;
    let refused = finish_signup(&app, &zero()?, "new@example.com", "192.0.2.1").await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let request = Request::post("/v1/auth/resend-verification")
        .header(CONTENT_TYPE, "application/json")
        .header("X-Permesi-Zero-Token", &zero()?)
        .body(Body::from(json!({"email":email}).to_string()))?;
    let resent = app.clone().oneshot(request).await?;
    assert_eq!(resent.status(), StatusCode::NO_CONTENT);
    let link = open_verification_link(&app, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(link.status(), StatusCode::FORBIDDEN);
    let state: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM email_outbox),
                (SELECT count(*) FROM auth_rate_limits WHERE action IN ('signup','resend_verification'))",
    )
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(state, (1, 1, 0));
    let elsewhere = finish_signup(&app, &zero()?, "new@example.test", "192.0.2.1").await?;
    assert_eq!(elsewhere.status(), StatusCode::CREATED);
    Ok(())
}

/// Signing up twice with the same upload looks the same whether or not the address is taken.
#[tokio::test]
async fn signup_repeated_with_one_upload_hides_a_taken_address() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (app, zero) = limited_router(&db.pool, false)?;
    let mut cookies = std::collections::HashSet::new();
    for (email, status) in [
        ("active@example.com", Some("active")),
        ("disabled@example.com", Some("disabled")),
        ("pending@example.com", Some("pending_verification")),
        ("new@example.com", None),
    ] {
        if let Some(status) = status {
            sqlx::query(
                "INSERT INTO users(email,opaque_registration_record,status,email_verified_at)
                 VALUES($1,'old'::bytea,$2::user_status,now())",
            )
            .bind(email)
            .bind(status)
            .execute(&db.pool)
            .await?;
        }
        let first = finish_signup(&app, &zero()?, email, "192.0.2.1").await?;
        let second = finish_signup(&app, &zero()?, email, "192.0.2.2").await?;
        assert_eq!(first.status(), second.status(), "{email}");
        let first = binding_cookie(&first)?;
        assert_eq!(first, binding_cookie(&second)?, "{email}");
        assert!(cookies.insert(first), "{email} shares a cookie");
    }
    Ok(())
}

/// Repeating a signup is no way around the pause between two mails to one address. The link
/// already sent belongs to the latest signup, in the browser that made it.
#[tokio::test]
async fn signup_repeated_for_one_address_sends_one_mail_per_cooldown() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (app, zero) = limited_router(&db.pool, false)?;
    let email = "victim@example.com";
    let mails = || {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT count(*) FILTER (WHERE status='pending'),count(*) FILTER (WHERE status='sent')
             FROM email_outbox",
        )
        .fetch_one(&db.pool)
    };
    // While nothing has left, a repeated signup takes the place of the queued mail.
    run_opaque_signup(&app, email, b"attacker password", &zero()?, [50; 32]).await?;
    let first = run_opaque_signup(&app, email, b"attacker password", &zero()?, [51; 32]).await?;
    assert_eq!(mails().await?, (1, 0));
    let token = latest_verification_token(&db.pool, email).await?;
    run_opaque_signup(&app, email, b"another password", &zero()?, [52; 32]).await?;
    let latest = run_opaque_signup(&app, email, b"owner password", &zero()?, [53; 32]).await?;
    assert_eq!(mails().await?, (0, 1));
    let refused = open_verification_link(&app, &token, &zero()?, Some(&first)).await?;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let accepted = open_verification_link(&app, &token, &zero()?, Some(&latest)).await?;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
    Ok(())
}

/// A mail that was cancelled or refused reached nobody, so signing up again sends a new one.
#[tokio::test]
async fn signup_repeated_after_an_unsent_mail_queues_another() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (app, zero) = limited_router(&db.pool, false)?;
    for (email, outcome) in [
        ("cancelled@example.com", "cancelled"),
        ("refused@example.com", "smtp_rejected"),
    ] {
        finish_signup(&app, &zero()?, email, "192.0.2.1").await?;
        sqlx::query("UPDATE email_outbox SET status='failed',outcome=$2 WHERE to_email=$1")
            .bind(email)
            .bind(outcome)
            .execute(&db.pool)
            .await?;
        let again = finish_signup(&app, &zero()?, email, "192.0.2.1").await?;
        let token = latest_verification_token(&db.pool, email).await?;
        let cookie = binding_cookie(&again)?;
        let accepted = open_verification_link(&app, &token, &zero()?, Some(&cookie)).await?;
        assert_eq!(accepted.status(), StatusCode::NO_CONTENT, "{outcome}");
    }
    Ok(())
}

/// Tagged spellings reach the same mailbox, so they share its day, also through resends and
/// however slowly the requests come.
#[tokio::test]
async fn signup_variants_of_one_mailbox_share_a_budget() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (app, zero) = limited_router(&db.pool, false)?;
    let pass = async |interval: &str| {
        // The ten-minute limits and the pause between two mails run out, the day does not.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "UPDATE auth_rate_limits SET expires_at=expires_at-INTERVAL '{interval}';
             UPDATE email_verification_tokens SET created_at=created_at-INTERVAL '{interval}'"
        )))
        .execute(&db.pool)
        .await
    };
    let mails =
        || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM email_outbox").fetch_one(&db.pool);
    for n in 0..18 {
        let ip = format!("192.0.2.{n}");
        let signup = finish_signup(&app, &zero()?, &format!("Victim+{n}@example.com"), &ip).await?;
        assert_eq!(signup.status(), StatusCode::CREATED);
        pass("15 minutes").await?;
    }
    assert_eq!(mails().await?, 18);
    for n in 0..5 {
        let request = Request::post("/v1/auth/resend-verification")
            .header(CONTENT_TYPE, "application/json")
            .header("x-permesi-client-ip", format!("192.0.2.{}", 100 + n))
            .header("X-Permesi-Zero-Token", &zero()?)
            .body(Body::from(
                json!({"email":format!("victim+{}@example.com", 17 - n)}).to_string(),
            ))?;
        let resend = app.clone().oneshot(request).await?;
        assert_eq!(resend.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(mails().await?, 20);
    let signup = finish_signup(&app, &zero()?, "victim+new@example.com", "192.0.2.150").await?;
    assert_eq!(signup.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(mails().await?, 20);
    let other = finish_signup(&app, &zero()?, "neighbour@example.com", "192.0.2.200").await?;
    assert_eq!(other.status(), StatusCode::CREATED);
    Ok(())
}

/// One network can't fill the day's outbox, whatever addresses it names and however slowly.
#[tokio::test]
async fn signup_mail_of_one_network_is_limited_per_day() -> Result<()> {
    use super::super::rate_limit::{RateLimitDecision, SubjectKey};
    use super::super::registration::MailQuota;
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let limiter = RateLimiter::postgres(
        db.pool.clone(),
        RateLimitConfig::new(600, 100, 10),
        SubjectKey::derive(&[0; 32])?,
    );
    let quota = MailQuota {
        network: 5,
        mailbox: 3,
    };
    let admit = |ip: &'static str, mailbox: String| {
        let limiter = &limiter;
        async move { limiter.admit_signup_mail(Some(ip), &mailbox, quota).await }
    };
    for n in 0..5 {
        let decision = admit("2001:db8::1", format!("new-{n}@example.com")).await;
        assert_eq!(decision, RateLimitDecision::Allowed);
        // The ordinary ten-minute window passes; the day's quota must not reset with it.
        sqlx::query("UPDATE auth_rate_limits SET expires_at=expires_at-INTERVAL '1 hour'")
            .execute(&db.pool)
            .await?;
    }
    // Neither another address nor another /64 of the same customer brings a fresh quota.
    for ip in ["2001:db8::ffff", "2001:db8:0:1::1"] {
        let same_customer = admit(ip, "new-6@example.com".into()).await;
        assert_eq!(same_customer, RateLimitDecision::Limited(0));
    }
    let other = admit("192.0.2.1", "new-6@example.com".into()).await;
    assert_eq!(other, RateLimitDecision::Allowed);
    // One mailbox has its own limit, from whatever network the requests come.
    for (ip, expected) in [
        ("192.0.2.2", RateLimitDecision::Allowed),
        ("192.0.2.3", RateLimitDecision::Allowed),
        ("192.0.2.4", RateLimitDecision::Limited(0)),
    ] {
        assert_eq!(admit(ip, "new-6@example.com".into()).await, expected);
    }
    Ok(())
}

/// Someone with a whole `/48` can't dodge the limit with a new `/64` for every request.
#[tokio::test]
async fn ip_limit_holds_against_a_whole_ipv6_site() -> Result<()> {
    use super::super::rate_limit::{RateLimitDecision, SubjectKey};
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let limiter = RateLimiter::postgres(
        db.pool.clone(),
        RateLimitConfig::new(600, 2, 10),
        SubjectKey::derive(&[0; 32])?,
    );
    let check = async |ip: String| limiter.check_ip(Some(&ip), RateLimitAction::Login).await;
    for network in 0..20 {
        let decision = check(format!("2001:db8:0:{network:x}::1")).await;
        assert_eq!(decision, RateLimitDecision::Allowed, "network {network}");
    }
    let fresh = check("2001:db8:0:ffff::1".into()).await;
    assert_eq!(fresh, RateLimitDecision::Limited(0));
    for other in ["2001:db8:1::1", "192.0.2.1", "::ffff:192.0.2.1"] {
        assert_eq!(check(other.into()).await, RateLimitDecision::Allowed);
    }
    assert_eq!(
        check("192.0.2.1".into()).await,
        RateLimitDecision::Limited(0)
    );
    Ok(())
}

/// Three replicas hit by parallel requests grant one shared limit exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_hold_when_three_replicas_race() -> Result<()> {
    use super::super::rate_limit::{RateLimitDecision, SubjectKey};
    use super::super::registration::MailQuota;
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let limiter = Arc::new(RateLimiter::postgres(
            db.pool.clone(),
            RateLimitConfig::new(600, 7, 10),
            SubjectKey::derive(&[0; 32])?,
        ));
        for n in 0..30 {
            let limiter = limiter.clone();
            let mailbox = format!("racer-{n}@example.com");
            requests.spawn(async move {
                let ip = Some("192.0.2.9");
                let quota = MailQuota {
                    network: 5,
                    mailbox: 100,
                };
                (
                    limiter.check_ip(ip, RateLimitAction::Login).await,
                    limiter.admit_signup_mail(ip, &mailbox, quota).await,
                )
            });
        }
    }
    let (mut logins, mut mails) = (0, 0);
    while let Some(answers) = requests.join_next().await {
        let (login, mail) = answers?;
        logins += usize::from(login == RateLimitDecision::Allowed);
        mails += usize::from(mail == RateLimitDecision::Allowed);
    }
    assert_eq!((logins, mails), (7, 5));
    Ok(())
}

/// Whatever a visitor sends to signup and verification stays out of every log line and span.
#[tokio::test]
async fn signup_and_verification_log_nothing_the_visitor_sent() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let (app, zero) = limited_router(&db.pool, false)?;
    // The capture repeats its operation, so each round needs its own address.
    let rounds = std::sync::atomic::AtomicU8::new(0);
    let links = std::sync::Mutex::new(Vec::new());
    let keep = |secret: String| -> Result<String> {
        let mut kept = links.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
        kept.push(secret.clone());
        Ok(secret)
    };
    let visit = async || {
        let round = rounds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let email = format!("sentinel-address-{round}@example.com");
        let cookie = run_opaque_signup(
            &app,
            &email,
            b"sentinel-password",
            &keep(zero()?)?,
            [round; 32],
        )
        .await?;
        let link = latest_verification_token(&db.pool, &email).await?;
        open_verification_link(&app, "sentinel-link", &keep(zero()?)?, Some(&cookie)).await?;
        open_verification_link(&app, &link, "sentinel-admission", Some(&cookie)).await?;
        let accepted = open_verification_link(&app, &link, &keep(zero()?)?, Some(&cookie)).await?;
        anyhow::ensure!(accepted.status() == StatusCode::NO_CONTENT);
        finish_signup(
            &app,
            &keep(zero()?)?,
            "sentinel not an address",
            "192.0.2.1",
        )
        .await?;
        keep(link)?;
        Ok::<_, anyhow::Error>(())
    };
    let logs = test_support::logs::capture_until("email job enqueued", || async {
        let _ = visit().await;
    })
    .await?;
    let mut secrets = links
        .into_inner()
        .map_err(|_| anyhow::anyhow!("poisoned"))?;
    assert!(secrets.len() >= 10, "a round failed before its end");
    secrets.push("sentinel".to_owned());
    for secret in secrets {
        assert!(!logs.contains(&secret), "a log line contains visitor input");
    }
    Ok(())
}

/// The link takes the switch of an operator before the account, as a signup does.
#[tokio::test]
async fn link_waits_for_the_signup_switch_before_it_locks_the_account() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let email = "operator@example.com";
    let (app, zero) = limited_router(&db.pool, false)?;
    let signup = finish_signup(&app, &zero()?, email, "192.0.2.1").await?;
    let cookie = binding_cookie(&signup)?;
    let token = crate::api::email::fixtures::captured_token(&db.pool, email).await?;
    let mut operator = db.pool.begin().await?;
    super::super::email_registration::lock(&mut operator).await?;
    let admission = zero()?;
    let (opened, free) = tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        tokio::join!(
            open_verification_link(&app, &token, &admission, Some(&cookie)),
            async {
                let waiting = "SELECT EXISTS(SELECT FROM pg_stat_activity
                WHERE datname=current_database() AND wait_event_type='Lock')";
                while !sqlx::query_scalar::<_, bool>(waiting)
                    .fetch_one(&db.pool)
                    .await?
                {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                let free = sqlx::query("SELECT FROM users FOR NO KEY UPDATE NOWAIT")
                    .execute(&mut *operator)
                    .await;
                operator.rollback().await?;
                anyhow::Ok(free)
            }
        )
    })
    .await?;
    free??;
    assert_eq!(opened?.status(), StatusCode::NO_CONTENT);
    Ok(())
}

/// An operator who changes the signup holds their own account and waits for signups under way. Those
/// must not wait for that account, whatever address they name.
#[tokio::test]
async fn signup_resend_and_link_do_not_wait_for_an_active_account() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let email = "operator@example.com";
    let (app, zero) = limited_router(&db.pool, false)?;
    let signup = finish_signup(&app, &zero()?, email, "192.0.2.1").await?;
    let cookie = binding_cookie(&signup)?;
    let token = crate::api::email::fixtures::captured_token(&db.pool, email).await?;
    sqlx::query("UPDATE users SET status='active',email_verified_at=NOW()")
        .execute(&db.pool)
        .await?;
    let mut operator = db.pool.begin().await?;
    sqlx::query("SELECT FROM users FOR NO KEY UPDATE")
        .execute(&mut *operator)
        .await?;
    let config = auth_config();
    let record = opaque_test_record()?;
    let again =
        insert_user_and_verification(&db.pool, email, &record, &config, Admission::fresh()).await;
    let resent = enqueue_resend_verification(&db.pool, email, &config, Admission::fresh()).await;
    let opened = open_verification_link(&app, &token, &zero()?, Some(&cookie)).await?;
    assert_eq!(
        (
            matches!(again, Ok(SignupOutcome::Conflict)),
            matches!(resent, Ok(ResendOutcome::Noop)),
            opened.status()
        ),
        (true, true, StatusCode::BAD_REQUEST)
    );
    operator.rollback().await?;
    Ok(())
}

/// Somebody can become an operator after the cleanup looked for abandoned signups. That account stays.
#[tokio::test]
async fn cleanup_keeps_an_abandoned_signup_that_just_became_an_operator() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let user: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO users (email,status,opaque_registration_record,created_at)
         VALUES ('late@example.com','pending_verification','\\x01',NOW()-INTERVAL '31 days') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await?;
    sqlx::raw_sql(super::SLOW_OPERATORS)
        .execute(&db.pool)
        .await?;
    let mut turn = db.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(114)")
        .execute(&mut *turn)
        .await?;
    let cleanup = sqlx::query("SELECT cleanup_expired_tokens()");
    let (cleaned, added) =
        tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
            tokio::join!(cleanup.execute(&db.pool), async {
                let waiting = "SELECT EXISTS(SELECT FROM pg_locks
            WHERE locktype='advisory' AND objid=114 AND NOT granted)";
                while !sqlx::query_scalar::<_, bool>(waiting)
                    .fetch_one(&db.pool)
                    .await?
                {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                sqlx::query("INSERT INTO operators_stored (user_id) VALUES ($1)")
                    .bind(user)
                    .execute(&db.pool)
                    .await?;
                anyhow::Ok(turn.rollback().await?)
            })
        })
        .await?;
    added?;
    cleaned?;
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(kept, 1);
    Ok(())
}
