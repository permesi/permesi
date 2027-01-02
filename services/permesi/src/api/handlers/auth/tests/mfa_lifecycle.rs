//! PostgreSQL regressions for password/session lifecycle ordering and rollback.
use super::*;
use crate::api::handlers::auth::{
    authority_guard::{AuthorityGuard, Policy},
    storage,
};

async fn user(pool: &PgPool) -> Result<Uuid> {
    Ok(sqlx::query_scalar("INSERT INTO users (email,opaque_registration_record,status) VALUES ($1,$2,'active') RETURNING id").bind(format!("{}@example.com",Uuid::new_v4())).bind(vec![1u8;32]).fetch_one(pool).await?)
}

fn headers(token: &str) -> Result<axum::http::HeaderMap> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(COOKIE, format!("__Host-permesi_session={token}").parse()?);
    Ok(headers)
}

#[tokio::test]
async fn password_rotation_revokes_full_and_both_limited_sessions_and_ceremonies() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::RequiredUnenrolled,
        None,
    )
    .await?;
    let full = storage::insert_session(&db.pool, user, 300).await?;
    let bootstrap = storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?;
    let challenge = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    for (token, policy) in [
        (&full, Policy::Full),
        (&bootstrap, Policy::Enrollment),
        (&challenge, Policy::Challenge),
    ] {
        AuthorityGuard::acquire(&db.pool, &headers(token)?, user, policy, 1000)
            .await
            .map_err(|_| anyhow!("valid authority"))?
            .commit()
            .await?;
    }
    sqlx::query("INSERT INTO webauthn_exchanges (id_hash,purpose,origin,rp_id,user_id,session_hash,sealed_state,created_at,expires_at) VALUES ($1,'security_key_authentication','https://example.com','example.com',$2,$3,$4,NOW(),NOW()+INTERVAL '5 minutes')").bind(vec![3u8;32]).bind(user).bind(hash_session_token(&challenge)).bind(vec![0u8;40]).execute(&db.pool).await?;
    assert!(storage::rotate_password_and_clear_sessions(&db.pool, user, &[2; 32]).await?);
    for (token, policy) in [
        (&full, Policy::Full),
        (&bootstrap, Policy::Enrollment),
        (&challenge, Policy::Challenge),
    ] {
        assert!(matches!(
            AuthorityGuard::acquire(&db.pool, &headers(token)?, user, policy, 1000).await,
            Err(StatusCode::UNAUTHORIZED)
        ));
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM webauthn_exchanges WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    Ok(())
}

/// Elevation holds the identity lock before a concurrent password mutation queues.
#[tokio::test]
async fn password_rotation_after_concurrent_elevation_revokes_new_authority() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    let challenge = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let mut guard = AuthorityGuard::acquire(
        &db.pool,
        &headers(&challenge)?,
        user,
        Policy::Challenge,
        1000,
    )
    .await
    .map_err(|_| anyhow!("challenge guard"))?;
    let pool = db.pool.clone();
    let rotation = tokio::spawn(async move {
        storage::rotate_password_and_clear_sessions(&pool, user, &[2; 32]).await
    });
    // Observe the real blocked writer, rather than guessing scheduler order with a sleep.
    tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN,async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'UPDATE users SET opaque_registration_record%')").fetch_one(&db.pool).await?;
            if waiting {return Ok::<_,anyhow::Error>(());}
            tokio::task::yield_now().await;
        }
    }).await??;
    let full = storage::insert_session_on(
        guard.connection(),
        user,
        300,
        &storage::SignIn::begun(storage::FirstFactor::Local),
    )
    .await?;
    guard.consume_original().await?;
    guard.commit().await?;
    assert!(rotation.await??);
    assert!(matches!(
        AuthorityGuard::acquire(&db.pool, &headers(&full)?, user, Policy::Full, 1000).await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn mfa_authority_consumes_exact_original_and_rolls_back_failed_issuance() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    let a = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let b = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let mut guard = AuthorityGuard::acquire(&db.pool, &headers(&a)?, user, Policy::Challenge, 1000)
        .await
        .map_err(|_| anyhow!("challenge guard"))?;
    storage::insert_session_on(
        guard.connection(),
        user,
        300,
        &storage::SignIn::begun(storage::FirstFactor::Local),
    )
    .await?;
    guard.consume_original().await?;
    drop(guard); // canceled/failed factor-state transaction cannot publish authority
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    let mut guard = AuthorityGuard::acquire(&db.pool, &headers(&a)?, user, Policy::Challenge, 1000)
        .await
        .map_err(|_| anyhow!("rollback preserved challenge"))?;
    guard.consume_original().await?;
    guard.commit().await?;
    assert!(matches!(
        AuthorityGuard::acquire(&db.pool, &headers(&a)?, user, Policy::Challenge, 1000).await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    AuthorityGuard::acquire(&db.pool, &headers(&b)?, user, Policy::Challenge, 1000)
        .await
        .map_err(|_| anyhow!("unrelated challenge survives"))?
        .commit()
        .await?;
    assert!(matches!(
        AuthorityGuard::acquire(&db.pool, &headers(&b)?, user, Policy::Enrollment, 1000).await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    Ok(())
}

/// A revocation failure must roll back both the password revision and every session deletion.
#[tokio::test]
async fn password_rotation_rolls_back_when_limited_revocation_fails() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::RequiredUnenrolled,
        None,
    )
    .await?;
    let full = storage::insert_session(&db.pool, user, 300).await?;
    let bootstrap = storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?;
    sqlx::raw_sql("CREATE FUNCTION reject_bootstrap_revocation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected revocation failure'; END $$; CREATE TRIGGER reject_bootstrap_revocation BEFORE DELETE ON user_mfa_bootstrap_sessions FOR EACH ROW EXECUTE FUNCTION reject_bootstrap_revocation();").execute(&db.pool).await?;
    assert!(
        storage::rotate_password_and_clear_sessions(&db.pool, user, &[2; 32])
            .await
            .is_err()
    );
    assert_eq!(
        sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT opaque_registration_record FROM users WHERE id=$1"
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?,
        vec![1; 32]
    );
    for (token, policy) in [(&full, Policy::Full), (&bootstrap, Policy::Enrollment)] {
        AuthorityGuard::acquire(&db.pool, &headers(token)?, user, policy, 1000)
            .await
            .map_err(|_| anyhow!("failed rotation must preserve original authority"))?
            .commit()
            .await?;
    }
    Ok(())
}

/// A bootstrap issued before another enrollment cannot add/replace factors after MFA is enabled.
#[tokio::test]
async fn mfa_stale_bootstrap_loses_enrollment_authority_after_another_factor_finishes() -> Result<()>
{
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    let bootstrap = storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?;
    let full = storage::insert_session(&db.pool, user, 300).await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::RequiredUnenrolled,
        None,
    )
    .await?;
    AuthorityGuard::acquire(
        &db.pool,
        &headers(&bootstrap)?,
        user,
        Policy::Enrollment,
        1000,
    )
    .await
    .map_err(|_| anyhow!("unenrolled bootstrap"))?
    .commit()
    .await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::Enabled,
        None,
    )
    .await?;
    assert!(matches!(
        AuthorityGuard::acquire(
            &db.pool,
            &headers(&bootstrap)?,
            user,
            Policy::Enrollment,
            1000
        )
        .await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    AuthorityGuard::acquire(&db.pool, &headers(&full)?, user, Policy::Enrollment, 1000)
        .await
        .map_err(|_| anyhow!("full session may manage factors"))?
        .commit()
        .await?;
    Ok(())
}

/// Every full-session factor mutation rechecks authentication time under the session lock.
#[tokio::test]
async fn factor_enrollment_rejects_stale_full_session_but_keeps_bootstrap_path() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    let full = storage::insert_session(&db.pool, user, 300).await?;
    let bootstrap = storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::RequiredUnenrolled,
        None,
    )
    .await?;
    sqlx::query("UPDATE user_sessions SET created_at=statement_timestamp()-INTERVAL '11 minutes', proved_at=NULL, auth_time=statement_timestamp()-INTERVAL '11 minutes', local_auth_at=statement_timestamp()-INTERVAL '11 minutes' WHERE user_id=$1")
        .bind(user)
        .execute(&db.pool)
        .await?;
    assert!(matches!(
        AuthorityGuard::acquire(&db.pool, &headers(&full)?, user, Policy::Enrollment, 1000).await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    AuthorityGuard::acquire(
        &db.pool,
        &headers(&bootstrap)?,
        user,
        Policy::Enrollment,
        1000,
    )
    .await
    .map_err(|_| anyhow!("bootstrap enrollment remains available"))?
    .commit()
    .await?;
    sqlx::query("UPDATE user_sessions SET auth_time=clock_timestamp(), local_auth_at=clock_timestamp() WHERE user_id=$1")
        .bind(user)
        .execute(&db.pool)
        .await?;
    AuthorityGuard::acquire(&db.pool, &headers(&full)?, user, Policy::Enrollment, 1000)
        .await
        .map_err(|_| anyhow!("recent full session may change factors"))?
        .commit()
        .await?;
    Ok(())
}

/// Losing the history must not give a guess back.
#[tokio::test]
async fn mfa_challenge_attempt_is_spent_even_when_it_cannot_be_recorded() -> Result<()> {
    use crate::api::handlers::auth::activity::{Attempt, Method};
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = user(&db.pool).await?;
    let token = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    sqlx::query("ALTER TABLE sign_in_activity RENAME TO unavailable")
        .execute(&db.pool)
        .await?;
    let mut guard =
        AuthorityGuard::acquire(&db.pool, &headers(&token)?, user, Policy::Challenge, 1000)
            .await
            .map_err(|_| anyhow!("challenge"))?;
    let terminal = guard
        .record_failed_challenge(Attempt::new(
            Method::Totp,
            &crate::api::handlers::auth::Client::default(),
        ))
        .await;
    assert_eq!(terminal, Ok(false));
    guard.commit().await?;
    let spent: i32 = sqlx::query_scalar("SELECT failed_attempts FROM user_mfa_challenge_sessions")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(spent, 1);
    Ok(())
}

/// Independently acquired guards serialize attempts against one durable challenge row.
#[tokio::test]
async fn mfa_challenge_failure_limit_is_terminal_across_connections() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = user(&db.pool).await?;
    let token = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let hash = hash_session_token(&token);
    sqlx::query("UPDATE user_mfa_challenge_sessions SET max_attempts=2 WHERE session_hash=$1")
        .bind(&hash)
        .execute(&db.pool)
        .await?;
    let first = AuthorityGuard::acquire(&db.pool, &headers(&token)?, user, Policy::Challenge, 1000)
        .await
        .map_err(|_| anyhow!("first connection acquired challenge"))?;
    let mut first = first;
    assert!(
        !first
            .record_failed_challenge(crate::api::handlers::auth::activity::Attempt::new(
                crate::api::handlers::auth::activity::Method::Totp,
                &crate::api::handlers::auth::Client::default()
            ))
            .await
            .map_err(|_| anyhow!("first failure"))?
    );
    first.commit().await?;

    let pool_a = db.pool.clone();
    let pool_b = db.pool.clone();
    let header_a = headers(&token)?;
    let header_b = headers(&token)?;
    let (a, b) = tokio::join!(
        async move {
            let mut guard =
                AuthorityGuard::acquire(&pool_a, &header_a, user, Policy::Challenge, 5000).await?;
            let terminal = guard
                .record_failed_challenge(crate::api::handlers::auth::activity::Attempt::new(
                    crate::api::handlers::auth::activity::Method::Totp,
                    &crate::api::handlers::auth::Client::default(),
                ))
                .await?;
            guard
                .commit()
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            Ok::<bool, StatusCode>(terminal)
        },
        async move {
            let mut guard =
                AuthorityGuard::acquire(&pool_b, &header_b, user, Policy::Challenge, 5000).await?;
            let terminal = guard
                .record_failed_challenge(crate::api::handlers::auth::activity::Attempt::new(
                    crate::api::handlers::auth::activity::Method::Totp,
                    &crate::api::handlers::auth::Client::default(),
                ))
                .await?;
            guard
                .commit()
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            Ok::<bool, StatusCode>(terminal)
        }
    );
    assert_eq!(
        usize::from(matches!(a, Ok(true))) + usize::from(matches!(b, Ok(true))),
        1
    );
    assert_eq!(
        usize::from(matches!(a, Err(StatusCode::UNAUTHORIZED)))
            + usize::from(matches!(b, Err(StatusCode::UNAUTHORIZED))),
        1
    );
    let attempts: i32 = sqlx::query_scalar(
        "SELECT failed_attempts FROM user_mfa_challenge_sessions WHERE session_hash=$1",
    )
    .bind(&hash)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(attempts, 2);
    assert!(matches!(
        AuthorityGuard::acquire(&db.pool, &headers(&token)?, user, Policy::Challenge, 1000).await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    assert!(
        storage::lookup_mfa_challenge_session(&db.pool, &hash)
            .await?
            .is_none()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    Ok(())
}

/// The shared factor-completion boundary records limited-session promotion but not full-session renewal.
#[tokio::test]
async fn mfa_completion_records_login_only_when_promoting_limited_authority() -> Result<()> {
    let db = TestDb::new()
        .await?
        .context("MFA login tracking requires PostgreSQL")?;
    let auth = auth_state();
    for bootstrap in [false, true] {
        let user = user(&db.pool).await?;
        let (token, policy) = if bootstrap {
            super::super::mfa::storage::upsert_mfa_state(
                &db.pool,
                user,
                super::super::mfa::MfaState::RequiredUnenrolled,
                None,
            )
            .await?;
            (
                storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?,
                Policy::Enrollment,
            )
        } else {
            (
                storage::insert_mfa_challenge_session(&db.pool, user, 300).await?,
                Policy::Challenge,
            )
        };
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT last_login_at IS NULL FROM users WHERE id=$1")
                .bind(user)
                .fetch_one(&db.pool)
                .await?
        );
        let guard = AuthorityGuard::acquire(&db.pool, &headers(&token)?, user, policy, 1000)
            .await
            .map_err(|_| anyhow!("limited authority"))?;
        guard
            .issue_full(
                &auth,
                crate::api::handlers::auth::activity::Attempt::new(
                    crate::api::handlers::auth::activity::Method::Totp,
                    &crate::api::handlers::auth::Client::default(),
                ),
                crate::api::handlers::auth::storage::ProvedAt::Now,
            )
            .await
            .map_err(|_| anyhow!("factor completion"))?;
        let recorded: jiff_sqlx::Timestamp =
            sqlx::query_scalar("SELECT last_login_at FROM users WHERE id=$1")
                .bind(user)
                .fetch_one(&db.pool)
                .await?;
        let full = storage::insert_session(&db.pool, user, 300).await?;
        let guard = AuthorityGuard::acquire(&db.pool, &headers(&full)?, user, Policy::Full, 1000)
            .await
            .map_err(|_| anyhow!("full authority"))?;
        guard
            .issue_full(
                &auth,
                crate::api::handlers::auth::activity::Attempt::new(
                    crate::api::handlers::auth::activity::Method::Totp,
                    &crate::api::handlers::auth::Client::default(),
                ),
                crate::api::handlers::auth::storage::ProvedAt::Now,
            )
            .await
            .map_err(|_| anyhow!("full renewal"))?;
        assert_eq!(
            sqlx::query_scalar::<_, jiff_sqlx::Timestamp>(
                "SELECT last_login_at FROM users WHERE id=$1"
            )
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
            recorded
        );
    }
    Ok(())
}
