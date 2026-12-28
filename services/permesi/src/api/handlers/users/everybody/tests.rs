//! Signing everybody out over HTTP with the runtime role and real PostgreSQL. What becomes of real
//! tokens and of a sign-in under way is tested with those (`authorize/tests/token/logout.rs`,
//! `auth/tests/opaque_exchange.rs`).

use super::super::operator::tests::{Fixture, account, session};
use anyhow::Result;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header::SET_COOKIE},
};
use sqlx::PgPool;
use tower::ServiceExt as _;
use uuid::Uuid;

async fn call(router: &Router, cookie: &str) -> Result<(StatusCode, Option<String>)> {
    let request = Request::builder()
        .method("DELETE")
        .uri("/v1/sessions")
        .header("cookie", format!("__Host-permesi_session={cookie}"))
        .body(Body::empty())?;
    let response = router.clone().oneshot(request).await?;
    let cookie = response.headers().get(SET_COOKIE).cloned();
    let cookie = cookie.and_then(|value| value.to_str().map(ToOwned::to_owned).ok());
    Ok((response.status(), cookie))
}

/// Live sessions, recorded events, and the revisions of all accounts.
async fn state(db: &PgPool) -> Result<(i64, i64, Vec<(Uuid, Uuid)>)> {
    Ok((
        sqlx::query_scalar("SELECT count(*) FROM user_sessions")
            .fetch_one(db)
            .await?,
        sqlx::query_scalar("SELECT count(*) FROM sign_out_events")
            .fetch_one(db)
            .await?,
        sqlx::query_as("SELECT id,authorization_revision FROM users ORDER BY id")
            .fetch_all(db)
            .await?,
    ))
}

#[tokio::test]
async fn sign_everybody_out_needs_an_operator_with_a_fresh_proof() -> Result<()> {
    let f = Fixture::new().await?;
    let before = state(&f.db).await?;
    assert_eq!(
        call(&f.router, "unknown").await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&f.router, &f.second_cookie).await?.0,
        StatusCode::FORBIDDEN,
        "no operator"
    );
    // Two minutes, while other operator changes accept ten. NULL: an outside provider signed in.
    for proof in ["clock_timestamp()-INTERVAL '3 minutes'", "NULL"] {
        let query = format!("UPDATE user_sessions SET local_auth_at={proof} WHERE user_id=$1");
        sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(f.first)
            .execute(&f.db)
            .await?;
        let (status, _) = call(&f.router, &f.first_cookie).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{proof}");
    }
    sqlx::query("UPDATE user_sessions SET local_auth_at=clock_timestamp()")
        .execute(&f.db)
        .await?;
    sqlx::query("UPDATE platform_operators SET enabled=FALSE")
        .execute(&f.db)
        .await?;
    assert_eq!(
        call(&f.router, &f.first_cookie).await?.0,
        StatusCode::FORBIDDEN,
        "designation ended"
    );
    assert_eq!(state(&f.db).await?, before);
    Ok(())
}

#[tokio::test]
async fn sign_everybody_out_ends_all_authority_and_keeps_the_accounts() -> Result<()> {
    let f = Fixture::new().await?;
    let suspended = account(&f.db, true).await?;
    let pending = account(&f.db, false).await?;
    sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
        .bind(suspended)
        .execute(&f.db)
        .await?;
    sqlx::query(
        "WITH a AS (INSERT INTO user_mfa_challenge_sessions(user_id,session_hash,expires_at)
                 VALUES($1,sha256('a'),now()+INTERVAL '5 minutes')),
             b AS (INSERT INTO user_mfa_bootstrap_sessions(user_id,session_hash,expires_at)
                 VALUES($1,sha256('b'),now()+INTERVAL '5 minutes'))
         INSERT INTO password_reset_tokens(user_id,token_hash,user_revision,expires_at)
             SELECT id,sha256('c'),authorization_revision,now()+INTERVAL '5 minutes' FROM users WHERE id=$1",
    )
    .bind(f.second)
    .execute(&f.db)
    .await?;
    let (_, _, before) = state(&f.db).await?;

    let (status, cookie) = call(&f.router, &f.first_cookie).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(cookie.is_some_and(|cookie| cookie.contains("Max-Age=0")));

    let (sessions, events, after) = state(&f.db).await?;
    assert_eq!((sessions, events), (0, 1));
    for ((id, old), (same, new)) in before.iter().zip(&after) {
        assert_eq!(id, same, "an account is missing");
        let active = [f.first, f.second, f.third].contains(id);
        assert_eq!(old != new, active, "revision of {id}");
    }
    assert!(after.iter().any(|(id, _)| *id == pending));
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_mfa_challenge_sessions)
              + (SELECT count(*) FROM user_mfa_bootstrap_sessions)
              + (SELECT count(*) FROM password_reset_tokens WHERE consumed_at IS NULL)",
    )
    .fetch_one(&f.db)
    .await?;
    assert_eq!(left, 0);
    let event: (Option<Uuid>, i64, i64) =
        sqlx::query_as("SELECT actor_id,accounts,sessions FROM sign_out_events")
            .fetch_one(&f.db)
            .await?;
    assert_eq!(event, (Some(f.first), 3, 3));
    let told: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT user_id) FROM sign_in_activity WHERE kind='session_ended' AND method='operator'",
    )
    .fetch_one(&f.db)
    .await?;
    assert_eq!(told, 3, "everybody finds the reason in their own activity");
    // The operator is signed out too, and a new session works.
    assert_eq!(
        call(&f.router, &f.first_cookie).await?.0,
        StatusCode::UNAUTHORIZED
    );
    session(&f.db, f.first, "again").await?;
    assert_eq!(call(&f.router, "again").await?.0, StatusCode::NO_CONTENT);
    Ok(())
}

/// Whoever loses the right while waiting for the accounts changes nothing.
#[tokio::test]
async fn sign_everybody_out_checks_again_after_waiting() -> Result<()> {
    let f = Fixture::new().await?;
    for (lost, expected) in [
        (
            "UPDATE platform_operators SET enabled=FALSE",
            StatusCode::FORBIDDEN,
        ),
        ("DELETE FROM user_sessions", StatusCode::UNAUTHORIZED),
    ] {
        sqlx::query("UPDATE platform_operators SET enabled=TRUE")
            .execute(&f.db)
            .await?;
        let (_, _, before) = state(&f.db).await?;
        // Another account, so that only the lock on everybody waits.
        let mut other = f.db.begin().await?;
        sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR NO KEY UPDATE")
            .bind(f.second)
            .execute(&mut *other)
            .await?;
        let (router, cookie) = (f.router.clone(), f.first_cookie.clone());
        let waiting = tokio::spawn(async move { call(&router, &cookie).await });
        wait_for_a_lock(&f.db).await?;
        sqlx::query(lost).execute(&f.db).await?;
        other.commit().await?;
        assert_eq!(waiting.await??.0, expected, "{lost}");
        let (_, events, after) = state(&f.db).await?;
        assert_eq!((events, after), (0, before), "{lost}");
    }
    Ok(())
}

async fn wait_for_a_lock(db: &PgPool) -> Result<()> {
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock')",
        )
        .fetch_one(db)
        .await?;
        if waiting {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    anyhow::bail!("nobody waits for a lock")
}

/// A browser that goes away does not stop the change halfway.
#[tokio::test]
async fn sign_everybody_out_finishes_without_the_browser() -> Result<()> {
    let f = Fixture::new().await?;
    let mut other = f.db.begin().await?;
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(f.second)
        .execute(&mut *other)
        .await?;
    let (router, cookie) = (f.router.clone(), f.first_cookie.clone());
    let browser = tokio::spawn(async move { call(&router, &cookie).await });
    wait_for_a_lock(&f.db).await?;
    browser.abort();
    assert!(browser.await.is_err());
    other.commit().await?;
    for _ in 0..200 {
        if state(&f.db).await?.1 == 1 {
            assert_eq!(state(&f.db).await?.0, 0);
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    anyhow::bail!("the change stopped with the browser")
}

/// Changes to two accounts and two operators at once: nobody blocks anybody for good.
#[tokio::test]
async fn sign_everybody_out_does_not_deadlock_with_other_operators() -> Result<()> {
    let f = Fixture::new().await?;
    for round in 0..5 {
        sqlx::query(
            "INSERT INTO platform_operators(user_id) VALUES($1),($2)
             ON CONFLICT(user_id) DO UPDATE SET enabled=TRUE",
        )
        .bind(f.second)
        .bind(f.third)
        .execute(&f.db)
        .await?;
        sqlx::query("DELETE FROM user_sessions")
            .execute(&f.db)
            .await?;
        for (user, cookie) in [(f.first, "one"), (f.second, "two"), (f.third, "three")] {
            session(&f.db, user, cookie).await?;
        }
        let (one, two, three) = tokio::join!(
            call(&f.router, "one"),
            call(&f.router, "two"),
            f.call("three", f.first, "disable"),
        );
        let (one, two, three) = (one?.0, two?.0, three?);
        assert!(
            [one, two].contains(&StatusCode::NO_CONTENT),
            "round {round}: {one} {two} {three}"
        );
        for status in [one, two, three] {
            assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "round {round}");
        }
        assert_eq!(state(&f.db).await?.0, 0, "round {round}");
        sqlx::query("UPDATE platform_operators SET enabled=TRUE")
            .execute(&f.db)
            .await?;
    }
    Ok(())
}

/// The way for an infrastructure operator when no operator can sign in.
#[tokio::test]
async fn sign_everybody_out_works_from_the_database() -> Result<()> {
    let f = Fixture::new().await?;
    let ended: (i64, i64) =
        sqlx::query_as("SELECT accounts,sessions FROM sign_everybody_out(NULL)")
            .fetch_one(&f.db)
            .await?;
    assert_eq!(ended, (3, 3));
    let actor: Option<Uuid> = sqlx::query_scalar("SELECT actor_id FROM sign_out_events")
        .fetch_one(&f.db)
        .await?;
    assert_eq!((actor, state(&f.db).await?.0), (None, 0));
    Ok(())
}

/// The cleanup job removes old sessions and then old password resets. Both take the same order, so
/// neither can hold what the other needs next.
#[tokio::test]
async fn sign_everybody_out_takes_rows_in_the_order_of_the_cleanup() -> Result<()> {
    let f = Fixture::new().await?;
    sqlx::query(
        "WITH s AS (INSERT INTO user_sessions(user_id,session_hash,created_at,auth_time,expires_at)
                 VALUES($1,sha256('old'),now()-INTERVAL '9 days',now()-INTERVAL '9 days',now()-INTERVAL '8 days'))
         INSERT INTO password_reset_tokens(user_id,token_hash,user_revision,created_at,expires_at)
             VALUES($1,sha256('old'),uuidv4(),now()-INTERVAL '9 days',now()-INTERVAL '8 days')",
    )
    .bind(f.second)
    .execute(&f.db)
    .await?;
    let mut cleanup = f.db.begin().await?;
    sqlx::query("DELETE FROM user_sessions WHERE expires_at<now()")
        .execute(&mut *cleanup)
        .await?;
    let db = f.db.clone();
    let everybody = tokio::spawn(async move {
        sqlx::query("SELECT accounts FROM sign_everybody_out(NULL)")
            .execute(&db)
            .await
    });
    wait_for_a_lock(&f.db).await?;
    sqlx::query("DELETE FROM password_reset_tokens WHERE expires_at<now()")
        .execute(&mut *cleanup)
        .await?;
    cleanup.commit().await?;
    everybody.await??;
    assert_eq!(state(&f.db).await?.0, 0);
    Ok(())
}

/// Ending a session also deletes its exchanges, so the cleanup takes sessions before exchanges. While
/// it waits for an exchange, it already holds the old sessions.
#[tokio::test]
async fn cleanup_takes_sessions_before_exchanges() -> Result<()> {
    let f = Fixture::new().await?;
    sqlx::query(
        "WITH s AS (INSERT INTO user_sessions(user_id,session_hash,created_at,auth_time,expires_at)
                 VALUES($1,sha256('old'),now()-INTERVAL '9 days',now()-INTERVAL '9 days',now()-INTERVAL '8 days'))
         INSERT INTO opaque_exchanges(id_hash,purpose,user_id,credential_hash,sealed_state,created_at,expires_at)
             VALUES(sha256('old'),'login',$1,sha256('old'),decode(repeat('00',41),'hex'),
                 now()-INTERVAL '9 minutes',now()-INTERVAL '4 minutes')",
    )
    .bind(f.second)
    .execute(&f.db)
    .await?;
    let mut other = f.db.begin().await?;
    sqlx::query("SELECT 1 FROM opaque_exchanges WHERE id_hash=sha256('old') FOR UPDATE")
        .execute(&mut *other)
        .await?;
    let db = f.db.clone();
    let cleanup = tokio::spawn(async move {
        sqlx::query("SELECT cleanup_expired_tokens()")
            .execute(&db)
            .await
    });
    wait_for_a_lock(&f.db).await?;
    let free: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM user_sessions WHERE session_hash=sha256('old') FOR UPDATE SKIP LOCKED",
    )
    .fetch_optional(&f.db)
    .await?;
    assert_eq!(free, None, "the cleanup must hold the old session first");
    other.commit().await?;
    cleanup.await??;
    Ok(())
}

/// PostgreSQL looks for the rows that refer to a deleted one. Without an index it reads the whole
/// table each time, and the cleanup deletes thousands of unconfirmed accounts one by one.
#[tokio::test]
async fn deleting_an_account_consent_or_redirect_finds_everything_through_an_index() -> Result<()> {
    let f = Fixture::new().await?;
    // These stay small: operators write them by hand, or they have a row per person at most.
    let small = [
        "platform_operators",
        "user_roles",
        "network_limits",
        "network_bans",
        "identity_provider_audit_log",
    ];
    let slow: Vec<String> = sqlx::query_scalar(
        "SELECT conrelid::regclass::text||': '||pg_get_constraintdef(c.oid) FROM pg_constraint c
         WHERE contype='f' AND confrelid=ANY(ARRAY['users','user_sessions','oauth_grants',
                 'oauth_refresh_families','oauth_authorization_requests','passkeys','security_keys',
                 'totp_credentials','oauth_client_redirect_uris']::regclass[])
             AND conrelid::regclass::text<>ALL($1)
             AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid=c.conrelid
                 AND i.indkey[0]=ANY(c.conkey) AND (i.indpred IS NULL
                     OR pg_get_expr(i.indpred,i.indrelid) ~ '^[(][a-z_]+ IS NOT NULL[)]$'))
         ORDER BY 1",
    )
    .bind(small.map(str::to_owned).to_vec())
    .fetch_all(&f.db)
    .await?;
    assert_eq!(slow, Vec::<String>::new());
    Ok(())
}
