//! A new sign-in replaces the session of its own browser and no other.

use super::{TestDb, insert_active_user, insert_session};
use crate::api::handlers::auth::{
    AuthConfig, Client,
    activity::{Attempt, Method, fixtures::recorded},
    authority_guard::{AuthorityGuard, Policy},
    hash_session_token, operations,
    storage::{self, FirstFactor, ProvedAt, SignIn, insert_login_session_on},
};
use anyhow::{Context, Result, anyhow};
use axum::http::{HeaderMap, header::COOKIE};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

/// How long a sign-in waits for a lock, in milliseconds.
const DEADLINE: i64 = 3000;

fn browser(token: &str) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, format!("__Host-permesi_session={token}").parse()?);
    Ok(headers)
}

async fn first_factor(connection: &mut PgConnection, token: Option<&str>) -> Result<SignIn> {
    let headers = token.map(browser).transpose()?.unwrap_or_default();
    Ok(SignIn::begun(FirstFactor::Local)
        .replacing(connection, &headers)
        .await?)
}

/// Signs `user` in from a browser that shows `token`.
async fn sign_in(pool: &PgPool, user: Uuid, token: Option<&str>) -> Result<String> {
    let client = Client::at("203.0.113.9");
    let mut tx = operations::begin(pool, DEADLINE).await?;
    sqlx::query("SELECT FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let sign_in = first_factor(&mut tx, token).await?;
    let attempt = Attempt::new(Method::Password, &client);
    let config = AuthConfig::new("https://permesi.dev".to_owned());
    let token = insert_login_session_on(&mut tx, user, &config, attempt, sign_in).await?;
    tx.commit().await?;
    Ok(token)
}

async fn alive(pool: &PgPool, token: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM user_sessions WHERE session_hash=$1)")
            .bind(hash_session_token(token))
            .fetch_one(pool)
            .await?,
    )
}

/// The cookie is overwritten, so nobody could use or end the old session, but it would still count as
/// signed in, and keep the admin pages open.
#[tokio::test]
async fn a_new_sign_in_ends_the_session_of_its_browser_and_keeps_the_others() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let phone = insert_session(pool, user).await?;
    let first = sign_in(pool, user, None).await?;
    assert!(alive(pool, &phone).await?, "no cookie, nothing to replace");
    sqlx::query("INSERT INTO platform_operators (user_id) VALUES ($1)")
        .bind(user)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO platform_operator_elevations (session_id,operator_revision,expires_at)
         SELECT s.id,o.token_revision,NOW()+INTERVAL '5 minutes'
         FROM user_sessions s JOIN platform_operators o USING (user_id) WHERE s.session_hash=$1",
    )
    .bind(hash_session_token(&first))
    .execute(pool)
    .await?;

    let second = sign_in(pool, user, Some(&first)).await?;
    assert!(!alive(pool, &first).await?);
    assert!(alive(pool, &phone).await? && alive(pool, &second).await?);
    let elevated: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_operator_elevations")
        .fetch_one(pool)
        .await?;
    assert_eq!(elevated, 0, "an operator elevates again");
    assert_eq!(
        recorded(pool, user, "session_ended").await?,
        ["success system x1 203.0.113.9"]
    );

    // Somebody else signs in with the same browser.
    let theirs = sign_in(pool, other, Some(&second)).await?;
    assert!(!alive(pool, &second).await?);
    assert!(alive(pool, &theirs).await? && alive(pool, &phone).await?);
    Ok(())
}

/// Until the second factor is accepted the old session is the one that works. What replaces it has to
/// be remembered, because the cookie is overwritten before.
#[tokio::test]
async fn an_unfinished_sign_in_ends_the_old_session_when_it_is_complete() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    for policy in [Policy::Challenge, Policy::Enrollment] {
        let user = insert_active_user(pool, &format!("{}@example.test", Uuid::new_v4())).await?;
        let old = insert_session(pool, user).await?;
        let phone = insert_session(pool, user).await?;
        let mut connection = pool.acquire().await?;
        let mut shown = old.clone();
        // The second time the browser shows the first unfinished sign-in.
        for _ in 0..2 {
            let sign_in = first_factor(&mut connection, Some(&shown)).await?;
            shown = if matches!(policy, Policy::Challenge) {
                storage::insert_mfa_challenge_session_on(&mut connection, user, 300, 5, &sign_in)
                    .await?
            } else {
                sqlx::query(
                    "INSERT INTO user_mfa_state (user_id,state) VALUES ($1,'required_unenrolled')
                     ON CONFLICT (user_id) DO NOTHING",
                )
                .bind(user)
                .execute(&mut *connection)
                .await?;
                storage::insert_mfa_bootstrap_session_on(&mut connection, user, 300, &sign_in)
                    .await?
            };
            assert!(alive(pool, &old).await?);
        }
        drop(connection);
        AuthorityGuard::acquire(pool, &browser(&shown)?, user, policy, 1000)
            .await
            .map_err(|status| anyhow!("guard: {status}"))?
            .issue_full(
                &super::auth_state(),
                Attempt::new(Method::Totp, &Client::default()),
                ProvedAt::Now,
            )
            .await
            .map_err(|status| anyhow!("issue: {status}"))?;
        assert!(!alive(pool, &old).await?);
        assert!(alive(pool, &phone).await?);
    }
    Ok(())
}

/// A limited session that can't be completed any more gives no right to end the full one.
#[tokio::test]
async fn an_unfinished_sign_in_that_is_over_ends_nothing() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let past =
        "created_at=NOW()-INTERVAL '2 minutes',proved_at=NULL,expires_at=NOW()-INTERVAL '1 minute'";
    for (policy, over) in [
        (Policy::Challenge, past),
        (Policy::Challenge, "failed_attempts=max_attempts"),
        (Policy::Enrollment, past),
    ] {
        for ended in [true, false] {
            let old = insert_session(pool, user).await?;
            let mut connection = pool.acquire().await?;
            let first = first_factor(&mut connection, Some(&old)).await?;
            let (table, limited) = if matches!(policy, Policy::Challenge) {
                (
                    "user_mfa_challenge_sessions",
                    storage::insert_mfa_challenge_session_on(&mut connection, user, 300, 5, &first)
                        .await?,
                )
            } else {
                (
                    "user_mfa_bootstrap_sessions",
                    storage::insert_mfa_bootstrap_session_on(&mut connection, user, 300, &first)
                        .await?,
                )
            };
            drop(connection);
            if !ended {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {table} SET {over} WHERE session_hash=$1"
                )))
                .bind(hash_session_token(&limited))
                .execute(pool)
                .await?;
            }
            sign_in(pool, other, Some(&limited)).await?;
            assert_eq!(!alive(pool, &old).await?, ended, "{table} {over}");
        }
    }
    Ok(())
}

/// The last wrong code may be counted while the next sign-in reads the limited session.
#[tokio::test]
async fn a_limited_session_is_read_after_the_code_that_is_being_counted() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let old = insert_session(pool, user).await?;
    let mut connection = pool.acquire().await?;
    let first = first_factor(&mut connection, Some(&old)).await?;
    let limited =
        storage::insert_mfa_challenge_session_on(&mut connection, user, 300, 5, &first).await?;
    drop(connection);
    let mut counting = pool.begin().await?;
    sqlx::query("UPDATE user_mfa_challenge_sessions SET failed_attempts=max_attempts")
        .execute(&mut *counting)
        .await?;
    let mut new = std::pin::pin!(sign_in(pool, other, Some(&limited)));
    let early = tokio::time::timeout(Duration::from_secs(1), &mut new).await;
    assert!(early.is_err());
    counting.commit().await?;
    new.await?;
    assert!(alive(pool, &old).await?);
    Ok(())
}

/// A resumed authorization holds the old session and its account. The sign-in waits for it, and then the
/// old session is gone, whoever it belongs to.
#[tokio::test]
async fn a_new_sign_in_waits_for_the_session_it_replaces() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    for next in [user, other] {
        let old = insert_session(pool, user).await?;
        let mut busy = pool.begin().await?;
        for lock in [
            "SELECT FROM users WHERE id=$1 FOR SHARE",
            "SELECT FROM user_sessions WHERE user_id=$1 FOR SHARE",
        ] {
            sqlx::query(lock).bind(user).execute(&mut *busy).await?;
        }
        let mut new = std::pin::pin!(sign_in(pool, next, Some(&old)));
        let early = tokio::time::timeout(Duration::from_secs(1), &mut new).await;
        assert!(early.is_err(), "the old session was skipped");
        busy.rollback().await?;
        let new = tokio::time::timeout(Duration::from_secs(5), new).await??;
        assert!(alive(pool, &new).await? && !alive(pool, &old).await?);
    }
    Ok(())
}

/// Nobody holds a sign-in up for longer than its deadline, and a refused one changes nothing.
#[tokio::test]
async fn a_new_sign_in_gives_up_at_its_deadline_and_changes_nothing() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let old = insert_session(pool, user).await?;
    let mut busy = pool.begin().await?;
    sqlx::query("SELECT FROM user_sessions FOR SHARE")
        .execute(&mut *busy)
        .await?;
    let refused = tokio::time::timeout(Duration::from_secs(5), sign_in(pool, other, Some(&old)));
    assert!(refused.await?.is_err());
    busy.rollback().await?;
    assert!(alive(pool, &old).await?);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions")
        .fetch_one(pool)
        .await?;
    assert_eq!(sessions, 1);
    Ok(())
}

/// Two browsers can each show a session of the other's account. Each sign-in has its own account
/// locked when it ends the session of the other.
#[tokio::test]
async fn sign_ins_that_replace_each_others_accounts_do_not_block() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let mut people = Vec::new();
    for name in ["one", "two"] {
        let user = insert_active_user(pool, &format!("{name}@example.test")).await?;
        people.push((user, insert_session(pool, user).await?));
    }
    let [(one, first), (two, second)] = people.as_slice() else {
        anyhow::bail!("two people");
    };
    let config = AuthConfig::new("https://permesi.dev".to_owned());
    let client = Client::at("203.0.113.9");
    let attempt = Attempt::new(Method::Password, &client);
    let mut left = operations::begin(pool, DEADLINE).await?;
    let mut right = operations::begin(pool, DEADLINE).await?;
    for (tx, user) in [(&mut left, one), (&mut right, two)] {
        sqlx::query("SELECT FROM users WHERE id=$1 FOR NO KEY UPDATE")
            .bind(user)
            .execute(&mut **tx)
            .await?;
    }
    let sign_in = first_factor(&mut left, Some(second)).await?;
    insert_login_session_on(&mut left, *one, &config, attempt, sign_in).await?;
    let sign_in = first_factor(&mut right, Some(first)).await?;
    insert_login_session_on(&mut right, *two, &config, attempt, sign_in).await?;
    left.commit().await?;
    right.commit().await?;
    assert!(!alive(pool, first).await? && !alive(pool, second).await?);
    Ok(())
}
