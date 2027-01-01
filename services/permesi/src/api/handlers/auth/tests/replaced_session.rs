//! A new sign-in replaces the session of its own browser and no other.

use super::{TestDb, insert_active_user, insert_session};
use crate::api::handlers::auth::{
    AuthConfig, Client,
    activity::{Attempt, Method, fixtures::recorded, record_later},
    authority_guard::{AuthorityGuard, Policy},
    hash_session_token, operations,
    storage::{self, FirstFactor, ProvedAt, SignIn, insert_login_session_on},
};
use anyhow::{Context, Result, anyhow};
use axum::http::{HeaderMap, StatusCode, header::COOKIE};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use tokio::sync::Semaphore;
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
    let (token, owed) = insert_login_session_on(&mut tx, user, &config, attempt, sign_in).await?;
    owed.commit(tx, pool).await?;
    Ok(token)
}

/// Returns once another transaction waits for a lock.
async fn blocked(pool: &PgPool) -> Result<()> {
    let waiting = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM pg_stat_activity
                 WHERE datname=current_database() AND wait_event_type='Lock')",
        )
        .fetch_one(pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(10), waiting).await?
}

/// Starts [`sign_in`] and returns once it waits for a lock.
async fn blocked_sign_in(
    pool: &PgPool,
    user: Uuid,
    token: &str,
) -> Result<tokio::task::JoinHandle<Result<String>>> {
    let (own, token) = (pool.clone(), token.to_owned());
    let task = tokio::spawn(async move { sign_in(&own, user, Some(&token)).await });
    blocked(pool).await?;
    Ok(task)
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
    let new = blocked_sign_in(pool, other, &limited).await?;
    counting.commit().await?;
    new.await??;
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
        let new = blocked_sign_in(pool, next, &old).await?;
        busy.rollback().await?;
        let new = new.await??;
        assert!(alive(pool, &new).await? && !alive(pool, &old).await?);
    }
    Ok(())
}

/// Nobody holds a sign-in up for longer than a moment, and a refused one changes nothing.
#[tokio::test]
async fn a_new_sign_in_gives_up_after_a_moment_and_changes_nothing() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let old = insert_session(pool, user).await?;
    reauthentication(pool, user, &old).await?;
    for lock in [
        "SELECT FROM user_sessions FOR SHARE",
        // Ends with the session, which has to wait for it.
        "SELECT FROM opaque_exchanges FOR UPDATE",
    ] {
        let mut busy = pool.begin().await?;
        sqlx::query(lock).execute(&mut *busy).await?;
        let started = std::time::Instant::now();
        assert!(sign_in(pool, other, Some(&old)).await.is_err(), "{lock}");
        assert!(started.elapsed() < Duration::from_millis(2500), "{lock}");
        busy.rollback().await?;
        assert!(alive(pool, &old).await?);
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions")
            .fetch_one(pool)
            .await?;
        assert_eq!(sessions, 1);
    }
    Ok(())
}

/// The owner of the old session learns that it ended, even if their account was busy all the time.
/// Whoever holds that session could arrange that.
#[tokio::test]
async fn a_new_sign_in_records_the_old_session_later_if_its_account_is_busy() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let other = insert_active_user(pool, "other@example.test").await?;
    for second_factor in [false, true] {
        let user = insert_active_user(pool, &format!("{}@example.test", Uuid::new_v4())).await?;
        let old = insert_session(pool, user).await?;
        let (_, limited) = limited_session(pool, other, &old, Policy::Challenge).await?;
        let mut busy = pool.begin().await?;
        sqlx::query("SELECT FROM users WHERE id=$1 FOR UPDATE")
            .bind(user)
            .execute(&mut *busy)
            .await?;
        if second_factor {
            AuthorityGuard::acquire(pool, &browser(&limited)?, other, Policy::Challenge, 1000)
                .await
                .map_err(|status| anyhow!("guard: {status}"))?
                .issue_full(
                    &super::auth_state(),
                    Attempt::new(Method::Totp, &Client::at("203.0.113.9")),
                    ProvedAt::Now,
                )
                .await
                .map_err(|status| anyhow!("issue: {status}"))?;
        } else {
            sign_in(pool, other, Some(&old)).await?;
        }
        assert!(!alive(pool, &old).await?);
        blocked(pool).await?;
        assert_eq!(
            recorded(pool, user, "session_ended").await?,
            Vec::<String>::new()
        );
        busy.rollback().await?;
        let record = async {
            loop {
                let found = recorded(pool, user, "session_ended").await?;
                if !found.is_empty() {
                    return anyhow::Ok(found);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let found = tokio::time::timeout(Duration::from_secs(10), record).await??;
        assert_eq!(found, ["success system x1 203.0.113.9"]);
    }
    Ok(())
}

/// Somebody is about to confirm their password in the session of `token`.
async fn reauthentication(pool: &PgPool, user: Uuid, token: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO opaque_exchanges (id_hash,purpose,user_id,credential_hash,session_hash,sealed_state,created_at,expires_at)
         VALUES (sha256('reauth'),'reauth',$1,sha256('record'),$2,decode(repeat('00',64),'hex'),NOW(),NOW()+INTERVAL '5 minutes')",
    )
    .bind(user)
    .bind(hash_session_token(token))
    .execute(pool)
    .await?;
    Ok(())
}

/// The other way round: the sign-in has locked the session already when the deletion of its account
/// starts. A database that was dumped and restored deletes what belongs to an account in another order.
#[tokio::test]
async fn a_deletion_waits_for_a_sign_in_that_holds_a_session_of_the_account() -> Result<()> {
    for restored in [false, true] {
        let db = TestDb::new().await?.context("PostgreSQL")?;
        let pool = &db.pool;
        if restored {
            sqlx::query(
                "ALTER TABLE user_sessions DROP CONSTRAINT user_sessions_user_id_fkey,
                     ADD CONSTRAINT user_sessions_user_id_fkey
                     FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
            )
            .execute(pool)
            .await?;
        }
        let user = insert_active_user(pool, "owner@example.test").await?;
        let other = insert_active_user(pool, "other@example.test").await?;
        let old = insert_session(pool, user).await?;
        let elsewhere = insert_session(pool, user).await?;
        reauthentication(pool, user, &old).await?;
        let mut tx = operations::begin(pool, DEADLINE).await?;
        sqlx::query("SELECT FROM users WHERE id=$1 FOR NO KEY UPDATE")
            .bind(other)
            .execute(&mut *tx)
            .await?;
        let mut replaced = storage::Replaced::read(&mut tx, &browser(&old)?).await?;
        replaced.lock(&mut tx).await?;
        let (own, headers) = (pool.clone(), browser(&elsewhere)?);
        let deletion = tokio::spawn(async move {
            let mut guard =
                AuthorityGuard::acquire_for_target(&own, &headers, user, user, DEADLINE)
                    .await
                    .map_err(|status| anyhow!("{status}"))?;
            let erased =
                crate::api::handlers::users::deletion::erase(guard.connection(), user, user)
                    .await?;
            guard.commit().await?;
            anyhow::Ok(erased)
        });
        blocked(pool).await?;
        let client = Client::at("203.0.113.9");
        let attempt = Attempt::new(Method::Password, &client);
        let config = AuthConfig::new("https://permesi.dev".to_owned());
        let sign_in = SignIn::begun(FirstFactor::Local).ending(replaced);
        let (new, owed) = insert_login_session_on(&mut tx, other, &config, attempt, sign_in)
            .await
            .with_context(|| format!("restored: {restored}"))?;
        owed.commit(tx, pool).await?;
        assert_eq!(
            deletion.await??,
            crate::api::handlers::users::deletion::Erasure::Deleted
        );
        assert!(alive(pool, &new).await? && !alive(pool, &old).await?);
    }
    Ok(())
}

/// Each wait is shorter than the limit, but not both together.
#[tokio::test]
async fn a_new_sign_in_has_one_limit_for_all_waits_on_the_old_session() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let old = insert_session(pool, user).await?;
    let (_, limited) = limited_session(pool, user, &old, Policy::Challenge).await?;
    let mut first = pool.begin().await?;
    sqlx::query("SELECT FROM user_mfa_challenge_sessions FOR UPDATE")
        .execute(&mut *first)
        .await?;
    let mut second = pool.begin().await?;
    sqlx::query("SELECT FROM user_sessions FOR UPDATE")
        .execute(&mut *second)
        .await?;
    let new = blocked_sign_in(pool, other, &limited).await?;
    for held in [first, second] {
        tokio::time::sleep(Duration::from_millis(350)).await;
        held.rollback().await?;
    }
    assert!(new.await?.is_err());
    assert!(alive(pool, &old).await?);
    Ok(())
}

/// The short limit is only for the old session, and not for what the transaction does after it.
#[tokio::test]
async fn a_new_sign_in_keeps_the_usual_timeouts_afterwards() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let old = insert_session(pool, user).await?;
    let client = Client::at("203.0.113.9");
    let config = AuthConfig::new("https://permesi.dev".to_owned());
    for usual in [DEADLINE, 200] {
        let mut tx = operations::begin(pool, usual).await?;
        let sign_in = first_factor(&mut tx, Some(&old)).await?;
        let attempt = Attempt::new(Method::Password, &client);
        let (_, _owed) = insert_login_session_on(&mut tx, user, &config, attempt, sign_in).await?;
        let limits: Vec<i64> = sqlx::query_scalar(
            "SELECT setting::bigint FROM pg_settings WHERE name IN ('lock_timeout','statement_timeout')",
        )
        .fetch_all(&mut *tx)
        .await?;
        assert_eq!(limits, [usual, usual]);
        tx.rollback().await?;
    }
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
    let (_, first_owed) =
        insert_login_session_on(&mut left, *one, &config, attempt, sign_in).await?;
    let sign_in = first_factor(&mut right, Some(first)).await?;
    let (_, second_owed) =
        insert_login_session_on(&mut right, *two, &config, attempt, sign_in).await?;
    first_owed.commit(left, pool).await?;
    second_owed.commit(right, pool).await?;
    assert!(!alive(pool, first).await? && !alive(pool, second).await?);
    Ok(())
}

/// Stores a limited session of `user` that remembers `replaced`.
async fn limited_session(
    pool: &PgPool,
    user: Uuid,
    replaced: &str,
    policy: Policy,
) -> Result<(&'static str, String)> {
    let mut connection = pool.acquire().await?;
    let first = first_factor(&mut connection, Some(replaced)).await?;
    if matches!(policy, Policy::Challenge) {
        let token =
            storage::insert_mfa_challenge_session_on(&mut connection, user, 300, 5, &first).await?;
        return Ok(("user_mfa_challenge_sessions", token));
    }
    let token =
        storage::insert_mfa_bootstrap_session_on(&mut connection, user, 300, &first).await?;
    Ok(("user_mfa_bootstrap_sessions", token))
}

/// Locks the row of `token` without changing it, and lets it expire in a moment.
async fn held_until_expiry(
    pool: &PgPool,
    table: &str,
    token: &str,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let hash = hash_session_token(token);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET expires_at=clock_timestamp()+INTERVAL '150 ms' WHERE session_hash=$1"
    )))
    .bind(&hash)
    .execute(pool)
    .await?;
    let mut held = pool.begin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT FROM {table} WHERE session_hash=$1 FOR UPDATE"
    )))
    .bind(&hash)
    .execute(&mut *held)
    .await?;
    Ok(held)
}

/// Ends the transaction that [`held_until_expiry`] began as soon as the session has expired.
async fn released_after_expiry(
    mut held: sqlx::Transaction<'static, sqlx::Postgres>,
    table: &str,
) -> Result<()> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT pg_sleep_until(min(expires_at)) FROM {table} WHERE expires_at>clock_timestamp()
             AND expires_at<clock_timestamp()+INTERVAL '1 second'"
    )))
    .execute(&mut *held)
    .await?;
    held.rollback().await?;
    Ok(())
}

/// A lock that is given back without a change makes PostgreSQL go on with what it checked before the
/// wait. The session has expired since.
#[tokio::test]
async fn a_limited_session_that_expires_during_the_wait_ends_nothing() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    for policy in [Policy::Challenge, Policy::Enrollment] {
        let old = insert_session(pool, user).await?;
        let (table, limited) = limited_session(pool, user, &old, policy).await?;
        let held = held_until_expiry(pool, table, &limited).await?;
        let new = blocked_sign_in(pool, other, &limited).await?;
        released_after_expiry(held, table).await?;
        new.await??;
        assert!(alive(pool, &old).await?, "{table}");
    }
    Ok(())
}

/// The same for the request that wants to use the session itself.
#[tokio::test]
async fn a_session_that_expires_during_the_wait_is_refused() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    sqlx::query("INSERT INTO user_mfa_state (user_id,state) VALUES ($1,'required_unenrolled')")
        .bind(user)
        .execute(pool)
        .await?;
    let old = insert_session(pool, user).await?;
    for policy in [Policy::Challenge, Policy::Enrollment, Policy::Full] {
        let (table, token) = if matches!(policy, Policy::Full) {
            ("user_sessions", insert_session(pool, user).await?)
        } else {
            limited_session(pool, user, &old, policy).await?
        };
        let held = held_until_expiry(pool, table, &token).await?;
        let (own, headers) = (pool.clone(), browser(&token)?);
        let guard = tokio::spawn(async move {
            AuthorityGuard::acquire(&own, &headers, user, policy, DEADLINE)
                .await
                .map(|_| ())
        });
        blocked(pool).await?;
        released_after_expiry(held, table).await?;
        assert_eq!(guard.await?, Err(StatusCode::UNAUTHORIZED), "{table}");
    }
    Ok(())
}

/// From now on this transaction fails instead of waiting for a lock. A circle needs two that wait.
async fn never_waits(connection: &mut PgConnection) -> Result<()> {
    sqlx::query("SET LOCAL lock_timeout='20ms'")
        .execute(connection)
        .await?;
    Ok(())
}

/// The session that a released sign-in got. On a machine that stalls it may have given up before, which
/// says nothing about the order of the locks.
async fn released(new: tokio::task::JoinHandle<Result<String>>) -> Result<Option<String>> {
    match new.await? {
        Ok(token) => Ok(Some(token)),
        Err(error) => {
            let code = error
                .downcast_ref::<sqlx::Error>()
                .and_then(sqlx::Error::as_database_error)
                .and_then(sqlx::error::DatabaseError::code);
            if matches!(code.as_deref(), Some("55P03" | "57014")) {
                return Ok(None);
            }
            Err(error)
        }
    }
}

/// Somebody deletes their account while another person signs in from the same browser. The deletion
/// holds the session that the sign-in wants to end.
#[tokio::test]
async fn a_deletion_and_a_sign_in_from_its_browser_do_not_block_each_other() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let old = insert_session(pool, user).await?;
    sqlx::query("UPDATE user_sessions SET local_auth_at=NOW()")
        .execute(pool)
        .await?;
    let mut guard = AuthorityGuard::acquire_for_target(pool, &browser(&old)?, user, user, DEADLINE)
        .await
        .map_err(|status| anyhow!("{status}"))?;
    let new = blocked_sign_in(pool, other, &old).await?;
    never_waits(guard.connection()).await?;
    let erased =
        crate::api::handlers::users::deletion::erase(guard.connection(), user, user).await?;
    assert_eq!(
        erased,
        crate::api::handlers::users::deletion::Erasure::Deleted
    );
    guard.commit().await?;
    if let Some(new) = released(new).await? {
        assert!(alive(pool, &new).await?);
    }
    assert!(!alive(pool, &old).await?);
    Ok(())
}

/// Somebody is signed out everywhere while another person signs in from a browser with an unfinished
/// sign-in of theirs. Full sessions end first and the limited ones after them.
#[tokio::test]
async fn a_sign_out_and_a_sign_in_over_a_limited_session_do_not_block_each_other() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    for policy in [Policy::Challenge, Policy::Enrollment] {
        let old = insert_session(pool, user).await?;
        let (table, limited) = limited_session(pool, user, &old, policy).await?;
        // The steps of `sign_out_everywhere`, with the sign-in between them.
        let mut ending = operations::begin(pool, DEADLINE).await?;
        for step in [
            "SELECT FROM users WHERE id=$1 FOR NO KEY UPDATE",
            "DELETE FROM user_sessions WHERE user_id=$1",
        ] {
            sqlx::query(step).bind(user).execute(&mut *ending).await?;
        }
        let new = blocked_sign_in(pool, other, &limited).await?;
        never_waits(&mut ending).await?;
        for step in [
            "DELETE FROM user_mfa_bootstrap_sessions WHERE user_id=$1",
            "DELETE FROM user_mfa_challenge_sessions WHERE user_id=$1",
        ] {
            sqlx::query(step).bind(user).execute(&mut *ending).await?;
        }
        ending.commit().await?;
        if let Some(new) = released(new).await? {
            assert!(alive(pool, &new).await?, "{table}");
        }
        assert!(!alive(pool, &old).await?, "{table}");
    }
    Ok(())
}

/// The cleanup deletes sessions that expired long ago and then the limited ones. A sign-in that is
/// being completed holds a limited one, so it must not wait for that.
#[tokio::test]
async fn a_new_sign_in_leaves_an_expired_session_to_the_cleanup() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let old = insert_session(pool, user).await?;
    sqlx::query(
        "UPDATE user_sessions SET created_at=NOW()-INTERVAL '9 days',proved_at=NULL,local_auth_at=NULL,
             auth_time=NOW()-INTERVAL '9 days',last_seen_at=NULL,expires_at=NOW()-INTERVAL '8 days'",
    )
    .execute(pool)
    .await?;
    let mut cleanup = pool.begin().await?;
    sqlx::query("DELETE FROM user_sessions")
        .execute(&mut *cleanup)
        .await?;
    let new = sign_in(pool, user, Some(&old)).await?;
    cleanup.commit().await?;
    assert!(alive(pool, &new).await?);
    Ok(())
}

/// Each step stays below the limit for one statement, but not all of them together.
#[tokio::test]
async fn issuance_has_one_deadline_for_everything() -> Result<()> {
    let db = TestDb::with_connections(1).await?;
    let pool = &db.pool;
    let step = "SELECT pg_sleep(0.6)";
    let mut tx = operations::begin_issuance(pool, 1000).await?;
    sqlx::query(step).execute(&mut *tx).await?;
    assert!(sqlx::query(step).execute(&mut *tx).await.is_err());
    drop(tx);
    let busy = pool.acquire().await?;
    let waiting = operations::begin_issuance(pool, 1000);
    let release = async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        drop(busy);
    };
    let (tx, ()) = tokio::join!(waiting, release);
    let mut tx = tx?;
    assert!(
        sqlx::query(step).execute(&mut *tx).await.is_err(),
        "the wait for a connection counts too"
    );
    drop(tx);
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT current_setting('transaction_timeout')<>'0'")
            .fetch_one(pool)
            .await?
    );
    Ok(())
}

/// The cleanup locks no account first, so it must not wait for somebody who did: a deletion locks the
/// sessions of its account in an order of its own.
#[tokio::test]
async fn the_cleanup_skips_expired_sessions_and_exchanges_that_somebody_holds() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let old = insert_session(pool, user).await?;
    for policy in [Policy::Challenge, Policy::Enrollment] {
        limited_session(pool, user, &old, policy).await?;
    }
    reauthentication(pool, user, &old).await?;
    for statement in [
        "INSERT INTO webauthn_exchanges (id_hash,purpose,origin,rp_id,sealed_state,created_at,expires_at)
         VALUES (sha256('passkey'),'passkey_login','https://a.test','a.test',decode(repeat('00',64),'hex'),NOW(),NOW()+INTERVAL '5 minutes')",
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('google','client','vault:v1:x',FALSE)",
        "INSERT INTO provider_exchanges (state_hash,browser_hash,provider,revision,purpose,subject_tag,expires_at)
         VALUES (sha256('state'),sha256('browser'),'google',uuidv4(),'login',sha256('tag'),NOW()+INTERVAL '5 minutes')",
    ] {
        sqlx::query(statement).execute(pool).await?;
    }
    // The exchange of a confirmation ends with its session, so another session expires here.
    insert_session(pool, user).await?;
    sqlx::query(
        "UPDATE user_sessions SET created_at=NOW()-INTERVAL '9 days',proved_at=NULL,local_auth_at=NULL,
             auth_time=NOW()-INTERVAL '9 days',last_seen_at=NULL,expires_at=NOW()-INTERVAL '8 days'
         WHERE session_hash<>$1",
    )
    .bind(hash_session_token(&old))
    .execute(pool)
    .await?;
    let tables = [
        "user_sessions",
        "user_mfa_bootstrap_sessions",
        "user_mfa_challenge_sessions",
        "opaque_exchanges",
        "webauthn_exchanges",
        "provider_exchanges",
    ];
    for table in tables.iter().skip(1) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET created_at=NOW()-INTERVAL '10 minutes',expires_at=NOW()-INTERVAL '5 minutes'{}",
            if table.contains("mfa") { ",proved_at=NULL" } else { "" }
        )))
        .execute(pool)
        .await?;
    }
    let count = async |table: &str| {
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(pool)
            .await
    };
    let mut waited = Vec::new();
    for table in tables {
        let before = count(table).await?;
        let mut busy = pool.begin().await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT FROM {table} FOR UPDATE"
        )))
        .execute(&mut *busy)
        .await?;
        // The rest of the cleanup is undone, so that every table has its turn.
        let mut cleanup = operations::begin(pool, 1000).await?;
        let cleaned = sqlx::query("SELECT cleanup_expired_tokens()")
            .execute(&mut *cleanup)
            .await;
        if cleaned.is_err() {
            waited.push(table);
        }
        cleanup.rollback().await?;
        busy.rollback().await?;
        assert_eq!(count(table).await?, before);
    }
    assert_eq!(waited, Vec::<&str>::new());
    // While the cleanup waits for anything else, it holds none of these rows.
    let mut busy = pool.begin().await?;
    sqlx::query("LOCK TABLE username_reservations IN SHARE MODE")
        .execute(&mut *busy)
        .await?;
    let (cleaned, free) = tokio::join!(
        sqlx::query("SELECT cleanup_expired_tokens()").execute(pool),
        async {
            blocked(pool).await?;
            for table in tables {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT FROM {table} FOR UPDATE NOWAIT"
                )))
                .execute(&mut *busy)
                .await
                .context(table)?;
            }
            anyhow::Ok(busy.rollback().await?)
        }
    );
    free?;
    cleaned?;
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(pool)
        .await?;
    assert_eq!(count("user_sessions").await?, 1);
    for table in tables.iter().skip(1) {
        assert_eq!(count(table).await?, 0, "{table}");
    }
    Ok(())
}

/// A record that waits keeps a connection, so only a few may. One more is refused, not queued.
#[tokio::test]
async fn only_a_few_records_of_replaced_sessions_wait_at_once() -> Result<()> {
    static PLACES: Semaphore = Semaphore::const_new(1);
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "owner@example.test").await?;
    let later = || record_later(&PLACES, pool.clone(), user, Client::at("203.0.113.9"));
    let mut busy = pool.begin().await?;
    sqlx::query("SELECT FROM users WHERE id=$1 FOR UPDATE")
        .bind(user)
        .execute(&mut *busy)
        .await?;
    assert!(later());
    assert!(!later());
    busy.rollback().await?;
    // The place is free again once the first one is written.
    drop(tokio::time::timeout(Duration::from_secs(10), PLACES.acquire()).await??);
    assert_eq!(recorded(pool, user, "session_ended").await?.len(), 1);
    assert!(later());
    Ok(())
}
