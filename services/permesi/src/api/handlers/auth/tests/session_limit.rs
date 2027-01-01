//! The number of sessions of one account: a new sign-in always works, and the browser unused for
//! longest is signed out.

use super::{TestDb, insert_active_user, insert_session};
use crate::api::handlers::auth::{
    AuthConfig, Client,
    activity::{Attempt, Method},
    hash_session_token,
    storage::{FirstFactor, SignIn, insert_login_session_on, lookup_full_session},
};
use anyhow::{Context, Result};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

const MOST: i64 = 3;

async fn sign_in(pool: &PgPool, user: Uuid) -> Result<String> {
    let config = AuthConfig::new("https://permesi.dev".to_owned()).with_max_sessions(MOST);
    let client = Client::at("203.0.113.9");
    let mut tx = pool.begin().await?;
    let attempt = Attempt::new(Method::Password, &client);
    let (token, owed) = insert_login_session_on(
        &mut tx,
        user,
        &config,
        attempt,
        SignIn::begun(FirstFactor::Local),
    )
    .await?;
    owed.commit(tx, pool).await?;
    Ok(token)
}

async fn alive(pool: &PgPool, token: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_sessions WHERE session_hash=$1)")
            .bind(hash_session_token(token))
            .fetch_one(pool)
            .await?,
    )
}

/// Pretends the session started a day ago and was last used `minutes` ago.
async fn used(pool: &PgPool, token: &str, minutes: i32) -> Result<()> {
    sqlx::query(
        "UPDATE user_sessions SET created_at=NOW()-INTERVAL '1 day',proved_at=NULL, auth_time=NOW()-INTERVAL '1 day', local_auth_at=NOW()-INTERVAL '1 day',
             last_seen_at=NOW()-$2*INTERVAL '1 minute' WHERE session_hash=$1",
    )
    .bind(hash_session_token(token))
    .bind(minutes)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_new_sign_in_ends_the_session_unused_for_longest() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let pool = &db.pool;
    let owner = insert_active_user(pool, "many@example.test").await?;
    let other = insert_active_user(pool, "other@example.test").await?;
    let foreign = insert_session(pool, other).await?;
    let first = sign_in(pool, owner).await?;
    let idle = sign_in(pool, owner).await?;
    let third = sign_in(pool, owner).await?;
    // The oldest sign-in is the one in use; the second was left behind.
    used(pool, &first, 1).await?;
    used(pool, &idle, 60).await?;
    used(pool, &third, 5).await?;
    used(pool, &foreign, 600).await?;

    let new = sign_in(pool, owner).await?;
    for (token, expected) in [
        (&first, true),
        (&idle, false),
        (&third, true),
        (&new, true),
        (&foreign, true),
    ] {
        assert_eq!(alive(pool, token).await?, expected);
    }
    let ended: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT method,user_id FROM sign_in_activity WHERE kind='session_ended'")
            .fetch_all(pool)
            .await?;
    assert_eq!(ended, [("system".to_owned(), Some(owner))]);
    Ok(())
}

#[tokio::test]
async fn a_lowered_limit_is_applied_by_the_next_sign_in() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let owner = insert_active_user(&db.pool, "many@example.test").await?;
    for _ in 0..6 {
        insert_session(&db.pool, owner).await?;
    }
    let new = sign_in(&db.pool, owner).await?;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(left, MOST);
    assert!(alive(&db.pool, &new).await?);
    Ok(())
}

#[tokio::test]
async fn a_sign_in_does_not_wait_for_a_session_in_use() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let pool = &db.pool;
    let owner = insert_active_user(pool, "many@example.test").await?;
    let busy = insert_session(pool, owner).await?;
    used(pool, &busy, 60).await?;
    for _ in 1..MOST {
        insert_session(pool, owner).await?;
    }
    let mut request = pool.begin().await?;
    sqlx::query("SELECT 1 FROM user_sessions WHERE session_hash=$1 FOR SHARE")
        .bind(hash_session_token(&busy))
        .execute(&mut *request)
        .await?;
    tokio::time::timeout(Duration::from_secs(3), sign_in(pool, owner))
        .await
        .context("the sign-in waited for a request of another session")??;
    assert!(alive(pool, &busy).await?);
    request.commit().await?;
    sign_in(pool, owner).await?;
    assert!(!alive(pool, &busy).await?, "the next sign-in ends it");
    Ok(())
}

/// When a session was last used is a convenience for its owner. Failing to write it down, as on a
/// read-only or full database, must not sign anybody out.
#[tokio::test]
async fn a_session_stays_valid_when_its_use_cannot_be_recorded() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let pool = &db.pool;
    let owner = insert_active_user(pool, "readonly@example.test").await?;
    let token = sign_in(pool, owner).await?;
    used(pool, &token, 60).await?;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_use() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'disk full'; END $$;
         CREATE TRIGGER refuse_use BEFORE UPDATE ON user_sessions
             FOR EACH ROW EXECUTE FUNCTION refuse_use();",
    )
    .execute(pool)
    .await?;
    let session = lookup_full_session(pool, &hash_session_token(&token)).await?;
    assert_eq!(session.map(|session| session.user_id), Some(owner));
    Ok(())
}
