//! Sign-in activity: completeness, bounds, retention and account deletion.

use super::{TestDb, insert_active_user, insert_session};
use crate::api::handlers::auth::{
    activity::{
        Attempt, Method, Retention, Unsuccessful, count_unsuccessful, password_proven,
        purge_expired, verify_schema,
    },
    hash_session_token,
    storage::{
        delete_full_session, insert_login_session_on, rotate_password_and_clear_sessions_on,
    },
};
use anyhow::{Context, Result, ensure};
use sqlx::PgPool;
use uuid::Uuid;

type Expected<'a> = (&'a str, &'a str, Option<Uuid>, i32);

fn attempt(client_ip: Option<&str>) -> Attempt<'_> {
    Attempt::new(Method::Password, client_ip)
}

/// Compares every stored record: outcome, method, account and count.
pub(super) async fn assert_rows(pool: &PgPool, expected: &[Expected<'_>]) -> Result<()> {
    let rows: Vec<(String, String, Option<Uuid>, i32)> = sqlx::query_as(
        "SELECT outcome,method,user_id,attempts FROM sign_in_activity ORDER BY outcome,method",
    )
    .fetch_all(pool)
    .await?;
    let rows: Vec<Expected<'_>> = rows
        .iter()
        .map(|(outcome, method, user, count)| (outcome.as_str(), method.as_str(), *user, *count))
        .collect();
    assert_eq!(rows, expected);
    Ok(())
}

/// One completed password login, with its started attempt cleared.
pub(super) async fn assert_password_login(pool: &PgPool, user: Uuid) -> Result<()> {
    let started = ("incomplete", "password", Some(user), 0);
    let completed = ("success", "password", Some(user), 1);
    assert_rows(pool, &[started, completed]).await
}

/// Searches complete rows, so a column added later is covered too.
pub(super) async fn assert_never_stored(pool: &PgPool, value: &str) -> Result<()> {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sign_in_activity a WHERE strpos(to_jsonb(a)::text,$1)>0)",
    )
    .bind(value)
    .fetch_one(pool)
    .await?;
    ensure!(!found, "activity stored a submitted value");
    Ok(())
}

async fn count(pool: &PgPool, user: Option<Uuid>, ip: Option<&str>) -> Result<()> {
    let mut connection = pool.acquire().await?;
    count_unsuccessful(&mut connection, user, attempt(ip), Unsuccessful::Failed).await?;
    Ok(())
}

#[tokio::test]
async fn login_without_a_stored_record_is_not_issued() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "no-record@example.test").await?;
    sqlx::query("ALTER TABLE sign_in_activity RENAME TO unavailable")
        .execute(&db.pool)
        .await?;
    let mut tx = db.pool.begin().await?;
    assert!(
        insert_login_session_on(&mut tx, user, 300, attempt(None))
            .await
            .is_err()
    );
    // Even a caller that ignored the error cannot commit the session.
    tx.commit().await.ok();
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(sessions, 0);
    assert!(verify_schema(&db.pool).await.is_err());
    Ok(())
}

#[tokio::test]
async fn attempts_on_unknown_accounts_are_bounded_and_do_not_name_a_wrong_address() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    for index in 0..1200 {
        let ip = format!("2001:db8::{index:x}");
        count(&db.pool, None, Some(&ip)).await?;
    }
    let (rows, attempts, mixed_with_ip): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*),SUM(attempts),COUNT(*) FILTER (WHERE attempts>1 AND ip_address IS NOT NULL)
         FROM sign_in_activity",
    )
    .fetch_one(&db.pool)
    .await?;
    // The test may cross one hour boundary.
    assert!(rows <= 512, "{rows} rows");
    assert_eq!(attempts, 1200);
    assert_eq!(mixed_with_ip, 0);
    Ok(())
}

#[tokio::test]
async fn concurrent_replicas_count_every_attempt_once() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "counted@example.test").await?;
    let tasks: Vec<_> = (0..24)
        .map(|_| {
            let pool = db.pool.clone();
            tokio::spawn(async move { count(&pool, Some(user), Some("203.0.113.7")).await })
        })
        .collect();
    for task in tasks {
        task.await??;
    }
    let (attempts, ip): (i64, Option<String>) =
        sqlx::query_as("SELECT SUM(attempts),MIN(host(ip_address)) FROM sign_in_activity")
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(attempts, 24);
    assert_eq!(ip.as_deref(), Some("203.0.113.7"));
    Ok(())
}

#[tokio::test]
async fn proving_a_password_clears_only_its_own_started_attempt() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "proven@example.test").await?;
    let mut connection = db.pool.acquire().await?;
    let started = |ip| (attempt(ip), Unsuccessful::Incomplete);
    let (first, outcome) = started(None);
    count_unsuccessful(&mut connection, Some(user), first, outcome).await?;
    let (second, outcome) = started(None);
    let id = count_unsuccessful(&mut connection, Some(user), second, outcome).await?;
    password_proven(&mut connection, Some(id)).await?;
    assert_rows(&db.pool, &[("incomplete", "password", Some(user), 1)]).await?;
    password_proven(&mut connection, None).await?;
    assert_rows(&db.pool, &[("incomplete", "password", Some(user), 1)]).await
}

#[tokio::test]
async fn retention_removes_only_expired_records_and_accounts_stay_deletable() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "retained@example.test").await?;
    for days in [89, 91] {
        sqlx::query(
            "INSERT INTO sign_in_activity (kind,outcome,method,user_id,last_at)
             VALUES ('login','success','passkey',$1,clock_timestamp()-make_interval(days=>$2))",
        )
        .bind(user)
        .bind(days)
        .execute(&db.pool)
        .await?;
    }
    let retention = Retention::from_days(90)?;
    assert_eq!(purge_expired(&db.pool, retention).await?, 1);
    assert_eq!(purge_expired(&db.pool, retention).await?, 0);
    assert_rows(&db.pool, &[("success", "passkey", Some(user), 1)]).await?;
    for days in [29, 366] {
        assert!(Retention::from_days(days).is_err());
        assert!(
            sqlx::query("SELECT purge_sign_in_activity($1,10)")
                .bind(days)
                .execute(&db.pool)
                .await
                .is_err()
        );
    }
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&db.pool)
        .await?;
    assert_rows(&db.pool, &[]).await
}

async fn kinds(pool: &PgPool) -> Result<Vec<(String, String, Option<String>)>> {
    Ok(sqlx::query_as(
        "SELECT kind,method,host(ip_address) FROM sign_in_activity ORDER BY created_at",
    )
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
async fn ending_a_session_is_recorded_once_and_never_blocked_by_its_record() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "ended@example.test").await?;
    let first = hash_session_token(&insert_session(&db.pool, user).await?);
    let second = hash_session_token(&insert_session(&db.pool, user).await?);
    for _ in 0..2 {
        // A repeated logout finds nothing to end.
        delete_full_session(&db.pool, &first, Some("203.0.113.9")).await?;
    }
    let ended = |cause: &str, ip: Option<&str>| {
        (
            "session_ended".to_owned(),
            cause.to_owned(),
            ip.map(str::to_owned),
        )
    };
    assert_eq!(
        kinds(&db.pool).await?,
        vec![ended("user", Some("203.0.113.9"))]
    );
    sqlx::query("ALTER TABLE sign_in_activity RENAME TO unavailable")
        .execute(&db.pool)
        .await?;
    delete_full_session(&db.pool, &second, None).await?;
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(sessions, 0, "a missing record kept a session open");
    Ok(())
}

#[tokio::test]
async fn password_change_records_one_event_for_all_ended_sessions() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "changed@example.test").await?;
    for _ in 0..3 {
        insert_session(&db.pool, user).await?;
    }
    let mut tx = db.pool.begin().await?;
    rotate_password_and_clear_sessions_on(&mut tx, user, b"record").await?;
    tx.commit().await?;
    let expected = (
        "session_ended".to_owned(),
        "password_change".to_owned(),
        None,
    );
    assert_eq!(kinds(&db.pool).await?, vec![expected]);
    Ok(())
}
