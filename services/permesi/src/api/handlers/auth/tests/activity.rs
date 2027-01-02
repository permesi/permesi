//! Sign-in activity: completeness, bounds, retention and account deletion.

use super::{TestDb, insert_active_user, insert_session};
use crate::api::handlers::auth::{
    Client,
    activity::{
        Attempt, Cause, Method, Retention, Unsuccessful, count_unsuccessful, password_proven,
        purge_expired, sessions_ended, spawn_purge_worker, verify_schema,
    },
    hash_session_token,
    storage::{
        FirstFactor, SignIn, delete_full_session, insert_login_session_on,
        rotate_password_and_clear_sessions_on,
    },
};
use anyhow::{Context, Result, ensure};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

type Expected<'a> = (&'a str, &'a str, Option<Uuid>, i32);

fn attempt(client: &Client) -> Attempt<'_> {
    Attempt::new(Method::Password, client)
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
    let client = ip.map_or_else(Client::default, Client::at);
    count_unsuccessful(
        &mut connection,
        user,
        attempt(&client),
        Unsuccessful::Failed,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn startup_refuses_a_schema_that_cannot_count_or_protect_records() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    verify_schema(&db.pool).await?;
    for (broken, repair) in [
        (
            "ALTER TABLE sign_in_activity DISABLE TRIGGER protect_sign_in_activity",
            "ALTER TABLE sign_in_activity ENABLE TRIGGER protect_sign_in_activity",
        ),
        (
            "ALTER INDEX sign_in_activity_bucket_idx RENAME TO kept",
            "CREATE INDEX sign_in_activity_bucket_idx ON sign_in_activity(bucket_start)",
        ),
        // The name alone is not enough: this one cannot count attempts.
        ("SELECT 1", "DROP INDEX sign_in_activity_bucket_idx"),
    ] {
        sqlx::query(broken).execute(&db.pool).await?;
        assert!(verify_schema(&db.pool).await.is_err(), "{broken}");
        sqlx::query(repair).execute(&db.pool).await?;
    }
    Ok(())
}

/// Every column a sign-in updates needs its grant; a missing one would only show at a sign-in.
#[tokio::test]
async fn startup_refuses_a_role_that_cannot_update_every_counted_column() -> Result<()> {
    test_support::runtime::ensure_container_runtime()?;
    let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let dsn = postgres.admin_dsn_for_db("permesi");
    let admin = sqlx::PgPool::connect(&dsn).await?;
    let runtime = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE permesi_runtime")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&dsn)
        .await?;
    verify_schema(&runtime).await?;
    for column in ["attempts", "last_at", "ip_address", "country"] {
        for (verb, preposition) in [("REVOKE", "FROM"), ("GRANT", "TO")] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "{verb} UPDATE ({column}) ON sign_in_activity {preposition} permesi_runtime"
            )))
            .execute(&admin)
            .await?;
            let ready = verify_schema(&runtime).await.is_ok();
            assert_eq!(ready, verb == "GRANT", "{verb} {column}");
        }
    }
    Ok(())
}

/// Records must leave most of a short deadline to the action they describe.
#[tokio::test]
async fn blocked_records_use_only_a_small_part_of_a_short_deadline() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "deadline@example.test").await?;
    let mut lock = db.pool.begin().await?;
    sqlx::query("LOCK TABLE sign_in_activity IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let mut tx = super::super::operations::begin(&db.pool, 300).await?;
    let started = std::time::Instant::now();
    for _ in 0..3 {
        super::super::activity::password_reset(
            &mut tx,
            user,
            &crate::api::handlers::auth::Client::default(),
        )
        .await;
    }
    let waited = started.elapsed();
    assert!(waited < std::time::Duration::from_millis(300), "{waited:?}");
    // The caller's own deadline applies again.
    let timeout: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(timeout, "300ms");
    tx.commit().await?;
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
        insert_login_session_on(
            &mut tx,
            user,
            &super::five_minutes(),
            attempt(&Client::default()),
            SignIn::begun(FirstFactor::Local)
        )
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

/// Counted together, attempts from two countries name neither, as with addresses.
#[tokio::test]
async fn counted_attempts_keep_the_country_only_while_it_is_the_same() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    for (sent, stored) in [
        ("ES", Some("ES")),
        ("ES", Some("ES")),
        ("FR", None),
        ("ES", None),
    ] {
        let client = Client::at("203.0.113.9").with_country(sent);
        let mut connection = db.pool.acquire().await?;
        // One hour bucket for the whole test, even across a full hour.
        sqlx::query(
            "UPDATE sign_in_activity SET bucket_start=date_trunc('hour',clock_timestamp())",
        )
        .execute(&mut *connection)
        .await?;
        count_unsuccessful(
            &mut connection,
            None,
            attempt(&client),
            Unsuccessful::Failed,
        )
        .await?;
        let (address, country): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT host(ip_address),country FROM sign_in_activity")
                .fetch_one(&mut *connection)
                .await?;
        assert_eq!(address.as_deref(), Some("203.0.113.9"));
        assert_eq!(country.as_deref(), stored);
    }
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
    let client = Client::default();
    let started = || (attempt(&client), Unsuccessful::Incomplete);
    let (first, outcome) = started();
    count_unsuccessful(&mut connection, Some(user), first, outcome).await?;
    let (second, outcome) = started();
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
            "INSERT INTO sign_in_activity (kind,outcome,method,user_id,created_at,last_at)
             SELECT 'login','success','passkey',$1,past,past
             FROM (SELECT clock_timestamp()-make_interval(days=>$2) AS past) p",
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
        delete_full_session(
            &db.pool,
            &first,
            &crate::api::handlers::auth::Client::at("203.0.113.9"),
        )
        .await?;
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
    delete_full_session(
        &db.pool,
        &second,
        &crate::api::handlers::auth::Client::default(),
    )
    .await?;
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
    rotate_password_and_clear_sessions_on(
        &mut tx,
        user,
        b"record",
        &crate::api::handlers::auth::Client::at("203.0.113.9"),
    )
    .await?;
    tx.commit().await?;
    let expected = (
        "session_ended".to_owned(),
        "password_change".to_owned(),
        Some("203.0.113.9".to_owned()),
    );
    assert_eq!(kinds(&db.pool).await?, vec![expected]);
    Ok(())
}

/// Runs one statement as the application's database role and reports whether it was allowed.
async fn allowed(pool: &PgPool, statement: &'static str) -> Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE permesi_runtime")
        .execute(&mut *tx)
        .await?;
    let result = sqlx::query(statement).execute(&mut *tx).await;
    tx.rollback().await?;
    Ok(result.is_ok())
}

#[tokio::test]
async fn application_role_cannot_rewrite_or_hide_recent_records() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let mut connection = db.pool.acquire().await?;
    sqlx::query("CREATE ROLE permesi_runtime NOLOGIN")
        .execute(&mut *connection)
        .await?;
    test_support::sql::execute_script(&mut connection, "02_permesi.sql", super::PERMESI_SCHEMA_SQL)
        .await?;
    let user = insert_active_user(&db.pool, "history@example.test").await?;
    let client = Client::at("203.0.113.1").with_country("ES");
    let login = attempt(&client);
    super::super::activity::login_succeeded(&mut connection, user, login).await?;
    drop(connection);
    for denied in [
        "UPDATE sign_in_activity SET last_at=now()-interval '400 days'",
        "UPDATE sign_in_activity SET ip_address='198.51.100.1'",
        "UPDATE sign_in_activity SET country='FR'",
        "UPDATE sign_in_activity SET attempts=0",
        "UPDATE sign_in_activity SET ip_address=NULL",
        "UPDATE sign_in_activity SET last_at=clock_timestamp()",
        "UPDATE sign_in_activity SET created_at=now()-interval '400 days'",
        "DELETE FROM sign_in_activity",
    ] {
        assert!(!allowed(&db.pool, denied).await?, "allowed: {denied}");
    }
    // Counters may move, one attempt at a time and never backwards in time.
    sqlx::query("DELETE FROM sign_in_activity")
        .execute(&db.pool)
        .await?;
    for _ in 0..3 {
        count(&db.pool, Some(user), Some("203.0.113.1")).await?;
    }
    for denied in [
        "UPDATE sign_in_activity SET last_at=now()-interval '400 days'",
        "UPDATE sign_in_activity SET last_at=now()+interval '1 day'",
        "UPDATE sign_in_activity SET ip_address='198.51.100.1'",
        "UPDATE sign_in_activity SET country='FR'",
        "UPDATE sign_in_activity SET attempts=0",
    ] {
        assert!(!allowed(&db.pool, denied).await?, "allowed: {denied}");
    }
    // A refused attempt can never be taken back; only a started password can be proven.
    let one_less = "UPDATE sign_in_activity SET attempts=attempts-1";
    assert!(!allowed(&db.pool, one_less).await?);
    sqlx::query("DELETE FROM sign_in_activity")
        .execute(&db.pool)
        .await?;
    let mut connection = db.pool.acquire().await?;
    count_unsuccessful(&mut connection, Some(user), login, Unsuccessful::Incomplete).await?;
    assert!(allowed(&db.pool, one_less).await?);
    drop(connection);
    // Even a row whose last use looks old stays until it really is.
    sqlx::query("DELETE FROM sign_in_activity")
        .execute(&db.pool)
        .await?;
    sqlx::query(
        "INSERT INTO sign_in_activity (kind,outcome,method,user_id,last_at)
         VALUES ('login','success','passkey',$1,now()-interval '400 days')",
    )
    .bind(user)
    .execute(&db.pool)
    .await?;
    assert_eq!(purge_expired(&db.pool, Retention::from_days(30)?).await?, 0);
    Ok(())
}

#[tokio::test]
async fn another_attempt_restarts_retention_and_a_refusal_is_never_cleared() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "again@example.test").await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO sign_in_activity
            (kind,outcome,method,user_id,bucket_start,bucket_key,created_at,last_at)
         VALUES ('login','failed','password',$1,date_trunc('hour',clock_timestamp()),'',
            now()-interval '100 days',now()-interval '100 days') RETURNING id",
    )
    .bind(user)
    .fetch_one(&db.pool)
    .await?;
    count(&db.pool, Some(user), None).await?;
    let mut connection = db.pool.acquire().await?;
    password_proven(&mut connection, Some(id)).await?;
    assert_eq!(purge_expired(&db.pool, Retention::from_days(90)?).await?, 0);
    let attempts: i64 = sqlx::query_scalar("SELECT SUM(attempts) FROM sign_in_activity")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(attempts, 2);
    Ok(())
}

#[tokio::test]
async fn blocked_record_gives_up_quickly_and_restores_the_callers_deadline() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "blocked@example.test").await?;
    let hash = hash_session_token(&insert_session(&db.pool, user).await?);
    let mut locker = db.pool.begin().await?;
    sqlx::query("LOCK TABLE sign_in_activity IN SHARE MODE")
        .execute(&mut *locker)
        .await?;
    let mut tx = db.pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='5s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM user_sessions WHERE session_hash=$1")
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
    let started = std::time::Instant::now();
    sessions_ended(
        &mut tx,
        user,
        Cause::User,
        1,
        &crate::api::handlers::auth::Client::default(),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let timeout: String = sqlx::query_scalar("SHOW lock_timeout")
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(timeout, "5s");
    tx.commit().await?;
    locker.rollback().await?;
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(sessions, 0);
    assert_eq!(kinds(&db.pool).await?, []);
    Ok(())
}

/// Logout holds the session and then needs the account; deletion holds the account and then
/// needs the session. The record gives way before PostgreSQL would abort either of them.
#[tokio::test]
async fn logout_and_account_deletion_both_succeed_when_they_overlap() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "overlap@example.test").await?;
    let hash = hash_session_token(&insert_session(&db.pool, user).await?);
    let mut logout = db.pool.begin().await?;
    sqlx::query("DELETE FROM user_sessions WHERE session_hash=$1")
        .bind(&hash)
        .execute(&mut *logout)
        .await?;
    let pool = db.pool.clone();
    let deleting = tokio::spawn(async move {
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(user)
            .execute(&pool)
            .await
    });
    tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                    AND datname=current_database())",
            )
            .fetch_one(&db.pool)
            .await?;
            if waiting {
                return anyhow::Ok(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    sessions_ended(
        &mut logout,
        user,
        Cause::User,
        1,
        &crate::api::handlers::auth::Client::default(),
    )
    .await;
    logout.commit().await?;
    assert_eq!(deleting.await??.rows_affected(), 1);
    Ok(())
}

#[tokio::test]
async fn purge_worker_deletes_expired_records_when_it_starts() -> Result<()> {
    let db = TestDb::new().await?.context("requires PostgreSQL")?;
    let user = insert_active_user(&db.pool, "worker@example.test").await?;
    sqlx::query(
        "INSERT INTO sign_in_activity (kind,outcome,method,user_id,created_at,last_at)
         VALUES ('login','success','passkey',$1,now()-interval '91 days',now()-interval '91 days')",
    )
    .bind(user)
    .execute(&db.pool)
    .await?;
    let cancel = tokio_util::sync::CancellationToken::new();
    let worker = spawn_purge_worker(db.pool.clone(), Retention::from_days(90)?, cancel.clone());
    let emptied = tokio::time::timeout(Duration::from_secs(5), async {
        while !kinds(&db.pool).await?.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        anyhow::Ok(())
    })
    .await;
    cancel.cancel();
    worker.await?;
    emptied?
}
