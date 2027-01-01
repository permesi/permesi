//! What the pool and the readiness check do when PostgreSQL stops taking changes.
//!
//! A real leader and its standby change places while nothing cuts a connection. Before, the pool
//! went on with connections to the old leader for as long as they lived: every change failed with
//! SQLSTATE 25006, and the replica still called itself ready.

use anyhow::{Context, Result, ensure};
use service_utils::{
    database::{ConnectionTarget, PoolConfig},
    health::Observation,
};
use sqlx::{Connection, PgConnection, PgPool};
use std::time::{Duration, Instant};
use test_support::{
    logs::Recording, postgres::PostgresContainer, postgres_pair::PostgresPair, runtime,
};
use tokio::{sync::mpsc, time::sleep};

const NO_CHANGES: &str = "PostgreSQL takes no changes";

async fn pool_to(dsn: &str) -> Result<PgPool> {
    PoolConfig::new(
        4,
        2,
        Duration::from_secs(3),
        Duration::from_secs(60),
        Duration::from_mins(5),
    )?
    .connect(ConnectionTarget::parse(dsn, false)?, "leader-change")
    .await
}

async fn write(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO marks DEFAULT VALUES")
        .execute(pool)
        .await
        .map(drop)
}

/// Waits until readiness has the wanted value and returns how long it took.
async fn wait_for(ready: &Observation, wanted: bool, limit: Duration) -> Result<Duration> {
    let started = Instant::now();
    while ready.healthy() != wanted {
        ensure!(
            started.elapsed() < limit,
            "ready stayed {} for {limit:?}",
            !wanted
        );
        sleep(Duration::from_millis(50)).await;
    }
    Ok(started.elapsed())
}

#[tokio::test]
async fn pool_leaves_an_old_leader_that_became_a_standby() -> Result<()> {
    runtime::ensure_container_runtime()?;
    let recording = Recording::new(|sink| {
        tracing_subscriber::fmt()
            .with_writer(move || sink.clone())
            .finish()
    });
    let _logged = tracing::dispatcher::set_default(&recording.subscriber());
    let pair = PostgresPair::start().await?;
    let pool = pool_to(&pair.dsn()).await?;
    sqlx::query("CREATE TABLE marks (at timestamptz DEFAULT now())")
        .execute(&pool)
        .await?;
    let (stop, _stopped) = mpsc::unbounded_channel();
    let ready = Observation::monitor(pool.clone(), stop, || async { true });
    wait_for(&ready, true, Duration::from_secs(10)).await?;

    pair.switch_over().await?;
    // The pool has had time to fill with connections to the standby.
    sleep(Duration::from_secs(6)).await;
    let before = pair.opened();
    let started = Instant::now();
    let refused = write(&pool)
        .await
        .err()
        .context("a standby took a change")?;
    println!(
        "on the standby: {refused} after {:?}, {} connections opened meanwhile",
        started.elapsed(),
        pair.opened() - before
    );
    println!("ready at that moment: {}", ready.healthy());
    let unready = wait_for(&ready, false, Duration::from_secs(20)).await;
    // A service that starts now stops again, as without any database.
    let starting = pool_to(&pair.dsn()).await;

    pair.move_address();
    let started = Instant::now();
    let mut failures = 0;
    while write(&pool).await.is_err() {
        failures += 1;
        ensure!(
            started.elapsed() < Duration::from_secs(20),
            "{failures} changes failed in 20 s although the address leads to the new leader"
        );
        sleep(Duration::from_millis(100)).await;
    }
    println!(
        "writes again after {:?}, {failures} failures",
        started.elapsed()
    );
    unready.context("a replica that can change nothing is ready")?;
    ensure!(starting.is_err(), "a service started on a standby");
    let recovered = wait_for(&ready, true, Duration::from_secs(10)).await?;
    println!("ready again {recovered:?} later");

    let logged = recording.text("takes changes again")?;
    ensure!(
        logged.matches(NO_CHANGES).count() == 2,
        "each of the two pools says the reason once: {logged}"
    );
    pool.close().await;
    Ok(())
}

/// Without a standby: an administrator, or a provider whose disk is full, turns changes off.
#[tokio::test]
async fn pool_does_not_reuse_a_connection_that_became_read_only() -> Result<()> {
    runtime::ensure_container_runtime()?;
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    let pool = pool_to(&postgres.admin_dsn()).await?;
    sqlx::query("CREATE TABLE marks (at timestamptz DEFAULT now())")
        .execute(&pool)
        .await?;
    let admin = PgPool::connect(&postgres.admin_dsn()).await?;
    let mut held = pool.acquire().await?;
    let turn = async |value: &str, session: &mut PgConnection| -> Result<()> {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER SYSTEM SET default_transaction_read_only = {value}"
        )))
        .execute(&admin)
        .await?;
        sqlx::query("SELECT pg_reload_conf()")
            .execute(&admin)
            .await?;
        // Each session follows on its own, so the one that matters is asked.
        let started = Instant::now();
        loop {
            let now: String = sqlx::query_scalar("SHOW default_transaction_read_only")
                .fetch_one(&mut *session)
                .await?;
            if now == value {
                return Ok(());
            }
            ensure!(started.elapsed() < Duration::from_secs(20), "still {now}");
            sleep(Duration::from_millis(50)).await;
        }
    };

    turn("on", &mut held).await?;
    let refused = sqlx::query("INSERT INTO marks DEFAULT VALUES")
        .execute(&mut *held)
        .await
        .err()
        .context("the change was taken")?;
    ensure!(
        refused
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
            == Some("25006"),
        "{refused}"
    );
    drop(held);
    ensure!(
        matches!(pool.acquire().await, Err(sqlx::Error::PoolTimedOut)),
        "a connection that takes no changes was handed out"
    );

    let mut witness = PgConnection::connect(&postgres.admin_dsn()).await?;
    turn("off", &mut witness).await?;
    write(&pool).await?;
    Ok(())
}
