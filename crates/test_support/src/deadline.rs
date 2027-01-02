//! Checks that a request gives up waiting for a lock at its deadline.
//!
//! The test holds the lock and starts the request through [`lock_wait_ends_at`]. The time until the
//! answer says only that the request did not give up early, because a slow machine adds to it. That it
//! did not wait for longer is read from PostgreSQL, whose clock says how long the blocked statement has
//! been running. A late look misses a part of the wait, but never makes it longer.

use anyhow::{Context, Result, ensure};
use sqlx::PgPool;
use std::{future::Future, time::Duration};
use tokio::time::{Instant, sleep, timeout};

/// Ends a request without any deadline.
const WATCHDOG: Duration = Duration::from_secs(30);

/// Returns the answer of `request`, which waits for a lock that the caller holds in the database of
/// `pool`. Nothing else may wait for a lock there.
///
/// # Errors
/// Fails if the answer came before `deadline`, if a statement waited for twice as long, and if there is
/// no answer after 30 seconds.
pub async fn lock_wait_ends_at<T>(
    pool: &PgPool,
    deadline: Duration,
    request: impl Future<Output = T>,
) -> Result<T> {
    let started = Instant::now();
    let mut longest = Duration::ZERO;
    let watch = async {
        loop {
            let waited: i64 = sqlx::query_scalar(
                "SELECT COALESCE(max(EXTRACT(EPOCH FROM clock_timestamp()-query_start)*1000),0)::bigint
                 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'",
            )
            .fetch_one(pool)
            .await?;
            longest = longest.max(Duration::from_millis(u64::try_from(waited)?));
            sleep(Duration::from_millis(20)).await;
        }
    };
    let answer = timeout(WATCHDOG, async {
        tokio::select! {
            answer = request => Ok(answer),
            failed = watch => failed,
        }
    })
    .await
    .context("the request waited without a deadline")?;
    let answer =
        answer.map_err(|error: anyhow::Error| error.context("cannot watch the request"))?;
    let elapsed = started.elapsed();
    ensure!(
        elapsed >= deadline,
        "the answer came after {elapsed:?}, before the deadline"
    );
    ensure!(
        longest < deadline * 2,
        "a statement waited for {longest:?}, longer than the deadline"
    );
    Ok(answer)
}
