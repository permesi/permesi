//! Checks that a request gives up waiting for a lock at its deadline.
//!
//! The test holds the lock and starts the request through [`lock_wait_ends_at`]. The wait that counts
//! is the one that PostgreSQL records for the statement blocked by the holder, from its start to its
//! end, and there has to be one. A function inside PostgreSQL looks for it, so neither the work before
//! and after the wait nor a slow test process changes the result.
//!
//! The bounds are not equally tight:
//!
//! - The wait may be up to a fifth shorter than the deadline. The limits of the statement and the
//!   transaction start a moment before the wait does.
//! - It has to be less than twice as long. A tighter bound would fail on a slow runner, and the check is
//!   there for a limit that is ignored, applied twice or converted wrongly.

use anyhow::{Context, Result, ensure};
use sqlx::{PgConnection, PgPool};
use std::{future::Future, time::Duration};
use tokio::time::timeout;

/// Ends a request without any deadline. The function below gives up before that.
const WATCHDOG: Duration = Duration::from_secs(30);

/// Waits for a statement that `holder` blocks, then for the end of that wait, and returns its length in
/// milliseconds, or nothing if there was none. It reads the function behind `pg_locks`.
const LOCK_WAIT: &str = "
CREATE OR REPLACE FUNCTION pg_temp.lock_wait(holder integer) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    give_up CONSTANT timestamptz := clock_timestamp() + INTERVAL '20 seconds';
    waiter integer;
    began timestamptz;
BEGIN
    LOOP
        SELECT l.pid, l.waitstart INTO waiter, began FROM pg_lock_status() l
        WHERE NOT l.granted AND l.waitstart IS NOT NULL AND holder = ANY(pg_blocking_pids(l.pid))
        LIMIT 1;
        EXIT WHEN FOUND;
        IF clock_timestamp() > give_up THEN
            RETURN NULL;
        END IF;
        PERFORM pg_sleep(0.005);
    END LOOP;
    WHILE clock_timestamp() < give_up AND EXISTS (
        SELECT FROM pg_lock_status() l WHERE l.pid = waiter AND NOT l.granted AND l.waitstart = began
    ) LOOP
        PERFORM pg_sleep(0.005);
    END LOOP;
    RETURN EXTRACT(EPOCH FROM clock_timestamp() - began) * 1000;
END $$";

/// Returns the answer of `request`, which has to wait for a lock of `holder` and give up at `deadline`.
/// `pool` belongs to a superuser of the same database.
///
/// # Errors
/// Fails if the request never waited for `holder`, if the wait was clearly shorter than `deadline` or
/// twice as long, and if there is no answer after 30 seconds.
pub async fn lock_wait_ends_at<T>(
    pool: &PgPool,
    holder: &mut PgConnection,
    deadline: Duration,
    request: impl Future<Output = T>,
) -> Result<T> {
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(holder)
        .await?;
    let mut watcher = pool.acquire().await?;
    sqlx::raw_sql(LOCK_WAIT).execute(&mut *watcher).await?;
    let watch = sqlx::query_scalar::<_, Option<i64>>("SELECT pg_temp.lock_wait($1)")
        .bind(holder)
        .fetch_one(&mut *watcher);
    // The watcher is polled first, so PostgreSQL looks before the request arrives.
    let (waited, answer) = timeout(WATCHDOG, async { tokio::join!(biased; watch, request) })
        .await
        .context("the request waited without a deadline")?;
    let waited = waited?.context("the request never waited for the lock")?;
    let waited = Duration::from_millis(u64::try_from(waited)?);
    ensure!(
        waited >= deadline * 4 / 5,
        "the request waited for {waited:?}, shorter than the deadline"
    );
    ensure!(
        waited < deadline * 2,
        "the request waited for {waited:?}, longer than the deadline"
    );
    Ok(answer)
}
