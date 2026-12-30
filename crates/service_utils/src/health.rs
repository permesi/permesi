//! Cached dependency checks for public health probes.
//!
//! ## Flow Overview
//! A single worker samples the database and the service-specific check under a
//! deadline. HTTP handlers read the last observation. Stale or missing samples
//! report unavailable. Database authentication failures trigger credential renewal by restart.

use crate::{counters::DatabaseWait, openbao::renew::ShutdownSignal};
use sqlx::PgPool;
use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, mpsc, watch};
use tracing::debug;

/// Measurements from the latest readiness check, plus the cumulative pool timeout count.
#[derive(Debug, Clone, Copy, Default)]
pub struct DatabaseSample {
    /// Whether the trivial query succeeded.
    pub ok: bool,
    /// Query duration in milliseconds, absent if no connection was available.
    pub ms: Option<u64>,
    /// Time spent acquiring a connection, in milliseconds.
    pub wait_ms: u64,
    /// Open connections in the pool, sampled before acquisition.
    pub open: u32,
    /// Connections borrowed from the pool, sampled before acquisition.
    pub in_use: u32,
    /// Number of readiness probes that timed out acquiring a connection since startup.
    pub timeouts: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Sample {
    ready_at: Option<Instant>,
    database: Option<DatabaseSample>,
}

/// The latest observations and the gate shared by scheduled and explicit probes.
#[derive(Debug, Clone)]
pub struct Observation {
    latest: watch::Receiver<Sample>,
    probe: Arc<Mutex<()>>,
}

impl Default for Observation {
    fn default() -> Self {
        Self {
            latest: watch::channel(Sample::default()).1,
            probe: Arc::default(),
        }
    }
}

impl Observation {
    /// Report readiness only while a successful background sample is fresh.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.latest
            .borrow()
            .ready_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(15))
    }

    /// Read the database measurements without making a query.
    #[must_use]
    pub fn database(&self) -> Option<DatabaseSample> {
        self.latest.borrow().database
    }

    /// Run a read-only database check without changing the monitored sample or readiness.
    /// The deadline includes any wait for a scheduled check to finish.
    pub async fn check_database(&self, pool: &PgPool, timeout: Duration) -> DatabaseSample {
        let deadline = tokio::time::Instant::now() + timeout;
        let Ok(_permit) = tokio::time::timeout_at(deadline, self.probe.lock()).await else {
            return DatabaseSample::default();
        };
        ping(pool, deadline, false).await.0
    }

    /// Start one serial monitor per router. Dropping all receivers stops the worker.
    pub fn monitor<F, Fut>(
        pool: PgPool,
        shutdown: mpsc::UnboundedSender<ShutdownSignal>,
        check: F,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send,
    {
        let (tx, latest) = watch::channel(Sample::default());
        let probe = Arc::new(Mutex::new(()));
        let gate = Arc::clone(&probe);
        tokio::spawn(async move {
            let mut clock = tokio::time::interval(Duration::from_secs(5));
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut timeouts = 0;
            loop {
                tokio::select! { () = tx.closed() => break, _ = clock.tick() => {} }
                let started = Instant::now();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                let db = async {
                    let Ok(_permit) = tokio::time::timeout_at(deadline, gate.lock()).await else {
                        return DatabaseSample {
                            timeouts,
                            ..DatabaseSample::default()
                        };
                    };
                    let (mut sample, error) = ping(&pool, deadline, true).await;
                    if error.as_ref().is_some_and(should_shutdown_on_db_error) {
                        let _ = shutdown.send(ShutdownSignal::DatabaseHealthcheckFailed);
                    }
                    timeouts += sample.timeouts;
                    sample.timeouts = timeouts;
                    sample
                };
                let (database, extra) =
                    tokio::join!(db, tokio::time::timeout_at(deadline, check()));
                let ready_at = (database.ok && matches!(extra, Ok(true))).then_some(started);
                if tx
                    .send(Sample {
                        ready_at,
                        database: Some(database),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self { latest, probe }
    }
}

/// Measure acquisition and query time independently, within one deadline. Only the
/// readiness worker updates the Prometheus connection-wait gauge.
async fn ping(
    pool: &PgPool,
    deadline: tokio::time::Instant,
    monitored: bool,
) -> (DatabaseSample, Option<sqlx::Error>) {
    let open = pool.size();
    let in_use = open.saturating_sub(u32::try_from(pool.num_idle()).unwrap_or(u32::MAX));
    let started = Instant::now();
    let wait = monitored.then(|| DatabaseWait(started));
    let conn = tokio::time::timeout_at(deadline, pool.acquire()).await;
    drop(wait);
    let wait_ms = elapsed_ms(started);
    let mut sample = DatabaseSample {
        wait_ms,
        open,
        in_use,
        ..DatabaseSample::default()
    };
    let mut conn = match conn {
        Ok(Ok(conn)) => conn,
        Ok(Err(sqlx::Error::PoolTimedOut)) | Err(_) => {
            sample.timeouts = 1;
            return (sample, None);
        }
        Ok(Err(error)) => return (sample, Some(error)),
    };
    debug!(pool_wait_ms = wait_ms, "health database acquire");
    let querying = Instant::now();
    let result = tokio::time::timeout_at(
        deadline,
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&mut *conn),
    )
    .await;
    sample.ms = Some(elapsed_ms(querying));
    sample.ok = matches!(result, Ok(Ok(1)));
    (sample, result.ok().and_then(Result::err))
}

/// Convert a probe duration to whole milliseconds.
fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Returns true when a database error indicates expired/revoked credentials.
///
/// This intentionally targets authentication class failures so transient
/// network/database outages do not force restart loops.
fn should_shutdown_on_db_error(error: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_error) = error {
        if let Some(code) = db_error.code()
            && matches!(code.as_ref(), "28P01" | "28000")
        {
            return true;
        }

        return db_error
            .message()
            .to_ascii_lowercase()
            .contains("password authentication failed");
    }

    error
        .to_string()
        .to_ascii_lowercase()
        .contains("password authentication failed for user")
}

#[cfg(test)]
mod tests {
    use super::should_shutdown_on_db_error;
    use sqlx::error::{DatabaseError, ErrorKind};
    use std::{borrow::Cow, error::Error as StdError, fmt};

    #[derive(Debug)]
    struct TestDbError {
        code: Option<&'static str>,
        message: &'static str,
    }

    impl fmt::Display for TestDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}", self.message)
        }
    }

    impl StdError for TestDbError {}

    impl DatabaseError for TestDbError {
        fn message(&self) -> &str {
            self.message
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            self.code.map(Cow::Borrowed)
        }

        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    #[test]
    fn auth_failure_requests_shutdown() {
        let error = sqlx::Error::Protocol(
            "password authentication failed for user \"openbao-user\"".into(),
        );
        assert!(should_shutdown_on_db_error(&error));
    }

    #[test]
    fn sqlstate_28p01_requests_shutdown() {
        let error = sqlx::Error::Database(Box::new(TestDbError {
            code: Some("28P01"),
            message: "auth failed",
        }));
        assert!(should_shutdown_on_db_error(&error));
    }

    #[test]
    fn sqlstate_28000_requests_shutdown() {
        let error = sqlx::Error::Database(Box::new(TestDbError {
            code: Some("28000"),
            message: "invalid authorization",
        }));
        assert!(should_shutdown_on_db_error(&error));
    }

    #[test]
    fn non_auth_sqlstate_does_not_request_shutdown() {
        let error = sqlx::Error::Database(Box::new(TestDbError {
            code: Some("08006"),
            message: "connection failure",
        }));
        assert!(!should_shutdown_on_db_error(&error));
    }

    #[test]
    fn auth_message_without_code_requests_shutdown() {
        let error = sqlx::Error::Database(Box::new(TestDbError {
            code: None,
            message: "password authentication failed for user \"openbao-user\"",
        }));
        assert!(should_shutdown_on_db_error(&error));
    }

    #[test]
    fn timeout_failure_does_not_request_shutdown() {
        let error = sqlx::Error::PoolTimedOut;
        assert!(!should_shutdown_on_db_error(&error));
    }
}
