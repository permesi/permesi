//! Numbers of one replica that belong to no request, in the Prometheus text format.
//!
//! ## Flow Overview
//! 1. A [`Series`] is a static beside the code that knows the number: a sign-in, a failed answer of
//!    a provider, the last run of a task. Counting takes a short lock and never fails.
//! 2. The metrics renderer of each service calls [`Series::render`] with its own prefix.
//!    [`render_openbao`] and [`TASKS`] cover what both services do.
//!
//! Security boundary: label values are `&'static str`, so nothing a caller sent can become one, and
//! the number of series is bounded by the code. Never leak a string to get around that.

use std::{
    collections::BTreeMap,
    fmt::{self, Write},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

/// When each background task last did its work without an error, in seconds since 1970. Until its
/// first success it is when the task started, so that one that never works is noticed as well.
pub static TASKS: Series<1> = Series::gauge("task_last_success_timestamp_seconds", ["task"]);

/// When the credentials of `OpenBao` that are in use end unless they are renewed.
pub(crate) static CREDENTIALS: Series<1> = Series::gauge(
    "openbao_credential_expiry_timestamp_seconds",
    ["credential"],
);

/// Milliseconds the last health check waited for a database connection.
static DATABASE_WAIT: AtomicU64 = AtomicU64::new(0);

/// Notes on drop how long a health check has waited for a database connection, so also when the
/// check gives up.
pub(crate) struct DatabaseWait(pub(crate) std::time::Instant);

impl Drop for DatabaseWait {
    fn drop(&mut self) {
        let millis = u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX);
        DATABASE_WAIT.store(millis, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Counter,
    Gauge,
}

/// One metric with `N` labels. A combination of label values appears once it was counted, set or
/// expected.
#[derive(Debug)]
pub struct Series<const N: usize> {
    name: &'static str,
    kind: Kind,
    labels: [&'static str; N],
    values: Mutex<BTreeMap<[&'static str; N], u64>>,
}

impl<const N: usize> Series<N> {
    /// A number that only grows. Its name ends in `_total` and leaves out the service.
    #[must_use]
    pub const fn counter(name: &'static str, labels: [&'static str; N]) -> Self {
        Self::new(name, Kind::Counter, labels)
    }

    /// A number that is replaced. Its name leaves out the service.
    #[must_use]
    pub const fn gauge(name: &'static str, labels: [&'static str; N]) -> Self {
        Self::new(name, Kind::Gauge, labels)
    }

    const fn new(name: &'static str, kind: Kind, labels: [&'static str; N]) -> Self {
        Self {
            name,
            kind,
            labels,
            values: Mutex::new(BTreeMap::new()),
        }
    }

    /// Show a combination from now on, with zero until it is counted. Prometheus sees only the
    /// growth of a series it knows, so the first events would be missing otherwise.
    pub fn expect(&self, values: [&'static str; N]) {
        let mut stored = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        stored.entry(values).or_default();
    }

    /// Add one.
    pub fn count(&self, values: [&'static str; N]) {
        let mut stored = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        *stored.entry(values).or_default() += 1;
    }

    /// Replace the value.
    pub fn set(&self, values: [&'static str; N], value: u64) {
        let mut stored = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        stored.insert(values, value);
    }

    /// Leave out what is no longer known.
    pub(crate) fn forget(&self, values: [&'static str; N]) {
        let mut stored = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        stored.remove(&values);
    }

    /// The value so far, zero for one that was never counted.
    #[must_use]
    pub fn value(&self, values: [&'static str; N]) -> u64 {
        let stored = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        stored.get(&values).copied().unwrap_or_default()
    }

    /// Copy the fixed-label values so callers can aggregate without parsing exposition text.
    #[must_use]
    pub fn snapshot(&self) -> BTreeMap<[&'static str; N], u64> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Append what was counted, or nothing if that is nothing.
    ///
    /// # Errors
    /// Fails only when `out` does.
    pub fn render(&self, out: &mut impl Write, prefix: &str) -> fmt::Result {
        let kind = match self.kind {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
        };
        // A copy, so that no request waits for the formatting.
        let stored = self.snapshot();
        if stored.is_empty() {
            return Ok(());
        }
        let name = self.name;
        writeln!(out, "# TYPE {prefix}_{name} {kind}")?;
        for (values, value) in &stored {
            write!(out, "{prefix}_{name}")?;
            for (position, (label, text)) in self.labels.iter().zip(values).enumerate() {
                let open = if position == 0 { '{' } else { ',' };
                write!(out, "{open}{label}=\"{text}\"")?;
            }
            let close = if N == 0 { "" } else { "}" };
            writeln!(out, "{close} {value}")?;
        }
        Ok(())
    }
}

/// Credential kinds and their known expiry times, in Unix seconds.
#[must_use]
pub fn credential_expiries() -> BTreeMap<[&'static str; 1], u64> {
    CREDENTIALS.snapshot()
}

impl Series<1> {
    /// Note that `task` starts, unless it is known already.
    pub fn started(&self, task: &'static str) {
        let now = unix_seconds(Duration::ZERO);
        let mut stored = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        stored.entry([task]).or_insert(now);
    }

    /// Note that `task` just did its work.
    pub fn succeeded(&self, task: &'static str) {
        self.set([task], unix_seconds(Duration::ZERO));
    }

    /// Note when `credential` ends.
    pub(crate) fn ends(&self, credential: &'static str, expiry: Instant) {
        let left = expiry.saturating_duration_since(Instant::now());
        self.set([credential], unix_seconds(left));
    }
}

/// Append the requests to `OpenBao`, when its credentials end, and the wait for a connection.
///
/// # Errors
/// Fails only when `out` does.
pub fn render_openbao(out: &mut impl Write, prefix: &str) -> fmt::Result {
    writeln!(out, "# TYPE {prefix}_openbao_requests_total counter")?;
    for (result, count) in openbao_client::transport::answers() {
        writeln!(
            out,
            "{prefix}_openbao_requests_total{{result=\"{result}\"}} {count}"
        )?;
    }
    CREDENTIALS.render(out, prefix)?;
    let waited = Duration::from_millis(DATABASE_WAIT.load(Ordering::Relaxed)).as_secs_f64();
    writeln!(
        out,
        "# TYPE {prefix}_db_connection_wait_seconds gauge\n{prefix}_db_connection_wait_seconds {waited}"
    )
}

fn unix_seconds(from_now: Duration) -> u64 {
    (SystemTime::now() + from_now)
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn series_render_every_combination_once() -> Result<()> {
        static SEEN: Series<2> = Series::counter("seen_total", ["method", "result"]);
        let mut out = String::new();
        SEEN.render(&mut out, "test")?;
        assert_eq!(out, "", "nothing was counted");
        SEEN.expect(["passkey", "success"]);
        SEEN.count(["password", "success"]);
        SEEN.count(["passkey", "failed"]);
        SEEN.count(["password", "success"]);
        SEEN.render(&mut out, "test")?;
        assert_eq!(
            out,
            "# TYPE test_seen_total counter\n\
             test_seen_total{method=\"passkey\",result=\"failed\"} 1\n\
             test_seen_total{method=\"passkey\",result=\"success\"} 0\n\
             test_seen_total{method=\"password\",result=\"success\"} 2\n"
        );
        Ok(())
    }

    #[test]
    fn series_without_labels_keep_the_last_value() -> Result<()> {
        static WAIT: Series<0> = Series::gauge("wait", []);
        WAIT.set([], 3);
        WAIT.set([], 1);
        let mut out = String::new();
        WAIT.render(&mut out, "test")?;
        assert_eq!(out, "# TYPE test_wait gauge\ntest_wait 1\n");
        Ok(())
    }

    #[tokio::test]
    async fn series_of_times_use_the_clock_of_the_host() -> Result<()> {
        static TIMES: Series<1> = Series::gauge("times", ["what"]);
        let now = unix_seconds(Duration::ZERO);
        TIMES.succeeded("job");
        TIMES.set(["other"], 7);
        TIMES.started("other");
        assert_eq!(
            TIMES.value(["other"]),
            7,
            "a start hides no earlier success"
        );
        TIMES.started("new");
        assert!((now..now + 5).contains(&TIMES.value(["new"])));
        TIMES.forget(["new"]);
        assert_eq!(TIMES.value(["new"]), 0);
        TIMES.ends("token", Instant::now() + Duration::from_mins(1));
        assert!((now..now + 5).contains(&TIMES.value(["job"])));
        assert!((now + 59..now + 65).contains(&TIMES.value(["token"])));
        Ok(())
    }
}
