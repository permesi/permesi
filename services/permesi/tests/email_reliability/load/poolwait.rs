//! Sampled pool acquisition of each replica's health monitor over a measured window.
//!
//! The candidate measures one thing about its pool: every five seconds its health monitor
//! acquires a connection and logs how long that took. The shared fixture captures that
//! trace per replica (`ServeOptions::capture_pool_wait`) and returns the samples inside a
//! window. These are samples of one periodic monitor acquisition, not the wait of any
//! authentication request, and nothing here is interpolated: a replica with no sample in
//! the window is reported as missing and fails the run, never filled in.
//!
//! A window shorter than the monitor period may contain no sample, so the end of the
//! window is extended, bounded, until every replica has produced one; the extension is
//! reported next to the window it extended.

use super::report::{Stats, round};
use crate::fixture::Served;
use anyhow::Result;
use serde_json::{Value, json};
use tokio::time::{Duration, Instant, interval};

/// One monitor period (5 s) plus slack for the first sample to be logged and captured.
const EXTENSION_BUDGET: Duration = Duration::from_secs(15);
const CHECK_EVERY: Duration = Duration::from_millis(500);

/// Per-replica samples of the monitor's pool acquisition inside one window.
pub(super) struct PoolWait {
    replicas: Vec<Stats>,
    window: Duration,
    extended: Duration,
}

impl PoolWait {
    /// Every replica contributed at least one actual sample.
    pub(super) fn complete(&self) -> bool {
        !self.replicas.is_empty() && self.replicas.iter().all(|samples| samples.n > 0)
    }

    pub(super) fn json(&self) -> Value {
        let replicas: Vec<Value> = self
            .replicas
            .iter()
            .enumerate()
            .map(|(label, samples)| {
                json!({"label": format!("replica_{label}"), "missing": samples.n == 0, "acquire_ms": samples.json()})
            })
            .collect();
        json!({
            "method": "sampled health-monitor pool acquisition (every 5 s, from the candidate's debug trace); not the wait of any authentication request",
            "window_seconds": round(self.window.as_secs_f64()),
            "extended_past_workload_seconds": round(self.extended.as_secs_f64()),
            "replicas": replicas,
        })
    }
}

/// Collects each replica's samples in `[began, now)`, extending the end until all have one.
/// A capture failure is an error, not an empty series. The fixture reads the captured trace
/// synchronously, so only the bounded wait between checks is asynchronous.
pub(super) async fn measure(
    apps: &[Served],
    began: Instant,
    workload_end: Instant,
) -> Result<PoolWait> {
    let deadline = Instant::now() + EXTENSION_BUDGET;
    let mut ticks = interval(CHECK_EVERY);
    loop {
        ticks.tick().await;
        let ended = Instant::now();
        let mut replicas = Vec::new();
        for app in apps {
            replicas.push(Stats::from_durations(app.pool_wait_samples(began, ended)?));
        }
        if replicas.iter().all(|samples| samples.n > 0) || ended >= deadline {
            return Ok(PoolWait {
                replicas,
                window: ended.duration_since(began),
                extended: ended.saturating_duration_since(workload_end),
            });
        }
    }
}
