//! The candidate's readiness probe and the database's own transaction counters.
//!
//! `/ready` is a cached observation of the candidate, so its round trip measures
//! availability, not pool wait. The counters come from `pg_stat_database`; PostgreSQL
//! flushes backend counters lazily, so a window may trail by about a second.

use super::observe::Observer;
use super::report::{Stats, round};
use crate::fixture::Served;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::oneshot,
    time::{Instant, MissedTickBehavior, interval},
};

/// Latency and failures of the candidate's readiness probe on every replica.
#[derive(Default)]
pub(super) struct Readiness {
    latencies: Vec<Duration>,
    pub(super) failures: u64,
}

impl Readiness {
    pub(super) fn json(&self) -> Value {
        json!({
            "method": "GET /health and /ready on every replica every 250ms; /ready is a cached observation, so this is availability and round trip, not pool wait",
            "latency_ms": Stats::from_durations(self.latencies.iter().copied()).json(),
            "failures": self.failures,
        })
    }
}

pub(super) fn readiness(apps: Arc<Vec<Served>>) -> Observer<Readiness> {
    let (stop, mut stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut out = Readiness::default();
        let mut ticks = interval(Duration::from_millis(250));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                _ = ticks.tick() => {}
            }
            for app in apps.iter() {
                let began = Instant::now();
                match app.healthy().await {
                    Ok(()) => out.latencies.push(began.elapsed()),
                    Err(_) => out.failures += 1,
                }
            }
        }
        out
    });
    Observer::new(stop, task)
}

/// Server-side counters of the candidate database at one instant.
pub(super) struct DbStats {
    commits: i64,
    rollbacks: i64,
    deadlocks: i64,
    active_ms: f64,
    idle_tx_ms: f64,
}

impl DbStats {
    pub(super) async fn read(pool: &PgPool) -> Result<Self> {
        let row = sqlx::query(
            "SELECT xact_commit, xact_rollback, deadlocks, active_time::float8 AS active,
                    idle_in_transaction_time::float8 AS idle_tx
             FROM pg_stat_database WHERE datname = 'permesi'",
        )
        .fetch_one(pool)
        .await
        .context("Cannot read database counters")?;
        Ok(Self {
            commits: row.try_get("xact_commit")?,
            rollbacks: row.try_get("xact_rollback")?,
            deadlocks: row.try_get("deadlocks")?,
            active_ms: row.try_get("active")?,
            idle_tx_ms: row.try_get("idle_tx")?,
        })
    }

    pub(super) const fn deadlocks_since(&self, earlier: &Self) -> i64 {
        self.deadlocks - earlier.deadlocks
    }

    /// Window totals; PostgreSQL flushes backend counters lazily, so a window may trail by about a second.
    pub(super) fn since(&self, earlier: &Self) -> Value {
        let transactions = (self.commits - earlier.commits) + (self.rollbacks - earlier.rollbacks);
        json!({
            "method": "pg_stat_database deltas; includes the observers' own queries; backend counters flush lazily",
            "transactions": transactions,
            "rollbacks": self.rollbacks - earlier.rollbacks,
            "deadlocks": self.deadlocks_since(earlier),
            "active_time_ms": round(self.active_ms - earlier.active_ms),
            "idle_in_transaction_time_ms": round(self.idle_tx_ms - earlier.idle_tx_ms),
        })
    }
}
