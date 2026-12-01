//! Concurrent observers of the candidate's own PostgreSQL sessions and readiness.
//!
//! What the candidate does not export is not estimated. This module reports what can
//! be measured from outside: per-role session peaks against the configured pool size,
//! the age of open and idle-in-transaction sessions at sampling instants, lock waiters,
//! server-side transaction counters, and the availability and round trip of the
//! candidate's `/health` and `/ready`. Readiness is a cached observation, so its latency
//! says nothing about pool wait. The only pool-acquire measurement the candidate makes is
//! its health monitor's periodic acquisition, captured per replica by the shared fixture
//! and summarized in `poolwait` as sampled monitor acquisition, never per-request wait.

use super::{
    cluster::{POOL_MAX, REPLICAS},
    poolwait::{self, PoolWait},
    probe::{DbStats, Readiness, readiness},
    report::{Stage, Stats, round},
};
use crate::fixture::Served;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval},
};

const SESSIONS: &str = "
SELECT a.usename::text AS role, count(*)::bigint AS sessions,
       (count(*) FILTER (WHERE a.state = 'active'))::bigint AS active,
       (count(*) FILTER (WHERE a.state = 'idle in transaction'))::bigint AS idle_tx,
       (count(*) FILTER (WHERE a.wait_event_type = 'Lock'))::bigint AS lock_waiting,
       COALESCE(max(extract(epoch FROM clock_timestamp() - a.xact_start)) * 1000, 0)::float8 AS open_tx_ms,
       COALESCE(max(extract(epoch FROM clock_timestamp() - a.state_change))
                FILTER (WHERE a.state = 'idle in transaction') * 1000, 0)::float8 AS idle_tx_ms,
       (count(*) FILTER (WHERE left(a.query, 900) = left($1, 900)))::bigint AS claim_matches
FROM pg_stat_activity a
WHERE a.datname = 'permesi' AND a.backend_type = 'client backend'
  AND EXISTS (SELECT 1 FROM pg_auth_members m
              JOIN pg_roles g ON g.oid = m.roleid AND g.rolname = 'permesi_runtime'
              JOIN pg_roles r ON r.oid = m.member AND r.rolname = a.usename)
GROUP BY a.usename";

/// A running observer; finishing it stops the task and returns what it collected.
pub(super) struct Observer<T> {
    stop: oneshot::Sender<()>,
    task: JoinHandle<T>,
}

impl<T> Observer<T> {
    pub(super) const fn new(stop: oneshot::Sender<()>, task: JoinHandle<T>) -> Self {
        Self { stop, task }
    }

    pub(super) async fn finish(self) -> Result<T> {
        drop(self.stop);
        self.task.await.context("Observer task failed")
    }
}

#[derive(Default)]
struct Peak {
    sessions: i64,
    active: i64,
    idle_tx: i64,
    lock_waiting: i64,
    open_tx_ms: Vec<f64>,
    idle_tx_ms: f64,
}

/// Session-level peaks per candidate role; one role belongs to exactly one replica process.
#[derive(Default)]
pub(super) struct Activity {
    roles: Vec<Peak>,
    samples: u64,
    failures: u64,
    claim_matches: i64,
}

impl Activity {
    pub(super) fn max_sessions(&self) -> i64 {
        self.roles
            .iter()
            .map(|r| r.sessions)
            .max()
            .unwrap_or_default()
    }

    pub(super) fn max_idle_tx_ms(&self) -> f64 {
        self.roles.iter().map(|r| r.idle_tx_ms).fold(0.0, f64::max)
    }

    pub(super) fn json(&self) -> Value {
        let roles: Vec<Value> = self
            .roles
            .iter()
            .enumerate()
            .map(|(label, peak)| {
                json!({
                    "label": format!("role_{label}"),
                    "peak_sessions": peak.sessions,
                    "peak_active": peak.active,
                    "peak_idle_in_transaction": peak.idle_tx,
                    "samples_with_lock_waiter": peak.lock_waiting,
                    "open_transaction_age_ms": Stats::of(peak.open_tx_ms.clone()).json(),
                    "max_idle_in_transaction_age_ms": round(peak.idle_tx_ms),
                })
            })
            .collect();
        json!({"method": "pg_stat_activity sampled every 25ms; ages are lower bounds at sampling instants", "samples": self.samples, "sampler_failures": self.failures, "samples_showing_claim_statement": self.claim_matches, "roles": roles})
    }
}

/// Samples the candidate's roles until stopped. `claim` is the worker's claim statement
/// text, matched by prefix so the plan later taken from source is tied to what ran.
pub(super) fn sessions(pool: PgPool, claim: String) -> Observer<Activity> {
    let (stop, mut stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut seen: BTreeMap<String, Peak> = BTreeMap::new();
        let mut out = Activity::default();
        let mut ticks = interval(Duration::from_millis(25));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                _ = ticks.tick() => {}
            }
            match sqlx::query(SESSIONS).bind(&claim).fetch_all(&pool).await {
                Ok(rows) => {
                    out.samples += 1;
                    for row in rows {
                        if absorb(&mut seen, &mut out, &row).is_err() {
                            out.failures += 1;
                        }
                    }
                }
                Err(_) => out.failures += 1,
            }
        }
        out.roles = seen.into_values().collect();
        out
    });
    Observer { stop, task }
}

fn absorb(
    seen: &mut BTreeMap<String, Peak>,
    out: &mut Activity,
    row: &sqlx::postgres::PgRow,
) -> Result<()> {
    let peak = seen.entry(row.try_get("role")?).or_default();
    peak.sessions = peak.sessions.max(row.try_get("sessions")?);
    peak.active = peak.active.max(row.try_get("active")?);
    peak.idle_tx = peak.idle_tx.max(row.try_get("idle_tx")?);
    peak.lock_waiting += i64::from(row.try_get::<i64, _>("lock_waiting")? > 0);
    peak.idle_tx_ms = peak.idle_tx_ms.max(row.try_get("idle_tx_ms")?);
    let open: f64 = row.try_get("open_tx_ms")?;
    if open > 0.0 {
        peak.open_tx_ms.push(open);
    }
    out.claim_matches += row.try_get::<i64, _>("claim_matches")?;
    Ok(())
}

/// Open or idle-in-transaction sessions older than this would mean a held transaction.
const IDLE_TX_LIMIT_MS: f64 = 5000.0;

/// The observers of one measured window, started together and finished together.
pub(super) struct Watch {
    activity: Observer<Activity>,
    readiness: Observer<Readiness>,
    start: DbStats,
    apps: Arc<Vec<Served>>,
    began: Instant,
}

/// What the observers saw between `Watch::start` and `Watch::finish`.
pub(super) struct Seen {
    activity: Activity,
    readiness: Readiness,
    start: DbStats,
    end: DbStats,
    pool_wait: PoolWait,
}

impl Watch {
    pub(super) async fn start(
        pool: &PgPool,
        apps: Arc<Vec<Served>>,
        claim: String,
    ) -> Result<Self> {
        Ok(Self {
            activity: sessions(pool.clone(), claim),
            readiness: readiness(Arc::clone(&apps)),
            start: DbStats::read(pool).await?,
            began: Instant::now(),
            apps,
        })
    }

    /// Ends the window and reads the monitor samples inside it; a replica with none is reported.
    pub(super) async fn finish(self, pool: &PgPool) -> Result<Seen> {
        let workload_end = Instant::now();
        let (activity, readiness) = (
            self.activity.finish().await.context(Stage("observers"))?,
            self.readiness.finish().await.context(Stage("observers"))?,
        );
        let end = DbStats::read(pool).await.context(Stage("observers"))?;
        let pool_wait = poolwait::measure(&self.apps, self.began, workload_end)
            .await
            .context(Stage("pool_wait"))?;
        Ok(Seen {
            activity,
            readiness,
            start: self.start,
            end,
            pool_wait,
        })
    }
}

impl Seen {
    /// Readiness never failed, the sampler never failed, and both replicas stayed inside the
    /// configured pool with no held transaction or deadlock, while the worker's claim was seen.
    pub(super) fn clean(&self) -> bool {
        self.readiness.failures == 0
            && self.activity.failures == 0
            && self.activity.roles.len() == REPLICAS
            && self.activity.claim_matches > 0
            && self.activity.max_sessions() <= i64::from(POOL_MAX)
            && self.activity.max_idle_tx_ms() < IDLE_TX_LIMIT_MS
            && self.end.deadlocks_since(&self.start) == 0
            && self.pool_wait.complete()
    }

    pub(super) fn json(&self) -> Value {
        json!({
            "database_sessions": self.activity.json(),
            "readiness": self.readiness.json(),
            "database_window": self.end.since(&self.start),
            "pool": {
                "configured_max_per_replica": POOL_MAX,
                "pool_wait": self.pool_wait.json(),
            },
        })
    }
}
