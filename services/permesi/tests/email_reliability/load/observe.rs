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
                FILTER (WHERE a.state = 'idle in transaction') * 1000, 0)::float8 AS idle_tx_ms
FROM pg_stat_activity a
WHERE a.datname = 'permesi' AND a.backend_type = 'client backend' AND a.application_name = 'permesi'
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
        json!({"method": "pg_stat_activity sampled every 25ms; ages are lower bounds at sampling instants", "samples": self.samples, "sampler_failures": self.failures, "roles": roles})
    }
}

/// Samples only the served application pools, excluding the OpenBao grantor's own session.
pub(super) fn sessions(pool: PgPool) -> Observer<Activity> {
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
            match sqlx::query(SESSIONS).fetch_all(&pool).await {
                Ok(rows) => {
                    out.samples += 1;
                    for row in rows {
                        if absorb(&mut seen, &row).is_err() {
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

fn absorb(seen: &mut BTreeMap<String, Peak>, row: &sqlx::postgres::PgRow) -> Result<()> {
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
    Ok(())
}

/// Open or idle-in-transaction sessions older than this would mean a held transaction.
const IDLE_TX_LIMIT_MS: f64 = 5000.0;

/// The observers of one measured window, started together and finished together.
pub(super) struct Watch {
    query_id: i64,
    initial_claim_calls: i64,
    activity: Observer<Activity>,
    readiness: Observer<Readiness>,
    start: DbStats,
    apps: Arc<Vec<Served>>,
    began: Instant,
}

/// What the observers saw between `Watch::start` and `Watch::finish`.
pub(super) struct Seen {
    claim_calls: i64,
    activity: Activity,
    readiness: Readiness,
    start: DbStats,
    end: DbStats,
    pool_wait: PoolWait,
}

/// Counts completed calls of the exact planned statement by the independently issued runtime roles.
async fn claim_calls(pool: &PgPool, query_id: i64) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT coalesce(sum(calls),0)::bigint FROM pg_stat_statements
         WHERE queryid=$1 AND dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
           AND userid IN (SELECT member FROM pg_auth_members
                          WHERE roleid='permesi_runtime'::regrole AND NOT admin_option)",
    )
    .bind(query_id)
    .fetch_one(pool)
    .await?)
}

impl Watch {
    pub(super) async fn start(pool: &PgPool, apps: Arc<Vec<Served>>, claim: &str) -> Result<Self> {
        let query_id = super::plan::identify_claim(pool, claim).await?;
        let initial_claim_calls = claim_calls(pool, query_id).await?;
        Ok(Self {
            query_id,
            initial_claim_calls,
            activity: sessions(pool.clone()),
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
        let claim_calls = claim_calls(pool, self.query_id).await? - self.initial_claim_calls;
        let pool_wait = poolwait::measure(&self.apps, self.began, workload_end)
            .await
            .context(Stage("pool_wait"))?;
        Ok(Seen {
            claim_calls,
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
            && self.claim_calls > 0
            && self.activity.max_sessions() <= i64::from(POOL_MAX)
            && self.activity.max_idle_tx_ms() < IDLE_TX_LIMIT_MS
            && self.end.deadlocks_since(&self.start) == 0
            && self.pool_wait.complete()
    }

    pub(super) fn json(&self) -> Value {
        json!({
            "database_sessions": self.activity.json(),
            "worker_claim_calls": self.claim_calls,
            "readiness": self.readiness.json(),
            "database_window": self.end.since(&self.start),
            "pool": {
                "configured_max_per_replica": POOL_MAX,
                "pool_wait": self.pool_wait.json(),
            },
        })
    }
}
