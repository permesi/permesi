//! Paired idle and relay-outage workload runs and the regression rule that judges them.
//!
//! Flow Overview: every run owns a fresh database and two fresh replicas, so no run
//! inherits another's table growth. A pair shares one seed and one recipient schedule;
//! only the relay differs (a sink bound, or the same addresses left unbound). Pairs
//! alternate which state goes first so run order cannot masquerade as an outage effect.
//! The regression rule is fixed here, before any measurement, and is not tuned afterwards.

use super::{
    cluster::{Cluster, REPLICAS},
    observe::Watch,
    plan, queue,
    relay::Closed,
    report::{Gates, Stage, Stats, round},
    workload::{self, Plan},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

pub(super) const OPERATIONS: usize = 50;
pub(super) const PAIRS: usize = 3;
const EFFECT_BUDGET: Duration = Duration::from_mins(1);
/// An outage run regresses when its p50 or p95 latency exceeds idle by both the ratio and the floor.
const RATIO: f64 = 1.5;
const P50_FLOOR_MS: f64 = 100.0;
const P95_FLOOR_MS: f64 = 250.0;
/// Two of three pairs regressing is a repeatable effect; one is noise to report, not to gate.
const REPEATS: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Idle,
    Outage,
}

impl State {
    const fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Outage => "outage",
        }
    }
}

pub(super) struct Run {
    latency: Stats,
    pub(super) json: Value,
    pub(super) gates: Gates,
}

/// Runs one state on a fresh cluster and always reaps it.
pub(super) async fn run(state: State, round: usize, seed: u64) -> Result<Run> {
    let mut cluster = Box::pin(Cluster::start())
        .await
        .context(Stage("fixture_start"))?;
    let verdict = measure(&mut cluster, state, round, seed).await;
    let stopped = Box::pin(cluster.stop()).await.context(Stage("shutdown"));
    let run = verdict?;
    stopped?;
    Ok(run)
}

async fn measure(cluster: &mut Cluster, state: State, round: usize, seed: u64) -> Result<Run> {
    let pool = cluster.fixture.pool.clone();
    if state == State::Idle {
        cluster
            .restore(None)
            .await
            .context(Stage("relay_restore"))?;
    }
    let claim = plan::claim_sql().context(Stage("claim_source"))?;
    let watch = Watch::start(&pool, Arc::clone(&cluster.apps), &claim)
        .await
        .context(Stage("observers"))?;
    let began = Instant::now();
    let outcome = workload::run(
        &cluster.apps,
        &cluster.fixture.admission,
        &Plan {
            stage: "paired",
            round,
            seed,
            operations: OPERATIONS,
        },
    )
    .await
    .and_then(workload::Outcome::require_all)
    .context(Stage("workload"))?;
    let observed = watch.finish(&pool).await?;

    // The effect stage is read after the measured window, so waiting for it cannot distort latency.
    let operations = i64::try_from(OPERATIONS)?;
    let counts = match state {
        State::Idle => {
            queue::wait(&pool, EFFECT_BUDGET, |c| {
                c.pending == 0 && c.sent == operations
            })
            .await
        }
        State::Outage => queue::wait(&pool, EFFECT_BUDGET, |c| c.attempts_total >= 1).await,
    }
    .context(Stage("effect"))?;
    let window = began.elapsed();
    let rows = queue::rows(&pool, &outcome.recipients)
        .await
        .context(Stage("effect"))?;
    let relays = cluster.close_relays().await;

    let mut gates = Gates::default();
    gates.check("readiness_pool_and_transactions_bounded", observed.clean());
    gates.check(
        "one_job_per_operation",
        queue::distinct(&rows) && rows.len() == OPERATIONS,
    );
    match state {
        State::Idle => gates.check(
            "idle_every_job_acknowledged",
            counts.failed == 0
                && rows.iter().all(super::queue::Row::is_sent)
                && relays_bounded(&relays, OPERATIONS),
        ),
        State::Outage => {
            let bound = i64::try_from(REPLICAS)? * (i64::try_from(window.as_secs())? + 2);
            gates.check(
                "outage_every_job_pending_with_real_refusal",
                counts.sent == 0
                    && counts.failed == 0
                    && rows.iter().all(super::queue::Row::is_pending)
                    && counts.attempts_total >= 1,
            );
            gates.check(
                "outage_attempts_bounded_by_poll_rate",
                counts.attempts_total <= bound,
            );
        }
    }
    let json = json!({
        "state": state.label(),
        "round": round,
        "workload": outcome.json(),
        "effect": counts.json(),
        "relays": relays.iter().map(Closed::json).collect::<Vec<_>>(),
        "observers": observed.json(),
    });
    Ok(Run {
        latency: outcome.latency(),
        json,
        gates,
    })
}

/// Idle sinks acknowledged every message exactly once within one socket and one send per replica.
fn relays_bounded(relays: &[Closed], messages: usize) -> bool {
    let accepted: u64 = relays.iter().map(|r| r.counts.messages).sum();
    relays.len() == REPLICAS
        && u64::try_from(messages) == Ok(accepted)
        && relays.iter().all(|r| {
            r.counts.peak_open <= 1 && r.counts.peak_in_flight <= 1 && r.counts.errors == 0
        })
}

/// Applies the fixed rule to each (idle, outage) pair and gates a repeatable regression.
pub(super) fn judge(pairs: &[(Run, Run)]) -> (Value, Gates) {
    let verdicts: Vec<Value> = pairs
        .iter()
        .map(|(idle, outage)| {
            let regressed = exceeds(idle.latency.p50, outage.latency.p50, P50_FLOOR_MS)
                || exceeds(idle.latency.p95, outage.latency.p95, P95_FLOOR_MS);
            json!({
                "idle": idle.latency.json(), "outage": outage.latency.json(),
                "p50_ratio": round(ratio(idle.latency.p50, outage.latency.p50)),
                "p95_ratio": round(ratio(idle.latency.p95, outage.latency.p95)),
                "regressed": regressed,
            })
        })
        .collect();
    let regressed = verdicts.iter().filter(|v| v["regressed"] == true).count();
    let mut gates = Gates::default();
    gates.check("compare_has_all_pairs", pairs.len() == PAIRS);
    gates.check(
        "no_repeatable_material_regression_under_outage",
        regressed < REPEATS,
    );
    let rule = json!({
        "rule": "pair regresses when outage p50 or p95 exceeds idle by the ratio and the floor",
        "ratio": RATIO, "p50_floor_ms": P50_FLOOR_MS, "p95_floor_ms": P95_FLOOR_MS,
        "pairs_needed_for_repeatable": REPEATS,
        "set_before_measurement": true,
        "latency": "wall time of one real signup ceremony including the test client's own password hashing, identical in both states",
    });
    (
        json!({"rule": rule, "pairs": verdicts, "regressed_pairs": regressed}),
        gates,
    )
}

fn ratio(idle: f64, outage: f64) -> f64 {
    if idle > 0.0 { outage / idle } else { 0.0 }
}

fn exceeds(idle: f64, outage: f64, floor: f64) -> bool {
    ratio(idle, outage) > RATIO && outage - idle > floor
}
