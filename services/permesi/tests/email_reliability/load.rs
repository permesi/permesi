//! Deterministic load and backlog witness for the durable email outbox.
//!
//! Flow Overview: `backlog_recovery_under_load` always runs the real 100-job recovery
//! across two served replicas: jobs are committed while the relay is down, the same relay
//! addresses return while real signups continue, and every original job is acknowledged
//! inside its original validity with its identity unchanged. With
//! `PERMESI_EMAIL_LOAD_MODE=compare` the same case also runs three paired idle and
//! outage workloads of 50 real signups each from one seed; `scripts/test-email-load`
//! selects the mode and the optional report path.
//!
//! Measurements come only from the candidate and its database: request wall time,
//! sampled session and transaction state, server counters, a readiness probe, exact
//! outbox rows and the claim plan on a retention-sized dataset. PostgreSQL statement
//! counters measure actual worker claim calls. Pool wait samples come from each
//! replica’s health monitor. Per-request acquire latency remains unmeasured. Reports
//! carry counts, aggregates and digests, never recipients, tokens, Message-IDs or SQL
//! values.

#[path = "load/cluster.rs"]
mod cluster;
#[path = "load/observe.rs"]
mod observe;
#[path = "load/paired.rs"]
mod paired;
#[path = "load/plan.rs"]
mod plan;
#[path = "load/poolwait.rs"]
mod poolwait;
#[path = "load/probe.rs"]
mod probe;
#[path = "load/queue.rs"]
mod queue;
#[path = "load/recovery.rs"]
mod recovery;
#[path = "load/relay.rs"]
mod relay;
#[path = "load/report.rs"]
mod report;
#[path = "load/workload.rs"]
mod workload;

use anyhow::{Context, Result, bail};
use paired::{PAIRS, State};
use report::Stage;
use serde_json::{Value, json};
use std::{env, path::Path};
use tokio::time::{Duration, timeout};

const MODE_ENV: &str = "PERMESI_EMAIL_LOAD_MODE";
/// Fixed model seed; both states of a pair and every rerun see the same schedule.
const SEED: u64 = 0x5eed_c0de_2026_1130;
const RECOVERY_BUDGET: Duration = Duration::from_mins(15);
const COMPARE_BUDGET: Duration = Duration::from_hours(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Recovery,
    Compare,
}

impl Mode {
    fn from_env() -> Result<Self> {
        match env::var(MODE_ENV).as_deref() {
            Ok("recovery") | Err(env::VarError::NotPresent) => Ok(Self::Recovery),
            Ok("compare") => Ok(Self::Compare),
            _ => bail!("{MODE_ENV} must be recovery or compare"),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
            Self::Compare => "compare",
        }
    }
}

/// Proves 100 distinct valid jobs recover across two replicas; compare mode adds paired runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn backlog_recovery_under_load() -> Result<()> {
    let mode = Mode::from_env()?;
    let budget = if mode == Mode::Compare {
        COMPARE_BUDGET
    } else {
        RECOVERY_BUDGET
    };
    let finished = Box::pin(timeout(budget, scenarios(mode)))
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!("Load witness exceeded its budget").context(Stage("budget")))
        });
    let (mut report, gates) = match finished {
        Ok(done) => done,
        Err(error) => {
            // Reports carry only a fixed stage label; the error text goes to the test log.
            let stage = error
                .downcast_ref::<Stage>()
                .map_or("unclassified", |s| s.0);
            report::write(
                &json!({"case": "backlog_recovery_under_load", "mode": mode.label(), "verdict": "error", "stage": stage}),
            )?;
            return Err(error);
        }
    };
    let failed = gates.failed();
    put(&mut report, "gates", gates.json());
    put(
        &mut report,
        "verdict",
        json!(if failed.is_empty() { "pass" } else { "fail" }),
    );
    report::write(&report)?;
    println!(
        "backlog_recovery_under_load: selected=1 mode={} gates={} failed={} jobs={} pairs={} cleanup=true",
        mode.label(),
        gates.count(),
        failed.len(),
        recovery::BACKLOG_JOBS,
        if mode == Mode::Compare { PAIRS } else { 0 },
    );
    if !failed.is_empty() {
        if let Some(counts) = report.pointer("/recovery/relays") {
            eprintln!("Recovery relay counts: {counts}");
        }
        if let Some(observations) = report.pointer("/recovery/observers") {
            eprintln!("Recovery observers: {observations}");
        }
        if let Some(plans) = report.pointer("/recovery/plans") {
            eprintln!("Recovery query plans: {plans}");
        }
        bail!("Load gates failed: {}", failed.join(", "));
    }
    Ok(())
}

/// Runs the recovery and, in compare mode, the paired workloads; returns the report body.
async fn scenarios(mode: Mode) -> Result<(Value, report::Gates)> {
    // Name the source and binaries before spending a run on a report that could not be trusted.
    let provenance = if report::requested() {
        provenance()?
    } else {
        Value::Null
    };
    let recovered = Box::pin(recovery::run(SEED)).await?;
    let mut gates = recovered.gates;
    let mut report = json!({
        "schema": 1,
        "case": "backlog_recovery_under_load",
        "task": 9,
        "mode": mode.label(),
        "provenance": provenance,
        "recovery": recovered.json,
    });
    if mode == Mode::Compare {
        let mut pairs = Vec::new();
        let mut runs = Vec::new();
        for round in 0..PAIRS {
            let order = if round % 2 == 0 {
                [State::Idle, State::Outage]
            } else {
                [State::Outage, State::Idle]
            };
            let (mut idle, mut outage) = (None, None);
            for state in order {
                let run = Box::pin(paired::run(state, round, SEED))
                    .await
                    .context(Stage(match state {
                        State::Idle => "paired_idle",
                        State::Outage => "paired_outage",
                    }))?;
                match state {
                    State::Idle => idle = Some(run),
                    State::Outage => outage = Some(run),
                }
            }
            let (idle, outage) = idle.zip(outage).context("A pair is missing a state")?;
            runs.push(json!({"idle": idle.json, "outage": outage.json}));
            gates.absorb(idle.gates.prefixed(&format!("pair{round}_idle")));
            gates.absorb(outage.gates.prefixed(&format!("pair{round}_outage")));
            pairs.push((idle, outage));
        }
        let (verdict, judged) = paired::judge(&pairs);
        gates.absorb(judged);
        put(&mut report, "runs", Value::Array(runs));
        put(&mut report, "comparison", verdict);
    }
    Ok((report, gates))
}

fn put(report: &mut Value, key: &str, value: Value) {
    if let Some(body) = report.as_object_mut() {
        body.insert(key.to_owned(), value);
    }
}

/// Seed, model, bounds, and the exact binaries and candidate identity that produced the numbers.
fn provenance() -> Result<Value> {
    // A report is evidence for one named source and one pair of binaries; refuse anything vaguer.
    let candidate = report::candidate().context(Stage("candidate_identity"))?;
    Ok(json!({
        "candidate": candidate,
        "binaries": {
            "permesi": report::binary(Path::new(env!("CARGO_BIN_EXE_permesi")))?,
            "test": report::binary(&env::current_exe()?)?,
        },
        "seed": format!("{SEED:#018x}"),
        "model": "closed loop, 4 workers, seeded replica choice and recipients, real OPAQUE signup start+finish over HTTPS",
        "replicas": cluster::REPLICAS,
        "operations_per_run": paired::OPERATIONS,
        "pairs": PAIRS,
        "backlog_jobs": recovery::BACKLOG_JOBS,
        "workers": workload::WORKERS,
        "candidate_settings": {"capture_pool_wait": true, "poll_seconds": 1, "send_timeout_seconds": 120, "lease_seconds": 150, "verifier_ttl_seconds": 900, "pool_max_connections_per_replica": cluster::POOL_MAX, "auth_rate_limit_attempts": cluster::RATE_LIMIT_ATTEMPTS, "public_requests_per_second": cluster::PUBLIC_REQUESTS, "auth_rate_limit_reason": "one un-headered loopback client shares the candidate's unknown IP bucket (default 100 per 10 minutes)"},
        "relay": "owned loopback SMTP sink per replica; outage reserves the same address without listening",
        "database": "owned PostgreSQL container through the existing served fixture",
    }))
}
