//! Recovery of a 100-job backlog across two replicas, with real signups arriving meanwhile.
//!
//! Flow Overview: with the relay down, 100 real signups commit 100 distinct valid jobs
//! through both replicas; the workers record real refused attempts and the queue stays
//! intact. The very relay addresses then come back while 50 more real signups run, and
//! both replicas drain the queue. The witness proves the original jobs were neither
//! replaced nor re-keyed, that each was acknowledged inside its original validity, and
//! that sockets and sends stayed within one per replica.

use super::{
    cluster::{Cluster, REPLICAS},
    observe::{Seen, Watch},
    plan::{self, Plans},
    queue::{self, Counts, Row},
    relay::Closed,
    report::{Gates, Stage, round},
    workload::{self, Outcome, Plan},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::time::Instant;

pub(super) const BACKLOG_JOBS: usize = 100;
const DRAIN_LOAD_OPERATIONS: usize = 50;
const REFUSAL_BUDGET: Duration = Duration::from_secs(30);
const DRAIN_BUDGET: Duration = Duration::from_mins(4);

/// A finished scenario: its report section and the named conditions it was judged by.
pub(super) struct Section {
    pub(super) json: Value,
    pub(super) gates: Gates,
}

/// Jobs committed during the outage, as the outbox held them before the relay returned.
struct Outage {
    backlog: Outcome,
    before: Vec<Row>,
    refused: Counts,
    bound: i64,
}

/// The restored relay: signups that ran meanwhile, and the queue once it had drained.
struct Drain {
    load: Outcome,
    drained: Counts,
    after: Vec<Row>,
    load_rows: Vec<Row>,
    seconds: f64,
}

pub(super) async fn run(seed: u64) -> Result<Section> {
    let mut cluster = Box::pin(Cluster::start())
        .await
        .context(Stage("fixture_start"))?;
    let verdict = scenario(&mut cluster, seed).await;
    let stopped = Box::pin(cluster.stop()).await.context(Stage("shutdown"));
    let section = verdict?;
    stopped?;
    Ok(section)
}

async fn scenario(cluster: &mut Cluster, seed: u64) -> Result<Section> {
    let pool = cluster.fixture.pool.clone();
    let claim = plan::claim_sql().context(Stage("claim_source"))?;
    let watch = Watch::start(&pool, Arc::clone(&cluster.apps), &claim)
        .await
        .context(Stage("observers"))?;
    let outage = enqueue(cluster, seed)
        .await
        .context(Stage("enqueue_under_outage"))?;
    let drain = drain(cluster, seed, &outage.backlog.recipients)
        .await
        .context(Stage("restore_and_drain"))?;
    let window = watch.finish(&pool).await?;
    let relays = cluster.close_relays().await;
    let plans = plan::capture(&pool, &claim)
        .await
        .context(Stage("plan_capture"))?;
    Ok(Section {
        json: describe(&outage, &drain, (&window, &relays, &plans)),
        gates: judge(&outage, &drain, (&window, &relays, &plans)),
    })
}

/// Commits the backlog through both replicas while the relay is down and waits for a real refusal.
async fn enqueue(cluster: &Cluster, seed: u64) -> Result<Outage> {
    let pool = &cluster.fixture.pool;
    let began = Instant::now();
    let backlog = workload::run(
        &cluster.apps,
        &cluster.fixture.admission,
        &Plan {
            stage: "backlog",
            round: 0,
            seed,
            operations: BACKLOG_JOBS,
        },
    )
    .await?
    .require_all()?;
    let before = queue::rows(pool, &backlog.recipients).await?;
    let refused = queue::wait(pool, REFUSAL_BUDGET, |c| c.attempts_total >= 1).await?;
    // One refused claim per replica per poll second is the most the worker may make.
    let bound = i64::try_from(REPLICAS)? * (i64::try_from(began.elapsed().as_secs())? + 2);
    Ok(Outage {
        backlog,
        before,
        refused,
        bound,
    })
}

/// Restores the same relay addresses, runs more real signups, and waits for the queue to empty.
async fn drain(cluster: &mut Cluster, seed: u64, originals: &[String]) -> Result<Drain> {
    // Each worker can independently cool down for up to a minute after a refusal. Hold
    // the first greeting of each restored sink until both workers have a real leased job.
    // A stopped worker still fails the test, even if its sibling could drain the backlog.
    cluster.restore(Some(&Arc::new(tokio::sync::Barrier::new(REPLICAS))))?;
    let restored = Instant::now();
    let load = workload::run(
        &cluster.apps,
        &cluster.fixture.admission,
        &Plan {
            stage: "drain",
            round: 0,
            seed: seed.wrapping_add(1),
            operations: DRAIN_LOAD_OPERATIONS,
        },
    )
    .await?
    .require_all()?;
    let total = i64::try_from(BACKLOG_JOBS + DRAIN_LOAD_OPERATIONS)?;
    let pool = &cluster.fixture.pool;
    let drained = queue::wait(pool, DRAIN_BUDGET, |c| c.pending == 0 && c.sent == total).await?;
    let seconds = restored.elapsed().as_secs_f64();
    let after = queue::rows(pool, originals).await?;
    let load_rows = queue::rows(pool, &load.recipients).await?;
    Ok(Drain {
        load,
        drained,
        after,
        load_rows,
        seconds,
    })
}

fn judge(outage: &Outage, drain: &Drain, evidence: (&Seen, &[Closed], &Plans)) -> Gates {
    let (window, relays, plans) = evidence;
    let (before, after) = (&outage.before, &drain.after);
    let mut gates = Gates::default();
    gates.check(
        "backlog_is_100_distinct_live_pending_jobs",
        before.len() == BACKLOG_JOBS
            && queue::distinct(before)
            && before.iter().all(|r| r.is_pending() && r.token_live),
    );
    gates.check(
        "outage_attempts_were_real_refusals_and_nothing_terminalized",
        outage.refused.attempts_total >= 1
            && outage.refused.sent == 0
            && outage.refused.failed == 0
            && usize::try_from(outage.refused.pending) == Ok(BACKLOG_JOBS),
    );
    gates.check(
        "outage_attempts_bounded_by_poll_rate",
        outage.refused.attempts_total <= outage.bound,
    );
    gates.check(
        "every_job_reached_smtp_accepted_no_failed",
        drain.drained.failed == 0 && drain.drained.pending == 0,
    );
    gates.check(
        "original_jobs_unchanged_identity",
        after.len() == before.len() && after.iter().zip(before).all(|(a, b)| a.same_identity(b)),
    );
    gates.check(
        "original_jobs_acknowledged_inside_original_validity",
        after
            .iter()
            .all(|r| r.is_sent() && r.delivered_in_validity && r.token_live)
            && drain.load_rows.iter().all(Row::is_sent),
    );
    gates.check(
        "relay_acceptances_match_outbox_exactly",
        acceptances_match(relays, [after, &drain.load_rows]),
    );
    gates.check(
        "both_replicas_delivered_within_one_socket_and_send",
        relays.len() == REPLICAS
            && relays.iter().all(|r| {
                r.counts.messages > 0
                    && r.counts.peak_open <= 1
                    && r.counts.peak_in_flight <= 1
                    && r.counts.errors == 0
            }),
    );
    gates.check("readiness_pool_and_transactions_bounded", window.clean());
    gates.check("due_path_uses_index_with_bounded_buffers", plans.bounded());
    gates.check(
        "inactive_poll_uses_index_with_bounded_buffers",
        plans.inactive_bounded(),
    );
    gates
}

fn describe(outage: &Outage, drain: &Drain, evidence: (&Seen, &[Closed], &Plans)) -> Value {
    let (window, relays, plans) = evidence;
    let remaining = drain
        .after
        .iter()
        .map(|r| r.remaining_seconds)
        .fold(f64::MAX, f64::min);
    json!({
        "jobs": BACKLOG_JOBS,
        "load_operations_during_drain": DRAIN_LOAD_OPERATIONS,
        "stages": {
            "enqueue_under_outage": outage.backlog.json(),
            "signups_during_drain": drain.load.json(),
        },
        "effect": {
            "after_enqueue_before_restore": outage.refused.json(),
            "after_drain": drain.drained.json(),
            "attempt_bound_before_restore": outage.bound,
        },
        "identity": {
            "originals": outage.before.len(),
            "digest_before": queue::identity_digest(&outage.before),
            "digest_after": queue::identity_digest(&drain.after),
        },
        "restoration": {
            "seconds_from_relay_restore_to_all_acknowledged": round(drain.seconds),
            "min_original_validity_remaining_seconds_after_drain": round(remaining),
            "configured_validity_seconds": 900,
            "original_attempts_max": drain.after.iter().map(|r| r.attempts).max(),
        },
        "relays": relays.iter().map(Closed::json).collect::<Vec<_>>(),
        "observers": window.json(),
        "plans": plans.json(),
    })
}

/// The relays' acknowledged (recipient, Message-ID) pairs equal the outbox's, with no duplicates.
fn acceptances_match(relays: &[Closed], rows: [&[Row]; 2]) -> bool {
    let accepted: Vec<_> = relays
        .iter()
        .flat_map(|r| r.accepted.iter().cloned())
        .collect();
    let wanted: BTreeSet<_> = rows
        .iter()
        .flat_map(|set| set.iter())
        .map(|r| (r.email.clone(), r.message_id.clone()))
        .collect();
    accepted.len() == wanted.len() && accepted.into_iter().collect::<BTreeSet<_>>() == wanted
}
