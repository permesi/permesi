//! Seeded closed-loop signup workload against the served replicas.
//!
//! Flow Overview: a fixed seed expands to the same ordered list of recipients and
//! replica choices for every run, a fixed number of workers drain that list, and
//! each operation is one real OPAQUE signup (start and finish) on the candidate's
//! HTTPS API. The operation latency includes the test client's own password
//! hashing; that cost is identical in every state, so it cancels in a paired
//! comparison but must not be read as server time.
//!
//! All workers are one client to a replica, which by default accepts 16 public requests a
//! second from one. The workload waits for its turn to keep to that, before the measured time.

use super::report::Stats;
use crate::{fixture::Served, signup::Signup};
use anyhow::Result;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    sync::Mutex as Turn,
    task::JoinSet,
    time::{Instant, Interval, MissedTickBehavior, interval},
};

pub(super) const WORKERS: usize = 4;
/// Time between two signups on one replica. Each makes two requests, so this is 13 a second, and
/// the burst that a client may make stays for requests that arrive closer together than they left.
const PACE: Duration = Duration::from_millis(150);

/// Deterministic workload model: stage label, seed and operation count.
#[derive(Clone, Copy)]
pub(super) struct Plan {
    pub(super) stage: &'static str,
    pub(super) round: usize,
    pub(super) seed: u64,
    pub(super) operations: usize,
}

struct Operation {
    replica: usize,
    recipient: String,
}

/// Wall time of one finished signup ceremony (start, client hashing, finish).
pub(super) struct Sample(Duration);

pub(super) struct Outcome {
    pub(super) samples: Vec<Sample>,
    pub(super) failures: Vec<String>,
    pub(super) recipients: Vec<String>,
    pub(super) elapsed: Duration,
}

impl Outcome {
    /// Every operation must succeed: a failed auth operation is a finding, not a sample.
    pub(super) fn require_all(self) -> Result<Self> {
        if let Some(first) = self.failures.first() {
            anyhow::bail!(
                "{} of {} signups failed; first: {first}",
                self.failures.len(),
                self.recipients.len()
            );
        }
        Ok(self)
    }

    pub(super) fn latency(&self) -> Stats {
        Stats::from_durations(self.samples.iter().map(|s| s.0))
    }

    pub(super) fn json(&self) -> Value {
        json!({
            "operations": self.recipients.len(),
            "succeeded": self.samples.len(),
            "failed": self.failures.len(),
            "failure_classes": self.failures.iter().take(3).collect::<Vec<_>>(),
            "operation_latency_ms": self.latency().json(),
            "wall_seconds": super::report::round(self.elapsed.as_secs_f64()),
        })
    }
}

/// `SplitMix64`: a tiny, dependency-free stream so one seed fixes the whole model.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Expands the plan into ordered operations on reserved `.test` recipients.
fn schedule(plan: &Plan, replicas: usize) -> VecDeque<Operation> {
    let mut stream = Stream(plan.seed);
    (0..plan.operations)
        .map(|index| {
            let draw = stream.next();
            Operation {
                replica: usize::try_from(draw >> 32).unwrap_or_default() % replicas,
                recipient: format!(
                    "load-{}-{}-{index:03}-{:08x}@permesi.test",
                    plan.stage,
                    plan.round,
                    draw & 0xffff_ffff
                ),
            }
        })
        .collect()
}

/// Runs the whole plan with `WORKERS` concurrent closed-loop workers.
pub(super) async fn run(
    apps: &Arc<Vec<Served>>,
    issuer: &SigningKey,
    plan: &Plan,
) -> Result<Outcome> {
    let operations = schedule(plan, apps.len());
    let recipients = operations.iter().map(|o| o.recipient.clone()).collect();
    let queue = Arc::new(Mutex::new(operations));
    let turns: Arc<Vec<_>> = Arc::new(apps.iter().map(|_| Turn::new(pace())).collect());
    let began = Instant::now();
    let mut workers = JoinSet::new();
    for _ in 0..WORKERS {
        let (apps, issuer, queue) = (Arc::clone(apps), issuer.clone(), Arc::clone(&queue));
        let turns = Arc::clone(&turns);
        workers.spawn(async move {
            let mut done = Vec::new();
            while let Some(operation) = next(&queue) {
                if let Some(turn) = turns.get(operation.replica) {
                    turn.lock().await.tick().await;
                }
                done.push(execute(&apps, &issuer, operation).await);
            }
            done
        });
    }
    let (mut samples, mut failures) = (Vec::new(), Vec::new());
    while let Some(done) = workers.join_next().await {
        for result in done? {
            match result {
                Ok(sample) => samples.push(sample),
                Err(class) => failures.push(class),
            }
        }
    }
    Ok(Outcome {
        samples,
        failures,
        recipients,
        elapsed: began.elapsed(),
    })
}

/// A late signup does not make the next ones come faster.
fn pace() -> Interval {
    let mut turns = interval(PACE);
    turns.set_missed_tick_behavior(MissedTickBehavior::Delay);
    turns
}

fn next(queue: &Mutex<VecDeque<Operation>>) -> Option<Operation> {
    queue
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop_front()
}

/// One real signup; a failure is kept as a short fixed-text class, never a payload.
async fn execute(
    apps: &[Served],
    issuer: &SigningKey,
    operation: Operation,
) -> Result<Sample, String> {
    let began = Instant::now();
    let app = apps
        .get(operation.replica)
        .ok_or_else(|| "no such replica".to_owned())?;
    Signup::register(app, issuer, (&operation.recipient, None))
        .await
        .map_err(|error| error.to_string().chars().take(80).collect::<String>())?;
    Ok(Sample(began.elapsed()))
}
