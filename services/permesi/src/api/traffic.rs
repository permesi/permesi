//! Short, bounded infrastructure history for an enabled operator's full session.
//!
//! ## Flow Overview
//! Every 30 seconds, close a slot by subtracting the cumulative counters at its start.
//! The current slot uses the same calculation at read time. Readiness already samples
//! PostgreSQL; the traffic worker uses those observations and checks OpenBao once per
//! slot. The worker records changes in health with fixed, value-free event codes.
//!
//! Only aggregate values leave this module. Route names, token material, SQL errors,
//! user identifiers and network addresses stay out of the history.

use super::handlers::{
    AdmissionVerifier,
    auth::{AdminState, activity::SIGN_INS, types::OpenBaoStatus},
};
use crate::openbao::step_up::StepUpClient;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use service_utils::{
    counters::{TASKS, credential_expiries},
    health::{DatabaseSample, Observation},
    http_metrics::{HttpMetrics, HttpSnapshot},
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{sync::Mutex as AsyncMutex, task::JoinHandle, time::Instant};
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;

const SLOT_SECONDS: u64 = 30;
/// Two missed samples of `OpenBao` make its last answer too old.
const OPENBAO_FRESH: Duration = Duration::from_secs(3 * SLOT_SECONDS);
const MAX_SLOTS: usize = 120;
const MAX_EVENTS: usize = 100;
const POLL: Duration = Duration::from_secs(5);
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

// The percent and age thresholds match contrib/prometheus/alerts.yml.
const FAILED_PERCENT: u64 = 5;
const FAILED_SAMPLE_MIN: u64 = 20;
const POOL_PERCENT: u64 = 90;
const TASK_SECONDS: i64 = 600;
const CLEANUP_SECONDS: i64 = 10_800;
const CREDENTIAL_SECONDS: i64 = 900;
const AGENT_SECONDS: i64 = 150;

type SignIns = BTreeMap<[&'static str; 2], u64>;
type Credentials = BTreeMap<[&'static str; 1], u64>;

/// The replica's current and recently closed slots, in chronological order.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub(crate) struct TrafficHistory {
    replica: String,
    started_at: String,
    version: String,
    now: String,
    slot_seconds: u64,
    slots: Vec<TrafficSlot>,
    bounds_ms: Vec<u64>,
    connections_max: u32,
    tasks: Vec<TrafficTask>,
    events: Vec<TrafficEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
struct TrafficSlot {
    start: String,
    requests: u64,
    failed: u64,
    refused: u64,
    within: Vec<u64>,
    admissions: u64,
    sign_ins: Vec<(String, String, u64)>,
    database: Option<DatabaseProbe>,
    openbao: Option<DependencyProbe>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
struct DatabaseProbe {
    ok: bool,
    ms: Option<u64>,
    wait_ms: u64,
    in_use: u32,
    open: u32,
    timeouts: u64,
}

/// One timed, read-only dependency check. A missing duration means no query ran.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
pub(crate) struct DependencyProbe {
    pub(crate) ok: bool,
    pub(crate) ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
struct TrafficTask {
    task: String,
    last_success_at: String,
    overdue: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
struct TrafficEvent {
    at: String,
    component: String,
    severity: String,
    code: String,
}

#[derive(Debug, Default)]
struct Totals {
    http: HttpSnapshot,
    admissions: u64,
    sign_ins: SignIns,
    timeouts: u64,
}

impl Totals {
    /// Produce a delta using the same cumulative latency bounds as Prometheus.
    fn since(
        &self,
        start: Timestamp,
        baseline: &Self,
        db: Option<DatabaseSample>,
        openbao: Option<DependencyProbe>,
    ) -> TrafficSlot {
        TrafficSlot {
            start: start.to_string(),
            requests: self.http.requests.saturating_sub(baseline.http.requests),
            failed: self.http.failed.saturating_sub(baseline.http.failed),
            refused: self.http.refused.saturating_sub(baseline.http.refused),
            within: self
                .http
                .within
                .iter()
                .zip(baseline.http.within)
                .map(|(end, start)| end.saturating_sub(start))
                .collect(),
            admissions: self.admissions.saturating_sub(baseline.admissions),
            sign_ins: self
                .sign_ins
                .iter()
                .filter_map(|([method, result], end)| {
                    let value = end.saturating_sub(
                        baseline
                            .sign_ins
                            .get(&[*method, *result])
                            .copied()
                            .unwrap_or(0),
                    );
                    (value > 0).then(|| (method.to_string(), result.to_string(), value))
                })
                .collect(),
            database: db.map(|db| DatabaseProbe {
                ok: db.ok,
                ms: db.ms,
                wait_ms: db.wait_ms,
                in_use: db.in_use,
                open: db.open,
                timeouts: self.timeouts.saturating_sub(baseline.timeouts),
            }),
            openbao,
        }
    }
}

#[derive(Debug)]
struct Window {
    start: Timestamp,
    deadline: Instant,
    baseline: Totals,
    closed: VecDeque<TrafficSlot>,
    events: VecDeque<TrafficEvent>,
    conditions: BTreeMap<Condition, bool>,
    slot_openbao: Option<DependencyProbe>,
    latest_openbao: OpenBaoStatus,
    /// When `latest_openbao` was read.
    openbao_at: Option<Instant>,
}

/// Shared by the replica's worker, admin reads and explicit flow checks.
#[derive(Debug)]
pub(crate) struct Traffic {
    replica: String,
    started_at: Timestamp,
    connections_max: u32,
    requests: Arc<HttpMetrics>,
    admission: Arc<AdmissionVerifier>,
    observation: Observation,
    openbao_gate: AsyncMutex<()>,
    window: Mutex<Window>,
}

impl Traffic {
    /// Start a new history with independent state for this process.
    pub(super) fn new(
        requests: Arc<HttpMetrics>,
        admission: Arc<AdmissionVerifier>,
        observation: Observation,
        connections_max: u32,
    ) -> Arc<Self> {
        let started_at = Timestamp::now();
        let baseline = totals(&requests, &admission, observation.database());
        Arc::new(Self {
            // Long enough to tell the replicas of one installation apart, short enough to read.
            replica: format!("{:08x}", uuid::Uuid::new_v4().as_fields().0),
            started_at,
            connections_max,
            requests,
            admission,
            observation,
            openbao_gate: AsyncMutex::new(()),
            window: Mutex::new(Window {
                start: started_at,
                deadline: Instant::now() + Duration::from_secs(SLOT_SECONDS),
                baseline,
                closed: VecDeque::new(),
                events: VecDeque::new(),
                conditions: BTreeMap::new(),
                slot_openbao: None,
                latest_openbao: unknown_openbao("unknown"),
                openbao_at: None,
            }),
        })
    }

    /// Start the sole traffic sampler alongside the service workers. The database
    /// readings come from the existing readiness monitor.
    pub(super) fn spawn(
        self: Arc<Self>,
        admin: Arc<AdminState>,
        stop: CancellationToken,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut clock = tokio::time::interval(POLL);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    _ = clock.tick() => {}
                }
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    () = self.sample(admin.openbao_client()) => {}
                }
            }
        })
    }

    /// Read the history and extended OpenBao status from the same replica without network IO.
    pub(crate) fn read(&self) -> (TrafficHistory, OpenBaoStatus) {
        let mut window = self.lock();
        let now = Timestamp::now();
        let (current, tasks, credentials) = self.refresh(&mut window, now);
        // An old answer says nothing about now, and must not look healthy.
        let mut openbao = if window
            .openbao_at
            .is_some_and(|at| at.elapsed() < OPENBAO_FRESH)
        {
            window.latest_openbao.clone()
        } else {
            unknown_openbao("unknown")
        };
        if let Some((token, ends)) = credentials
            .get(&["token"])
            .map(|ends| ("token", *ends))
            .or_else(|| {
                credentials
                    .get(&["agent_token"])
                    .map(|ends| ("agent_token", *ends))
            })
        {
            openbao.token_expires_at = timestamp(ends);
            openbao.token_ending = credential_ending(token, ends, now.as_second());
        }
        let history = TrafficHistory {
            replica: self.replica.clone(),
            started_at: self.started_at.to_string(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            now: now.to_string(),
            slot_seconds: SLOT_SECONDS,
            slots: window.closed.iter().cloned().chain([current]).collect(),
            bounds_ms: HttpMetrics::bounds_ms().to_vec(),
            connections_max: self.connections_max,
            tasks,
            events: window.events.iter().cloned().collect(),
        };
        (history, openbao)
    }

    /// The name of this replica in the console.
    pub(crate) fn replica(&self) -> &str {
        &self.replica
    }

    /// Last database readiness measurement, with no acquisition or query.
    pub(crate) fn database_healthy(&self) -> bool {
        self.observation.healthy()
    }

    /// Perform one bounded query for the authorized flow diagnostic.
    pub(crate) async fn check_database(&self, pool: &sqlx::PgPool) -> DependencyProbe {
        let sample = self.observation.check_database(pool, PROBE_TIMEOUT).await;
        DependencyProbe {
            ok: sample.ok,
            ms: sample.ms,
        }
    }

    /// Perform an unauthenticated OpenBao health read with the same gate as the sampler.
    pub(crate) async fn check_openbao(
        &self,
        client: &StepUpClient,
    ) -> Option<(DependencyProbe, OpenBaoStatus)> {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let _gate = tokio::time::timeout_at(deadline, self.openbao_gate.lock())
            .await
            .ok()?;
        let start = Instant::now();
        let status = match tokio::time::timeout_at(deadline, client.health()).await {
            Ok(Ok(status)) => status,
            Ok(Err(_)) | Err(_) => unknown_openbao("error"),
        };
        let check = DependencyProbe {
            ok: status.status == "ok" && status.sealed == Some(false),
            ms: Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)),
        };
        Some((check, status))
    }

    /// Refresh observations and sample OpenBao once in the currently open interval.
    async fn sample(&self, client: &StepUpClient) {
        {
            let mut window = self.lock();
            self.refresh(&mut window, Timestamp::now());
            if window.slot_openbao.is_some() {
                return;
            }
        }
        if let Some((probe, status)) = self.check_openbao(client).await {
            let mut window = self.lock();
            let now = Timestamp::now();
            self.refresh(&mut window, now);
            let unreachable = status.status != "ok" && status.sealed != Some(true);
            window.transition(Condition::OpenBao, unreachable, now);
            if let Some(sealed) = status.sealed {
                window.transition(Condition::Sealed, sealed, now);
            }
            window.slot_openbao = Some(probe);
            window.latest_openbao = status;
            window.openbao_at = Some(Instant::now());
        }
    }

    /// Serialize rollover and snapshots so a concurrent read cannot move the baseline back.
    fn lock(&self) -> MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Close elapsed intervals and project the open one using counters and cached gauges.
    fn refresh(
        &self,
        window: &mut Window,
        now: Timestamp,
    ) -> (TrafficSlot, Vec<TrafficTask>, Credentials) {
        let database = self.observation.database();
        let current = totals(&self.requests, &self.admission, database);
        window.roll(Instant::now(), &current, database);
        let tasks = tasks(now.as_second());
        let credentials = credential_expiries();
        if let Some(db) = database {
            window.transition(Condition::Database, !db.ok, now);
            let near_limit =
                u64::from(db.in_use) * 100 > u64::from(self.connections_max) * POOL_PERCENT;
            window.transition(Condition::Pool, near_limit, now);
        }
        window.transition(Condition::Task, tasks.iter().any(|task| task.overdue), now);
        if !credentials.is_empty() {
            let ending = credentials.iter().any(|([name], ends)| {
                credential_ending(name, *ends, now.as_second()) == Some(true)
            });
            window.transition(Condition::Credential, ending, now);
        }
        (
            current.since(
                window.start,
                &window.baseline,
                database,
                window.slot_openbao,
            ),
            tasks,
            credentials,
        )
    }
}

impl Window {
    /// Close each interval in order, keeping at most 119 closed intervals plus the live one.
    /// If the process was paused, the newest of them holds everything since the pause began, and
    /// the others have no readings, because nobody looked.
    fn roll(&mut self, now: Instant, current: &Totals, database: Option<DatabaseSample>) {
        let Some(past_deadline) = now.checked_duration_since(self.deadline) else {
            return;
        };
        let elapsed = past_deadline.as_secs() / SLOT_SECONDS + 1;
        let retained = elapsed.min(u64::try_from(MAX_SLOTS - 1).unwrap_or(u64::MAX));
        let skip = elapsed - retained;
        let interval = Duration::from_secs(SLOT_SECONDS);
        let secs = SignedDuration::from_secs(i64::try_from(interval.as_secs()).unwrap_or(i64::MAX));
        if skip > 0 {
            self.closed.clear();
            let skipped = skip.saturating_mul(SLOT_SECONDS);
            self.deadline += Duration::from_secs(skipped);
            self.start = self
                .start
                .saturating_add(SignedDuration::from_secs(
                    i64::try_from(skipped).unwrap_or(i64::MAX),
                ))
                .unwrap_or(Timestamp::MAX);
            self.slot_openbao = None;
        }
        for left in (0..retained).rev() {
            let slot = if left == 0 {
                current.since(
                    self.start,
                    &self.baseline,
                    database,
                    self.slot_openbao.take(),
                )
            } else {
                self.baseline
                    .since(self.start, &self.baseline, None, self.slot_openbao.take())
            };
            self.start = self.start.saturating_add(secs).unwrap_or(Timestamp::MAX);
            self.deadline += interval;
            let failing = slot.requests >= FAILED_SAMPLE_MIN
                && u128::from(slot.failed) * 100
                    > u128::from(slot.requests) * u128::from(FAILED_PERCENT);
            // Half a minute without a request proves no recovery.
            if slot.requests > 0 {
                self.transition(Condition::Requests, failing, self.start);
            }
            if self.closed.len() == MAX_SLOTS - 1 {
                self.closed.pop_front();
            }
            self.closed.push_back(slot);
        }
        self.baseline = Totals {
            http: HttpSnapshot {
                requests: current.http.requests,
                failed: current.http.failed,
                refused: current.http.refused,
                within: current.http.within,
            },
            admissions: current.admissions,
            sign_ins: current.sign_ins.clone(),
            timeouts: current.timeouts,
        };
    }

    /// Record a problem or recovery only when the replica observes a state transition.
    fn transition(&mut self, condition: Condition, bad: bool, at: Timestamp) {
        let previous = self.conditions.insert(condition, bad).unwrap_or_default();
        if previous == bad {
            return;
        }
        let (component, severity, arrived, recovered) = condition.event();
        self.events.push_back(TrafficEvent {
            at: at.to_string(),
            component: component.to_owned(),
            severity: if bad { severity } else { "info" }.to_owned(),
            code: if bad { arrived } else { recovered }.to_owned(),
        });
        if self.events.len() > MAX_EVENTS {
            self.events.pop_front();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Condition {
    Database,
    Pool,
    OpenBao,
    Sealed,
    Credential,
    Task,
    Requests,
}

impl Condition {
    /// Fixed event vocabulary shared with the console.
    const fn event(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Database => (
                "database",
                "error",
                "database_unavailable",
                "database_recovered",
            ),
            Self::Pool => (
                "database",
                "warning",
                "connections_almost_used",
                "connections_recovered",
            ),
            Self::OpenBao => (
                "openbao",
                "error",
                "openbao_unavailable",
                "openbao_recovered",
            ),
            Self::Sealed => ("openbao", "error", "openbao_sealed", "openbao_unsealed"),
            Self::Credential => (
                "openbao",
                "error",
                "credential_ending",
                "credential_renewed",
            ),
            Self::Task => ("tasks", "warning", "task_overdue", "task_recovered"),
            Self::Requests => ("http", "error", "requests_failing", "requests_recovered"),
        }
    }
}

/// Capture only cumulative values that already belong to replica-local instrumentation.
fn totals(
    requests: &HttpMetrics,
    admission: &AdmissionVerifier,
    db: Option<DatabaseSample>,
) -> Totals {
    Totals {
        http: requests.snapshot(),
        admissions: admission.admissions(),
        sign_ins: SIGN_INS.snapshot(),
        timeouts: db.map_or(0, |db| db.timeouts),
    }
}

/// Get fixed-label worker timestamps with the matching Prometheus age limits.
fn tasks(now: i64) -> Vec<TrafficTask> {
    TASKS
        .snapshot()
        .into_iter()
        .filter_map(|([task], last)| {
            let seconds = i64::try_from(last).ok()?;
            let limit = if task.ends_with("_cleanup") {
                CLEANUP_SECONDS
            } else {
                TASK_SECONDS
            };
            Some(TrafficTask {
                task: task.to_owned(),
                last_success_at: timestamp(last)?,
                overdue: now.saturating_sub(seconds) > limit,
            })
        })
        .collect()
}

/// Use the Agent-specific expiry threshold when the token is managed by an Agent.
fn credential_ending(name: &str, expires: u64, now: i64) -> Option<bool> {
    let limit = if name == "agent_token" {
        AGENT_SECONDS
    } else {
        CREDENTIAL_SECONDS
    };
    Some(i64::try_from(expires).ok()?.saturating_sub(now) < limit)
}

/// Format positive Unix seconds for the aggregate wire representation.
fn timestamp(seconds: u64) -> Option<String> {
    Some(
        Timestamp::from_second(i64::try_from(seconds).ok()?)
            .ok()?
            .to_string(),
    )
}

/// Report a missing or failed health sample without reflecting an upstream error.
fn unknown_openbao(status: &str) -> OpenBaoStatus {
    OpenBaoStatus {
        status: status.to_owned(),
        version: "unknown".to_owned(),
        sealed: None,
        standby: None,
        token_expires_at: None,
        token_ending: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};

    /// Compare each numeric expression with the alerts it mirrors.
    #[test]
    fn traffic_thresholds_match_prometheus() {
        let alerts = include_str!("../../../../contrib/prometheus/alerts.yml");
        let pool = format!("0.{POOL_PERCENT:02}");
        for condition in [
            format!("> 0.{FAILED_PERCENT:02}"),
            format!("connections_max\"}} > {})", pool.trim_end_matches('0')),
            format!("credential!=\"agent_token\"}} - time() < {CREDENTIAL_SECONDS}"),
            format!("credential=\"agent_token\"}} - time() < {AGENT_SECONDS}"),
            format!("task!~\".*_cleanup\"}} > {TASK_SECONDS}"),
            format!("task=~\".*_cleanup\"}} > {CLEANUP_SECONDS}"),
        ] {
            assert!(
                alerts
                    .lines()
                    .any(|line| line.trim_end().ends_with(&condition)),
                "{condition}"
            );
        }
    }

    /// Closed slots contain deltas, and intermittent healthy observations do not add events.
    #[test]
    fn traffic_slots_count_only_new_activity_and_bound_storage() -> Result<()> {
        let start = Timestamp::from_second(1_700_000_000)?;
        let clock = Instant::now();
        let interval = Duration::from_secs(SLOT_SECONDS);
        let mut window = Window {
            start,
            deadline: clock + interval,
            baseline: Totals::default(),
            closed: VecDeque::new(),
            events: VecDeque::new(),
            conditions: BTreeMap::new(),
            slot_openbao: None,
            latest_openbao: unknown_openbao("unknown"),
            openbao_at: None,
        };
        window.transition(Condition::Database, false, start);
        assert!(window.events.is_empty());
        let mut current = Totals::default();
        current.http.requests = 20;
        current.http.failed = 2;
        current.http.refused = 1;
        current.http.within.fill(18);
        current.admissions = 8;
        current.sign_ins.insert(["password", "success"], 1);
        window.roll(clock + interval, &current, None);
        let first = window.closed.front().context("first slot")?;
        assert_eq!(
            (
                first.requests,
                first.failed,
                first.refused,
                first.admissions
            ),
            (20, 2, 1, 8)
        );
        assert_eq!(first.sign_ins, [("password".into(), "success".into(), 1)]);
        assert!(first.within.iter().all(|count| *count == 18));
        assert_eq!(
            window.events.back().context("first event")?.code,
            "requests_failing"
        );

        current.http.requests += 20;
        window.roll(clock + interval * 2, &current, None);
        let second = window.closed.back().context("second slot")?;
        assert_eq!(
            (
                second.requests,
                second.failed,
                second.refused,
                second.admissions
            ),
            (20, 0, 0, 0)
        );
        assert_eq!(second.sign_ins.len(), 0);
        assert_eq!(
            window.events.back().context("recovery")?.code,
            "requests_recovered"
        );

        // Nobody looked for three intervals: the newest one has everything, and the gap is empty.
        current.http.requests += 30;
        current.http.failed += 30;
        window.roll(clock + interval * 5, &current, None);
        let requests: Vec<_> = window.closed.iter().map(|slot| slot.requests).collect();
        assert_eq!(requests, [20, 20, 0, 0, 30]);
        assert_eq!(
            window.events.back().context("failing")?.code,
            "requests_failing"
        );
        window.roll(clock + interval * 6, &current, None);
        assert_eq!(
            window.events.back().context("still failing")?.code,
            "requests_failing"
        );

        for index in 7..=150 {
            window.roll(clock + interval * index, &current, None);
            window.transition(Condition::Database, index % 2 == 1, start);
        }
        assert_eq!(window.closed.len(), MAX_SLOTS - 1);
        assert_eq!(window.events.len(), MAX_EVENTS);
        assert_eq!(
            window.events.back().context("database recovery")?.code,
            "database_recovered"
        );
        Ok(())
    }
}
