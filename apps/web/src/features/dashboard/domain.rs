//! What the admin dashboard makes of the numbers of one Permesi replica: totals, response
//! times, the state of each service, chart lines and the steps of the flow test.
//!
//! Flow Overview:
//! 1. `/v1/auth/admin/infra` brings up to an hour of half-minute [`Slot`]s of the replica that
//!    answered. A page looks at the newest of them, see [`Span`].
//! 2. A [`Verdict`] names the state of a service and the reason for it. Old values are stale and
//!    never healthy, and what could not be read is never zero.
//! 3. [`FlowTest`] keeps the steps of the test. A failure ends it, and the session at the end of
//!    the path is always skipped, because the test creates none.
//!
//! Everything here is plain data without a browser, so that it is tested on the host.

#[path = "traffic.rs"]
pub mod traffic;

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// The history of one replica since its start, at most an hour, oldest slot first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub replica: String,
    pub started_at: String,
    pub version: String,
    /// The clock of the server when it answered.
    #[serde(default)]
    pub now: String,
    /// Upper bounds of the response times that [`Slot::within`] counts.
    pub bounds_ms: Vec<u32>,
    pub connections_max: u32,
    pub slots: Vec<Slot>,
    #[serde(default)]
    pub tasks: Vec<Task>,
    #[serde(default)]
    pub events: Vec<Event>,
}

/// Half a minute of one replica. The newest one is still open.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    pub start: String,
    pub requests: u32,
    /// Answers with a server error.
    pub failed: u32,
    /// Answers of a limit.
    pub refused: u32,
    /// How many took at most as long as each bound.
    pub within: Vec<u32>,
    /// Entry tokens that Permesi accepted.
    pub admissions: u32,
    /// Method, result and count of sign-ins.
    #[serde(default)]
    pub sign_ins: Vec<(String, String, u32)>,
    pub database: Option<DatabaseProbe>,
    pub openbao: Option<Probe>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseProbe {
    pub ok: bool,
    pub ms: Option<u32>,
    /// How long the probe waited for a connection.
    pub wait_ms: Option<u32>,
    pub in_use: u32,
    pub open: u32,
    /// Probes that got no connection in time.
    pub timeouts: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub ok: bool,
    pub ms: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub task: String,
    pub last_success_at: Option<String>,
    pub overdue: bool,
}

/// A change this replica noticed, named by a fixed code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub at: String,
    pub component: String,
    pub severity: String,
    pub code: String,
}

/// How far back the page looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Span {
    #[default]
    Quarter,
    Hour,
}

impl Span {
    #[must_use]
    pub const fn slots(self) -> usize {
        match self {
            Self::Quarter => 30,
            Self::Hour => 120,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Quarter => "15 min",
            Self::Hour => "1 hour",
        }
    }

    /// The newest slots of the history.
    #[must_use]
    pub fn of(self, history: &History) -> &[Slot] {
        let skipped = history.slots.len().saturating_sub(self.slots());
        history.slots.get(skipped..).unwrap_or_default()
    }
}

/// Fewer measurements than this say nothing about the slowest of twenty.
pub const ENOUGH: u64 = 20;

/// A response time that a share of the requests did not exceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quantile {
    /// Too few requests.
    Unknown,
    /// At most this many milliseconds.
    Within(u32),
    /// Longer than the last bound that is counted.
    Above(u32),
}

impl Quantile {
    #[must_use]
    pub fn text(self) -> String {
        match self {
            Self::Unknown => "—".to_owned(),
            Self::Within(ms) => format!("≤ {ms} ms"),
            Self::Above(ms) => format!("> {ms} ms"),
        }
    }
}

/// The requests of some slots together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub requests: u64,
    pub failed: u64,
    pub refused: u64,
    pub admissions: u64,
    /// Checks of the database that got no connection in time.
    pub timeouts: u64,
}

impl Totals {
    #[must_use]
    pub fn of(slots: &[Slot]) -> Self {
        slots.iter().fold(Self::default(), |sum, slot| Self {
            requests: sum.requests + u64::from(slot.requests),
            failed: sum.failed + u64::from(slot.failed),
            refused: sum.refused + u64::from(slot.refused),
            admissions: sum.admissions + u64::from(slot.admissions),
            timeouts: sum.timeouts + slot.database.map_or(0, |probe| u64::from(probe.timeouts)),
        })
    }

    /// Whether more than one request in twenty failed, as the alert of the metrics guide asks.
    #[must_use]
    pub const fn failing(&self) -> bool {
        self.requests >= ENOUGH && self.failed * 20 > self.requests
    }

    /// Share of the requests that failed, with one decimal. Unknown without a request.
    #[must_use]
    pub fn error_rate(&self) -> String {
        if self.requests == 0 {
            return "—".to_owned();
        }
        let tenths = (self.failed * 1_000).div_ceil(self.requests);
        format!("{}.{}%", tenths / 10, tenths % 10)
    }
}

/// The time that `percent` of the requests in `slots` did not exceed.
#[must_use]
pub fn response_time(bounds_ms: &[u32], slots: &[Slot], percent: u64) -> Quantile {
    let total: u64 = slots.iter().map(|slot| u64::from(slot.requests)).sum();
    let Some(last) = bounds_ms.last().filter(|_| total >= ENOUGH) else {
        return Quantile::Unknown;
    };
    let rank = (total * percent).div_ceil(100);
    bounds_ms
        .iter()
        .enumerate()
        .find(|(index, _)| {
            let within: u64 = slots
                .iter()
                .filter_map(|slot| slot.within.get(*index))
                .map(|count| u64::from(*count))
                .sum();
            within >= rank
        })
        .map_or(Quantile::Above(*last), |(_, bound)| {
            Quantile::Within(*bound)
        })
}

/// One regular check of a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// Nobody looked, which says nothing about the service.
    Missing,
    Failed,
    /// It answered after this many milliseconds.
    Took(u32),
}

impl Check {
    /// What a probe says, or a missing one.
    #[must_use]
    pub fn of(probe: Option<(bool, Option<u32>)>) -> Self {
        match probe {
            None => Self::Missing,
            Some((true, Some(ms))) => Self::Took(ms),
            Some(_) => Self::Failed,
        }
    }

    #[must_use]
    pub const fn ms(self) -> Option<u32> {
        match self {
            Self::Took(ms) => Some(ms),
            Self::Missing | Self::Failed => None,
        }
    }
}

/// The time that `percent` of the checks with an answer did not exceed, or nothing for too few.
#[must_use]
pub fn probe_time(checks: &[Check], percent: usize) -> Option<u32> {
    let mut known: Vec<_> = checks.iter().filter_map(|check| check.ms()).collect();
    if u64::try_from(known.len()).unwrap_or(u64::MAX) < ENOUGH {
        return None;
    }
    known.sort_unstable();
    let rank = (known.len() * percent).div_ceil(100);
    known.get(rank.saturating_sub(1)).copied()
}

/// State of a service, the same words on every card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Checking,
    Healthy,
    /// It works, but something needs attention.
    Degraded,
    Unavailable,
    /// The last values are too old to say anything about now.
    Stale,
    Unknown,
}

impl State {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Checking => "Checking",
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Unavailable => "Unavailable",
            Self::Stale => "Stale",
            Self::Unknown => "Unknown",
        }
    }
}

/// A state, and in a sentence why it is not healthy and what to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub state: State,
    pub reason: Option<&'static str>,
}

impl Verdict {
    #[must_use]
    pub const fn new(state: State) -> Self {
        Self {
            state,
            reason: None,
        }
    }

    const fn because(state: State, reason: &'static str) -> Self {
        Self {
            state,
            reason: Some(reason),
        }
    }
}

/// Judges the database. `connected` and `size_known` are of the last answer, `slot` holds the
/// newest check, which an older server does not send.
#[must_use]
pub fn database(connected: bool, size_known: bool, max: u32, slot: Option<&Slot>) -> Verdict {
    if !connected {
        return Verdict::because(
            State::Unavailable,
            "Permesi gets no connection to PostgreSQL. Check that the server runs and accepts connections.",
        );
    }
    if let Some(probe) = slot.and_then(|slot| slot.database) {
        if !probe.ok {
            return Verdict::because(
                State::Unavailable,
                "The last check of PostgreSQL failed. Check that the server runs and accepts connections.",
            );
        }
        if max > 0 && u64::from(probe.in_use) * 10 > u64::from(max) * 9 {
            return Verdict::because(
                State::Degraded,
                "Almost every connection of this replica is in use. Look for slow queries, or give Permesi more connections.",
            );
        }
        if probe.timeouts > 0 || probe.wait_ms.is_some_and(|wait| wait > 1_000) {
            return Verdict::because(
                State::Degraded,
                "Requests wait long for a connection. Look for slow queries, or give Permesi more connections.",
            );
        }
    }
    if size_known {
        Verdict::new(State::Healthy)
    } else {
        Verdict::because(
            State::Degraded,
            "The size of the database could not be read.",
        )
    }
}

/// Judges `OpenBao` from its last answer.
#[must_use]
pub fn openbao(answers: bool, sealed: Option<bool>, token_ending: Option<bool>) -> Verdict {
    match (sealed, answers) {
        (Some(true), _) => Verdict::because(
            State::Unavailable,
            "OpenBao is sealed. Unseal it, or signing in and issuing tokens stops.",
        ),
        (_, false) => Verdict::because(
            State::Unavailable,
            "Permesi gets no healthy answer from OpenBao. Check that it runs and can be reached.",
        ),
        (None, true) => Verdict::because(
            State::Unknown,
            "OpenBao answers but does not say whether it is sealed.",
        ),
        (Some(false), true) if token_ending == Some(true) => Verdict::because(
            State::Degraded,
            "Permesi's own token ends soon and was not renewed. Look for renewal errors in the log.",
        ),
        (Some(false), true) => Verdict::new(State::Healthy),
    }
}

/// Judges Permesi itself. The last five minutes decide about errors, so one bad moment does not
/// colour the page for an hour.
#[must_use]
pub fn platform(counts_known: bool, history: Option<&History>) -> Verdict {
    if let Some(history) = history {
        if history.tasks.iter().any(|task| task.overdue) {
            return Verdict::because(
                State::Degraded,
                "A background task has not worked for too long. Look for its errors in the log.",
            );
        }
        let recent = history
            .slots
            .get(history.slots.len().saturating_sub(10)..)
            .unwrap_or_default();
        if Totals::of(recent).failing() {
            return Verdict::because(
                State::Degraded,
                "More than 5% of the requests of the last 5 minutes failed. Check the database, OpenBao and the log.",
            );
        }
    }
    if counts_known {
        Verdict::new(State::Healthy)
    } else {
        Verdict::because(State::Degraded, "A count could not be read.")
    }
}

/// A line in a box of 240 by 44, newest value at the right edge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chart {
    /// SVG path of the line, with a gap where a value is missing.
    pub line: String,
    /// The same line closed at the bottom, one area for each part.
    pub area: String,
    /// Where a check failed.
    pub failures: Vec<String>,
}

/// Draws `values` into a chart with room for `places`. A failed or missing check leaves a gap in
/// the line, and only the failed one a mark.
#[must_use]
pub fn chart(values: &[Check], places: usize) -> Chart {
    const WIDTH: f64 = 240.0;
    const BOTTOM: f64 = 42.0;
    const HEIGHT: f64 = 36.0;
    let number = |value: usize| u32::try_from(value).map_or(0.0, f64::from);
    let top = f64::from(
        values
            .iter()
            .filter_map(|check| check.ms())
            .max()
            .unwrap_or(0)
            .max(1),
    );
    let step = WIDTH / number(places.saturating_sub(1).max(1));
    let first = places.saturating_sub(values.len());
    let mut chart = Chart::default();
    let mut part: Vec<(f64, f64)> = Vec::new();
    let close = |chart: &mut Chart, part: &mut Vec<(f64, f64)>| {
        if let (Some((start, _)), Some((end, last))) = (part.first(), part.last()) {
            let mut line = String::new();
            for (index, (x, y)) in part.iter().enumerate() {
                line.push_str(if index == 0 { "M" } else { "L" });
                let _ = write!(line, "{x:.1} {y:.1}");
            }
            let _ = write!(
                chart.area,
                "{line}L{end:.1} {BOTTOM:.1}L{start:.1} {BOTTOM:.1}Z"
            );
            if part.len() == 1 {
                // A path needs a length to be seen.
                let _ = write!(line, "L{:.1} {last:.1}", end + 0.1);
            }
            chart.line.push_str(&line);
        }
        part.clear();
    };
    for (index, value) in values.iter().enumerate() {
        let x = number(first + index) * step;
        if let Some(value) = value.ms() {
            part.push((x, BOTTOM - f64::from(value) / top * HEIGHT));
        } else {
            close(&mut chart, &mut part);
            if *value == Check::Failed {
                chart.failures.push(format!("{x:.1}"));
            }
        }
    }
    close(&mut chart, &mut part);
    chart
}

/// Heights in percent for at most `bars` bars; neighbours share one when there are more values.
#[must_use]
pub fn bars(values: &[u32], places: usize, bars: usize) -> Vec<u32> {
    let group = places.div_ceil(bars.max(1)).max(1);
    let mut padded = vec![0_u32; places.saturating_sub(values.len())];
    padded.extend_from_slice(values);
    let sums: Vec<u64> = padded
        .chunks(group)
        .map(|chunk| chunk.iter().map(|value| u64::from(*value)).sum())
        .collect();
    let top = sums.iter().copied().max().unwrap_or(0).max(1);
    sums.iter()
        .map(|sum| u32::try_from((sum * 100).div_ceil(top)).unwrap_or(100))
        .collect()
}

/// What an event says. A code of a newer server is named by its service only.
#[must_use]
pub fn event_text(event: &Event) -> String {
    match event.code.as_str() {
        "database_unavailable" => "PostgreSQL could not be reached",
        "database_recovered" => "PostgreSQL answers again",
        "connections_almost_used" => "Almost every database connection was in use",
        "connections_recovered" => "Enough database connections are free again",
        "openbao_unavailable" => "OpenBao could not be reached",
        "openbao_recovered" => "OpenBao answers again",
        "openbao_sealed" => "OpenBao is sealed",
        "openbao_unsealed" => "OpenBao is unsealed again",
        "credential_ending" => "Permesi's OpenBao token ends soon and was not renewed",
        "credential_renewed" => "Permesi's OpenBao token was renewed",
        "task_overdue" => "A background task stopped working",
        "task_recovered" => "The background task works again",
        "requests_failing" => "More than 5% of the requests failed",
        "requests_recovered" => "Requests work again",
        _ => {
            return format!(
                "{} reported a change this page does not know",
                component_name(&event.component)
            );
        }
    }
    .to_owned()
}

/// The name of a service as the cards write it.
#[must_use]
pub fn component_name(component: &str) -> &'static str {
    match component {
        "database" => "Database",
        "openbao" => "OpenBao",
        "genesis" => "Genesis",
        _ => "Platform",
    }
}

/// How one step of the flow test stands. Times are in milliseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Pending,
    Running,
    Passed(u32),
    Failed(u32),
    Skipped,
}

impl Step {
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Pending => "Pending".to_owned(),
            Self::Running => "Running…".to_owned(),
            Self::Passed(ms) => format!("Passed · {ms} ms"),
            Self::Failed(ms) => format!("Failed · {ms} ms"),
            Self::Skipped => "Skipped".to_owned(),
        }
    }
}

/// The steps of the flow test in their order.
pub const FLOW_STEPS: [&str; 5] = [
    "Genesis can be reached",
    "Genesis issues an entry token",
    "Permesi accepts the token",
    "Database and OpenBao answer",
    "Authenticated session",
];

/// The test of the path that a sign-in takes, up to but without the sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowTest {
    pub steps: [Step; 5],
    /// Why it failed and what that means.
    pub problem: Option<&'static str>,
    /// The replica of Permesi that checked the token.
    pub replica: Option<String>,
}

impl Default for FlowTest {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTest {
    /// Starts with the first step. The session is skipped from the beginning.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            steps: [
                Step::Running,
                Step::Pending,
                Step::Pending,
                Step::Pending,
                Step::Skipped,
            ],
            problem: None,
            replica: None,
        }
    }

    /// Ends the running step well and starts the next one.
    pub fn pass(&mut self, ms: u32) {
        if let Some(index) = self.running() {
            self.set(index, Step::Passed(ms));
            if self.steps.get(index + 1) == Some(&Step::Pending) {
                self.set(index + 1, Step::Running);
            }
        }
    }

    /// Ends the test at the running step. Nothing after it is tried.
    pub fn fail(&mut self, ms: u32, problem: &'static str) {
        if let Some(index) = self.running() {
            self.set(index, Step::Failed(ms));
            for step in &mut self.steps {
                if *step == Step::Pending {
                    *step = Step::Skipped;
                }
            }
            self.problem = Some(problem);
        }
    }

    #[must_use]
    pub fn running(&self) -> Option<usize> {
        self.steps.iter().position(|step| *step == Step::Running)
    }

    /// The step that failed.
    #[must_use]
    pub fn failed(&self) -> Option<usize> {
        self.steps
            .iter()
            .position(|step| matches!(step, Step::Failed(_)))
    }

    /// Time of the three requests. The checks of the last measured step are a part of the third.
    #[must_use]
    pub fn total_ms(&self) -> u32 {
        self.steps.iter().take(3).fold(0, |sum, step| match step {
            Step::Passed(ms) | Step::Failed(ms) => sum.saturating_add(*ms),
            _ => sum,
        })
    }

    /// The result in one sentence, nothing while it runs. It never claims a sign-in.
    #[must_use]
    pub fn result(&self) -> Option<String> {
        if self.running().is_some() {
            return None;
        }
        let replica = self.replica.as_ref().map_or_else(String::new, |replica| {
            format!(" Replica {replica} answered.")
        });
        Some(self.failed().map_or_else(
            || {
                format!(
                    "The path to a sign-in works ({} ms).{replica} No session was created or tested.",
                    self.total_ms()
                )
            },
            |index| {
                format!(
                    "Failed at: {}.{replica}",
                    FLOW_STEPS.get(index).copied().unwrap_or_default()
                )
            },
        ))
    }

    fn set(&mut self, index: usize, step: Step) {
        if let Some(slot) = self.steps.get_mut(index) {
            *slot = step;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(requests: u32, failed: u32, within: [u32; 3]) -> Slot {
        Slot {
            requests,
            failed,
            within: within.to_vec(),
            ..Slot::default()
        }
    }

    fn probed(probe: DatabaseProbe) -> Slot {
        Slot {
            database: Some(probe),
            ..Slot::default()
        }
    }

    #[test]
    fn span_takes_the_newest_slots() {
        let mut history = History::default();
        assert_eq!(Span::Quarter.of(&history), []);
        history.slots = (0..40).map(|n| slot(n, 0, [0; 3])).collect();
        assert_eq!(Span::Quarter.of(&history).len(), 30);
        assert_eq!(
            Span::Quarter.of(&history).first().map(|s| s.requests),
            Some(10)
        );
        assert_eq!(Span::Hour.of(&history).len(), 40);
    }

    #[test]
    fn response_time_needs_enough_requests_and_admits_slow_ones() {
        let bounds = [5, 25, 100];
        assert_eq!(
            response_time(&bounds, &[slot(19, 0, [19, 19, 19])], 95),
            Quantile::Unknown
        );
        let slots = [slot(50, 0, [40, 48, 50]), slot(50, 0, [40, 47, 50])];
        assert_eq!(response_time(&bounds, &slots, 50), Quantile::Within(5));
        assert_eq!(response_time(&bounds, &slots, 95), Quantile::Within(25));
        assert_eq!(response_time(&bounds, &slots, 99), Quantile::Within(100));
        assert_eq!(
            response_time(&bounds, &[slot(20, 0, [0, 0, 10])], 95),
            Quantile::Above(100)
        );
        assert_eq!(response_time(&[], &slots, 95), Quantile::Unknown);
    }

    #[test]
    fn probe_time_leaves_out_failed_checks() {
        let mut times: Vec<_> = (1..=20).map(Check::Took).collect();
        times.extend([Check::Failed, Check::Missing]);
        assert_eq!(probe_time(&times, 95), Some(19));
        times.remove(0);
        assert_eq!(probe_time(&times, 95), None);
    }

    #[test]
    fn totals_call_errors_failing_only_above_five_percent_of_enough_requests() {
        assert!(!Totals::of(&[slot(19, 19, [0; 3])]).failing());
        assert!(!Totals::of(&[slot(100, 5, [0; 3])]).failing());
        assert!(Totals::of(&[slot(50, 3, [0; 3]), slot(50, 3, [0; 3])]).failing());
        assert_eq!(Totals::of(&[slot(1_000, 1, [0; 3])]).error_rate(), "0.1%");
        assert_eq!(Totals::of(&[slot(100_000, 1, [0; 3])]).error_rate(), "0.1%");
        assert_eq!(Totals::default().error_rate(), "—");
    }

    #[test]
    fn database_verdict_follows_the_last_check() {
        let good = DatabaseProbe {
            ok: true,
            in_use: 9,
            ..DatabaseProbe::default()
        };
        let state = |probe| database(true, true, 10, Some(&probed(probe))).state;
        assert_eq!(state(good), State::Healthy);
        assert_eq!(state(DatabaseProbe { in_use: 10, ..good }), State::Degraded);
        assert_eq!(
            state(DatabaseProbe {
                timeouts: 1,
                ..good
            }),
            State::Degraded
        );
        assert_eq!(
            state(DatabaseProbe { ok: false, ..good }),
            State::Unavailable
        );
        assert_eq!(database(true, true, 0, None).state, State::Healthy);
        assert_eq!(database(true, false, 0, None).state, State::Degraded);
        assert_eq!(database(false, true, 0, None).state, State::Unavailable);
    }

    #[test]
    fn openbao_verdict_is_healthy_only_when_it_says_unsealed() {
        assert_eq!(openbao(true, Some(false), None).state, State::Healthy);
        assert_eq!(
            openbao(true, Some(false), Some(true)).state,
            State::Degraded
        );
        assert_eq!(openbao(true, None, None).state, State::Unknown);
        assert_eq!(openbao(true, Some(true), None).state, State::Unavailable);
        assert_eq!(openbao(false, None, None).state, State::Unavailable);
    }

    #[test]
    fn platform_verdict_forgets_errors_after_five_minutes() {
        let mut history = History {
            slots: vec![slot(100, 100, [0; 3])],
            ..History::default()
        };
        assert_eq!(platform(true, Some(&history)).state, State::Degraded);
        history.slots.extend(vec![Slot::default(); 10]);
        assert_eq!(platform(true, Some(&history)).state, State::Healthy);
        history.tasks.push(Task {
            task: "network_bans".to_owned(),
            last_success_at: None,
            overdue: true,
        });
        assert_eq!(platform(true, Some(&history)).state, State::Degraded);
        assert_eq!(platform(false, None).state, State::Degraded);
    }

    #[test]
    fn chart_ends_at_the_right_edge_and_leaves_gaps() {
        let drawn = chart(
            &[
                Check::Took(0),
                Check::Took(10),
                Check::Failed,
                Check::Missing,
                Check::Took(5),
            ],
            5,
        );
        assert_eq!(drawn.line, "M0.0 42.0L60.0 6.0M240.0 24.0L240.1 24.0");
        assert_eq!(
            drawn.failures,
            ["120.0"],
            "A check that nobody made is no failure"
        );
        assert!(drawn.area.ends_with('Z'));
        assert_eq!(chart(&[], 30), Chart::default());
    }

    #[test]
    fn bars_share_neighbours_and_keep_the_newest_last() {
        assert_eq!(bars(&[1, 1, 4, 4], 6, 3), [0, 25, 100]);
        assert_eq!(bars(&[], 4, 2), [0, 0]);
    }

    #[test]
    fn flow_test_never_claims_a_session() {
        let mut test = FlowTest::new();
        for ms in [10, 20, 30, 40] {
            assert_eq!(test.result(), None);
            test.pass(ms);
        }
        assert_eq!(test.steps.last(), Some(&Step::Skipped));
        // The last checks ran inside of the third request.
        assert_eq!(test.total_ms(), 60);
        assert!(
            test.result()
                .is_some_and(|text| text.contains("No session"))
        );
        // What comes after the end changes nothing.
        test.fail(1, "late");
        assert_eq!(test.problem, None);
    }

    #[test]
    fn flow_test_stops_at_the_first_failure() {
        let mut test = FlowTest::new();
        test.pass(10);
        test.fail(5, "No token.");
        assert_eq!(
            test.steps,
            [
                Step::Passed(10),
                Step::Failed(5),
                Step::Skipped,
                Step::Skipped,
                Step::Skipped
            ]
        );
        assert_eq!(test.failed(), Some(1));
        assert_eq!(test.problem, Some("No token."));
    }

    #[test]
    fn event_text_never_shows_an_unknown_code() {
        let event = Event {
            at: String::new(),
            component: "openbao".to_owned(),
            severity: "error".to_owned(),
            code: "<b>new</b>".to_owned(),
        };
        assert_eq!(
            event_text(&event),
            "OpenBao reported a change this page does not know"
        );
    }
}
