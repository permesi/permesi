//! Pure scheduling rhythm, backoff, visibility, `/paserk.json` cadence, age formatting,
//! and screen-reader state-change detection for the `/console/admin` live monitor.
//!
//! ## Flow Overview
//!
//! 1. One monitor instance in the admin route owns a single [`MonitorRhythm`] and one
//!    scheduled timer.
//! 2. Checks run every 30 seconds plus random `0..=5` seconds of jitter, starting the
//!    next wait only after the active cycle finishes so two checks of the same target
//!    never overlap.
//! 3. Failures back off (`30 s` → `60 s` → `120 s`, capped at 2 minutes) and honour any
//!    longer `Retry-After` header; a good cycle resets the interval to 30 seconds.
//! 4. Hiding the tab pauses the timer; showing the tab checks immediately only when the
//!    last completed check is older than 30 seconds (and past any active backoff).
//! 5. A status refusal clears displayed values and stops the monitor. Only a fresh
//!    mount starts checks again. Settings elevation and expiry do not affect checks.

use super::HealthState;
use crate::dashboard::State;

/// Normal delay between completed healthy checks (30 seconds).
pub const BASE_INTERVAL_SECS: u32 = 30;
/// Maximum failure backoff delay (2 minutes), unless `Retry-After` asks for longer.
pub const MAX_BACKOFF_SECS: u32 = 120;
/// Upper bound of random jitter added to scheduled delays (5 seconds).
pub const MAX_JITTER_MS: u32 = 5_000;
/// Longest wait the monitor accepts from a `Retry-After` header (5 minutes).
/// One wait holds for all systems, so a single busy address must not end the monitor.
pub const MAX_RETRY_AFTER_SECS: u32 = 300;
/// How late a check may be before the values on the page count as old.
pub const OVERDUE_GRACE_MS: f64 = 30_000.0;
/// Routine refresh period for `/paserk.json` while `/health` stays unchanged (5 minutes).
pub const KEYSET_REFRESH_MS: f64 = 300_000.0;
/// Age threshold (30 seconds) before showing a hidden tab triggers an immediate check.
pub const VISIBLE_RECHECK_MS: f64 = 30_000.0;

/// Outcome of one completed check cycle across Genesis and Permesi `/v1/auth/admin/infra`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CycleOutcome {
    /// Every checked endpoint in this cycle answered cleanly.
    Succeeded,
    /// At least one check failed; `retry_after_seconds` carries the longest server hint.
    Failed { retry_after_seconds: Option<u32> },
    /// Permesi rejected `/v1/auth/admin/infra` with `401` or `403`.
    Refused,
}

/// Action returned by [`MonitorRhythm`] to the single timer owner in the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleCommand {
    /// Cancel any pending timer and run a check cycle right now.
    CheckNow { force_keyset: bool },
    /// Cancel any pending timer and schedule the next check in `delay_ms` milliseconds.
    ArmTimer { delay_ms: u32 },
    /// Cancel any pending timer and stay idle (hidden, paused, or already in flight).
    Idle,
    /// Cancel timers, drop displayed values, and stop checking.
    ClearAndStop,
}

/// Returns the base wait in seconds for `consecutive_failures`: `30`, `60`, then `120`.
#[must_use]
pub const fn backoff_seconds(consecutive_failures: u32) -> u32 {
    match consecutive_failures {
        0 => BASE_INTERVAL_SECS,
        1 => 60,
        _ => MAX_BACKOFF_SECS,
    }
}

/// Computes the next scheduled wait in milliseconds, respecting a longer `Retry-After`
/// and adding `0..=5_000` ms of bounded jitter.
#[must_use]
pub fn next_delay_ms(
    consecutive_failures: u32,
    retry_after_seconds: Option<u32>,
    jitter_ms: u32,
) -> u32 {
    required_wait_ms(consecutive_failures, retry_after_seconds)
        .saturating_add(jitter_ms.min(MAX_JITTER_MS))
}

/// The shortest wait before the next check, without jitter.
fn required_wait_ms(consecutive_failures: u32, retry_after_seconds: Option<u32>) -> u32 {
    let hint = retry_after_seconds.map_or(0, |hint| hint.min(MAX_RETRY_AFTER_SECS));
    backoff_seconds(consecutive_failures)
        .max(hint)
        .saturating_mul(1_000)
}

/// Whether a check is running, and whether the operator asked for another one meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cycle {
    Waiting,
    Running,
    RunningThenAgain,
}

/// Pure state machine owning the monitor's check cadence, pause state, and backoff.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorRhythm {
    consecutive_failures: u32,
    cycle: Cycle,
    hidden: bool,
    user_paused: bool,
    refused: bool,
    last_completed_at_ms: Option<f64>,
    last_planned_delay_ms: u32,
    last_required_wait_ms: u32,
    last_keyset_checked_at_ms: Option<f64>,
}

impl MonitorRhythm {
    /// Creates a new monitor rhythm when the operator opens the overview.
    #[must_use]
    pub const fn new(hidden: bool) -> (Self, ScheduleCommand) {
        let state = Self {
            consecutive_failures: 0,
            cycle: if hidden {
                Cycle::Waiting
            } else {
                Cycle::Running
            },
            hidden,
            user_paused: false,
            refused: false,
            last_completed_at_ms: None,
            last_planned_delay_ms: BASE_INTERVAL_SECS * 1_000,
            last_required_wait_ms: BASE_INTERVAL_SECS * 1_000,
            last_keyset_checked_at_ms: None,
        };
        let command = if hidden {
            ScheduleCommand::Idle
        } else {
            ScheduleCommand::CheckNow { force_keyset: true }
        };
        (state, command)
    }

    /// Handles the scheduled one-shot timer firing.
    pub const fn on_timer_fired(&mut self) -> ScheduleCommand {
        if self.refused || self.user_paused || self.hidden || self.is_in_flight() {
            return ScheduleCommand::Idle;
        }
        self.cycle = Cycle::Running;
        ScheduleCommand::CheckNow {
            force_keyset: false,
        }
    }

    /// Handles an explicit "Refresh" click: unpauses, resets backoff to 30 seconds,
    /// and checks immediately (or queues one immediate check if a cycle is in flight).
    pub const fn on_manual_refresh(&mut self) -> ScheduleCommand {
        if self.refused {
            return ScheduleCommand::Idle;
        }
        self.user_paused = false;
        self.consecutive_failures = 0;
        self.last_required_wait_ms = BASE_INTERVAL_SECS * 1_000;
        self.last_planned_delay_ms = BASE_INTERVAL_SECS * 1_000;
        if self.is_in_flight() {
            self.cycle = Cycle::RunningThenAgain;
            ScheduleCommand::Idle
        } else {
            self.cycle = Cycle::Running;
            ScheduleCommand::CheckNow { force_keyset: true }
        }
    }

    /// Toggles the operator's manual Pause / Resume switch.
    pub fn on_toggle_pause(&mut self, now_ms: f64) -> ScheduleCommand {
        if self.refused {
            return ScheduleCommand::Idle;
        }
        self.user_paused = !self.user_paused;
        if self.user_paused {
            if self.is_in_flight() {
                self.cycle = Cycle::Running;
            }
            return ScheduleCommand::Idle;
        }
        self.resume_if_ready(now_ms)
    }

    /// Handles `document.visibilityState` transitions.
    pub fn on_visibility_change(&mut self, hidden: bool, now_ms: f64) -> ScheduleCommand {
        self.hidden = hidden;
        if hidden {
            return ScheduleCommand::Idle;
        }
        self.resume_if_ready(now_ms)
    }

    /// Records the end of a check cycle and computes the next wait.
    pub fn on_cycle_completed(
        &mut self,
        outcome: CycleOutcome,
        now_ms: f64,
        jitter_ms: u32,
    ) -> ScheduleCommand {
        let again = matches!(self.cycle, Cycle::RunningThenAgain);
        self.cycle = Cycle::Waiting;
        match outcome {
            CycleOutcome::Refused => {
                self.refused = true;
                self.last_completed_at_ms = None;
                self.last_keyset_checked_at_ms = None;
                return ScheduleCommand::ClearAndStop;
            }
            CycleOutcome::Succeeded => {
                self.consecutive_failures = 0;
                self.last_completed_at_ms = Some(now_ms);
                self.last_required_wait_ms = BASE_INTERVAL_SECS * 1_000;
                self.last_planned_delay_ms = next_delay_ms(0, None, jitter_ms);
            }
            CycleOutcome::Failed {
                retry_after_seconds,
            } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.last_completed_at_ms = Some(now_ms);
                self.last_required_wait_ms =
                    required_wait_ms(self.consecutive_failures, retry_after_seconds);
                self.last_planned_delay_ms =
                    next_delay_ms(self.consecutive_failures, retry_after_seconds, jitter_ms);
            }
        }

        if again {
            self.consecutive_failures = 0;
            self.last_required_wait_ms = BASE_INTERVAL_SECS * 1_000;
            if !self.user_paused && !self.hidden {
                self.cycle = Cycle::Running;
                return ScheduleCommand::CheckNow { force_keyset: true };
            }
        }

        if self.user_paused || self.hidden {
            return ScheduleCommand::Idle;
        }
        ScheduleCommand::ArmTimer {
            delay_ms: self.last_planned_delay_ms,
        }
    }

    /// Decides whether `/paserk.json` should be fetched at the start of a cycle.
    #[must_use]
    pub fn should_fetch_keyset_upfront(
        &self,
        force_keyset: bool,
        keyset_needs_retry: bool,
        now_ms: f64,
    ) -> bool {
        if force_keyset || keyset_needs_retry {
            return true;
        }
        match self.last_keyset_checked_at_ms {
            None => true,
            Some(last_ms) => (now_ms - last_ms) >= KEYSET_REFRESH_MS,
        }
    }

    /// Records that `/paserk.json` was queried at `now_ms`.
    pub const fn record_keyset_checked(&mut self, now_ms: f64) {
        self.last_keyset_checked_at_ms = Some(now_ms);
    }

    /// True when checks are paused either by the operator or because the tab is hidden.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.user_paused || self.hidden
    }

    /// True when the operator clicked Pause.
    #[must_use]
    pub const fn is_user_paused(&self) -> bool {
        self.user_paused
    }

    /// True when stopped by a `401`/`403` status refusal.
    #[must_use]
    pub const fn is_refused(&self) -> bool {
        self.refused
    }

    /// True while a check cycle is currently running.
    #[must_use]
    pub const fn is_in_flight(&self) -> bool {
        !matches!(self.cycle, Cycle::Waiting)
    }

    /// Number of consecutive failed cycles.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Timestamp of the last completed check cycle, if any.
    #[must_use]
    pub const fn last_completed_at_ms(&self) -> Option<f64> {
        self.last_completed_at_ms
    }

    /// Whether the values on the page are older than the rhythm explains: after a pause, after the
    /// computer slept, or when a check never came to an end.
    #[must_use]
    pub fn is_overdue(&self, now_ms: f64) -> bool {
        self.last_completed_at_ms.is_some_and(|last| {
            now_ms - last > f64::from(self.last_planned_delay_ms) + OVERDUE_GRACE_MS
        })
    }

    /// Calm human-readable rhythm description for the monitor header.
    #[must_use]
    pub fn status_label(&self) -> String {
        if self.user_paused || self.hidden {
            return "Paused".to_owned();
        }
        if self.consecutive_failures == 0 {
            return "Checked every 30 seconds".to_owned();
        }
        let secs = self.last_required_wait_ms / 1_000;
        let mins = secs / 60;
        if secs == 60 {
            "Retrying every 60 seconds".to_owned()
        } else if secs == 120 {
            "Retrying every 2 minutes".to_owned()
        } else if mins >= 2 && mins * 60 == secs {
            format!("Retrying every {mins} minutes")
        } else {
            format!("Retrying in {secs} seconds")
        }
    }

    fn resume_if_ready(&mut self, now_ms: f64) -> ScheduleCommand {
        if self.refused || self.user_paused || self.hidden || self.is_in_flight() {
            return ScheduleCommand::Idle;
        }
        let Some(last_ms) = self.last_completed_at_ms else {
            self.cycle = Cycle::Running;
            return ScheduleCommand::CheckNow { force_keyset: true };
        };
        let age_ms = now_ms - last_ms;
        let required_ms = f64::from(self.last_required_wait_ms).max(VISIBLE_RECHECK_MS);
        if age_ms > required_ms {
            self.cycle = Cycle::Running;
            ScheduleCommand::CheckNow {
                force_keyset: false,
            }
        } else {
            ScheduleCommand::ArmTimer {
                delay_ms: remaining_delay_ms(self.last_planned_delay_ms, age_ms),
            }
        }
    }
}

/// Decides whether `/paserk.json` should be fetched right after `/health` answered
/// because Genesis's health state, version, or commit changed since the previous check.
#[must_use]
pub fn should_fetch_keyset_after_health(
    already_fetched_in_cycle: bool,
    previous_health: &HealthState,
    new_health: &HealthState,
) -> bool {
    if already_fetched_in_cycle {
        return false;
    }
    !matches!(previous_health, HealthState::Checking) && previous_health != new_health
}

/// Formats an elapsed duration in milliseconds as `"just now"`, `"12 seconds ago"`, etc.
#[must_use]
pub fn format_elapsed_age(elapsed_ms: f64) -> String {
    let seconds = whole_seconds(elapsed_ms);
    match seconds {
        0 => "just now".to_owned(),
        1 => "1 second ago".to_owned(),
        2..=59 => format!("{seconds} seconds ago"),
        60..=119 => "1 minute ago".to_owned(),
        120..=3_599 => format!("{} minutes ago", seconds / 60),
        3_600..=7_199 => "1 hour ago".to_owned(),
        _ => format!("{} hours ago", seconds / 3_600),
    }
}

/// Formats the monitor's `"Last checked …"` line outside `aria-live` regions.
#[must_use]
pub fn format_last_checked(last_completed_at_ms: Option<f64>, now_ms: f64) -> String {
    match last_completed_at_ms {
        None => "Checking now…".to_owned(),
        Some(completed_ms) => format!("Last checked {}", format_elapsed_age(now_ms - completed_ms)),
    }
}

/// Discrete Permesi infrastructure state used to detect meaningful transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfraDigestPhase {
    /// Initial `/v1/auth/admin/infra` request has not answered yet.
    Loading,
    /// Latest `/v1/auth/admin/infra` request succeeded.
    Fresh {
        database: State,
        openbao: State,
        platform: State,
    },
    /// Latest `/v1/auth/admin/infra` request failed; displaying older retained values.
    Stale,
    /// Initial `/v1/auth/admin/infra` request failed before any values were loaded.
    FailedInitial,
}

/// Discrete snapshot of all monitored systems, excluding timestamps and counters so
/// repeated checks with identical health states produce no screen-reader chatter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorDigest {
    pub genesis_slug: &'static str,
    pub key_alignment_slug: &'static str,
    pub infra_phase: InfraDigestPhase,
    pub paused: bool,
}

const ALL_HEALTHY: InfraDigestPhase = InfraDigestPhase::Fresh {
    database: State::Healthy,
    openbao: State::Healthy,
    platform: State::Healthy,
};

/// Produces a single concise screen-reader announcement when [`MonitorDigest`] changes, or `None`
/// when the state is unchanged. The first answers are announced only when something is wrong.
#[must_use]
pub fn announcement_on_change(
    previous: Option<&MonitorDigest>,
    current: &MonitorDigest,
) -> Option<String> {
    let prev = previous?;
    if prev == current {
        return None;
    }
    let mut parts = Vec::new();

    if prev.paused != current.paused {
        parts.push(if current.paused {
            "Live checks paused.".to_owned()
        } else {
            "Live checks resumed.".to_owned()
        });
    }

    if prev.genesis_slug != current.genesis_slug
        && (prev.genesis_slug != "checking" || current.genesis_slug != "live")
    {
        parts.push(format!(
            "Genesis status changed to {}.",
            spoken_genesis_slug(current.genesis_slug)
        ));
    }

    if prev.key_alignment_slug != current.key_alignment_slug
        && current.key_alignment_slug == "mismatch"
    {
        parts.push("Warning: Genesis signs with a key that Permesi does not accept.".to_owned());
    } else if prev.key_alignment_slug == "mismatch" && current.key_alignment_slug == "accepted" {
        parts.push("Permesi now accepts Genesis's signing key.".to_owned());
    }

    if prev.infra_phase != current.infra_phase
        && !(prev.infra_phase == InfraDigestPhase::Loading && current.infra_phase == ALL_HEALTHY)
    {
        parts.push(spoken_infra_phase(current.infra_phase));
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn spoken_genesis_slug(slug: &str) -> &'static str {
    match slug {
        "live" => "live",
        "live-no-version" => "update needed (older than 0.7.3)",
        "unavailable" => "unavailable",
        "unreachable" => "not reachable from this browser",
        "unrecognized" => "unexpected answer",
        _ => "checking",
    }
}

fn spoken_infra_phase(phase: InfraDigestPhase) -> String {
    match phase {
        InfraDigestPhase::Loading => String::new(),
        ALL_HEALTHY => "Database, OpenBao, and Platform are healthy.".to_owned(),
        InfraDigestPhase::Fresh {
            database,
            openbao,
            platform,
        } => format!(
            "Database is {}, OpenBao is {}, Platform is {}.",
            database.label().to_lowercase(),
            openbao.label().to_lowercase(),
            platform.label().to_lowercase(),
        ),
        InfraDigestPhase::Stale => {
            "Database, OpenBao, and Platform values are out of date.".to_owned()
        }
        InfraDigestPhase::FailedInitial => "Permesi status check failed.".to_owned(),
    }
}

fn whole_seconds(elapsed_ms: f64) -> u64 {
    if !elapsed_ms.is_finite() || elapsed_ms <= 0.0 {
        return 0;
    }
    format!("{:.0}", (elapsed_ms / 1_000.0).floor())
        .parse::<u64>()
        .unwrap_or(u64::MAX)
}

fn remaining_delay_ms(planned_delay_ms: u32, elapsed_ms: f64) -> u32 {
    if !elapsed_ms.is_finite() || elapsed_ms <= 0.0 {
        return planned_delay_ms.max(1);
    }
    let elapsed_whole_ms = format!("{:.0}", elapsed_ms.floor())
        .parse::<u32>()
        .unwrap_or(u32::MAX);
    planned_delay_ms.saturating_sub(elapsed_whole_ms).max(1)
}

#[cfg(test)]
mod tests {
    use super::{
        ALL_HEALTHY, CycleOutcome, InfraDigestPhase, KEYSET_REFRESH_MS, MonitorDigest,
        MonitorRhythm, ScheduleCommand, State, announcement_on_change, backoff_seconds,
        format_elapsed_age, format_last_checked, next_delay_ms, should_fetch_keyset_after_health,
    };
    use crate::genesis::HealthState;

    #[test]
    fn backoff_progresses_30_60_120_caps_at_two_minutes_and_resets_on_success() {
        assert_eq!(backoff_seconds(0), 30);
        assert_eq!(backoff_seconds(1), 60);
        assert_eq!(backoff_seconds(2), 120);
        assert_eq!(backoff_seconds(3), 120);
        assert_eq!(backoff_seconds(25), 120);

        let (mut rhythm, initial) = MonitorRhythm::new(false);
        assert_eq!(initial, ScheduleCommand::CheckNow { force_keyset: true });
        assert_eq!(rhythm.status_label(), "Checked every 30 seconds");

        // Healthy completion -> 30s + jitter.
        assert_eq!(
            rhythm.on_cycle_completed(CycleOutcome::Succeeded, 1_000.0, 2_400),
            ScheduleCommand::ArmTimer { delay_ms: 32_400 }
        );

        // 1st failure -> 60s + jitter.
        assert_eq!(
            rhythm.on_timer_fired(),
            ScheduleCommand::CheckNow {
                force_keyset: false,
            }
        );
        assert_eq!(
            rhythm.on_cycle_completed(
                CycleOutcome::Failed {
                    retry_after_seconds: None,
                },
                33_400.0,
                1_000,
            ),
            ScheduleCommand::ArmTimer { delay_ms: 61_000 }
        );
        assert_eq!(rhythm.status_label(), "Retrying every 60 seconds");

        // 2nd failure -> 120s + jitter.
        let _ = rhythm.on_timer_fired();
        assert_eq!(
            rhythm.on_cycle_completed(
                CycleOutcome::Failed {
                    retry_after_seconds: None,
                },
                94_400.0,
                500,
            ),
            ScheduleCommand::ArmTimer { delay_ms: 120_500 }
        );
        assert_eq!(rhythm.status_label(), "Retrying every 2 minutes");

        // 3rd failure -> stays at 120s + jitter.
        let _ = rhythm.on_timer_fired();
        assert_eq!(
            rhythm.on_cycle_completed(
                CycleOutcome::Failed {
                    retry_after_seconds: None,
                },
                215_000.0,
                0,
            ),
            ScheduleCommand::ArmTimer { delay_ms: 120_000 }
        );

        // Next good answer resets immediately back to 30s + jitter.
        let _ = rhythm.on_timer_fired();
        assert_eq!(
            rhythm.on_cycle_completed(CycleOutcome::Succeeded, 335_000.0, 3_200),
            ScheduleCommand::ArmTimer { delay_ms: 33_200 }
        );
        assert_eq!(rhythm.consecutive_failures(), 0);
        assert_eq!(rhythm.status_label(), "Checked every 30 seconds");
    }

    #[test]
    fn retry_after_extends_wait_when_longer_and_clamps_jitter() {
        // Retry-After shorter than 60s backoff is ignored in favour of 60s.
        assert_eq!(next_delay_ms(1, Some(5), 1_500), 61_500);
        // Retry-After longer than 60s backoff wins.
        assert_eq!(next_delay_ms(1, Some(180), 2_000), 182_000);
        // One server cannot end the monitor, or make the browser timer overflow and fire at once.
        assert_eq!(next_delay_ms(1, Some(u32::MAX), 0), 300_000);
        // Jitter above 5_000 ms is clamped to 5_000 ms.
        assert_eq!(next_delay_ms(0, None, 9_999), 35_000);
    }

    #[test]
    fn rhythm_never_runs_two_checks_at_once_and_queues_manual_refresh() {
        let (mut rhythm, _) = MonitorRhythm::new(false);
        assert!(rhythm.is_in_flight());
        assert_eq!(rhythm.on_timer_fired(), ScheduleCommand::Idle);

        // Clicking Refresh while a check is already running queues one immediate refresh.
        assert_eq!(rhythm.on_manual_refresh(), ScheduleCommand::Idle);
        assert_eq!(
            rhythm.on_cycle_completed(
                CycleOutcome::Failed {
                    retry_after_seconds: Some(90),
                },
                5_000.0,
                1_000,
            ),
            ScheduleCommand::CheckNow { force_keyset: true }
        );
        assert_eq!(rhythm.consecutive_failures(), 0);
    }

    #[test]
    fn visibility_pauses_when_hidden_and_rechecks_immediately_only_past_30_seconds() {
        let (mut rhythm, _) = MonitorRhythm::new(false);
        let _ = rhythm.on_cycle_completed(CycleOutcome::Succeeded, 10_000.0, 4_000);

        // Tab becomes hidden -> cancels timer.
        assert_eq!(
            rhythm.on_visibility_change(true, 15_000.0),
            ScheduleCommand::Idle
        );
        assert!(rhythm.is_paused());
        assert_eq!(rhythm.status_label(), "Paused");

        // Shown again 20s after last check (<= 30s) -> arms remaining 14s, does NOT check now.
        assert_eq!(
            rhythm.on_visibility_change(false, 30_000.0),
            ScheduleCommand::ArmTimer { delay_ms: 14_000 }
        );
        assert!(!rhythm.is_paused());

        // Hidden again, then shown 31s after last check (> 30s, even though < 34s jittered wait)
        // -> checks immediately!
        let _ = rhythm.on_visibility_change(true, 31_000.0);
        assert_eq!(
            rhythm.on_visibility_change(false, 41_001.0),
            ScheduleCommand::CheckNow {
                force_keyset: false,
            }
        );
    }

    #[test]
    fn values_count_as_old_when_no_check_ends_for_too_long() {
        let (mut rhythm, _) = MonitorRhythm::new(false);
        assert!(!rhythm.is_overdue(1e9), "nothing is shown yet");
        let _ = rhythm.on_cycle_completed(CycleOutcome::Succeeded, 1_000.0, 0);
        assert!(!rhythm.is_overdue(61_000.0));
        assert!(rhythm.is_overdue(61_001.0));
        // Pausing stops the checks, not the clock.
        let _ = rhythm.on_toggle_pause(2_000.0);
        assert!(rhythm.is_overdue(61_001.0));
        // A longer wait that the monitor chose itself is no delay.
        let _ = rhythm.on_manual_refresh();
        let failed = CycleOutcome::Failed {
            retry_after_seconds: Some(300),
        };
        let _ = rhythm.on_cycle_completed(failed, 100_000.0, 0);
        assert!(!rhythm.is_overdue(420_000.0));
        assert!(rhythm.is_overdue(430_001.0));
    }

    #[test]
    fn refusal_stops_all_checks_until_remount() {
        let (mut rhythm, _) = MonitorRhythm::new(false);
        assert_eq!(
            rhythm.on_cycle_completed(CycleOutcome::Refused, 2_000.0, 1_000),
            ScheduleCommand::ClearAndStop
        );
        assert!(rhythm.is_refused());
        assert_eq!(rhythm.last_completed_at_ms(), None);

        // Timer, visibility, pause, and Refresh do nothing while refused.
        assert_eq!(rhythm.on_timer_fired(), ScheduleCommand::Idle);
        assert_eq!(
            rhythm.on_visibility_change(false, 99_000.0),
            ScheduleCommand::Idle
        );
        assert_eq!(rhythm.on_manual_refresh(), ScheduleCommand::Idle);
        assert_eq!(rhythm.on_toggle_pause(99_000.0), ScheduleCommand::Idle);

        let (fresh, command) = MonitorRhythm::new(false);
        assert_eq!(command, ScheduleCommand::CheckNow { force_keyset: true });
        assert!(!fresh.is_refused());
    }

    #[test]
    fn manual_pause_stops_timer_and_refresh_restarts_rhythm() {
        let (mut rhythm, _) = MonitorRhythm::new(false);
        let _ = rhythm.on_cycle_completed(CycleOutcome::Succeeded, 1_000.0, 2_000);

        assert_eq!(rhythm.on_toggle_pause(5_000.0), ScheduleCommand::Idle);
        assert!(rhythm.is_user_paused());
        assert_eq!(rhythm.status_label(), "Paused");
        assert_eq!(
            rhythm.on_visibility_change(false, 60_000.0),
            ScheduleCommand::Idle
        );

        // Manual Refresh unpauses and checks immediately.
        assert_eq!(
            rhythm.on_manual_refresh(),
            ScheduleCommand::CheckNow { force_keyset: true }
        );
        assert!(!rhythm.is_user_paused());
    }

    #[test]
    fn keyset_fetches_every_five_minutes_or_on_health_change_or_refresh() {
        let (mut rhythm, _) = MonitorRhythm::new(false);
        assert!(rhythm.should_fetch_keyset_upfront(true, false, 0.0));
        rhythm.record_keyset_checked(1_000.0);

        // Within 5 minutes with loaded keyset: skip upfront fetch.
        assert!(!rhythm.should_fetch_keyset_upfront(false, false, 31_000.0));
        assert!(!rhythm.should_fetch_keyset_upfront(false, false, 300_999.0));
        // At 5 minutes: fetch again.
        assert!(rhythm.should_fetch_keyset_upfront(false, false, 1_000.0 + KEYSET_REFRESH_MS));
        // Needs retry or forced Refresh: fetch immediately.
        assert!(rhythm.should_fetch_keyset_upfront(false, true, 31_000.0));
        assert!(rhythm.should_fetch_keyset_upfront(true, false, 31_000.0));

        let live_a = HealthState::Live {
            version: "0.7.3".to_owned(),
            commit: "aaa".to_owned(),
        };
        let live_b = HealthState::Live {
            version: "0.7.3".to_owned(),
            commit: "bbb".to_owned(),
        };
        let down = HealthState::Unreachable { timed_out: false };

        assert!(!should_fetch_keyset_after_health(false, &live_a, &live_a));
        assert!(!should_fetch_keyset_after_health(
            false,
            &HealthState::Checking,
            &live_a,
        ));
        assert!(!should_fetch_keyset_after_health(true, &live_a, &down));
        assert!(should_fetch_keyset_after_health(false, &live_a, &down));
        assert!(should_fetch_keyset_after_health(false, &down, &live_a));
        assert!(should_fetch_keyset_after_health(false, &live_a, &live_b));
    }

    #[test]
    fn elapsed_age_and_announcements_stay_calm_and_silent_when_unchanged() {
        assert_eq!(format_last_checked(None, 5_000.0), "Checking now…");
        assert_eq!(
            format_last_checked(Some(10_000.0), 10_400.0),
            "Last checked just now"
        );
        assert_eq!(
            format_last_checked(Some(10_000.0), 11_000.0),
            "Last checked 1 second ago"
        );
        assert_eq!(
            format_last_checked(Some(10_000.0), 22_300.0),
            "Last checked 12 seconds ago"
        );
        assert_eq!(format_elapsed_age(65_000.0), "1 minute ago");
        assert_eq!(format_elapsed_age(125_000.0), "2 minutes ago");

        let healthy = MonitorDigest {
            genesis_slug: "live",
            key_alignment_slug: "accepted",
            infra_phase: ALL_HEALTHY,
            paused: false,
        };
        assert_eq!(announcement_on_change(None, &healthy), None);
        assert_eq!(announcement_on_change(Some(&healthy), &healthy), None);

        let stale = MonitorDigest {
            infra_phase: InfraDigestPhase::Stale,
            ..healthy
        };
        assert!(
            announcement_on_change(Some(&healthy), &stale)
                .is_some_and(|msg| msg.contains("out of date"))
        );
        let loading = MonitorDigest {
            genesis_slug: "checking",
            infra_phase: InfraDigestPhase::Loading,
            ..healthy
        };
        assert_eq!(announcement_on_change(Some(&loading), &healthy), None);
        let broken = MonitorDigest {
            genesis_slug: "unavailable",
            infra_phase: InfraDigestPhase::FailedInitial,
            ..healthy
        };
        assert!(
            announcement_on_change(Some(&loading), &broken)
                .is_some_and(|msg| msg.contains("unavailable") && msg.contains("failed"))
        );
        let full = MonitorDigest {
            infra_phase: InfraDigestPhase::Fresh {
                database: State::Degraded,
                openbao: State::Healthy,
                platform: State::Unavailable,
            },
            ..healthy
        };
        assert_eq!(
            announcement_on_change(Some(&healthy), &full).as_deref(),
            Some("Database is degraded, OpenBao is healthy, Platform is unavailable.")
        );
        // Repeated stale check says nothing further.
        assert_eq!(announcement_on_change(Some(&stale), &stale), None);
    }
}
