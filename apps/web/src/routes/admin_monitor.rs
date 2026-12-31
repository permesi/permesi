//! Single timer owner and reactive state coordinator for the `/console/admin` live monitor.
//!
//! Coordinates non-overlapping background checks of Genesis (`/health` and `/paserk.json`)
//! and Permesi (`/v1/auth/admin/infra`), visibility pause/resume, failure backoff,
//! `401`/`403` refusal cleanup, and polite screen-reader state-change announcements.
//! A settings elevation never drives this timer. A refused status read clears the
//! observations and replaces the entire dashboard with a confirmation prompt.

use super::admin_cards::Verdicts;
use crate::{
    app_lib::{AppError, config::AppConfig},
    components::DateTime,
    features::{
        auth::{
            client as auth_client,
            state::{AuthContext, use_auth},
            types::AdminInfraResponse,
        },
        genesis::{
            HealthState, KeyAlignment, KeysetState, PaserkKeyset, check_key_alignment,
            client as genesis_client,
            monitor::{
                CycleOutcome, InfraDigestPhase, MAX_JITTER_MS, MonitorDigest, MonitorRhythm,
                ScheduleCommand, announcement_on_change, format_last_checked,
                should_fetch_keyset_after_health,
            },
        },
    },
};
use gloo_timers::callback::{Interval, Timeout};
use leptos::{prelude::*, task::spawn_local};
use std::{cell::Cell, rc::Rc};

/// Retained public signing keys alongside the latest `/paserk.json` probe outcome.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct KeysetSnapshot {
    pub(super) loaded: Option<PaserkKeyset>,
    pub(super) latest: KeysetState,
    pub(super) loaded_at_ms: Option<f64>,
}

impl Default for KeysetSnapshot {
    fn default() -> Self {
        Self {
            loaded: None,
            latest: KeysetState::Checking,
            loaded_at_ms: None,
        }
    }
}

impl KeysetSnapshot {
    /// True when retained keys are shown after a later `/paserk.json` refresh failed.
    pub(super) const fn is_stale(&self) -> bool {
        self.loaded.is_some() && !matches!(self.latest, KeysetState::Loaded(_))
    }

    /// True when the last answer brought no keys, whether older ones are kept or not.
    pub(super) const fn is_unreadable(&self) -> bool {
        !matches!(self.latest, KeysetState::Loaded(_) | KeysetState::Checking)
    }
}

/// Flicker-free Permesi `/v1/auth/admin/infra` snapshot preserving last known values.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct InfraSnapshot {
    pub(super) initial_loading: bool,
    pub(super) last_good: Option<AdminInfraResponse>,
    pub(super) last_good_at_ms: Option<f64>,
    pub(super) latest_error: Option<String>,
    /// No check ended for too long. Set where the snapshot is shown, never where it is stored.
    pub(super) overdue: bool,
}

impl Default for InfraSnapshot {
    fn default() -> Self {
        Self {
            initial_loading: true,
            last_good: None,
            last_good_at_ms: None,
            latest_error: None,
            overdue: false,
        }
    }
}

impl InfraSnapshot {
    /// True when displaying older `Database`, `OpenBao`, and `Platform` values after a failed check.
    pub(super) const fn is_stale(&self) -> bool {
        self.last_good.is_some() && (self.latest_error.is_some() || self.overdue)
    }

    pub(super) fn digest_phase(&self) -> InfraDigestPhase {
        if self.initial_loading {
            InfraDigestPhase::Loading
        } else if self.is_stale() {
            InfraDigestPhase::Stale
        } else if self.last_good.is_some() {
            let verdicts = Verdicts::of(self);
            InfraDigestPhase::Fresh {
                database: verdicts.database.state,
                openbao: verdicts.openbao.state,
                platform: verdicts.platform.state,
            }
        } else {
            InfraDigestPhase::FailedInitial
        }
    }
}

/// A change this browser saw itself. It is kept only while the page is open.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Note {
    pub(super) at_ms: f64,
    pub(super) severity: &'static str,
    pub(super) text: &'static str,
}

/// Notes that are kept, the newest ones.
const MAX_NOTES: usize = 20;
/// Measured checks of Genesis that are kept, an hour of them.
const MAX_TIMES: usize = 120;

/// Reactive handles exposed by the single dashboard monitor owner.
#[derive(Clone, Copy)]
pub(super) struct AdminMonitor {
    pub(super) genesis_health: RwSignal<HealthState>,
    pub(super) genesis_keyset: RwSignal<KeysetSnapshot>,
    /// When each check of Genesis ended and how many milliseconds it took, newest last. No time for
    /// a check that failed.
    pub(super) genesis_times: RwSignal<Vec<(f64, Option<u32>)>>,
    pub(super) notes: RwSignal<Vec<Note>>,
    pub(super) infra: RwSignal<InfraSnapshot>,
    pub(super) now_ms: RwSignal<f64>,
    pub(super) last_completed_at_ms: RwSignal<Option<f64>>,
    pub(super) status_label: RwSignal<String>,
    pub(super) is_paused: RwSignal<bool>,
    pub(super) is_user_paused: RwSignal<bool>,
    pub(super) has_failures: RwSignal<bool>,
    refused: RwSignal<bool>,
    with_genesis: bool,
    alive: StoredValue<bool>,
    generation: StoredValue<u64>,
    token_base_url: StoredValue<String>,
    rhythm: StoredValue<MonitorRhythm>,
    scheduled_timer: StoredValue<Option<Timeout>, LocalStorage>,
    clock_interval: StoredValue<Option<Interval>, LocalStorage>,
    auth: StoredValue<AuthContext>,
}

struct CycleTracker {
    remaining: Cell<u8>,
    failed: Cell<bool>,
    max_retry_after: Cell<Option<u32>>,
}

impl CycleTracker {
    fn new(tasks: u8) -> Rc<Self> {
        Rc::new(Self {
            remaining: Cell::new(tasks),
            failed: Cell::new(false),
            max_retry_after: Cell::new(None),
        })
    }

    fn note_failure(&self, retry_after: Option<u32>) {
        self.failed.set(true);
        if let Some(seconds) = retry_after {
            let next = self
                .max_retry_after
                .get()
                .map_or(seconds, |prev| prev.max(seconds));
            self.max_retry_after.set(Some(next));
        }
    }

    fn finish_one(&self) -> bool {
        let left = self.remaining.get().saturating_sub(1);
        self.remaining.set(left);
        left == 0
    }
}

/// Initializes the single live monitor for `/console/admin` and registers full cleanup.
///
/// `with_genesis` says whether Genesis is asked too, or only Permesi.
pub(super) fn create_admin_monitor(refused: RwSignal<bool>, with_genesis: bool) -> AdminMonitor {
    let initial_hidden = document().hidden();
    let (initial_rhythm, initial_cmd) = MonitorRhythm::new(initial_hidden);
    let initial_label = initial_rhythm.status_label();

    let monitor = AdminMonitor {
        genesis_health: RwSignal::new(HealthState::Checking),
        genesis_keyset: RwSignal::new(KeysetSnapshot::default()),
        genesis_times: RwSignal::new(Vec::new()),
        notes: RwSignal::new(Vec::new()),
        infra: RwSignal::new(InfraSnapshot::default()),
        now_ms: RwSignal::new(js_sys::Date::now()),
        last_completed_at_ms: RwSignal::new(None),
        status_label: RwSignal::new(initial_label),
        is_paused: RwSignal::new(initial_hidden),
        is_user_paused: RwSignal::new(false),
        has_failures: RwSignal::new(false),
        refused,
        with_genesis,
        alive: StoredValue::new(true),
        generation: StoredValue::new(1_u64),
        token_base_url: StoredValue::new(AppConfig::load().token_base_url),
        rhythm: StoredValue::new(initial_rhythm),
        scheduled_timer: StoredValue::new_local(None),
        clock_interval: StoredValue::new_local(None),
        auth: StoredValue::new(use_auth()),
    };

    if !initial_hidden {
        monitor.start_clock();
    }
    monitor.apply_command(initial_cmd);
    monitor.install_visibility_listener();
    monitor.install_cleanup();
    monitor
}

impl AdminMonitor {
    /// Whether the values on the page are older than the rhythm explains.
    pub(super) fn overdue(self) -> Memo<bool> {
        Memo::new(move |_| {
            self.last_completed_at_ms.track();
            let now = self.now_ms.get();
            self.rhythm
                .try_with_value(|rhythm| rhythm.is_overdue(now))
                .unwrap_or(true)
        })
    }

    /// Remembers a change for the list of events.
    pub(super) fn note(self, severity: &'static str, text: &'static str) {
        self.notes.try_update(|notes| {
            if notes.len() >= MAX_NOTES {
                notes.remove(0);
            }
            notes.push(Note {
                at_ms: js_sys::Date::now(),
                severity,
                text,
            });
        });
    }

    /// Keeps how long a check of Genesis took, and notes when Genesis stops or starts to answer.
    fn note_genesis(self, before: &HealthState, now: &HealthState, took_ms: f64) {
        let time = now
            .is_live()
            .then(|| format!("{:.0}", took_ms.clamp(0.0, 600_000.0)).parse().ok())
            .flatten();
        self.genesis_times.try_update(|times| {
            if times.len() >= MAX_TIMES {
                times.remove(0);
            }
            times.push((js_sys::Date::now(), time));
        });
        if now.is_bad() && !before.is_bad() {
            self.note("error", "Genesis gives this browser no healthy answer");
        } else if now.is_live() && before.is_bad() {
            self.note("info", "Genesis answers this browser again");
        }
    }

    /// Whether Genesis signs with a key that Permesi did not name last time. The key list on the page
    /// may simply be older than a key change, so it is read again.
    fn keys_disagree(self) -> bool {
        let accepted = self.infra.with_untracked(|infra| {
            infra
                .last_good
                .as_ref()
                .and_then(|data| data.admission_key_ids.clone())
        });
        self.genesis_keyset.with_untracked(|keys| {
            matches!(
                check_key_alignment(&keys.latest, accepted.as_deref()),
                KeyAlignment::Mismatch { .. }
            )
        })
    }

    /// Triggers an immediate check of Genesis and Permesi infra, restarting the 30s rhythm.
    pub(super) fn manual_refresh(self) {
        let cmd = self
            .rhythm
            .try_update_value(MonitorRhythm::on_manual_refresh)
            .unwrap_or(ScheduleCommand::Idle);
        self.sync_rhythm_signals();
        self.apply_command(cmd);
    }

    /// Toggles manual Pause / Resume of background checks.
    pub(super) fn toggle_pause(self) {
        let now = js_sys::Date::now();
        self.now_ms.try_set(now);
        let cmd = self
            .rhythm
            .try_update_value(|r| r.on_toggle_pause(now))
            .unwrap_or(ScheduleCommand::Idle);
        self.sync_rhythm_signals();
        self.apply_command(cmd);
    }

    fn is_active(self, expected_gen: u64) -> bool {
        self.alive.try_get_value() == Some(true)
            && self.generation.try_get_value() == Some(expected_gen)
    }

    fn sync_rhythm_signals(self) {
        let Some(snapshot) = self.rhythm.try_with_value(|r| {
            (
                r.status_label(),
                r.is_paused(),
                r.is_user_paused(),
                r.consecutive_failures() > 0,
                r.last_completed_at_ms(),
            )
        }) else {
            return;
        };
        if self.status_label.try_get_untracked().as_ref() != Some(&snapshot.0) {
            self.status_label.try_set(snapshot.0);
        }
        self.is_paused.try_set(snapshot.1);
        self.is_user_paused.try_set(snapshot.2);
        self.has_failures.try_set(snapshot.3);
        self.last_completed_at_ms.try_set(snapshot.4);
    }

    fn apply_command(self, cmd: ScheduleCommand) {
        if self.alive.try_get_value() != Some(true) {
            return;
        }
        // Cancel any previously armed one-shot timer before acting.
        self.scheduled_timer.try_update_value(Option::take);

        match cmd {
            ScheduleCommand::CheckNow { force_keyset } => self.run_cycle(force_keyset),
            ScheduleCommand::ArmTimer { delay_ms } => {
                let handle = Timeout::new(delay_ms, move || {
                    if self.alive.try_get_value() != Some(true) {
                        return;
                    }
                    let next = self
                        .rhythm
                        .try_update_value(MonitorRhythm::on_timer_fired)
                        .unwrap_or(ScheduleCommand::Idle);
                    self.sync_rhythm_signals();
                    self.apply_command(next);
                });
                self.scheduled_timer
                    .try_update_value(|slot| *slot = Some(handle));
            }
            ScheduleCommand::Idle => {}
            ScheduleCommand::ClearAndStop => self.clear_values_and_stop(),
        }
    }

    fn clear_values_and_stop(self) {
        let _ = self
            .generation
            .try_update_value(|value| *value = value.wrapping_add(1));
        self.scheduled_timer.try_update_value(Option::take);
        self.clock_interval.try_update_value(Option::take);
        self.genesis_health.try_set(HealthState::Checking);
        self.genesis_keyset.try_set(KeysetSnapshot::default());
        self.genesis_times.try_set(Vec::new());
        self.notes.try_set(Vec::new());
        self.infra.try_set(InfraSnapshot {
            initial_loading: false,
            last_good: None,
            last_good_at_ms: None,
            latest_error: None,
            overdue: false,
        });
        self.sync_rhythm_signals();
    }

    fn start_clock(self) {
        self.clock_interval.try_update_value(|slot| {
            if slot.is_none() {
                *slot = Some(Interval::new(1_000, move || {
                    if self.alive.try_get_value() == Some(true) && !document().hidden() {
                        self.now_ms.try_set(js_sys::Date::now());
                    }
                }));
            }
        });
    }

    fn stop_clock(self) {
        self.clock_interval.try_update_value(Option::take);
    }

    fn install_visibility_listener(self) {
        let listener = window_event_listener_untyped("visibilitychange", move |_| {
            if self.alive.try_get_value() != Some(true) {
                return;
            }
            let hidden = document().hidden();
            let now = js_sys::Date::now();
            if hidden {
                self.stop_clock();
            } else {
                self.now_ms.try_set(now);
                self.start_clock();
            }
            let cmd = self
                .rhythm
                .try_update_value(|r| r.on_visibility_change(hidden, now))
                .unwrap_or(ScheduleCommand::Idle);
            self.sync_rhythm_signals();
            self.apply_command(cmd);
        });
        on_cleanup(move || listener.remove());
    }

    fn install_cleanup(self) {
        on_cleanup(move || {
            self.alive.set_value(false);
            let _ = self
                .generation
                .try_update_value(|value| *value = value.wrapping_add(1));
            self.scheduled_timer.try_update_value(Option::take);
            self.clock_interval.try_update_value(Option::take);
        });
    }

    fn run_cycle(self, force_keyset: bool) {
        let Some(expected_gen) = self.generation.try_get_value() else {
            return;
        };
        if !self.with_genesis {
            self.spawn_infra_probe(expected_gen, CycleTracker::new(1));
            return;
        }
        let now = js_sys::Date::now();
        let needs_keyset_retry = self
            .genesis_keyset
            .try_with_untracked(|ks| ks.loaded.is_none() || ks.is_stale())
            .unwrap_or(true)
            || self.keys_disagree();
        let fetch_keys_upfront = self
            .rhythm
            .try_update_value(|r| {
                let should_fetch =
                    r.should_fetch_keyset_upfront(force_keyset, needs_keyset_retry, now);
                if should_fetch {
                    r.record_keyset_checked(now);
                }
                should_fetch
            })
            .unwrap_or(true);

        let task_count = if fetch_keys_upfront { 3 } else { 2 };
        let tracker = CycleTracker::new(task_count);

        self.spawn_infra_probe(expected_gen, Rc::clone(&tracker));
        self.spawn_genesis_health_probe(expected_gen, fetch_keys_upfront, Rc::clone(&tracker));
        if fetch_keys_upfront {
            self.spawn_genesis_keyset_probe(expected_gen, tracker);
        }
    }

    fn spawn_infra_probe(self, expected_gen: u64, tracker: Rc<CycleTracker>) {
        let auth = self.auth.get_value();
        let used_elevation = auth.admin_elevation.get_untracked();
        spawn_local(async move {
            let result = auth_client::admin_infra().await;
            if !self.is_active(expected_gen) {
                return;
            }
            match result {
                Ok(data) => {
                    let received_at = js_sys::Date::now();
                    self.now_ms.try_set(received_at);
                    self.infra.try_set(InfraSnapshot {
                        initial_loading: false,
                        last_good: Some(data),
                        last_good_at_ms: Some(received_at),
                        latest_error: None,
                        overdue: false,
                    });
                }
                Err((
                    AppError::Http {
                        status: rejected @ (401 | 403),
                        ..
                    },
                    _,
                )) => {
                    let cmd = self
                        .rhythm
                        .try_update_value(|r| {
                            r.on_cycle_completed(CycleOutcome::Refused, js_sys::Date::now(), 0)
                        })
                        .unwrap_or(ScheduleCommand::ClearAndStop);
                    self.apply_command(cmd);
                    self.refused.try_set(true);
                    auth.forget_rejected_elevation(used_elevation.as_ref());
                    if rejected == 401 {
                        auth.reconcile_session_after_refusal();
                    }
                    return;
                }
                Err((err, retry_after)) => {
                    let hint = retry_after.or_else(|| err.wait().map(|wait| wait.seconds));
                    tracker.note_failure(hint);
                    let message = failure(&err);
                    self.infra.try_update(|state| {
                        state.initial_loading = false;
                        state.latest_error = Some(message);
                    });
                }
            }
            if tracker.finish_one() {
                self.finish_cycle(&tracker);
            }
        });
    }

    fn spawn_genesis_health_probe(
        self,
        expected_gen: u64,
        fetched_keys_upfront: bool,
        tracker: Rc<CycleTracker>,
    ) {
        let base_url = self.token_base_url.try_get_value().unwrap_or_default();
        spawn_local(async move {
            let started = monotonic_ms();
            let (next_health, retry_after) = genesis_client::fetch_health(&base_url).await;
            let took_ms = monotonic_ms() - started;
            if !self.is_active(expected_gen) {
                return;
            }
            let prev_health = self
                .genesis_health
                .try_get_untracked()
                .unwrap_or(HealthState::Checking);
            self.note_genesis(&prev_health, &next_health, took_ms);
            if prev_health != next_health {
                self.genesis_health.try_set(next_health.clone());
            }
            if next_health.is_bad() {
                tracker.note_failure(retry_after);
            }

            // Also when the operator paused meanwhile: otherwise the new version would be known and
            // the old key would look accepted until the next check of the keys.
            if should_fetch_keyset_after_health(fetched_keys_upfront, &prev_health, &next_health) {
                let _ = self
                    .rhythm
                    .try_update_value(|r| r.record_keyset_checked(js_sys::Date::now()));
                let (next_keys, key_retry) = genesis_client::fetch_keyset(&base_url).await;
                if !self.is_active(expected_gen) {
                    return;
                }
                self.apply_keyset_outcome(next_keys, key_retry, &tracker);
            }

            if tracker.finish_one() {
                self.finish_cycle(&tracker);
            }
        });
    }

    fn spawn_genesis_keyset_probe(self, expected_gen: u64, tracker: Rc<CycleTracker>) {
        let base_url = self.token_base_url.try_get_value().unwrap_or_default();
        spawn_local(async move {
            let (next_keys, retry_after) = genesis_client::fetch_keyset(&base_url).await;
            if !self.is_active(expected_gen) {
                return;
            }
            self.apply_keyset_outcome(next_keys, retry_after, &tracker);
            if tracker.finish_one() {
                self.finish_cycle(&tracker);
            }
        });
    }

    fn apply_keyset_outcome(
        self,
        next_keys: KeysetState,
        retry_after: Option<u32>,
        tracker: &CycleTracker,
    ) {
        if !matches!(next_keys, KeysetState::Loaded(_)) {
            tracker.note_failure(retry_after);
        }
        let now = js_sys::Date::now();
        self.genesis_keyset.try_update(|snapshot| {
            if let KeysetState::Loaded(loaded) = &next_keys {
                snapshot.loaded = Some(loaded.clone());
                snapshot.loaded_at_ms = Some(now);
            }
            snapshot.latest = next_keys;
        });
    }

    fn finish_cycle(self, tracker: &CycleTracker) {
        let now = js_sys::Date::now();
        self.now_ms.try_set(now);
        let outcome = if tracker.failed.get() {
            CycleOutcome::Failed {
                retry_after_seconds: tracker.max_retry_after.get(),
            }
        } else {
            CycleOutcome::Succeeded
        };
        let jitter = random_jitter_ms();
        let cmd = self
            .rhythm
            .try_update_value(|r| r.on_cycle_completed(outcome, now, jitter))
            .unwrap_or(ScheduleCommand::Idle);
        self.sync_rhythm_signals();
        self.apply_command(cmd);
    }
}

/// What failed, without anything that a server or a proxy wrote into its answer.
fn failure(error: &AppError) -> String {
    match error {
        AppError::Http { status, .. } => format!("Permesi answered with HTTP {status}"),
        AppError::Timeout(_) => "Permesi did not answer in time".to_owned(),
        AppError::Network(_) => "your browser could not reach Permesi".to_owned(),
        _ => "the answer could not be read".to_owned(),
    }
}

/// A clock that nobody can set, for measuring. It falls back to the time of day.
pub(super) fn monotonic_ms() -> f64 {
    window()
        .performance()
        .map_or_else(js_sys::Date::now, |clock| clock.now())
}

fn random_jitter_ms() -> u32 {
    let mut bytes = [0_u8; 4];
    if getrandom::fill(&mut bytes).is_ok() {
        u32::from_le_bytes(bytes) % (MAX_JITTER_MS + 1)
    } else {
        0
    }
}

/// Calm monitor status bar showing live cadence, which replica answered, and `"Last checked …"`
/// (outside live regions).
#[component]
pub(super) fn MonitorStatusBar(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    overdue: Signal<bool>,
    trouble: Signal<bool>,
) -> impl IntoView {
    // The numbers belong to one replica. With several, another one may answer the next time.
    let replica = Memo::new(move |_| {
        infra.with(|infra| {
            let history = infra.last_good.as_ref()?.history.as_ref()?;
            Some((history.replica.clone(), history.started_at.clone()))
        })
    });
    let last_checked =
        move || format_last_checked(monitor.last_completed_at_ms.get(), monitor.now_ms.get());
    view! {
        <section
            aria-label="Monitor status"
            class="min-w-0 rounded-lg border border-gray-200 bg-gray-50/80 px-3.5 py-3 sm:px-4 dark:border-gray-700 dark:bg-gray-800/60"
        >
            <div class="flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-1.5">
                <div class="flex min-w-0 items-center gap-2 text-xs font-medium text-gray-700 dark:text-gray-200">
                    {move || {
                        if monitor.is_paused.get() || monitor.last_completed_at_ms.get().is_none() {
                            view! {
                                <span class="inline-flex size-2.5 shrink-0 rounded-full bg-gray-400 dark:bg-gray-500" aria-hidden="true"></span>
                            }.into_any()
                        } else if overdue.get() {
                            view! {
                                <span class="inline-flex size-2.5 shrink-0 rounded-full bg-amber-500" aria-hidden="true"></span>
                            }.into_any()
                        } else if monitor.has_failures.get() || trouble.get() {
                            view! {
                                <span class="relative flex size-2.5 shrink-0" aria-hidden="true">
                                    <span class="absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75 motion-safe:animate-ping motion-reduce:hidden"></span>
                                    <span class="relative inline-flex size-2.5 rounded-full bg-amber-500"></span>
                                </span>
                            }.into_any()
                        } else {
                            view! {
                                <span class="relative flex size-2.5 shrink-0" aria-hidden="true">
                                    <span class="absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75 motion-safe:animate-ping motion-reduce:hidden"></span>
                                    <span class="relative inline-flex size-2.5 rounded-full bg-emerald-500"></span>
                                </span>
                            }.into_any()
                        }
                    }}
                    <span class="min-w-0 break-words">{move || monitor.status_label.get()}</span>
                </div>
                {move || replica.get().map(|(id, started_at)| view! {
                    <span class="min-w-0 break-words text-xs text-gray-500 dark:text-gray-400">
                        "Numbers of replica "
                        <span class="font-mono text-gray-700 dark:text-gray-200">{id}</span>
                        ", running since "
                        <DateTime value=started_at />
                    </span>
                })}
                <span
                    id="admin-last-checked"
                    class="min-w-0 break-words text-xs tabular-nums text-gray-500 dark:text-gray-400"
                >
                    {last_checked}
                </span>
            </div>
        </section>
    }
}

/// Announces only discrete health or pause transitions once via `aria-live="polite"`.
/// Repeated checks with unchanged outcomes produce no announcement.
#[component]
pub(super) fn PoliteStateAnnouncer(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    alignment: Signal<KeyAlignment>,
) -> impl IntoView {
    let digest = Memo::new(move |_| MonitorDigest {
        genesis_slug: monitor.genesis_health.get().slug(),
        key_alignment_slug: alignment.get().slug(),
        infra_phase: infra.with(InfraSnapshot::digest_phase),
        // Leaving and returning to the tab is no news to the person who does it.
        paused: monitor.is_user_paused.get(),
    });
    let previous = StoredValue::new(None::<MonitorDigest>);
    let announcement = RwSignal::new(String::new());

    Effect::new(move |_| {
        let current = digest.get();
        let prev = previous.get_value();
        if let Some(spoken) = announcement_on_change(prev.as_ref(), &current) {
            announcement.set(spoken);
        }
        previous.set_value(Some(current));
    });

    view! {
        <p class="sr-only" aria-live="polite" aria-atomic="true">
            {move || announcement.get()}
        </p>
    }
}
