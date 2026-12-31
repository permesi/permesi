//! The cards of `Database`, `OpenBao` and `Platform` on the admin dashboard, and the small
//! charts they share.
//!
//! The cards read the last answer of one Permesi replica. Charts are plain SVG and decoration:
//! the numbers beside them say the same, and screen readers get a sentence. What could not be
//! read is shown as a dash or as unavailable, never as zero.

use super::{
    admin::{CARD_DANGER, CARD_NORMAL, CARD_WARNING},
    admin_monitor::InfraSnapshot,
    oauth::common::LINK,
};
use crate::{
    components::{Icon, IconName, Spinner, StatusBadge, StatusTone, icon_size},
    features::auth::types::AdminInfraResponse,
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::components::A;
use permesi_web::dashboard::{
    self, Check, Quantile, Slot, Span, State, Totals, Verdict, chart, probe_time, response_time,
};

/// The colour and icon that a state has everywhere on the page.
pub(super) const fn tone(state: State) -> StatusTone {
    match state {
        State::Healthy => StatusTone::Positive,
        State::Checking | State::Unknown => StatusTone::Neutral,
        State::Degraded | State::Stale => StatusTone::Warning,
        State::Unavailable => StatusTone::Danger,
    }
}

pub(super) const fn card_class(state: State) -> &'static str {
    match state {
        State::Healthy | State::Checking | State::Unknown => CARD_NORMAL,
        State::Degraded | State::Stale => CARD_WARNING,
        State::Unavailable => CARD_DANGER,
    }
}

/// States of the three services from one snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Verdicts {
    pub(super) database: Verdict,
    pub(super) openbao: Verdict,
    pub(super) platform: Verdict,
}

impl Verdicts {
    pub(super) fn of(snapshot: &InfraSnapshot) -> Self {
        let all = |state| Self {
            database: Verdict::new(state),
            openbao: Verdict::new(state),
            platform: Verdict::new(state),
        };
        if snapshot.initial_loading {
            return all(State::Checking);
        }
        if snapshot.is_stale() {
            return all(State::Stale);
        }
        let Some(data) = &snapshot.last_good else {
            // Permesi did not answer, so nothing is known about what is behind it.
            return Self {
                platform: Verdict::new(State::Unavailable),
                ..all(State::Unknown)
            };
        };
        let history = data.history.as_ref();
        Self {
            database: dashboard::database(
                data.database.status == "ok",
                data.database.permesi_size_bytes.is_some(),
                history.map_or(0, |history| history.connections_max),
                newest(data, |slot| slot.database.is_some()),
            ),
            openbao: dashboard::openbao(
                data.openbao.status == "ok",
                data.openbao.sealed,
                data.openbao.token_ending,
            ),
            platform: dashboard::platform(
                data.platform.operator_count.is_some()
                    && data.platform.recent_attempts_count.is_some(),
                history,
            ),
        }
    }

    pub(super) fn trouble(&self) -> bool {
        [self.database, self.openbao, self.platform]
            .iter()
            .any(|verdict| !matches!(verdict.state, State::Healthy | State::Checking))
    }
}

/// The newest slot that has what is asked for. The open one may not be checked yet.
fn newest(data: &AdminInfraResponse, has: impl Fn(&Slot) -> bool) -> Option<&Slot> {
    data.history
        .as_ref()?
        .slots
        .iter()
        .rev()
        .take(2)
        .find(|slot| has(slot))
}

/// Everything the views below take from the last answer for the chosen time.
#[derive(Clone, Debug, Default, PartialEq)]
struct Numbers {
    /// Whether Permesi answered at all.
    answered: bool,
    /// False for a server that sends no history yet.
    history: bool,
    replica: String,
    version: String,
    size: String,
    /// Connections in use and open ones.
    pool: Option<(u32, u32)>,
    max: u32,
    wait: String,
    timeouts: String,
    database: Vec<Check>,
    openbao: Vec<Check>,
    openbao_version: String,
    sealed: &'static str,
    role: &'static str,
    token_expires_at: Option<String>,
    requests: Vec<Check>,
    totals: Totals,
    p95: Option<Quantile>,
    operators: String,
    attempts: String,
    tasks: String,
}

impl Numbers {
    fn of(snapshot: &InfraSnapshot, span: Span) -> Self {
        let dash = || "—".to_owned();
        let Some(data) = &snapshot.last_good else {
            return Self {
                size: dash(),
                wait: dash(),
                timeouts: dash(),
                openbao_version: dash(),
                sealed: "—",
                role: "—",
                operators: dash(),
                attempts: dash(),
                tasks: dash(),
                ..Self::default()
            };
        };
        let history = data.history.as_ref();
        let slots = history.map_or(&[][..], |history| span.of(history));
        let probe = newest(data, |slot| slot.database.is_some()).and_then(|slot| slot.database);
        let totals = Totals::of(slots);
        Self {
            answered: true,
            history: history.is_some(),
            replica: history.map_or_else(dash, |history| history.replica.clone()),
            version: history.map_or_else(dash, |history| history.version.clone()),
            size: super::admin::format_bytes(data.database.permesi_size_bytes),
            pool: Some(probe.map_or(
                (data.database.active_connections, data.database.pool_size),
                |probe| (probe.in_use, probe.open),
            )),
            max: history.map_or(0, |history| history.connections_max),
            wait: probe
                .and_then(|probe| probe.wait_ms)
                .map_or_else(dash, |ms| format!("{ms} ms")),
            timeouts: history.map_or_else(dash, |_| totals.timeouts.to_string()),
            database: slots
                .iter()
                .map(|slot| Check::of(slot.database.map(|probe| (probe.ok, probe.ms))))
                .collect(),
            openbao: slots
                .iter()
                .map(|slot| Check::of(slot.openbao.map(|probe| (probe.ok, probe.ms))))
                .collect(),
            openbao_version: data.openbao.version.clone(),
            sealed: match data.openbao.sealed {
                Some(true) => "Yes",
                Some(false) => "No",
                None => "Unknown",
            },
            role: match data.openbao.standby {
                Some(true) => "Standby",
                Some(false) => "Active",
                None => "Unknown",
            },
            token_expires_at: data.openbao.token_expires_at.clone(),
            requests: slots
                .iter()
                .map(|slot| Check::Took(slot.requests))
                .collect(),
            totals,
            p95: history.map(|history| response_time(&history.bounds_ms, slots, 95)),
            operators: super::admin::format_count(data.platform.operator_count),
            attempts: attempts(data),
            tasks: history.map_or_else(dash, |history| {
                let late = history.tasks.iter().filter(|task| task.overdue).count();
                if late == 0 {
                    format!("{} on time", history.tasks.len())
                } else {
                    format!("{late} overdue")
                }
            }),
        }
    }
}

/// Attempts of the last hour to become an elevated operator, and how many have not succeeded.
fn attempts(data: &AdminInfraResponse) -> String {
    let all = super::admin::format_count(data.platform.recent_attempts_count);
    match (
        data.platform.recent_attempts_count,
        data.platform.failed_attempts,
    ) {
        (Some(_), Some(failed)) => format!("{all} · {failed} without success"),
        _ => all,
    }
}

/// Row 2 of the dashboard.
#[component]
pub(super) fn ServiceCards(
    infra: Signal<InfraSnapshot>,
    verdicts: Memo<Verdicts>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let numbers = Memo::new(move |_| infra.with(|snapshot| Numbers::of(snapshot, span.get())));
    view! {
        <div class="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <DatabaseCard numbers verdict=Signal::derive(move || verdicts.get().database) span />
            <OpenBaoCard numbers verdict=Signal::derive(move || verdicts.get().openbao) span />
            <PlatformCard numbers verdict=Signal::derive(move || verdicts.get().platform) span />
        </div>
    }
}

#[component]
fn DatabaseCard(
    numbers: Memo<Numbers>,
    verdict: Signal<Verdict>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let subtitle = Signal::derive(move || {
        numbers.with(|numbers| match numbers.max {
            0 => "PostgreSQL".to_owned(),
            max => format!("PostgreSQL · up to {max} connections"),
        })
    });
    view! {
        <ServiceCard id="admin-database" title="Database" icon=IconName::Database subtitle verdict>
            <ProbeChart
                name="Database check"
                times=Signal::derive(move || numbers.with(|n| n.database.clone()))
                verdict
                span
            />
            <div class="mt-3 space-y-1.5">
                <div class="flex flex-wrap items-baseline justify-between gap-x-3 text-xs text-gray-500 dark:text-gray-400">
                    <span>"Connections of this replica"</span>
                    <span class="font-medium tabular-nums text-gray-900 dark:text-white">
                        {move || numbers.with(|n| match (n.pool, n.max) {
                            (None, _) => "—".to_owned(),
                            (Some((in_use, open)), 0) => format!("{in_use} in use, {open} open"),
                            (Some((in_use, open)), max) => format!("{in_use} of {max} in use, {open} open"),
                        })}
                    </span>
                </div>
                <div class="h-2 w-full overflow-hidden rounded-full bg-gray-200 dark:bg-gray-700" aria-hidden="true">
                    <div
                        class=move || match verdict.get().state {
                            State::Healthy | State::Checking => "h-full rounded-full bg-emerald-500 transition-[width]",
                            State::Unavailable => "h-full rounded-full bg-red-500 transition-[width]",
                            _ => "h-full rounded-full bg-amber-500 transition-[width]",
                        }
                        style:width=move || numbers.with(|n| {
                            let (in_use, open) = n.pool.unwrap_or_default();
                            let top = if n.max == 0 { open } else { n.max };
                            format!("{}%", (in_use * 100).checked_div(top).unwrap_or(0).min(100))
                        })
                    ></div>
                </div>
            </div>
            <Facts>
                <Fact label="Wait for one" value=Signal::derive(move || numbers.with(|n| n.wait.clone())) />
                <Fact label="Checks without one" value=Signal::derive(move || numbers.with(|n| n.timeouts.clone())) />
                <Fact label="Size" value=Signal::derive(move || numbers.with(|n| n.size.clone())) />
            </Facts>
        </ServiceCard>
    }
}

#[component]
fn OpenBaoCard(
    numbers: Memo<Numbers>,
    verdict: Signal<Verdict>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let subtitle =
        Signal::derive(move || numbers.with(|n| format!("Version {}", n.openbao_version)));
    // The time left counts down with every answer, which is often enough for minutes.
    let token = Signal::derive(move || {
        numbers.with(|n| {
            n.token_expires_at.as_ref().map_or_else(
                || "Unknown".to_owned(),
                |end| time_left(js_sys::Date::parse(end) - js_sys::Date::now()),
            )
        })
    });
    view! {
        <ServiceCard id="admin-openbao" title="OpenBao" icon=IconName::LockedKey subtitle verdict>
            <ProbeChart
                name="OpenBao check"
                times=Signal::derive(move || numbers.with(|n| n.openbao.clone()))
                verdict
                span
            />
            <Facts>
                <Fact label="Sealed" value=Signal::derive(move || numbers.with(|n| n.sealed.to_owned())) />
                <Fact label="Role" value=Signal::derive(move || numbers.with(|n| n.role.to_owned())) />
                <Fact label="Own token ends" value=token />
            </Facts>
        </ServiceCard>
    }
}

/// A time span in milliseconds as minutes or hours.
fn time_left(ms: f64) -> String {
    if ms.is_nan() {
        return "Unknown".to_owned();
    }
    if ms <= 0.0 {
        return "Ended".to_owned();
    }
    let minutes = (ms / 60_000.0).floor();
    if minutes < 1.0 {
        "in less than a minute".to_owned()
    } else if minutes < 60.0 {
        format!("in {minutes:.0} min")
    } else {
        format!(
            "in {:.0} h {:.0} min",
            (minutes / 60.0).floor(),
            minutes % 60.0
        )
    }
}

#[component]
fn PlatformCard(
    numbers: Memo<Numbers>,
    verdict: Signal<Verdict>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let subtitle = Signal::derive(move || {
        numbers.with(|n| {
            if n.history {
                format!("Permesi {} · replica {}", n.version, n.replica)
            } else {
                "Permesi".to_owned()
            }
        })
    });
    let p95 = move || {
        numbers.with(|n| match n.p95 {
            None => "—".to_owned(),
            Some(Quantile::Unknown) => "Few requests".to_owned(),
            Some(time) => time.text(),
        })
    };
    view! {
        <ServiceCard id="admin-platform" title="Platform" icon=IconName::Health subtitle verdict>
            <div class="flex min-w-0 items-end justify-between gap-4">
                <Line
                    values=Signal::derive(move || numbers.with(|n| n.requests.clone()))
                    verdict
                    span
                />
                <div class="shrink-0 text-right">
                    <p class="text-xs text-gray-500 dark:text-gray-400">"95% answered in"</p>
                    <p class="text-lg font-semibold tabular-nums text-gray-900 dark:text-white">{p95}</p>
                </div>
            </div>
            <p class="mt-3 text-xs text-gray-600 dark:text-gray-300">
                {move || numbers.with(|n| if n.history {
                    format!(
                        "{} requests in {} · {} failed ({}) · {} refused by a limit",
                        n.totals.requests,
                        span.get().label(),
                        n.totals.failed,
                        n.totals.error_rate(),
                        n.totals.refused,
                    )
                } else if n.answered {
                    "This Permesi sends no history yet.".to_owned()
                } else {
                    "—".to_owned()
                })}
            </p>
            <p class="mt-1 text-xs">
                <A href={paths::ADMIN_TRAFFIC} {..} class=LINK>"Traffic and limits"</A>
            </p>
            <Facts>
                <Fact label="Operators" value=Signal::derive(move || numbers.with(|n| n.operators.clone())) />
                <Fact label="Elevation tries (1 h)" value=Signal::derive(move || numbers.with(|n| n.attempts.clone())) />
                <Fact label="Background tasks" value=Signal::derive(move || numbers.with(|n| n.tasks.clone())) />
            </Facts>
        </ServiceCard>
    }
}

/// Frame of a card: name, state, and the reason when the state is not healthy.
#[component]
fn ServiceCard(
    id: &'static str,
    title: &'static str,
    icon: IconName,
    subtitle: Signal<String>,
    verdict: Signal<Verdict>,
    children: Children,
) -> impl IntoView {
    let heading = format!("{id}-heading");
    let labelled_by = heading.clone();
    let checking = Memo::new(move |_| verdict.get().state == State::Checking);
    view! {
        <section
            id=id
            aria-labelledby=labelled_by
            data-state=move || verdict.get().state.label()
            class=move || format!("flex flex-col {}", card_class(verdict.get().state))
        >
            <div class="mb-4 flex min-w-0 items-start justify-between gap-2">
                <div class="flex min-w-0 items-start gap-3">
                    <Icon name=icon size=icon_size::CONTROL class="mt-0.5 shrink-0 text-gray-500 dark:text-gray-400" />
                    <div class="min-w-0">
                        <h2 id=heading class="text-base font-semibold text-gray-900 dark:text-white">{title}</h2>
                        <p class="break-words text-xs text-gray-500 dark:text-gray-400">{move || subtitle.get()}</p>
                    </div>
                </div>
                {move || {
                    let state = verdict.get().state;
                    view! { <span class="shrink-0"><StatusBadge tone=tone(state) label=state.label() /></span> }
                }}
            </div>
            <Show when=move || checking.get()>
                <div class="py-2"><Spinner /></div>
            </Show>
            <Reason verdict />
            <div class="flex min-h-0 flex-1 flex-col" class:hidden=move || checking.get()>
                {children()}
            </div>
        </section>
    }
}

/// Why a service is not healthy and what to do about it. The announcer speaks for it.
#[component]
pub(super) fn Reason(verdict: Signal<Verdict>) -> impl IntoView {
    move || {
        verdict.get().reason.map(|reason| {
            view! {
                <p class="mb-3 break-words rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                    {reason}
                </p>
            }
        })
    }
}

/// The three numbers at the bottom of a card.
#[component]
fn Facts(children: Children) -> impl IntoView {
    view! {
        <dl class="mt-auto grid grid-cols-2 gap-3 sm:grid-cols-3 border-t border-gray-100 pt-3 dark:border-gray-700">
            {children()}
        </dl>
    }
}

#[component]
fn Fact(label: &'static str, value: Signal<String>) -> impl IntoView {
    view! {
        <div class="min-w-0">
            <dt class="text-xs text-gray-500 dark:text-gray-400">{label}</dt>
            <dd class="mt-0.5 break-words text-sm font-semibold tabular-nums text-gray-900 dark:text-white">
                {move || value.get()}
            </dd>
        </div>
    }
}

/// Times of the regular checks as a line, with the slowest of twenty or the last one beside it.
#[component]
pub(super) fn ProbeChart(
    name: &'static str,
    times: Signal<Vec<Check>>,
    verdict: Signal<Verdict>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let shown = Memo::new(move |_| {
        times.with(|times| {
            probe_time(times, 95).map_or_else(
                || {
                    let last = times
                        .iter()
                        .rfind(|check| **check != Check::Missing)
                        .and_then(|check| check.ms());
                    (
                        "Last check",
                        last.map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms")),
                    )
                },
                |ms| ("95% of answers", format!("≤ {ms} ms")),
            )
        })
    });
    let spoken = move || {
        times.with(|times| {
            let count =
                |wanted: fn(&Check) -> bool| times.iter().filter(|&check| wanted(check)).count();
            format!(
                "{name}: {} checks in {}, {} failed.",
                count(|check| *check != Check::Missing),
                span.get().label(),
                count(|check| *check == Check::Failed),
            )
        })
    };
    view! {
        <div class="flex min-w-0 items-end justify-between gap-4">
            <Line values=times verdict span />
            <div class="shrink-0 text-right">
                <p class="text-xs text-gray-500 dark:text-gray-400">{move || shown.get().0}</p>
                <p class="text-lg font-semibold tabular-nums text-gray-900 dark:text-white">{move || shown.get().1}</p>
            </div>
            <span class="sr-only">{spoken}</span>
        </div>
    }
}

/// A line of values. Red marks at the bottom are checks that failed.
#[component]
fn Line(
    values: Signal<Vec<Check>>,
    verdict: Signal<Verdict>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let drawn = Memo::new(move |_| values.with(|values| chart(values, span.get().slots())));
    let color = move || match verdict.get().state {
        State::Healthy | State::Checking => "text-emerald-500 dark:text-emerald-400",
        State::Unavailable => "text-red-500 dark:text-red-400",
        _ => "text-amber-500 dark:text-amber-400",
    };
    view! {
        <svg
            viewBox="0 0 240 44"
            preserveAspectRatio="none"
            class=move || format!("h-11 min-w-0 flex-1 {}", color())
            aria-hidden="true"
            focusable="false"
        >
            <line x1="0" y1="42" x2="240" y2="42" stroke="currentColor" stroke-opacity="0.25" stroke-dasharray="3 3" vector-effect="non-scaling-stroke" />
            <path d=move || drawn.with(|drawn| drawn.area.clone()) fill="currentColor" fill-opacity="0.12" />
            <path
                d=move || drawn.with(|drawn| drawn.line.clone())
                fill="none"
                stroke="currentColor"
                stroke-width="1.75"
                stroke-linecap="round"
                stroke-linejoin="round"
                vector-effect="non-scaling-stroke"
            />
            {move || drawn.with(|drawn| drawn.failures.iter().map(|x| view! {
                <line x1=x.clone() y1="32" x2=x.clone() y2="42" class="stroke-red-500" stroke-width="2" vector-effect="non-scaling-stroke" />
            }).collect_view())}
        </svg>
    }
}
