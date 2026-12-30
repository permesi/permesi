//! How busy one Permesi replica is, and the limits an operator can change during an incident.
//!
//! The page reads the same history as the dashboard, so opening it needs no second reading and
//! never compares two replicas. A failed or old reading keeps its values and says that they are
//! old. Prometheus stays the place for all replicas together, the past, and alerts.
//!
//! The route asks for an elevation, because the limits below need one.

use super::{
    admin::{CARD_DANGER, CARD_NORMAL, CARD_WARNING, InfraErrorNotice, MonitorButtons, SpanChoice},
    admin_monitor::{AdminMonitor, InfraSnapshot, MonitorStatusBar, create_admin_monitor},
    admin_request_limits::RequestLimitsSection,
};
use crate::{
    components::{
        Alert, AlertKind, DateTime, Icon, IconName, Spinner, StatusBadge, StatusTone, icon_size,
        ui::ElevationPrompt,
    },
    features::auth::RequireAdmin,
};
use leptos::prelude::*;
use permesi_web::dashboard::{
    Slot, Span, Task, Totals, response_time,
    traffic::{Coping, SignIns, task_text},
};

/// Traffic of one replica and the request limits, for elevated operators.
#[component]
pub(crate) fn AdminTrafficPage() -> impl IntoView {
    view! { <RequireAdmin children=move || view! { <Gate /> } /> }
}

/// Permesi can refuse the numbers although the browser still remembers an elevation.
#[component]
fn Gate() -> impl IntoView {
    let refused = RwSignal::new(false);
    view! {
        <Show when=move || !refused.get() fallback=ElevationPrompt>
            <TrafficPage refused />
        </Show>
    }
}

/// What the cards show of the chosen time. It exists only for a server that sends a history.
#[derive(Clone, Debug, PartialEq)]
struct Traffic {
    totals: Totals,
    sign_ins: SignIns,
    typical: String,
    slowest: String,
    in_use: u32,
    open: u32,
    max: u32,
    seconds: u64,
    tasks: Vec<Task>,
}

impl Traffic {
    fn of(infra: &InfraSnapshot, span: Span) -> Option<Self> {
        let history = infra.last_good.as_ref()?.history.as_ref()?;
        let slots: &[Slot] = span.of(history);
        let probe = slots.iter().rev().find_map(|slot| slot.database);
        Some(Self {
            totals: Totals::of(slots),
            sign_ins: SignIns::of(slots),
            typical: response_time(&history.bounds_ms, slots, 50).text(),
            slowest: response_time(&history.bounds_ms, slots, 95).text(),
            in_use: probe.map_or(0, |probe| probe.in_use),
            open: probe.map_or(0, |probe| probe.open),
            max: history.connections_max,
            seconds: u64::try_from(slots.len()).unwrap_or_default() * 30,
            tasks: history.tasks.clone(),
        })
    }

    /// Requests per second, with one decimal. The open half minute makes it a little too low.
    fn rate(&self) -> String {
        let tenths = (self.totals.requests * 10)
            .checked_div(self.seconds)
            .unwrap_or(0);
        format!("{}.{} a second", tenths / 10, tenths % 10)
    }
}

#[component]
fn TrafficPage(refused: RwSignal<bool>) -> impl IntoView {
    let monitor = create_admin_monitor(refused, false);
    let limits_refresh = RwSignal::new(0_u32);
    let span = RwSignal::new(Span::default());
    let overdue = monitor.overdue();
    let infra = Signal::derive(move || InfraSnapshot {
        overdue: overdue.get(),
        ..monitor.infra.get()
    });
    let traffic = Memo::new(move |_| infra.with(|infra| Traffic::of(infra, span.get())));
    let stale = Memo::new(move |_| infra.with(InfraSnapshot::is_stale));
    let coping = Memo::new(move |_| {
        traffic.with(|traffic| {
            traffic
                .as_ref()
                .map(|traffic| Coping::of(&traffic.totals, &traffic.sign_ins))
        })
    });
    let trouble = Signal::derive(move || coping.get().is_some_and(|state| state != Coping::Calm));

    view! {
        <div
            id="admin-traffic"
            data-state=move || if stale.get() { "stale" } else { coping.get().map_or("unknown", Coping::slug) }
            class="min-w-0 space-y-6"
        >
            <div class="flex min-w-0 flex-wrap items-center justify-between gap-3">
                <div class="min-w-0 space-y-1">
                    <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">"Traffic & request limits"</h1>
                    <p class="text-sm text-gray-500 dark:text-gray-400">
                        "How busy Permesi is right now, and how many requests per second it accepts."
                    </p>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                    <SpanChoice span />
                    <MonitorButtons monitor on_refresh=Callback::new(move |()| {
                        limits_refresh.update(|count| *count = count.wrapping_add(1));
                    }) />
                </div>
            </div>
            <MonitorStatusBar monitor infra overdue=overdue.into() trouble />
            <InfraErrorNotice infra now_ms=monitor.now_ms.into() />
            <Verdict monitor infra traffic coping stale span />
            <Show when=move || traffic.with(Option::is_some)>
                <div class="grid grid-cols-1 items-start gap-5 md:grid-cols-2">
                    <div class="min-w-0 space-y-5">
                        <RequestsCard traffic coping stale />
                        <SignInsCard traffic coping stale />
                    </div>
                    <div class="min-w-0 space-y-5">
                        <SpeedCard traffic stale />
                        <TasksCard traffic stale />
                    </div>
                </div>
            </Show>
            <RequestLimitsSection refresh=limits_refresh />
        </div>
    }
}

/// One sentence about the replica. A change of it is spoken once, and new numbers in it are not.
#[component]
fn Verdict(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    traffic: Memo<Option<Traffic>>,
    coping: Memo<Option<Coping>>,
    stale: Memo<bool>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let known = Memo::new(move |_| infra.with(|infra| infra.last_good.is_some()));
    let loading = Memo::new(move |_| infra.with(|infra| infra.initial_loading));
    let spoken = Memo::new(move |_| {
        if stale.get() {
            return "The traffic numbers are out of date.";
        }
        match coping.get() {
            Some(Coping::Failing) => "Requests fail with server errors.",
            Some(Coping::Limiting) => "A limit turns requests away.",
            Some(Coping::Guessing) => "Most entered passwords are wrong.",
            Some(Coping::Calm) => "No limit turned requests away, and Permesi works.",
            None => "",
        }
    });
    // Opening the page is no change.
    let announced = RwSignal::new("");
    Effect::new(move |before: Option<&'static str>| {
        let now = spoken.get();
        if before.is_some_and(|before| !before.is_empty() && before != now) {
            announced.set(now);
        }
        now
    });
    let shown = move || {
        if loading.get() {
            return view! { <Spinner /> }.into_any();
        }
        let Some((state, traffic)) = coping.get().zip(traffic.get()) else {
            return known
                .get()
                .then(|| view! {
                    <Alert kind=AlertKind::Info quiet=true
                        message="This Permesi is older than this console and sends no traffic numbers.".to_owned() />
                })
                .into_any();
        };
        if stale.get() {
            return view! {
                <Alert kind=AlertKind::Warning quiet=true
                    message="These numbers are old and say nothing about now. Choose Resume or Refresh.".to_owned() />
            }
            .into_any();
        }
        let (kind, message) = sentence(state, &traffic, span.get());
        view! { <Alert kind=kind message=message quiet=true /> }.into_any()
    };
    view! {
        <div>
            <p class="sr-only" aria-live="polite" aria-atomic="true">
                {move || if monitor.is_user_paused.get() { "Live checks paused." } else { announced.get() }}
            </p>
            {shown}
            <p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
                "These are the numbers of one replica. Use the metrics with Prometheus for all replicas together, for the past, and for alerts."
            </p>
        </div>
    }
}

fn sentence(state: Coping, traffic: &Traffic, span: Span) -> (AlertKind, String) {
    let time = span.label();
    match state {
        Coping::Failing => (
            AlertKind::Error,
            format!(
                "{} of {} requests failed with a server error in {time}. Lower limits do not help here: look at Admin Overview and the log.",
                traffic.totals.failed, traffic.totals.requests
            ),
        ),
        Coping::Limiting => (
            AlertKind::Warning,
            format!(
                "A limit turned {} requests away in {time}. During an attack that is what it should do. If these are your own people, raise the limit.",
                traffic.totals.refused
            ),
        ),
        Coping::Guessing => (
            AlertKind::Warning,
            format!(
                "{} of {} entered passwords led to no sign-in in {time}. Somebody may be guessing passwords. Network Limits can ban a network.",
                traffic.sign_ins.unfinished(),
                traffic.sign_ins.entered
            ),
        ),
        Coping::Calm => (
            AlertKind::Success,
            format!(
                "Permesi copes well: {} requests in {time}, and no limit turned one away.",
                traffic.totals.requests
            ),
        ),
    }
}

/// Frame of a card. Old numbers never look fine.
#[component]
fn Card(
    id: &'static str,
    title: &'static str,
    icon: IconName,
    badge: Signal<(StatusTone, String)>,
    stale: Memo<bool>,
    children: Children,
) -> impl IntoView {
    let heading = format!("{id}-heading");
    let labelled_by = heading.clone();
    let badge = Memo::new(move |_| {
        if stale.get() {
            (StatusTone::Warning, "Stale".to_owned())
        } else {
            badge.get()
        }
    });
    view! {
        <section
            id=id
            aria-labelledby=labelled_by
            class=move || match badge.get().0 {
                StatusTone::Danger => CARD_DANGER,
                StatusTone::Warning => CARD_WARNING,
                StatusTone::Positive | StatusTone::Neutral => CARD_NORMAL,
            }
        >
            <div class="mb-3 flex min-w-0 flex-wrap items-center justify-between gap-2">
                <h2 id=heading class="flex min-w-0 items-center gap-2 text-base font-semibold text-gray-900 dark:text-white">
                    <Icon name=icon size=icon_size::CONTROL class="shrink-0 text-gray-500 dark:text-gray-400" />
                    {title}
                </h2>
                {move || {
                    let (tone, label) = badge.get();
                    view! { <StatusBadge tone label /> }
                }}
            </div>
            <div class="space-y-2">{children()}</div>
        </section>
    }
}

#[component]
fn Row(
    label: &'static str,
    traffic: Memo<Option<Traffic>>,
    value: fn(&Traffic) -> String,
) -> impl IntoView {
    view! {
        <div class="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-sm">
            <span class="text-gray-600 dark:text-gray-300">{label}</span>
            <span class="font-semibold tabular-nums text-gray-900 dark:text-white">
                {move || traffic.with(|traffic| traffic.as_ref().map(value))}
            </span>
        </div>
    }
}

const NOTE: &str = "pt-1 text-xs text-gray-500 dark:text-gray-400";

#[component]
fn RequestsCard(
    traffic: Memo<Option<Traffic>>,
    coping: Memo<Option<Coping>>,
    stale: Memo<bool>,
) -> impl IntoView {
    let badge = Signal::derive(move || match coping.get() {
        Some(Coping::Failing) => (StatusTone::Danger, "Errors".to_owned()),
        Some(Coping::Limiting) => (StatusTone::Warning, "Limiting".to_owned()),
        _ => (StatusTone::Positive, "Accepted".to_owned()),
    });
    view! {
        <Card id="traffic-requests" title="Requests" icon=IconName::Raise badge stale>
            <Row label="All" traffic value=|t| format!("{} ({})", t.totals.requests, t.rate()) />
            <Row label="Turned away by a limit" traffic value=|t| t.totals.refused.to_string() />
            <Row label="Failed with a server error" traffic value=|t| t.totals.failed.to_string() />
        </Card>
    }
}

#[component]
fn SignInsCard(
    traffic: Memo<Option<Traffic>>,
    coping: Memo<Option<Coping>>,
    stale: Memo<bool>,
) -> impl IntoView {
    let guessing = Memo::new(move |_| {
        coping.track();
        traffic.with(|t| t.as_ref().is_some_and(|t| t.sign_ins.guessing()))
    });
    let badge = Signal::derive(move || {
        if guessing.get() {
            (StatusTone::Warning, "Many wrong passwords".to_owned())
        } else {
            (StatusTone::Neutral, "As usual".to_owned())
        }
    });
    view! {
        <Card id="traffic-sign-ins" title="Sign-ins" icon=IconName::SignIn badge stale>
            <Row label="Passwords entered" traffic value=|t| t.sign_ins.entered.to_string() />
            <Row label="Of those, right" traffic value=|t| t.sign_ins.completed.to_string() />
            <Row label="Started without a result" traffic value=|t| t.sign_ins.unfinished().to_string() />
            <Row label="Passkeys and providers" traffic value=|t| t.sign_ins.others.to_string() />
            <Row label="Refused without a password" traffic value=|t| t.sign_ins.refused.to_string() />
            <p class=NOTE>
                "The browser finds out that a password is wrong and stops, so those without a result are mostly wrong passwords."
            </p>
        </Card>
    }
}

#[component]
fn SpeedCard(traffic: Memo<Option<Traffic>>, stale: Memo<bool>) -> impl IntoView {
    let full = move || {
        traffic.with(|t| {
            t.as_ref()
                .is_some_and(|t| t.max > 0 && t.in_use * 10 > t.max * 9)
        })
    };
    let badge = Signal::derive(move || {
        if full() {
            (StatusTone::Warning, "Almost full".to_owned())
        } else {
            (StatusTone::Positive, "Room left".to_owned())
        }
    });
    view! {
        <Card id="traffic-speed" title="Speed and database" icon=IconName::Clock badge stale>
            <Row label="Half of the requests" traffic value=|t| t.typical.clone() />
            <Row label="95% of the requests" traffic value=|t| t.slowest.clone() />
            <Row label="Database connections in use" traffic value=|t| format!("{} of {} ({} open)", t.in_use, t.max, t.open) />
            <p class=NOTE>"Times need at least 20 requests. Connections are from the last check."</p>
        </Card>
    }
}

#[component]
fn TasksCard(traffic: Memo<Option<Traffic>>, stale: Memo<bool>) -> impl IntoView {
    let tasks =
        Memo::new(move |_| traffic.with(|t| t.as_ref().map_or_else(Vec::new, |t| t.tasks.clone())));
    let badge = Signal::derive(move || {
        tasks.with(
            |tasks| match tasks.iter().filter(|task| task.overdue).count() {
                0 if tasks.is_empty() => (StatusTone::Neutral, "Nothing reported".to_owned()),
                0 => (StatusTone::Positive, "All on time".to_owned()),
                late => (StatusTone::Danger, format!("{late} overdue")),
            },
        )
    });
    let late = move || tasks.get().into_iter().filter(|task| task.overdue);
    view! {
        <Card id="traffic-tasks" title="Background tasks" icon=IconName::Refresh badge stale>
            {move || late().map(|task| {
                let (name, effect) = task_text(&task.task);
                view! {
                    <p class="rounded-md border border-red-200 bg-red-50 px-2.5 py-1.5 text-xs text-red-800 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200">
                        <span class="font-semibold">{name}</span> ": " {effect}
                    </p>
                }
            }).collect_view()}
            // It stays mounted, so new numbers never close it.
            <details>
                <summary class="cursor-pointer rounded py-1 text-xs font-medium text-gray-600 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none dark:text-gray-300 dark:hover:text-white">
                    "Show all background tasks"
                </summary>
                <ul class="mt-1 space-y-1.5 text-xs text-gray-600 dark:text-gray-300">
                    {move || tasks.get().into_iter().map(|task| view! {
                        <li class="flex min-w-0 flex-wrap justify-between gap-x-3">
                            <span class="min-w-0 break-words">{task_text(&task.task).0}</span>
                            {task.last_success_at.map_or_else(
                                || view! { <span>"Not yet"</span> }.into_any(),
                                |at| view! { <span>"Worked " <DateTime value=at /></span> }.into_any(),
                            )}
                        </li>
                    }).collect_view()}
                </ul>
            </details>
        </Card>
    }
}
