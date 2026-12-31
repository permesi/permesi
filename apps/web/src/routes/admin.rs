//! Admin overview acting as a calm, flicker-free live monitor across Genesis,
//! Platform, Database, and `OpenBao`, clearly separated from operator settings and
//! directory navigation.

use super::{
    admin_cards::{ServiceCards, Verdicts},
    admin_events::RecentEvents,
    admin_genesis::{GenesisCard, verdict as genesis_verdict},
    admin_monitor::{
        AdminMonitor, InfraSnapshot, KeysetSnapshot, MonitorStatusBar, PoliteStateAnnouncer,
        create_admin_monitor,
    },
};
use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Icon, IconName, icon_size, ui::ElevationPrompt},
    features::{
        auth::state::{AuthContext, use_auth},
        genesis::{KeyAlignment, check_key_alignment, monitor::format_elapsed_age},
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_query_map};
use permesi_web::dashboard::{Span, State};
use std::collections::HashSet;

pub(super) const CARD_NORMAL: &str = "min-w-0 rounded-lg border border-gray-200 bg-white p-4 sm:p-5 dark:border-gray-700 dark:bg-gray-800";
pub(super) const CARD_WARNING: &str = "min-w-0 rounded-lg border border-amber-300 border-l-4 border-l-amber-500 bg-white p-4 sm:p-5 dark:border-amber-700 dark:border-l-amber-400 dark:bg-gray-800";
pub(super) const CARD_DANGER: &str = "min-w-0 rounded-lg border border-red-300 border-l-4 border-l-red-500 bg-white p-4 sm:p-5 dark:border-red-800 dark:border-l-red-500 dark:bg-gray-800";

/// Renders the admin dashboard with flicker-free periodic health monitoring and an
/// isolated settings section that does not trigger parent layout `Suspense` on Refresh.
#[component]
pub fn AdminPage() -> impl IntoView {
    let auth = use_auth();
    let refused = RwSignal::new(false);
    let open = move || auth.is_operator.get() && auth.is_full_session.get() && !refused.get();
    view! {
        <Show when=open fallback=ElevationPrompt>
            <Dashboard refused />
        </Show>
    }
}

/// Mount a single monitor until status is refused or the operator leaves the overview.
#[component]
fn Dashboard(refused: RwSignal<bool>) -> impl IntoView {
    let auth = use_auth();
    // Only settings cards subscribe to `settings_refresh`.
    let settings_refresh = RwSignal::new(0_u32);
    let passkey_trusted = use_query_map().with_untracked(|query| query.get("passkey").is_some());
    let monitor = create_admin_monitor(refused, true);

    let overdue = monitor.overdue();
    let infra = Signal::derive(move || InfraSnapshot {
        overdue: overdue.get(),
        ..monitor.infra.get()
    });

    let accepted_key_ids = Signal::derive(move || {
        infra.with(|snap| {
            if snap.is_stale() {
                None
            } else {
                snap.last_good
                    .as_ref()
                    .and_then(|data| data.admission_key_ids.clone())
            }
        })
    });

    let alignment = Signal::derive(move || {
        let accepted = accepted_key_ids.get();
        monitor.genesis_keyset.with(|ks| {
            // Even when Genesis's keyset is stale, Permesi accepting zero keys is an immediate warning.
            let no_accepted_keys = accepted
                .as_ref()
                .is_some_and(|ids| ids.iter().all(|id| id.trim().is_empty()));
            if ks.is_stale() && !no_accepted_keys {
                KeyAlignment::Unknown
            } else {
                check_key_alignment(&ks.latest, accepted.as_deref())
            }
        })
    });
    let genesis = Signal::derive(move || {
        genesis_verdict(
            &monitor.genesis_health.get(),
            &alignment.get(),
            monitor.genesis_keyset.with(KeysetSnapshot::is_unreadable),
            overdue.get(),
        )
    });
    let verdicts = Memo::new(move |_| infra.with(Verdicts::of));
    let trouble = Signal::derive(move || {
        verdicts.get().trouble() || !matches!(genesis.get().state, State::Healthy | State::Checking)
    });
    note_key_changes(monitor, infra, alignment);
    let span = RwSignal::new(Span::default());

    view! {
        <div class="min-w-0 space-y-6">
            <AdminHeader monitor settings_refresh span />

            {passkey_trusted.then(|| view! {
                <Alert
                    kind=AlertKind::Success
                    message="Next time, your passkey opens these pages.".to_owned()
                />
            })}

            <PoliteStateAnnouncer monitor infra alignment />
            <MonitorStatusBar monitor infra overdue=overdue.into() trouble />
            <InfraErrorNotice infra now_ms=monitor.now_ms.into() />

            <GenesisCard
                monitor
                infra
                genesis
                verdicts
                alignment
                accepted_key_ids
                overdue=overdue.into()
                span
            />
            <ServiceCards infra verdicts span />
            <RecentEvents monitor infra />

            <Show when=move || is_elevated(auth) fallback=SettingsNotice>
                <PlatformSettingsSection settings_refresh />
            </Show>
            <AdminNavCards />
        </div>
    }
}

#[component]
fn AdminHeader(
    monitor: AdminMonitor,
    settings_refresh: RwSignal<u32>,
    span: RwSignal<Span>,
) -> impl IntoView {
    view! {
        <div class="flex min-w-0 flex-wrap items-center justify-between gap-3">
            <div class="min-w-0 space-y-1">
                <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                    "Admin Dashboard"
                </h1>
                <p class="text-sm text-gray-500 dark:text-gray-400">
                    "Service health, performance, and platform settings."
                </p>
            </div>
            <div class="flex flex-wrap items-center gap-2">
                <SpanChoice span />
                <MonitorButtons monitor on_refresh=Callback::new(move |()| {
                    settings_refresh.update(|count| *count = count.wrapping_add(1));
                }) />
            </div>
        </div>
    }
}

/// Pauses the checks, or checks now. `on_refresh` reads again what no regular check reads.
#[component]
pub(super) fn MonitorButtons(monitor: AdminMonitor, on_refresh: Callback<()>) -> impl IntoView {
    view! {
        <button
            type="button"
            on:click=move |_| monitor.toggle_pause()
            class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-600 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:text-gray-300 dark:hover:bg-gray-800"
        >
            <Icon name=IconName::Clock size=icon_size::INLINE />
            {move || if monitor.is_user_paused.get() { "Resume" } else { "Pause" }}
        </button>
        <button
            type="button"
            on:click=move |_| {
                monitor.manual_refresh();
                on_refresh.run(());
            }
            class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-600 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:text-gray-300 dark:hover:bg-gray-800"
            aria-label="Refresh system status"
            title="Refresh system status"
        >
            <Icon name=IconName::Refresh size=icon_size::INLINE />
            "Refresh"
        </button>
    }
}

/// How far back the numbers and charts of the page go.
#[component]
pub(super) fn SpanChoice(span: RwSignal<Span>) -> impl IntoView {
    view! {
        <div role="group" aria-label="Time shown in charts" class="inline-flex overflow-hidden rounded-lg border border-gray-300 dark:border-gray-600">
            {[Span::Quarter, Span::Hour].map(|choice| view! {
                <button
                    type="button"
                    aria-pressed=move || (span.get() == choice).to_string()
                    on:click=move |_| span.set(choice)
                    class="cursor-pointer px-3 py-2 text-sm text-gray-600 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-inset aria-pressed:bg-gray-200 aria-pressed:font-medium aria-pressed:text-gray-900 dark:text-gray-300 dark:hover:bg-gray-800 dark:aria-pressed:bg-gray-700 dark:aria-pressed:text-white"
                >
                    {choice.label()}
                </button>
            })}
        </div>
    }
}

/// Puts into the events when a replica of Permesi stops or starts to accept the key Genesis signs
/// with. Each replica has its own keys, so one that accepts the key says nothing about another
/// that did not. An unknown answer changes nothing.
fn note_key_changes(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    alignment: Signal<KeyAlignment>,
) {
    Effect::new(move |refusing: Option<HashSet<String>>| {
        let mut refusing = refusing.unwrap_or_default();
        let replica = infra.with(|infra| {
            infra
                .last_good
                .as_ref()
                .and_then(|data| data.history.as_ref())
                .map_or_else(String::new, |history| history.replica.clone())
        });
        match alignment.get() {
            KeyAlignment::Mismatch { .. } if refusing.insert(replica.clone()) => monitor.note(
                "error",
                "Permesi does not accept the signing key of Genesis",
            ),
            KeyAlignment::Accepted if refusing.remove(&replica) => {
                monitor.note("info", "Permesi accepts the signing key of Genesis again");
            }
            _ => {}
        }
        refusing
    });
}

/// Whether the browser remembers an elevation that still runs. The server decides about each
/// setting again.
pub(super) fn is_elevated(auth: AuthContext) -> bool {
    auth.admin_elevation
        .get()
        .is_some_and(|grant| js_sys::Date::parse(&grant.expires_at) > js_sys::Date::now())
}

/// Offer the existing step-up flow without mounting any settings resources.
#[component]
pub(super) fn SettingsNotice() -> impl IntoView {
    view! {
        <div id="admin-settings-notice" class="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-slate-50/90 p-4 text-sm text-gray-700 sm:p-6 dark:border-gray-700/80 dark:bg-gray-900/60 dark:text-gray-300">
            <p>"Confirm that it's you to see and change settings."</p>
            // Not the router's `<A>`, see `ElevationPrompt`.
            <a href=paths::ADMIN_CLAIM class=super::oauth::common::SECONDARY>
                "Elevate Session"
            </a>
        </div>
    }
}

/// Run a dashboard settings read or change only while the remembered elevation is live.
/// Check again before polling the request in case a timer expired during a refresh.
/// The server authorizes each operation. A refusal only clears the grant it used.
pub(super) async fn setting_request<T>(
    auth: AuthContext,
    request: impl Future<Output = Result<T, AppError>>,
) -> Result<T, AppError> {
    let grant = auth
        .admin_elevation
        .get_untracked()
        .filter(|grant| js_sys::Date::parse(&grant.expires_at) > js_sys::Date::now());
    if grant.is_none() || !auth.is_full_session.get_untracked() {
        return Err(AppError::Config("Elevation required".to_owned()));
    }
    let result = request.await;
    if let Err(AppError::Http {
        status: status @ (401 | 403),
        ..
    }) = &result
    {
        let status = *status;
        // Forgetting the elevation removes the cards. Let the card that asked react to its answer
        // first, because its effects read signals that go away with it.
        gloo_timers::callback::Timeout::new(0, move || {
            auth.forget_rejected_elevation(grant.as_ref());
            if status == 401 {
                auth.reconcile_session_after_refusal();
            }
        })
        .forget();
    }
    result
}

/// Groups manual operator switches in a distinct settings tray and isolates child
/// `LocalResource` refetches inside `<Transition>` so clicking Refresh never triggers
/// `AdminLayout`'s outer `<Suspense>` fallback or drops keyboard focus.
#[component]
fn PlatformSettingsSection(settings_refresh: RwSignal<u32>) -> impl IntoView {
    view! {
        <section
            aria-labelledby="admin-settings-heading"
            class="min-w-0 space-y-4 rounded-xl border border-gray-200 bg-slate-50/90 p-3.5 sm:p-6 dark:border-gray-700/80 dark:bg-gray-900/60"
        >
            <div class="min-w-0 space-y-1">
                <h2
                    id="admin-settings-heading"
                    class="flex items-center gap-2 text-base font-semibold text-gray-900 dark:text-white"
                >
                    <Icon name=IconName::Settings size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                    "Platform settings"
                </h2>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                    "Manual controls for sign-up, bot checks, and profile photos. These are settings rather than live health checks; they reload when you change them or click Refresh."
                </p>
            </div>
            <Transition fallback=|| ()>
                <div class="min-w-0 space-y-4">
                    <super::admin_email_registration::EmailRegistrationCard refresh=settings_refresh />
                    <super::admin_human_check::HumanCheckCard refresh=settings_refresh />
                    <super::admin_user_images::UserImagesCard refresh=settings_refresh />
                </div>
            </Transition>
        </section>
    }
}

/// Reports Permesi `/v1/auth/admin/infra` errors and explicitly marks retained values as old.
/// Screen readers hear about it from the announcer (`quiet=true`).
#[component]
pub(super) fn InfraErrorNotice(infra: Signal<InfraSnapshot>, now_ms: Signal<f64>) -> impl IntoView {
    let error_state = Memo::new(move |_| {
        infra.with(|snap| {
            snap.latest_error
                .clone()
                .map(|err| (err, snap.last_good.is_some()))
        })
    });
    let good_at = Memo::new(move |_| infra.with(|snap| snap.last_good_at_ms));

    view! {
        {move || match error_state.get() {
            None => ().into_any(),
            Some((message, false)) => view! {
                <Alert
                    kind=AlertKind::Error
                    message=format!("The status of Permesi could not be loaded: {message}.")
                    quiet=true
                />
            }
            .into_any(),
            Some((message, true)) => view! {
                <div class="space-y-1.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                    <div class="flex items-start gap-2">
                        <Icon name=IconName::Warning size=icon_size::CONTROL class="mt-0.5 shrink-0" />
                        <span class="min-w-0 break-words">
                            {format!(
                                "The status of Permesi could not be refreshed: {message}. The values of Database, OpenBao, and Platform below are old."
                            )}
                        </span>
                    </div>
                    <p class="pl-6 text-xs text-amber-800 dark:text-amber-300">
                        "Showing Permesi values from "
                        <span class="tabular-nums font-medium">
                            {move || good_at.get().map_or_else(
                                || "an earlier check".to_owned(),
                                |ts| format_elapsed_age(now_ms.get() - ts),
                            )}
                        </span>
                        "."
                    </p>
                </div>
            }
            .into_any(),
        }}
    }
}

/// Primary links from the admin overview to user and application management.
#[component]
fn AdminNavCards() -> impl IntoView {
    view! {
        <div class="grid grid-cols-1 gap-5 md:grid-cols-2">
            <A href={paths::USERS} {..} class="cursor-pointer min-w-0 rounded-lg border border-gray-200 bg-white p-4 sm:p-6 hover:border-gray-400 focus-visible:ring-2 focus-visible:ring-blue-500 transition-colors dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500">
                <div class="flex min-w-0 items-start gap-3">
                    <Icon name=IconName::Users size=icon_size::CONTROL class="mt-1 shrink-0 text-gray-400 dark:text-gray-500" />
                    <div class="min-w-0">
                        <h2 class="break-words text-lg font-medium text-gray-900 dark:text-white">"Users"</h2>
                        <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"Manage platform users and permissions."</p>
                    </div>
                </div>
            </A>
            <A href={paths::APPLICATIONS} {..} class="cursor-pointer min-w-0 rounded-lg border border-gray-200 bg-white p-4 sm:p-6 hover:border-gray-400 focus-visible:ring-2 focus-visible:ring-blue-500 transition-colors dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500">
                <div class="flex min-w-0 items-start gap-3">
                    <Icon name=IconName::AppWindow size=icon_size::CONTROL class="mt-1 shrink-0 text-gray-400 dark:text-gray-500" />
                    <div class="min-w-0">
                        <h2 class="break-words text-lg font-medium text-gray-900 dark:text-white">"Applications"</h2>
                        <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"Manage the websites and apps people sign in to."</p>
                    </div>
                </div>
            </A>
        </div>
    }
}

/// A count the server could not read is shown as unavailable, never as zero.
pub(super) fn format_count(value: Option<i64>) -> String {
    value.map_or_else(|| "Unavailable".to_string(), |count| count.to_string())
}

pub(super) fn format_bytes(value: Option<i64>) -> String {
    let Some(bytes) = value.filter(|bytes| *bytes >= 0) else {
        return "unavailable".to_string();
    };
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let value = u128::try_from(bytes).unwrap_or_default();
    let mut divisor = 1_u128;
    let mut unit_index = 0;
    while value / divisor >= 1024 && unit_index < units.len() - 1 {
        divisor *= 1024;
        unit_index += 1;
    }
    if unit_index == 0 {
        format!("{bytes} B")
    } else {
        let hundredths = (value * 100 + divisor / 2) / divisor;
        let whole = hundredths / 100;
        let fraction = hundredths % 100;
        let unit = units.get(unit_index).copied().unwrap_or("B");
        format!("{whole}.{fraction:02} {unit}")
    }
}
