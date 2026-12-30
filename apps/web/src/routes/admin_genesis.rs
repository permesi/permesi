//! Genesis system card and PASETO `v4.public` token details for the Admin Dashboard
//! (`/console/admin`).
//!
//! Renders purely from the signals owned by `admin_monitor` so repeated background
//! checks update values in place without resetting to `Checking`, showing spinners,
//! closing `<details>`, or re-announcing unchanged alerts.

use super::{
    admin::{CARD_DANGER, CARD_NORMAL, CARD_WARNING},
    admin_monitor::KeysetSnapshot,
};
use crate::{
    app_lib::config::AppConfig,
    components::{Alert, AlertKind, Icon, IconName, Spinner, StatusBadge, StatusTone, icon_size},
    features::genesis::{
        self, HealthState, KeyAlignment, KeysetState, monitor::format_elapsed_age, paserk_url,
        safe_origin,
    },
};
use leptos::prelude::*;

/// Renders Genesis health, active key alignment with Permesi, and expandable token details
/// as one of the four equal system cards on `/console/admin`.
#[component]
pub(super) fn GenesisCard(
    health: Signal<HealthState>,
    keyset: Signal<KeysetSnapshot>,
    alignment: Signal<KeyAlignment>,
    accepted_key_ids: Signal<Option<Vec<String>>>,
    now_ms: Signal<f64>,
    overdue: Signal<bool>,
    paused: Signal<bool>,
) -> impl IntoView {
    let raw_base = AppConfig::load().token_base_url;
    let origin = StoredValue::new(safe_origin(&raw_base));
    let paserk_href = StoredValue::new(paserk_url(&raw_base));

    let card_class = move || {
        let state = health.get();
        if state.is_bad() {
            CARD_DANGER
        } else if matches!(alignment.get(), KeyAlignment::Mismatch { .. })
            || matches!(state, HealthState::LiveWithoutVersion { .. })
            || overdue.get()
            || keyset.with(KeysetSnapshot::is_stale)
        {
            CARD_WARNING
        } else {
            CARD_NORMAL
        }
    };

    view! {
        <section
            id="genesis"
            aria-labelledby="genesis-heading"
            data-state=move || health.get().slug()
            data-key-alignment=move || alignment.get().slug()
            class=card_class
        >
            <div class="mb-4 flex min-w-0 flex-wrap items-center justify-between gap-2">
                <div class="flex min-w-0 items-center gap-2">
                    <Icon name=IconName::KeyRound size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                    <h2 id="genesis-heading" class="text-sm font-semibold text-gray-900 dark:text-white">
                        "Genesis"
                    </h2>
                </div>
                <GenesisBadges health alignment overdue paused />
            </div>

            <GenesisSummaryRows health keyset overdue origin=origin.get_value() />

            <GenesisHealthNotice health />

            <KeyMismatchBanner alignment />

            <GenesisTokenDetails
                health
                keyset
                accepted_key_ids
                now_ms
                paserk_href=paserk_href.get_value()
            />
        </section>
    }
}

/// Renders the live indicator dot (respecting `prefers-reduced-motion`) and status badges
/// in the top-right corner, aligned with `Platform`, `Database`, and `OpenBao`.
#[component]
fn GenesisBadges(
    health: Signal<HealthState>,
    alignment: Signal<KeyAlignment>,
    overdue: Signal<bool>,
    paused: Signal<bool>,
) -> impl IntoView {
    let badge_state = Memo::new(move |_| {
        let state = health.get();
        let old = overdue.get() && state.is_live();
        let tone = if old {
            StatusTone::Warning
        } else {
            badge_tone(&state)
        };
        let label = if old { "Stale" } else { state.badge_label() };
        (
            tone,
            label,
            matches!(state, HealthState::Live { .. }) && !old && !paused.get(),
            matches!(state, HealthState::LiveWithoutVersion { .. }),
            matches!(alignment.get(), KeyAlignment::Mismatch { .. }),
        )
    });

    view! {
        {move || {
            let (tone, label, live, legacy, mismatch) = badge_state.get();
            view! {
                <div class="flex min-w-0 flex-wrap items-center justify-end gap-1.5">
                    {(live && !mismatch).then(|| view! {
                        <span class="relative flex size-2.5 shrink-0" aria-hidden="true">
                            <span class="absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75 motion-safe:animate-ping motion-reduce:hidden"></span>
                            <span class="relative inline-flex size-2.5 rounded-full bg-emerald-500"></span>
                        </span>
                    })}
                    <StatusBadge tone label />
                    {legacy.then(|| view! {
                        <StatusBadge tone=StatusTone::Warning label="Update needed" />
                    })}
                    {mismatch.then(|| view! {
                        <StatusBadge tone=StatusTone::Warning label="Key not accepted" />
                    })}
                </div>
            }
        }}
    }
}

const fn badge_tone(state: &HealthState) -> StatusTone {
    match state {
        HealthState::Checking => StatusTone::Neutral,
        HealthState::Live { .. } | HealthState::LiveWithoutVersion { .. } => StatusTone::Positive,
        HealthState::Unavailable { .. }
        | HealthState::Unreachable { .. }
        | HealthState::Unrecognized { .. } => StatusTone::Danger,
    }
}

/// Key-value rows matching `Platform`, `Database`, and `OpenBao`, without repeating the
/// sign-in flow explanation from the monitor bar.
#[component]
fn GenesisSummaryRows(
    health: Signal<HealthState>,
    keyset: Signal<KeysetSnapshot>,
    overdue: Signal<bool>,
    origin: Option<String>,
) -> impl IntoView {
    let status_text = Memo::new(move |_| {
        let state = health.get();
        if overdue.get() && state.is_live() {
            "Live at the last check".to_owned()
        } else {
            status_summary(&state)
        }
    });
    let version_text = Memo::new(move |_| health.get().version_label().to_owned());
    let key_text = Memo::new(move |_| keyset.with(active_key_summary));

    view! {
        <div class="space-y-2">
            <div class="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-sm">
                <span class="text-gray-500 dark:text-gray-400">"Status"</span>
                <span class="min-w-0 break-words font-medium text-gray-900 dark:text-white">
                    {move || status_text.get()}
                </span>
            </div>
            <div class="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-sm">
                <span class="text-gray-500 dark:text-gray-400">"Version"</span>
                <span class="min-w-0 break-words font-medium text-gray-900 dark:text-white">
                    {move || version_text.get()}
                </span>
            </div>
            <div class="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-sm">
                <span class="text-gray-500 dark:text-gray-400">"Provides"</span>
                <span class="min-w-0 break-words font-medium text-gray-900 dark:text-white">
                    "2-minute entry tokens"
                </span>
            </div>
            <div class="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-sm">
                <span class="text-gray-500 dark:text-gray-400">"Signing key"</span>
                <span class="min-w-0 break-all font-mono text-xs text-gray-900 dark:text-white">
                    {move || key_text.get()}
                </span>
            </div>
            <p class="pt-1 text-xs text-gray-500 dark:text-gray-400">
                {match origin {
                    Some(url) => view! {
                        <span>
                            "Checked from your browser at "
                            <code class="break-all font-mono text-gray-700 dark:text-gray-300">{url}</code>
                            "."
                        </span>
                    }.into_any(),
                    None => view! {
                        <span>"Checked directly from your browser."</span>
                    }.into_any(),
                }}
            </p>
        </div>
    }
}

fn status_summary(state: &HealthState) -> String {
    match state {
        HealthState::Checking => "Checking…".to_owned(),
        HealthState::Live { .. } | HealthState::LiveWithoutVersion { .. } => "Live".to_owned(),
        HealthState::Unavailable { .. } => "Unavailable (HTTP 503)".to_owned(),
        HealthState::Unreachable { timed_out: true } => "Timed out from this browser".to_owned(),
        HealthState::Unreachable { timed_out: false } => {
            "Not reachable from this browser".to_owned()
        }
        HealthState::Unrecognized { status: Some(code) } => {
            format!("Unexpected answer (HTTP {code})")
        }
        HealthState::Unrecognized { status: None } => "Invalid Genesis address".to_owned(),
    }
}

fn active_key_summary(snapshot: &KeysetSnapshot) -> String {
    match (&snapshot.latest, &snapshot.loaded) {
        (KeysetState::Loaded(loaded), _) => loaded.active_kid.clone(),
        (_, Some(retained)) => format!("{} (not refreshed)", retained.active_kid),
        (KeysetState::Checking, None) => "Checking…".to_owned(),
        (KeysetState::RateLimited { .. }, None) => "Busy (HTTP 429)".to_owned(),
        (KeysetState::Unreachable { .. }, None) => "Not reachable".to_owned(),
        (KeysetState::HttpError { status }, None) => format!("Unavailable (HTTP {status})"),
        (KeysetState::Unrecognized, None) => "Unreadable key list".to_owned(),
    }
}

/// Renders a quiet notice only during the initial check or when Genesis is degraded/outdated.
/// Uses a `Memo` so repeated checks with the same health state never re-mount elements.
#[component]
fn GenesisHealthNotice(health: Signal<HealthState>) -> impl IntoView {
    let distinct_health = Memo::new(move |_| health.get());

    view! {
        {move || render_health_notice(&distinct_health.get())}
    }
}

fn render_health_notice(state: &HealthState) -> AnyView {
    match state {
        HealthState::Checking => view! {
            <div class="mt-3 flex items-center gap-3 text-sm text-gray-500 dark:text-gray-400">
                <Spinner />
                <span>"Checking Genesis from your browser…"</span>
            </div>
        }
        .into_any(),
        HealthState::Live { .. } => ().into_any(),
        HealthState::LiveWithoutVersion { .. } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Genesis answers, but it is older than 0.7.3. This Permesi refuses tokens from older versions, so nobody can sign in, sign up, or reset a password until Genesis is updated.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unavailable { .. } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Genesis reports that it is not ready (HTTP 503). If Genesis cannot issue tokens, nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unreachable { timed_out: true } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Genesis did not answer your browser in time. If Genesis cannot issue tokens, nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unreachable { timed_out: false } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Your browser could not reach Genesis. If Genesis cannot issue tokens, nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unrecognized { status: Some(code) } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message=format!(
                        "The answer at the Genesis address (HTTP {code}) does not look like Genesis. If Genesis cannot issue tokens, nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in."
                    )
                />
            </div>
        }
        .into_any(),
        HealthState::Unrecognized { status: None } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="The Genesis address in this web app's settings is not a valid HTTP or HTTPS URL. Nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in.".to_owned()
                />
            </div>
        }
        .into_any(),
    }
}

/// Prominent quiet warning when Permesi accepts no keys or omits Genesis's `active_kid`.
#[component]
fn KeyMismatchBanner(alignment: Signal<KeyAlignment>) -> impl IntoView {
    let distinct_alignment = Memo::new(move |_| alignment.get());

    view! {
        {move || match distinct_alignment.get() {
            KeyAlignment::Unknown | KeyAlignment::Accepted => ().into_any(),
            KeyAlignment::Mismatch {
                active_kid,
                accepted_key_ids,
            } => {
                let (title, detail) = mismatch_copy(&active_kid, &accepted_key_ids);
                view! {
                    <div class="mt-3 flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                        <Icon name=IconName::Warning size=icon_size::CONTROL class="mt-0.5 shrink-0" />
                        <div class="min-w-0 space-y-1">
                            <p class="font-semibold">{title}</p>
                            <p class="break-words text-xs sm:text-sm">{detail}</p>
                        </div>
                    </div>
                }
                .into_any()
            }
        }}
    }
}

fn mismatch_copy(active_kid: &str, accepted_key_ids: &[String]) -> (&'static str, String) {
    if accepted_key_ids.is_empty() {
        let detail = if active_kid.is_empty() {
            "Permesi currently accepts no signing keys and will reject every new entry token. Nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in."
                .to_owned()
        } else {
            format!(
                "Permesi currently accepts no signing keys (Genesis signs with {active_kid}). Permesi will reject every new entry token: nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in."
            )
        };
        ("Permesi accepts no Genesis signing keys", detail)
    } else {
        (
            "Genesis signs with a key that Permesi does not accept",
            format!(
                "Genesis signs new entry tokens with {active_kid}, which is not in Permesi's accepted list ({}). Permesi will reject new entry tokens: nobody can start signing in, signing up, or resetting a password; people already signed in stay signed in.",
                accepted_key_ids.join(", ")
            ),
        )
    }
}

/// Collapsible explanation of PASETO `v4.public` entry tokens and Genesis's public signing keys.
/// The `<details>` element stays permanently mounted inside `#genesis` so refreshes never close it.
#[component]
fn GenesisTokenDetails(
    health: Signal<HealthState>,
    keyset: Signal<KeysetSnapshot>,
    accepted_key_ids: Signal<Option<Vec<String>>>,
    now_ms: Signal<f64>,
    paserk_href: Option<String>,
) -> impl IntoView {
    let commit_memo = Memo::new(move |_| health.get().commit().map(str::to_owned));

    view! {
        <details class="mt-3.5 border-t border-gray-100 pt-2.5 dark:border-gray-700">
            <summary class="cursor-pointer rounded py-1 text-xs font-medium text-gray-600 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none dark:text-gray-300 dark:hover:text-white">
                "Entry token details and public signing keys"
            </summary>
            <div class="mt-2.5 space-y-3 text-xs text-gray-600 dark:text-gray-300">
                <ul class="list-disc space-y-1 pl-4">
                    <li>
                        "Signed PASETO "
                        <code class="font-mono text-gray-900 dark:text-gray-100">"v4.public"</code>
                        " tokens, valid for 2 minutes."
                    </li>
                    <li>
                        "Valid for one step only: "
                        <code class="font-mono text-gray-900 dark:text-gray-100">"signup"</code>
                        ", "
                        <code class="font-mono text-gray-900 dark:text-gray-100">"login"</code>
                        ", "
                        <code class="font-mono text-gray-900 dark:text-gray-100">"reset"</code>
                        ", "
                        <code class="font-mono text-gray-900 dark:text-gray-100">"account"</code>
                        ", or "
                        <code class="font-mono text-gray-900 dark:text-gray-100">"limit"</code>
                        "."
                    </li>
                    <li>"A token for a step that sends an email works only once."</li>
                    <li>"Permesi verifies signatures offline with Genesis's public keys."</li>
                </ul>

                <div class="space-y-2 border-t border-gray-100 pt-2.5 dark:border-gray-700">
                    <div class="flex min-w-0 flex-wrap items-center justify-between gap-2">
                        <h3 class="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">
                            "Public signing keys"
                        </h3>
                        {paserk_href.map(|url| view! {
                            <a
                                href=url
                                target="_blank"
                                rel="noopener noreferrer"
                                class="inline-flex cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium text-blue-600 hover:bg-blue-50 hover:text-blue-800 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400 dark:hover:bg-blue-950/50 dark:hover:text-blue-300"
                            >
                                "Open paserk.json in a new tab"
                            </a>
                        })}
                    </div>
                    <p class="text-xs text-gray-500 dark:text-gray-400">
                        "These keys are public: anyone can read them to check a signature, and they cannot create tokens."
                    </p>
                    <GenesisKeysetBody keyset accepted_key_ids now_ms />
                </div>

                {move || commit_memo.get().map(|commit| view! {
                    <p class="border-t border-gray-100 pt-2.5 text-xs text-gray-500 dark:border-gray-700 dark:text-gray-400">
                        "Genesis commit: "
                        <code class="break-all font-mono text-gray-700 dark:text-gray-300">{commit}</code>
                    </p>
                })}
            </div>
        </details>
    }
}

#[component]
fn GenesisKeysetBody(
    keyset: Signal<KeysetSnapshot>,
    accepted_key_ids: Signal<Option<Vec<String>>>,
    now_ms: Signal<f64>,
) -> impl IntoView {
    let latest_memo = Memo::new(move |_| keyset.with(|ks| ks.latest.clone()));
    let loaded_memo = Memo::new(move |_| keyset.with(|ks| ks.loaded.clone()));
    let loaded_at_memo = Memo::new(move |_| keyset.with(|ks| ks.loaded_at_ms));

    view! {
        <div class="space-y-2">
            {move || {
                let latest = latest_memo.get();
                let has_retained = loaded_memo.with(Option::is_some);
                match (&latest, has_retained) {
                    (KeysetState::Checking, false) => view! {
                        <div class="flex items-center gap-2 text-xs text-gray-500 dark:text-gray-400">
                            <Spinner />
                            <span>"Loading public signing keys…"</span>
                        </div>
                    }.into_any(),
                    (KeysetState::Loaded(_), _) => ().into_any(),
                    (other, true) => {
                        let reason = keyset_failure_message(other);
                        view! {
                            <p class="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                                {reason}
                                " Showing keys loaded "
                                {move || loaded_at_memo.get().map_or_else(
                                    || "earlier".to_owned(),
                                    |ts| format_elapsed_age(now_ms.get() - ts),
                                )}
                                "."
                            </p>
                        }.into_any()
                    }
                    (other, false) => view! {
                        <p class="text-xs text-gray-600 dark:text-gray-300">
                            {keyset_failure_message(other)}
                        </p>
                    }.into_any(),
                }
            }}
            {move || loaded_memo.get().map(|loaded| {
                let fresh = latest_memo.with(|latest| matches!(latest, KeysetState::Loaded(_)));
                render_loaded_keys(loaded, fresh, accepted_key_ids.get().as_deref())
            })}
        </div>
    }
}

fn keyset_failure_message(state: &KeysetState) -> String {
    match state {
        KeysetState::Checking | KeysetState::Loaded(_) => String::new(),
        KeysetState::RateLimited {
            retry_after_seconds,
        } => match retry_after_seconds.filter(|seconds| *seconds > 1) {
            Some(seconds) => {
                format!("Genesis is busy right now (HTTP 429); next retry after {seconds} seconds.")
            }
            None => "Genesis is busy right now (HTTP 429).".to_owned(),
        },
        KeysetState::Unreachable { timed_out: true } => {
            "Timed out while loading paserk.json from your browser.".to_owned()
        }
        KeysetState::Unreachable { timed_out: false } => {
            "Your browser could not reach paserk.json on Genesis.".to_owned()
        }
        KeysetState::HttpError { status } => {
            format!("Genesis returned HTTP {status} when your browser asked for paserk.json.")
        }
        KeysetState::Unrecognized => {
            "The answer at paserk.json could not be understood as a PASETO v4.public key list."
                .to_owned()
        }
    }
}

fn render_loaded_keys(
    loaded: genesis::PaserkKeyset,
    fresh: bool,
    accepted: Option<&[String]>,
) -> impl IntoView + use<> {
    let active_kid = loaded.active_kid;
    let rows = loaded
        .keys
        .into_iter()
        .map(|key| render_key_row(key, &active_kid, fresh, accepted))
        .collect_view();
    view! { <ul class="max-h-60 space-y-2 overflow-y-auto pr-0.5">{rows}</ul> }
}

fn render_key_row(
    key: genesis::PublicSigningKey,
    active_kid: &str,
    fresh: bool,
    accepted: Option<&[String]>,
) -> impl IntoView + use<> {
    let in_use = fresh && key.kid == active_kid;
    let permesi_acceptance = accepted
        .filter(|_| fresh)
        .map(|ids| ids.iter().any(|id| id.trim() == key.kid));
    view! {
        <li class="min-w-0 rounded-md border border-gray-200 bg-gray-50 p-2.5 dark:border-gray-700 dark:bg-gray-900/50">
            <div class="flex min-w-0 flex-wrap items-center justify-between gap-2">
                <div class="min-w-0">
                    <span class="text-xs text-gray-500 dark:text-gray-400">"Key ID: "</span>
                    <code class="break-all font-mono text-xs font-medium text-gray-900 dark:text-white">
                        {key.kid}
                    </code>
                </div>
                <div class="flex min-w-0 flex-wrap items-center gap-1.5">
                    {if in_use {
                        view! { <StatusBadge tone=StatusTone::Positive label="In use" /> }.into_any()
                    } else {
                        view! { <StatusBadge tone=StatusTone::Neutral label="Published" /> }.into_any()
                    }}
                    {match permesi_acceptance {
                        Some(true) => view! {
                            <StatusBadge tone=StatusTone::Positive label="Accepted by Permesi" />
                        }.into_any(),
                        Some(false) if in_use => view! {
                            <StatusBadge tone=StatusTone::Warning label="Not accepted by Permesi" />
                        }.into_any(),
                        Some(false) | None => ().into_any(),
                    }}
                </div>
            </div>
            {key.paserk.map(|paserk| view! {
                <div class="mt-1.5 min-w-0">
                    <span class="text-xs text-gray-500 dark:text-gray-400">"Public key: "</span>
                    <code class="break-all font-mono text-xs text-gray-700 dark:text-gray-300">
                        {paserk}
                    </code>
                </div>
            })}
        </li>
    }
}
