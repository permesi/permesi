//! Genesis system card and PASETO `v4.public` token details for the Admin Dashboard
//! (`/console/admin`).
//!
//! Renders purely from the signals owned by `admin_monitor` so repeated background
//! checks update values in place without resetting to `Checking`, showing spinners,
//! closing `<details>`, or re-announcing unchanged alerts.

use super::{
    admin_cards::{ProbeChart, Verdicts, card_class, tone},
    admin_flow::AuthenticationFlow,
    admin_monitor::{AdminMonitor, InfraSnapshot, KeysetSnapshot},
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
use permesi_web::dashboard::{Check, Span, State, Totals, Verdict, bars};

/// State of Genesis from the last answers this browser got.
pub(super) fn verdict(
    health: &HealthState,
    alignment: &KeyAlignment,
    keys_unreadable: bool,
    overdue: bool,
) -> Verdict {
    let mismatch = matches!(alignment, KeyAlignment::Mismatch { .. });
    let (state, reason) = match health {
        HealthState::Checking => (State::Checking, None),
        _ if overdue => (State::Stale, None),
        HealthState::Unavailable { .. } => (
            State::Unavailable,
            Some(
                "Genesis says that it can't issue tokens now. Look at its log, its database and its OpenBao.",
            ),
        ),
        HealthState::Unreachable { .. } => (
            State::Unavailable,
            Some(
                "This browser gets no answer from Genesis. Check that it runs and that the token address of this console is right.",
            ),
        ),
        HealthState::Unrecognized { .. } => (
            State::Unavailable,
            Some("Something else than Genesis answers at the token address of this console."),
        ),
        HealthState::LiveWithoutVersion { .. } => (
            State::Degraded,
            Some(
                "Genesis is older than 0.7.3, and this Permesi refuses its tokens. Update Genesis.",
            ),
        ),
        HealthState::Live { .. } if mismatch => (
            State::Degraded,
            Some(
                "Permesi does not accept the key that Genesis signs with. Compare the keys in the details below.",
            ),
        ),
        HealthState::Live { .. } if keys_unreadable => (
            State::Degraded,
            Some(
                "The public keys of Genesis could not be read, so nobody knows whether Permesi accepts its tokens.",
            ),
        ),
        HealthState::Live { .. } => (State::Healthy, None),
    };
    Verdict { state, reason }
}

/// Renders Genesis across the whole width: its state and numbers, the path of a sign-in with its
/// test, and expandable token details. Genesis is asked by this browser. The tokens are counted
/// by Permesi, because the request numbers of Genesis stay on its private metrics address.
#[component]
pub(super) fn GenesisCard(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    genesis: Signal<Verdict>,
    verdicts: Memo<Verdicts>,
    alignment: Signal<KeyAlignment>,
    accepted_key_ids: Signal<Option<Vec<String>>>,
    overdue: Signal<bool>,
    span: RwSignal<Span>,
) -> impl IntoView {
    let raw_base = AppConfig::load().token_base_url;
    let origin = safe_origin(&raw_base);
    let paserk_href = paserk_url(&raw_base);
    let health: Signal<HealthState> = monitor.genesis_health.into();
    let keyset: Signal<KeysetSnapshot> = monitor.genesis_keyset.into();
    let version = Memo::new(move |_| health.get().version_label().to_owned());

    view! {
        <section
            id="genesis"
            aria-labelledby="genesis-heading"
            data-state=move || health.get().slug()
            data-key-alignment=move || alignment.get().slug()
            class=move || card_class(genesis.get().state)
        >
            <div class="mb-4 flex min-w-0 flex-wrap items-start justify-between gap-2">
                <div class="flex min-w-0 items-start gap-3">
                    <Icon name=IconName::KeyRound size=icon_size::CONTROL class="mt-0.5 shrink-0 text-gray-500 dark:text-gray-400" />
                    <div class="min-w-0">
                        <h2 id="genesis-heading" class="text-base font-semibold text-gray-900 dark:text-white">
                            "Genesis"
                        </h2>
                        <p class="break-words text-xs text-gray-500 dark:text-gray-400">
                            "Version "
                            {move || version.get()}
                            ". Stands in front of Permesi and gives browsers a token for 2 minutes before they sign in, sign up or reset a password."
                        </p>
                    </div>
                </div>
                <GenesisBadges genesis health alignment />
            </div>

            <GenesisHealthNotice health />
            <KeyMismatchBanner alignment />

            <div class="mt-4 grid min-w-0 grid-cols-1 gap-x-6 gap-y-5 xl:grid-cols-[minmax(0,1fr)_16rem]">
                <AuthenticationFlow monitor infra genesis verdicts />
                <GenesisNumbers monitor infra genesis alignment span />
            </div>

            <GenesisTokenDetails
                health
                keyset
                overdue
                accepted_key_ids
                now_ms=monitor.now_ms.into()
                paserk_href
                origin
            />
        </section>
    }
}

/// The state, and what exactly is wrong when Genesis answers but can't be used.
#[component]
fn GenesisBadges(
    genesis: Signal<Verdict>,
    health: Signal<HealthState>,
    alignment: Signal<KeyAlignment>,
) -> impl IntoView {
    let badges = Memo::new(move |_| {
        (
            genesis.get().state,
            matches!(health.get(), HealthState::LiveWithoutVersion { .. }),
            matches!(alignment.get(), KeyAlignment::Mismatch { .. }),
        )
    });
    view! {
        <div class="flex min-w-0 flex-wrap items-center justify-end gap-1.5">
            {move || {
                let (state, old, mismatch) = badges.get();
                view! {
                    {old.then(|| view! { <StatusBadge tone=StatusTone::Warning label="Update needed" /> })}
                    {mismatch.then(|| view! { <StatusBadge tone=StatusTone::Warning label="Key not accepted" /> })}
                    <StatusBadge tone=tone(state) label=state.label() />
                }
            }}
        </div>
    }
}

/// The checks of the chosen time. A pause longer than the rhythm explains leaves one gap.
fn checks_of(times: &[(f64, Option<u32>)], now: f64, span: Span) -> Vec<Check> {
    const PAUSED_MS: f64 = 90_000.0;
    let slots = span.slots();
    let long_ago = f64::from(u32::try_from(slots).unwrap_or(u32::MAX)) * 30_000.0;
    let mut checks = Vec::new();
    let mut before = None;
    for (at, took) in times.iter().filter(|(at, _)| now - at <= long_ago) {
        if before.is_some_and(|before| at - before > PAUSED_MS) {
            checks.push(Check::Missing);
        }
        checks.push(took.map_or(Check::Failed, Check::Took));
        before = Some(*at);
    }
    checks.split_off(checks.len().saturating_sub(slots))
}

/// Accepted tokens over time, how fast Genesis answers this browser, and its signing key.
#[component]
fn GenesisNumbers(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    genesis: Signal<Verdict>,
    alignment: Signal<KeyAlignment>,
    span: RwSignal<Span>,
) -> impl IntoView {
    // Nothing for a Permesi that sends no history yet, which is not zero.
    let admissions = Memo::new(move |_| {
        infra.with(|infra| {
            let history = infra.last_good.as_ref()?.history.as_ref()?;
            let slots = span.get().of(history);
            Some((
                Totals::of(slots).admissions,
                slots.iter().map(|slot| slot.admissions).collect::<Vec<_>>(),
            ))
        })
    });
    let heights = Memo::new(move |_| {
        admissions.with(|admissions| {
            let values = admissions.as_ref().map(|(_, values)| values.as_slice());
            bars(values.unwrap_or_default(), span.get().slots(), 30)
        })
    });
    let times = Signal::derive(move || {
        let now = js_sys::Date::now();
        monitor
            .genesis_times
            .with(|times| checks_of(times, now, span.get()))
    });
    let key = move || match alignment.get() {
        KeyAlignment::Accepted => "Accepted by Permesi",
        KeyAlignment::Mismatch { .. } => "Not accepted by Permesi",
        KeyAlignment::Unknown => "Unknown",
    };
    view! {
        <div class="min-w-0 space-y-4">
            <div>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                    {move || format!("Entry tokens Permesi accepted, {}", span.get().label())}
                </p>
                <p id="admin-entry-tokens" class="text-2xl font-semibold tabular-nums text-gray-900 dark:text-white">
                    {move || admissions.with(|admissions| admissions.as_ref().map_or_else(
                        || "—".to_owned(),
                        |(total, _)| total.to_string(),
                    ))}
                </p>
                <div class="mt-1 flex h-10 items-end gap-px border-b border-gray-200 dark:border-gray-700" aria-hidden="true">
                    {move || heights.get().into_iter().map(|height| view! {
                        <span class="min-w-0 flex-1 rounded-t-sm bg-blue-500 dark:bg-blue-400" style:height=format!("{height}%")></span>
                    }).collect_view()}
                </div>
            </div>
            <div>
                <p class="mb-1 text-xs text-gray-500 dark:text-gray-400">"Genesis asked by this browser"</p>
                <ProbeChart name="Genesis check" times verdict=genesis span />
            </div>
            <p class="flex flex-wrap items-baseline justify-between gap-x-3 text-xs text-gray-500 dark:text-gray-400">
                "Signing key"
                <span class="font-medium text-gray-900 dark:text-white">{key}</span>
            </p>
        </div>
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
                    kind=AlertKind::Warning
                    quiet=true
                    message="Genesis answers, but it is older than 0.7.3. This Permesi refuses its tokens, so nobody can start signing in, signing up, or resetting a password until Genesis is updated.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unavailable { .. } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Genesis reports that it is not ready (HTTP 503). New sign-ins, sign-ups, and password resets fail while Genesis cannot issue tokens.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unreachable { timed_out: true } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Genesis did not answer your browser in time. If visitors cannot reach Genesis either, they cannot start signing in, signing up, or resetting a password.".to_owned()
                />
            </div>
        }
        .into_any(),
        HealthState::Unreachable { timed_out: false } => view! {
            <div class="mt-3">
                <Alert
                    kind=AlertKind::Error
                    quiet=true
                    message="Your browser could not reach Genesis. If visitors cannot reach Genesis either, they cannot start signing in, signing up, or resetting a password.".to_owned()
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
                        "The answer at the Genesis address (HTTP {code}) does not look like Genesis. Check the configured token address; new sign-ins fail if Genesis cannot issue tokens."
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
                    message="The Genesis address in this web app's settings is not a valid HTTP or HTTPS URL, so browsers cannot request entry tokens.".to_owned()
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
            "Permesi currently accepts no signing keys and will reject every new entry token until at least one public key is configured."
                .to_owned()
        } else {
            format!(
                "Permesi currently accepts no signing keys (Genesis signs with {active_kid}) and will reject every new entry token."
            )
        };
        ("Permesi accepts no signing keys", detail)
    } else {
        (
            "Genesis signs with a key that Permesi does not accept",
            format!(
                "Genesis signs new entry tokens with {active_kid}, which is not in Permesi's accepted list ({}). Permesi will reject new entry tokens until the keys match.",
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
    overdue: Signal<bool>,
    accepted_key_ids: Signal<Option<Vec<String>>>,
    now_ms: Signal<f64>,
    paserk_href: Option<String>,
    origin: Option<String>,
) -> impl IntoView {
    let commit_memo = Memo::new(move |_| health.get().commit().map(str::to_owned));

    view! {
        <details class="mt-3.5 border-t border-gray-100 pt-2.5 dark:border-gray-700">
            <summary class="cursor-pointer rounded py-1 text-xs font-medium text-gray-600 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none dark:text-gray-300 dark:hover:text-white">
                "Entry token details and public signing keys"
            </summary>
            <div class="mt-2.5 space-y-3 text-xs text-gray-600 dark:text-gray-300">
                {origin.map(|url| view! {
                    <p>
                        "Checked from your browser at "
                        <code class="break-all font-mono text-gray-900 dark:text-gray-100">{url}</code>
                        "."
                    </p>
                })}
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
                    <GenesisKeysetBody keyset overdue accepted_key_ids now_ms />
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
    overdue: Signal<bool>,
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
                let fresh = !overdue.get()
                    && latest_memo.with(|latest| matches!(latest, KeysetState::Loaded(_)));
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
