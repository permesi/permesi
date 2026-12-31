//! The path of a sign-in on the admin dashboard, and the test that walks it.
//!
//! Flow Overview:
//! 1. Every step shows the state that the regular checks found. A pulse on a line means that such
//!    a check came back, never that somebody signed in.
//! 2. A click on a step opens what is known about it.
//! 3. "Test authentication flow" asks Genesis for a real entry token, and Permesi whether it would
//!    accept it. Permesi does not use the token up and checks the database and `OpenBao` itself.
//!
//! Security boundary: the token stays in memory for the length of the test, is never shown, and
//! only an operator's session can have one checked. No account, session or mail comes of it, so the
//! last step is always skipped. The test runs only on a click.

use super::{
    admin_cards::{Verdicts, tone},
    admin_monitor::{AdminMonitor, InfraSnapshot, monotonic_ms},
    oauth::common::SECONDARY,
};
use crate::{
    app_lib::{AppError, config::AppConfig},
    components::{Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::{
        auth::{
            client::admin_flow_check,
            token::{Purpose, fetch_zero_token},
        },
        genesis::client::fetch_health,
    },
};
use leptos::{prelude::*, task::spawn_local};
use permesi_web::dashboard::{FLOW_STEPS, FlowTest, State, Step, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    Browser,
    Genesis,
    Permesi,
    Database,
    OpenBao,
    Session,
}

impl Node {
    const fn name(self) -> &'static str {
        match self {
            Self::Browser => "Browser",
            Self::Genesis => "Genesis",
            Self::Permesi => "Permesi",
            Self::Database => "Database",
            Self::OpenBao => "OpenBao",
            Self::Session => "Session",
        }
    }

    const fn icon(self) -> IconName {
        match self {
            Self::Browser => IconName::AppWindow,
            Self::Genesis => IconName::KeyRound,
            Self::Permesi => IconName::Shield,
            Self::Database => IconName::Database,
            Self::OpenBao => IconName::LockedKey,
            Self::Session => IconName::Success,
        }
    }

    const fn task(self) -> &'static str {
        match self {
            Self::Browser => "Asks for a token",
            Self::Genesis => "Signs the token",
            Self::Permesi => "Checks the token",
            Self::Database => "Accounts and sessions",
            Self::OpenBao => "Keys and secrets",
            Self::Session => "Signed in",
        }
    }

    /// What the operator can do when this step does not work, and who notices.
    const fn advice(self) -> &'static str {
        match self {
            Self::Browser => {
                "This browser asks Genesis itself, like the browser of every visitor. When it can't reach Genesis, compare with another network."
            }
            Self::Genesis => {
                "Without Genesis nobody can start signing in, signing up or resetting a password. People who are signed in stay signed in. Check that it runs, and the token address of this console."
            }
            Self::Permesi => {
                "Permesi accepts a token only from a Genesis whose public key it knows. Check that both use the same keys and that their clocks agree."
            }
            Self::Database => {
                "Without PostgreSQL nobody can sign in, and open sessions stop working. Check that the server runs, its connections and slow queries."
            }
            Self::OpenBao => {
                "Permesi signs tokens and protects secrets with OpenBao. Check that it runs, is unsealed, and that Permesi's own token is renewed."
            }
            Self::Session => {
                "The checks and the test never create, change or end a session. Sign in with a test account to see the whole path."
            }
        }
    }

    /// Shown instead of a state for what no check covers.
    const fn unchecked(self) -> &'static str {
        match self {
            Self::Browser => "This one",
            _ => "Not checked",
        }
    }

    /// Whether the test proves something about this step at `index`.
    const fn tested_by(self, index: usize) -> bool {
        matches!(
            (self, index),
            (Self::Genesis, 0 | 1) | (Self::Permesi, 2) | (Self::Database | Self::OpenBao, 3)
        )
    }
}

/// What the nodes show, gathered from the regular checks.
#[derive(Clone, Copy)]
struct Path {
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    genesis: Signal<Verdict>,
    verdicts: Memo<Verdicts>,
    test: RwSignal<Option<FlowTest>>,
    chosen: RwSignal<Option<Node>>,
}

impl Path {
    /// Nothing for the browser, which does the asking, and for the session, which nothing checks.
    fn verdict(self, node: Node) -> Option<Verdict> {
        match node {
            Node::Genesis => Some(self.genesis.get()),
            Node::Permesi => Some(self.verdicts.get().platform),
            Node::Database => Some(self.verdicts.get().database),
            Node::OpenBao => Some(self.verdicts.get().openbao),
            Node::Browser | Node::Session => None,
        }
    }

    /// Milliseconds the last check took. The one of Permesi would be that of its own requests.
    fn time(self, node: Node) -> Option<u32> {
        let newest = |slot: fn(&permesi_web::dashboard::Slot) -> Option<u32>| {
            self.infra.with(|infra| {
                let history = infra.last_good.as_ref()?.history.as_ref()?;
                history.slots.iter().rev().take(2).find_map(slot)
            })
        };
        match node {
            Node::Genesis => self
                .monitor
                .genesis_times
                .with(|times| times.last().and_then(|(_, took)| *took)),
            Node::Database => newest(|slot| slot.database.and_then(|probe| probe.ms)),
            Node::OpenBao => newest(|slot| slot.openbao.and_then(|probe| probe.ms)),
            Node::Browser | Node::Permesi | Node::Session => None,
        }
    }

    /// The step of the test that runs or failed at this node.
    fn tested(self, node: Node) -> Option<bool> {
        self.test.with(|test| {
            let test = test.as_ref()?;
            let at = |index: Option<usize>| index.is_some_and(|index| node.tested_by(index));
            if at(test.failed()) {
                Some(false)
            } else if at(test.running()) {
                Some(true)
            } else {
                None
            }
        })
    }
}

/// The path with its test. `genesis` is the verdict the card around it shows.
#[component]
pub(super) fn AuthenticationFlow(
    monitor: AdminMonitor,
    infra: Signal<InfraSnapshot>,
    genesis: Signal<Verdict>,
    verdicts: Memo<Verdicts>,
) -> impl IntoView {
    let path = Path {
        monitor,
        infra,
        genesis,
        verdicts,
        test: RwSignal::new(None),
        chosen: RwSignal::new(None),
    };
    let running = Memo::new(move |_| {
        path.test
            .with(|test| test.as_ref().is_some_and(|test| test.running().is_some()))
    });
    view! {
        <div class="min-w-0 space-y-3">
            <div class="flex min-w-0 flex-wrap items-center justify-between gap-2">
                <p class="min-w-0 text-xs text-gray-500 dark:text-gray-400">
                    "The path of a sign-in. Choose a step for details. A pulse is a health check that came back, not a sign-in."
                </p>
                <button
                    type="button"
                    class=SECONDARY
                    aria-disabled=move || running.get().to_string()
                    on:click=move |_| if !running.get_untracked() {
                        run_test(monitor, path.test);
                    }
                >
                    <Icon name=IconName::Health size=icon_size::INLINE />
                    {move || if running.get() { "Testing…" } else { "Test authentication flow" }}
                </button>
            </div>
            <div class="grid min-w-0 grid-cols-1 items-start gap-1 md:grid-cols-[minmax(0,1fr)_1.25rem_minmax(0,1fr)_1.25rem_minmax(0,1fr)_1.25rem_minmax(0,1fr)]">
                <NodeButton path node=Node::Browser />
                <Connector path pulse=true />
                <NodeButton path node=Node::Genesis />
                <Connector path pulse=false />
                <div class="min-w-0">
                    <NodeButton path node=Node::Permesi />
                    <div class="ml-4 mt-1 space-y-1 border-l-2 border-gray-200 pl-3 dark:border-gray-600">
                        <NodeButton path node=Node::Database />
                        <NodeButton path node=Node::OpenBao />
                    </div>
                </div>
                <Connector path pulse=false />
                <NodeButton path node=Node::Session />
            </div>
            <NodeDetails path />
            <TestResult test=path.test />
        </div>
    }
}

#[component]
fn NodeButton(path: Path, node: Node) -> impl IntoView {
    let open = move || path.chosen.get() == Some(node);
    let state = Memo::new(move |_| path.verdict(node).map(|verdict| verdict.state));
    let small = matches!(node, Node::Database | Node::OpenBao);
    let class = move || {
        let color = match (path.tested(node), state.get()) {
            (Some(true), _) => {
                "border-blue-500 bg-blue-50 dark:border-blue-400 dark:bg-blue-950/40"
            }
            (Some(false), _) | (None, Some(State::Unavailable)) => {
                "border-red-400 bg-red-50 dark:border-red-700 dark:bg-red-950/40"
            }
            (None, Some(State::Healthy)) => {
                "border-emerald-300 bg-emerald-50/60 dark:border-emerald-800 dark:bg-emerald-950/30"
            }
            (None, Some(State::Degraded | State::Stale)) => {
                "border-amber-300 bg-amber-50 dark:border-amber-700 dark:bg-amber-950/40"
            }
            _ => "border-gray-200 bg-gray-50 dark:border-gray-600 dark:bg-gray-900/40",
        };
        let size = if small {
            "px-2.5 py-1.5"
        } else {
            "px-3 py-2.5"
        };
        format!(
            "flex w-full min-w-0 cursor-pointer items-center gap-2.5 rounded-lg border text-left transition hover:brightness-95 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none dark:hover:brightness-125 {size} {color}"
        )
    };
    view! {
        <button
            type="button"
            class=class
            data-node=node.name()
            aria-expanded=move || open().to_string()
            aria-controls="flow-step-detail"
            on:click=move |_| path.chosen.update(|chosen| {
                *chosen = if *chosen == Some(node) { None } else { Some(node) };
            })
        >
            <Icon name=node.icon() size=icon_size::CONTROL class="shrink-0 text-gray-500 dark:text-gray-300" />
            <span class="min-w-0 flex-1">
                <span class="flex flex-wrap items-baseline justify-between gap-x-2">
                    <span class="text-sm font-semibold text-gray-900 dark:text-white">{node.name()}</span>
                    <span class="text-xs tabular-nums text-gray-600 dark:text-gray-300">
                        {move || path.time(node).map(|ms| format!("{ms} ms"))}
                    </span>
                </span>
                {(!small).then(|| view! {
                    <span class="block break-words text-xs text-gray-600 dark:text-gray-300">{node.task()}</span>
                })}
                <span class="block break-words text-xs text-gray-600 dark:text-gray-300">
                    {move || state.get().map_or(node.unchecked(), State::label)}
                </span>
            </span>
        </button>
    }
}

/// The line between two steps. Only the first one is checked by this browser, so only it pulses.
#[component]
fn Connector(path: Path, pulse: bool) -> impl IntoView {
    let beat = Memo::new(move |_| {
        let answered = matches!(path.genesis.get().state, State::Healthy | State::Degraded);
        path.monitor
            .last_completed_at_ms
            .get()
            .filter(|_| pulse && answered && !path.monitor.is_paused.get())
    });
    view! {
        <div class="relative flex h-5 items-center justify-center md:h-14" aria-hidden="true">
            <Icon name=IconName::ChevronRight size=icon_size::INLINE class="rotate-90 text-gray-400 md:rotate-0 dark:text-gray-500" />
            {move || beat.get().map(|_| view! {
                <span class="absolute size-2 rounded-full bg-emerald-500 motion-safe:animate-[ping_1s_ease-out_2_forwards] motion-reduce:hidden"></span>
            })}
        </div>
    }
}

#[component]
fn NodeDetails(path: Path) -> impl IntoView {
    view! {
        <div id="flow-step-detail">
            {move || path.chosen.get().map(|node| {
                let verdict = Memo::new(move |_| path.verdict(node));
                view! {
                    <div class="min-w-0 space-y-2 rounded-lg border border-blue-200 bg-blue-50/50 px-3.5 py-3 text-sm dark:border-blue-900 dark:bg-blue-950/20">
                        <div class="flex min-w-0 flex-wrap items-center justify-between gap-2">
                            <h3 class="font-semibold text-gray-900 dark:text-white">{node.name()}</h3>
                            {move || verdict.get().map_or_else(
                                || view! { <StatusBadge tone=StatusTone::Neutral label=node.unchecked() /> },
                                |verdict| view! { <StatusBadge tone=tone(verdict.state) label=verdict.state.label() /> },
                            )}
                        </div>
                        {move || verdict.get().and_then(|verdict| verdict.reason).map(|reason| view! {
                            <p class="break-words text-gray-800 dark:text-gray-100">{reason}</p>
                        })}
                        <p class="break-words text-xs text-gray-600 dark:text-gray-300">{node.advice()}</p>
                    </div>
                }
            })}
        </div>
    }
}

/// The steps of the last test. The result is spoken once, at the end.
#[component]
fn TestResult(test: RwSignal<Option<FlowTest>>) -> impl IntoView {
    let result = Memo::new(move |_| test.with(|test| test.as_ref().and_then(FlowTest::result)));
    view! {
        <div>
            {move || test.get().map(|shown| view! {
                <div
                    id="flow-test"
                    class="min-w-0 space-y-2 rounded-lg border border-gray-200 bg-gray-50/80 px-3.5 py-3 dark:border-gray-700 dark:bg-gray-900/40"
                >
                    <div class="flex items-center justify-between gap-2">
                        <h3 class="text-sm font-semibold text-gray-900 dark:text-white">"Test of the authentication flow"</h3>
                        <button
                            type="button"
                            class="cursor-pointer rounded text-xs font-medium text-blue-700 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50 dark:text-blue-400"
                            disabled=shown.running().is_some()
                            on:click=move |_| test.set(None)
                        >
                            "Close"
                        </button>
                    </div>
                    <ol class="space-y-1">
                        {FLOW_STEPS.iter().zip(&shown.steps).map(|(name, step)| view! {
                            <li class="flex min-w-0 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-sm text-gray-800 dark:text-gray-100">
                                <span class="min-w-0 break-words">{*name}</span>
                                <StatusBadge tone=step_tone(step) label=step.text() />
                            </li>
                        }).collect_view()}
                    </ol>
                    {shown.problem.map(|problem| view! {
                        <p class="break-words text-sm text-red-800 dark:text-red-200">{problem}</p>
                    })}
                </div>
            })}
            <p class="mt-2 text-xs text-gray-600 dark:text-gray-300" role="status">
                {move || result.get()}
            </p>
        </div>
    }
}

const fn step_tone(step: &Step) -> StatusTone {
    match step {
        Step::Passed(_) => StatusTone::Positive,
        Step::Failed(_) => StatusTone::Danger,
        Step::Pending | Step::Running | Step::Skipped => StatusTone::Neutral,
    }
}

/// Walks the steps one after the other. Leaving the page drops the signals and with them the rest.
fn run_test(monitor: AdminMonitor, test: RwSignal<Option<FlowTest>>) {
    test.set(Some(FlowTest::new()));
    spawn_local(async move {
        if let Err((since, problem)) = walk(test).await {
            test.try_update(|test| {
                if let Some(test) = test {
                    test.fail(elapsed(since), problem);
                }
            });
            monitor.note("error", "The test of the authentication flow failed");
        }
    });
}

/// The start of the step that failed, and what to tell.
type Failure = (f64, &'static str);

async fn walk(test: RwSignal<Option<FlowTest>>) -> Result<(), Failure> {
    let pass = |ms| {
        test.try_update(|test| {
            if let Some(test) = test {
                test.pass(ms);
            }
        });
    };
    let since = monotonic_ms();
    let (health, _) = fetch_health(&AppConfig::load().token_base_url).await;
    if health.is_bad() {
        return Err((
            since,
            "Genesis gives this browser no healthy answer. If visitors can't reach it either, nobody can start signing in. People who are signed in stay signed in.",
        ));
    }
    pass(elapsed(since));

    let since = monotonic_ms();
    let token = fetch_zero_token(Purpose::Login)
        .await
        .map_err(|error| (since, token_problem(&error)))?;
    pass(elapsed(since));

    let since = monotonic_ms();
    let answer = admin_flow_check(&token)
        .await
        .map_err(|error| (since, check_problem(&error)))?;
    test.try_update(|test| {
        if let Some(test) = test {
            test.replica.clone_from(&answer.replica);
        }
    });
    match answer.token.as_str() {
        "accepted" => {}
        "rejected" => {
            return Err((
                since,
                "Permesi does not accept the token of this Genesis. Compare the signing keys under the details of Genesis, and the clocks of both servers.",
            ));
        }
        _ => {
            return Err((
                since,
                "Permesi has no current public keys of Genesis, so it can't check any token. Check the key address in the settings of Permesi.",
            ));
        }
    }
    let probes = [answer.database, answer.openbao];
    let slowest = probes
        .iter()
        .filter_map(|probe| probe.ms)
        .max()
        .unwrap_or(0);
    pass(elapsed(since));
    // The answer brought the last step along: these checks were a part of the same request.
    let since = monotonic_ms() - f64::from(slowest);
    if !answer.database.ok {
        return Err((
            since,
            "PostgreSQL did not answer Permesi's check in time. If that goes on, nobody can sign in. Check that the server runs and accepts connections.",
        ));
    }
    if !answer.openbao.ok {
        return Err((
            since,
            "Permesi got no healthy answer from OpenBao in time. Check that it runs and is unsealed.",
        ));
    }
    pass(slowest);
    Ok(())
}

fn token_problem(error: &AppError) -> &'static str {
    match error {
        AppError::Http { status: 400, .. } => {
            "Genesis refuses the client ID of this console, so nobody can sign in here. Compare it with the clients of Genesis."
        }
        AppError::Http { status: 429, .. } | AppError::Throttled(_) => {
            "Genesis is busy and refused this request. Try again in a moment."
        }
        AppError::Config(_) => "The token address or the client ID of this console is missing.",
        _ => "Genesis issued no token. Look at the log of Genesis, its database and its OpenBao.",
    }
}

fn check_problem(error: &AppError) -> &'static str {
    match error {
        AppError::Http { status: 404, .. } => {
            "This Permesi is older than this console and can't check a token for a test."
        }
        AppError::Http { status: 429, .. } | AppError::Throttled(_) => {
            "Permesi allows only a few tests a minute. Try again in a moment."
        }
        AppError::Http {
            status: 401 | 403, ..
        } => "Permesi no longer accepts this session for the check. Sign in again.",
        _ => "Permesi did not answer. Look at its log and at the address of this console's API.",
    }
}

fn elapsed(since: f64) -> u32 {
    let ms = (monotonic_ms() - since).clamp(0.0, 600_000.0);
    format!("{ms:.0}").parse().unwrap_or(0)
}
