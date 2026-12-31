//! The puzzle that takes the place of a provider's widget: the browser solves it by itself and the
//! form goes on when it is done.
//!
//! It works in short slices, so the page stays usable, and stops when the visitor leaves the form or
//! presses Cancel. A refused solution waits for a click, so a page and a server that disagree never
//! keep a browser computing. The text says what happens and claims nothing about the visitor.

use super::{BUTTON, NOT_KNOWN};
use crate::{
    app_lib::puzzle::Solver,
    components::{Icon, IconName, Spinner, icon_size},
};
use js_sys::Promise;
use leptos::{html::Button, prelude::*, task::spawn_local};
use std::time::Duration;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;
use web_sys::MessageChannel;

/// How long the page computes before it lets the browser do something else.
const SLICE_MS: f64 = 10.0;
/// Tries between two looks at the clock.
const TRIES: u32 = 256;
/// Looks at the clock before the page gets its turn anyway, whatever the clock says.
const LOOKS: u32 = 256;
/// The server accepts a puzzle for ten minutes. An older one is not worth more work.
const TOO_OLD_MS: f64 = 9.0 * 60.0 * 1000.0;
/// Most puzzles are solved before this, and then no box appears.
const QUIET: Duration = Duration::from_millis(400);
const SLOW: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Quiet,
    Working,
    Slow,
    Stopped,
    /// The server refused the last solution and sent another puzzle.
    Refused,
    /// The search took too long or the page slept meanwhile.
    Expired,
}

impl Stage {
    const fn is_working(self) -> bool {
        matches!(self, Self::Quiet | Self::Working | Self::Slow)
    }
}

/// The search and what the box shows of it.
#[derive(Clone, Copy)]
struct Work {
    solver: StoredValue<Option<Solver>, LocalStorage>,
    stage: RwSignal<Stage>,
    done: RwSignal<u8>,
    /// Every start and stop gets a number of its own; whatever has an older one ends.
    run: StoredValue<u32>,
    working: RwSignal<bool>,
    on_token: Callback<String>,
    /// When the puzzle arrived, by the clock that also counts while a computer sleeps.
    since: f64,
}

impl Work {
    fn next(self) -> u32 {
        self.run.update_value(|run| *run = run.wrapping_add(1));
        self.run.get_value()
    }

    /// False as well once the visitor has left the form.
    fn is_current(self, run: u32) -> bool {
        self.run.try_get_value() == Some(run)
    }

    fn is_too_old(self) -> bool {
        js_sys::Date::now() - self.since > TOO_OLD_MS
    }

    /// Goes on where the search stopped. For an old puzzle the form is sent without a solution, and
    /// the server answers with a new one.
    fn start(self, first: Stage) {
        if self.is_too_old() {
            self.on_token.run(String::new());
            return;
        }
        let run = self.next();
        self.stage.set(first);
        self.working.set(true);
        for (wait, from, to) in [
            (QUIET, Stage::Quiet, Stage::Working),
            (SLOW, Stage::Working, Stage::Slow),
        ] {
            let late = move || {
                if self.is_current(run) && self.stage.get_untracked() == from {
                    self.stage.set(to);
                }
            };
            set_timeout(late, wait);
        }
        spawn_local(self.search(run));
    }

    async fn search(self, run: u32) {
        let Ok(channel) = MessageChannel::new() else {
            self.stop(Stage::Stopped);
            return;
        };
        while self.is_current(run) {
            if self.is_too_old() {
                self.stop(Stage::Expired);
                return;
            }
            let token = self.solver.try_update_value(slice).flatten();
            let done = self
                .solver
                .with_value(|solver| solver.as_ref().map_or(0, Solver::done));
            if self.done.get_untracked() != done {
                self.done.set(done);
            }
            if let Some(token) = token {
                self.next();
                self.working.set(false);
                self.on_token.run(token);
                return;
            }
            if breathe(&channel).await.is_err() {
                self.stop(Stage::Stopped);
                return;
            }
        }
    }

    fn stop(self, stage: Stage) {
        self.next();
        self.working.set(false);
        self.stage.set(stage);
    }
}

/// Solves the puzzle and hands over the token. `working` is true meanwhile, so that the form can
/// keep what it is about to send.
#[component]
pub(super) fn Puzzle(
    puzzle: String,
    parts: u8,
    bits: u8,
    refused: bool,
    working: RwSignal<bool>,
    on_token: Callback<String>,
) -> impl IntoView {
    let work = Work {
        solver: StoredValue::new_local(Solver::new(puzzle, parts, bits)),
        stage: RwSignal::new(if refused {
            Stage::Refused
        } else {
            Stage::Quiet
        }),
        done: RwSignal::new(0),
        run: StoredValue::new(0),
        working,
        on_token,
        since: js_sys::Date::now(),
    };
    if work.solver.with_value(Option::is_none) {
        return view! {
            <p role="alert" class="human-check mt-4 text-sm text-red-700 dark:text-red-300">{NOT_KNOWN}</p>
        }
        .into_any();
    }
    on_cleanup(move || {
        working.try_set(false);
    });
    if !refused {
        work.start(Stage::Quiet);
    }
    let stage = work.stage;
    let shown = Memo::new(move |_| (stage.get() != Stage::Quiet, stage.get().is_working()));
    (move || match shown.get() {
        (false, _) => view! { <div class="mt-4"><Spinner /></div> }.into_any(),
        (true, working) => view! {
            <div class="human-check mt-4 min-w-0 space-y-3 rounded-lg border border-gray-200 bg-gray-50 px-4 py-3 dark:border-gray-700 dark:bg-gray-800">
                <div role="status" class="space-y-1">
                    <p class="text-sm font-medium text-gray-900 dark:text-white">{move || title(stage.get())}</p>
                    <p class="text-xs text-gray-600 dark:text-gray-300">{move || explain(stage.get())}</p>
                </div>
                {working.then(|| view! { <Progress done=work.done.into() parts /> })}
                <Control work working />
            </div>
        }
        .into_any(),
    })
    .into_any()
}

/// Cancel, or the button that goes on.
#[component]
fn Control(work: Work, working: bool) -> impl IntoView {
    let button = NodeRef::<Button>::new();
    // The form's own controls are disabled meanwhile. Whoever used one of them finds the keyboard
    // here, and nobody else loses their place.
    Effect::new(move |_| {
        if let Some(button) = button.get()
            && document()
                .active_element()
                .is_none_or(|element| element.tag_name() == "BODY")
        {
            let _ = button.focus();
        }
    });
    if working {
        return view! {
            <button node_ref=button type="button" class=BUTTON on:click=move |_| work.stop(Stage::Stopped)>"Cancel"</button>
        }
        .into_any();
    }
    let label = if work.stage.get_untracked() == Stage::Refused {
        "Try again"
    } else {
        "Start again"
    };
    view! {
        <button node_ref=button type="button" class=BUTTON on:click=move |_| work.start(Stage::Working)>
            <Icon name=IconName::Refresh size=icon_size::INLINE />
            {label}
        </button>
    }
    .into_any()
}

/// How far it is. Not announced by itself; a screen reader finds it here.
#[component]
fn Progress(done: Signal<u8>, parts: u8) -> impl IntoView {
    let width = move || {
        format!(
            "width:{}%",
            f64::from(done.get()) / f64::from(parts) * 100.0
        )
    };
    view! {
        <div class="flex min-w-0 items-center gap-3">
            <div
                role="progressbar"
                aria-label="Puzzle"
                aria-valuemin="0"
                aria-valuemax=parts.to_string()
                aria-valuenow=move || done.get().to_string()
                aria-valuetext=move || format!("{} of {parts} parts done", done.get())
                class="h-2 min-w-0 grow overflow-hidden rounded-full bg-gray-200 dark:bg-gray-700"
            >
                <div class="h-full rounded-full bg-blue-600 motion-safe:transition-[width] motion-safe:duration-150 dark:bg-blue-400" style=width></div>
            </div>
            <span aria-hidden="true" class="text-xs font-medium tabular-nums text-gray-600 dark:text-gray-300">
                {move || format!("{} of {parts}", done.get())}
            </span>
        </div>
    }
}

const fn title(stage: Stage) -> &'static str {
    match stage {
        Stage::Quiet | Stage::Working | Stage::Slow => "Solving a short puzzle in your browser",
        Stage::Stopped => "Stopped. Nothing was sent.",
        Stage::Refused => "The solution was not accepted.",
        Stage::Expired => "The puzzle is too old.",
    }
}

const fn explain(stage: Stage) -> &'static str {
    match stage {
        Stage::Quiet | Stage::Working => {
            "Your request is sent by itself when it is done. No other site is involved."
        }
        Stage::Slow => {
            "Still working. On an older phone this can take a minute or more. Keep this page open."
        }
        Stage::Stopped => "Start again when you are ready. You can change what you entered first.",
        Stage::Refused => "It may have been too old. Your browser can solve another puzzle.",
        Stage::Expired => "Nothing was sent. Start again to get a new one.",
    }
}

/// Computes for a moment and returns the token when the puzzle is solved.
fn slice(solver: &mut Option<Solver>) -> Option<String> {
    let solver = solver.as_mut()?;
    let until = js_sys::Date::now() + SLICE_MS;
    for _ in 0..LOOKS {
        let token = solver.work(TRIES);
        if token.is_some() || js_sys::Date::now() >= until {
            return token;
        }
    }
    None
}

/// Lets the browser handle clicks and draw. Unlike a timer, a message is not held back in a tab
/// that is not in front.
async fn breathe(channel: &MessageChannel) -> Result<(), JsValue> {
    let message = Promise::new(&mut |resolve, reject| {
        channel.port1().set_onmessage(Some(&resolve));
        if let Err(error) = channel.port2().post_message(&JsValue::NULL) {
            let _ = reject.call1(&JsValue::NULL, &error);
        }
    });
    JsFuture::from(message).await.map(|_| ())
}
