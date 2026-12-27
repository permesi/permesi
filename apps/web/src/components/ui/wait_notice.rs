//! Tells a visitor that the server is refusing attempts for a while, and for how long.
//!
//! The server enforces the wait; this only spares people from pressing a button that cannot work.
//! The countdown follows the clock rather than counting ticks, so it is right after the tab slept.

use super::{Alert, AlertKind, Icon, IconName, icon_size};
use crate::app_lib::{AppError, errors::countdown};
use gloo_timers::callback::Interval;
use leptos::prelude::*;

/// Counts down `seconds` and then calls `on_end`, where the owner offers its action again.
/// Screen readers hear the wait once; the running digits are only shown.
#[component]
pub fn WaitNotice(seconds: u32, #[prop(into)] on_end: Callback<()>) -> impl IntoView {
    let end = js_sys::Date::now() + f64::from(seconds) * 1000.0;
    let (left, set_left) = signal(f64::from(seconds));
    let ticker = StoredValue::new_local(Some(Interval::new(500, move || {
        let now = ((end - js_sys::Date::now()) / 1000.0).ceil().max(0.0);
        if now <= 0.0 {
            on_end.run(());
        } else if (now - left.get_untracked()).abs() >= 1.0 {
            set_left.set(now);
        }
    })));
    on_cleanup(move || {
        ticker.try_update_value(Option::take);
    });

    view! {
        <div
            class="wait-notice flex items-center gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-amber-900 dark:border-amber-400/40 dark:bg-amber-950/30 dark:text-amber-100"
            role="alert"
        >
            <Icon name=IconName::Waiting size=icon_size::CARD class="hourglass shrink-0" />
            <div class="min-w-0 text-sm">
                <p class="font-medium">"Too many attempts"</p>
                <p aria-hidden="true">
                    "Try again in "
                    <span class="font-semibold tabular-nums">{move || countdown(left.get())}</span>
                </p>
                <p class="sr-only">{format!("Try again in {}.", spoken(seconds))}</p>
                <p class="mt-1 text-xs opacity-75">
                    "This can happen on shared networks."
                </p>
            </div>
        </div>
    }
}

/// An error under a form: the countdown when the server asked to wait, an alert otherwise.
/// `on_end` clears the error, which also frees the buttons that `AppError::wait` holds.
#[component]
pub fn ErrorNotice(
    error: AppError,
    #[prop(optional, into)] message: Option<String>,
    #[prop(into)] on_end: Callback<()>,
) -> impl IntoView {
    match error {
        AppError::Throttled(seconds) => view! { <WaitNotice seconds on_end /> }.into_any(),
        other => {
            let message = message.unwrap_or_else(|| other.to_string());
            view! { <Alert kind=AlertKind::Error message=message /> }.into_any()
        }
    }
}

fn spoken(seconds: u32) -> String {
    match seconds.div_ceil(60) {
        1 => "about one minute".to_owned(),
        minutes if minutes < 120 => format!("about {minutes} minutes"),
        minutes => format!("about {} hours", minutes.div_ceil(60)),
    }
}
