//! Tells a visitor that the server is refusing attempts for a while, and for how long.
//!
//! The server enforces the wait; this only spares people from pressing a button that cannot work.
//! The countdown follows the clock rather than counting ticks, so it is right after the tab slept.

use super::{Alert, AlertKind, Icon, IconName, icon_size};
use crate::{
    app_lib::{
        AppError,
        errors::{Wait, countdown},
    },
    features::auth::{client, token},
};
use gloo_timers::callback::Interval;
use leptos::prelude::*;

/// Counts down `seconds` and then calls `on_end`, where the owner offers its action again.
/// Screen readers hear the wait once; the running digits are only shown.
#[component]
pub fn WaitNotice(wait: Wait, #[prop(into)] on_end: Callback<()>) -> impl IntoView {
    let Wait { seconds, raisable } = wait;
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
        <div class="wait-notice rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-amber-900 dark:border-amber-400/40 dark:bg-amber-950/30 dark:text-amber-100">
        <div class="flex items-center gap-3" role="alert">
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
        {raisable.then(|| view! { <HigherLimitRequest /> })}
        </div>
    }
}

/// Lets people behind a blocked network ask the operators for a higher limit. It sits inside
/// other forms, so it is not a form itself and its buttons submit nothing else.
#[component]
fn HigherLimitRequest() -> impl IntoView {
    const LINK: &str = "cursor-pointer font-medium underline underline-offset-4 decoration-amber-400 hover:decoration-2 focus-visible:outline-2 focus-visible:outline-amber-500 disabled:cursor-not-allowed disabled:opacity-60";
    let open = RwSignal::new(false);
    let note = RwSignal::new(String::new());
    let send = Action::new_local(move |(): &()| {
        let note = note.get_untracked();
        async move {
            let zero_token = token::fetch_zero_token(token::Purpose::Limit).await?;
            client::request_higher_limit(&note, &zero_token).await
        }
    });
    let sent = move || matches!(send.value().get(), Some(Ok(())));
    view! {
        <div class="mt-2 pl-8 text-xs">
            <Show when=move || !open.get()>
                <button type="button" class=LINK on:click=move |_| open.set(true)>
                    "Request a higher limit"
                </button>
            </Show>
            <Show when=move || open.get() && !sent()>
                <label class="block space-y-1">
                    <span>"Who uses this network? (optional)"</span>
                    <textarea
                        rows="2"
                        maxlength="200"
                        class="w-full rounded-md border border-amber-300 bg-white px-2 py-1.5 text-sm text-gray-900 dark:border-amber-400/40 dark:bg-gray-900 dark:text-white"
                        placeholder="For example: an office with 40 people"
                        prop:value=note
                        on:input=move |ev| note.set(event_target_value(&ev))
                    />
                </label>
                <button
                    type="button"
                    class=format!("mt-1 {LINK}")
                    disabled=move || send.pending().get()
                    on:click=move |_| { send.dispatch(()); }
                >
                    {move || if send.pending().get() { "Sending…" } else { "Send request" }}
                </button>
            </Show>
            <p aria-live="polite">
                {move || match send.value().get() {
                    Some(Ok(())) => "Request received. An operator can see it while your network is blocked.",
                    Some(Err(_)) => "The request could not be sent. Try again.",
                    None => "",
                }}
            </p>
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
        AppError::Throttled(wait) => view! { <WaitNotice wait on_end /> }.into_any(),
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
