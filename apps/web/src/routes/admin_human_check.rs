//! Operator card for the human check on signup, resend and password reset. The server decides
//! who may change it; this card only shows and requests a mode.

use crate::{
    components::{Alert, AlertKind, Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::auth::{
        client,
        state::use_auth,
        types::{HumanCheckMode, HumanCheckProvider, HumanCheckStatus},
    },
    routes::oauth::common::SECONDARY,
};
use leptos::prelude::*;

/// Shows when visitors are asked and lets an elevated operator change it. The state is read
/// again whenever `refresh` changes.
#[component]
pub(super) fn HumanCheckCard(refresh: RwSignal<u32>) -> impl IntoView {
    let auth = use_auth();
    let error = RwSignal::new(String::new());
    let state = LocalResource::new(move || {
        refresh.track();
        super::admin::setting_request(auth, client::admin_human_check())
    });
    let change = Action::new_local(move |mode: &HumanCheckMode| {
        let mode = *mode;
        async move { super::admin::setting_request(auth, client::admin_set_human_check(mode)).await }
    });
    Effect::new(move |_| {
        if let Some(result) = change.value().get() {
            if let Err(err) = result {
                error.set(err.friendly_message(
                    "The change could not be confirmed. Check the state shown here.",
                ));
            }
            state.refetch();
        }
    });
    let request = move |mode: HumanCheckMode| {
        if !change.pending().get_untracked() {
            error.set(String::new());
            change.dispatch(mode);
        }
    };

    view! {
        <section id="human-check" aria-labelledby="human-check-heading"
            class="min-w-0 space-y-4 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex flex-wrap items-center justify-between gap-3">
                <h2 id="human-check-heading" class="flex items-center gap-2 text-lg font-medium text-gray-900 dark:text-white">
                    <Icon name=IconName::Users size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                    "Human check"
                </h2>
                {move || match state.get() {
                    Some(Ok(HumanCheckStatus { configured: false, .. })) => view! { <StatusBadge tone=StatusTone::Neutral label="Not set up" /> }.into_any(),
                    Some(Ok(status)) => view! { <StatusBadge tone=tone(status.mode) label=status.mode.label() /> }.into_any(),
                    Some(Err(_)) => view! { <StatusBadge tone=StatusTone::Neutral label="Unavailable" /> }.into_any(),
                    None => ().into_any(),
                }}
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">
                "Adds a check before somebody signs up, resends a verification link or resets a password, and before a provider that is open to anyone gives them a new account. Signing in to an account never needs it."
            </p>
            <div aria-live="polite">
                {move || {
                    let message = error.get();
                    (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                }}
            </div>
            {move || match state.get() {
                Some(Ok(status)) if status.configured => view! {
                    {status.provider.map(|provider| view! { <InUse provider /> })}
                    <p class="text-sm text-gray-700 dark:text-gray-200">{explain(&status)}</p>
                    <div role="group" aria-labelledby="human-check-heading" class="flex flex-wrap gap-3">
                        {HumanCheckMode::ALL.map(|mode| view! {
                            <button type="button" class=SECONDARY
                                aria-pressed=(mode == status.mode).to_string()
                                disabled=move || mode == status.mode || change.pending().get()
                                on:click=move |_| request(mode)>{mode.label()}</button>
                        }).into_iter().collect_view()}
                    </div>
                }.into_any(),
                Some(Ok(_)) => view! {
                    <p class="text-sm text-gray-700 dark:text-gray-200">
                        "This server has neither a Turnstile site key nor a puzzle set up, so nobody is asked."
                    </p>
                }.into_any(),
                _ => ().into_any(),
            }}
        </section>
    }
}

/// Says which check it is and what it can do.
#[component]
fn InUse(provider: HumanCheckProvider) -> impl IntoView {
    let (name, text) = match provider {
        HumanCheckProvider::Turnstile => (
            "Cloudflare Turnstile",
            "Visitors who are asked load a widget from challenges.cloudflare.com.",
        ),
        HumanCheckProvider::ProofOfWork => (
            "Puzzle in the browser",
            "Their browser computes for a moment, and no other service takes part. It slows down mass requests but does not show that a person is there. A fast server solves it sooner than an old phone.",
        ),
    };
    view! {
        <div class="rounded-lg border border-gray-200 bg-gray-50 px-4 py-3 dark:border-gray-700 dark:bg-gray-900/50">
            <p class="text-sm font-medium text-gray-900 dark:text-white">{format!("In use: {name}")}</p>
            <p class="mt-1 text-xs text-gray-600 dark:text-gray-300">{text}</p>
        </div>
    }
}

const fn tone(mode: HumanCheckMode) -> StatusTone {
    match mode {
        HumanCheckMode::Off => StatusTone::Neutral,
        HumanCheckMode::Automatic | HumanCheckMode::Always => StatusTone::Positive,
    }
}

fn explain(status: &HumanCheckStatus) -> String {
    match status.mode {
        HumanCheckMode::Off => "Nobody is asked.".to_owned(),
        HumanCheckMode::Automatic => format!(
            "Only a network that sent more than {} of these requests within a few minutes is asked. A signup counts as two.",
            status.automatic_after.unwrap_or_default()
        ),
        HumanCheckMode::Always => {
            "Everybody is asked. Choose this while many networks send fake signups.".to_owned()
        }
    }
}
