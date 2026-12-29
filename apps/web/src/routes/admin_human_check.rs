//! Operator card for the human check on signup, resend and password reset. The server decides
//! who may change it; this card only shows and requests a mode.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::auth::{
        client,
        state::use_auth,
        types::{AdminElevateResponse, HumanCheckMode, HumanCheckStatus},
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
    // Drops the elevation the refused request was sent with, never a newer one.
    let refused = move |err: &AppError, used: Option<&AdminElevateResponse>| {
        if let AppError::Http {
            status: status @ (401 | 403),
            ..
        } = err
        {
            auth.forget_rejected_elevation(used);
            if *status == 401 {
                auth.reconcile_session_after_refusal();
            }
        }
    };
    let state = LocalResource::new(move || {
        refresh.track();
        let used = auth.admin_elevation.get();
        async move {
            let answer = client::admin_human_check().await;
            if let Err(err) = &answer {
                refused(err, used.as_ref());
            }
            answer
        }
    });
    let change = Action::new_local(move |mode: &HumanCheckMode| {
        let mode = *mode;
        let used = auth.admin_elevation.get_untracked();
        async move { (client::admin_set_human_check(mode).await, used) }
    });
    Effect::new(move |_| {
        if let Some((result, used)) = change.value().get() {
            if let Err(err) = result {
                refused(&err, used.as_ref());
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
                "Asks visitors to show that they are human before they sign up, resend a verification link or reset a password, and before a provider that is open to anyone gives them a new account. Signing in to an account never needs it."
            </p>
            <div aria-live="polite">
                {move || {
                    let message = error.get();
                    (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                }}
            </div>
            {move || match state.get() {
                Some(Ok(status)) if status.configured => view! {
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
                        "This server has no Turnstile site key, so nobody is asked."
                    </p>
                }.into_any(),
                _ => ().into_any(),
            }}
        </section>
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
