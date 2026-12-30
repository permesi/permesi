//! Operator card for the switch that controls registration with an email address and password,
//! so new people can be directed to sign-in providers instead. The server decides who may use it
//! and when it can be turned off; this card shows the current policy and requests changes.

use crate::{
    components::{
        Alert, AlertKind, Icon, IconName, StatusBadge, StatusTone, icon_size, ui::Dialog,
    },
    features::{
        auth::{client, state::use_auth, types::EmailRegistration},
        providers::SignupMode,
    },
    routes::{
        oauth::common::{DESTRUCTIVE, LINK, SECONDARY},
        paths,
    },
};
use leptos::prelude::*;

/// Shows whether new people can register with an email address and lets an elevated operator
/// change it. An unreadable state is reported and never shown as on. Retains the last loaded
/// view in place while `refresh` re-reads the setting so nothing flashes or collapses.
#[component]
pub(super) fn EmailRegistrationCard(refresh: RwSignal<u32>) -> impl IntoView {
    let auth = use_auth();
    let confirm_open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let retained = RwSignal::new(None::<Result<EmailRegistration, ()>>);
    let state = LocalResource::new(move || {
        refresh.track();
        super::admin::setting_request(auth, client::admin_email_registration())
    });
    Effect::new(move |_| {
        if let Some(answer) = state.get() {
            retained.set(Some(answer.map_err(|_| ())));
        }
    });
    let change = Action::new_local(move |enabled: &bool| {
        let enabled = *enabled;
        async move {
            super::admin::setting_request(auth, client::admin_set_email_registration(enabled)).await
        }
    });
    Effect::new(move |_| {
        if let Some(result) = change.value().get() {
            confirm_open.set(false);
            match result {
                Ok(updated) => retained.set(Some(Ok(updated))),
                Err(err) => {
                    let msg = err.friendly_message(
                        "The change could not be confirmed. Check the state shown here.",
                    );
                    error.set(msg);
                }
            }
            state.refetch();
        }
    });
    let request = Callback::new(move |enabled: bool| {
        if !change.pending().get_untracked() {
            error.set(String::new());
            change.dispatch(enabled);
        }
    });
    let current = Signal::derive(move || {
        state
            .get()
            .map(|answer| answer.map_err(|_| ()))
            .or_else(|| retained.get())
    });
    let pending = change.pending();

    view! {
        <section
            id="email-registration"
            aria-labelledby="email-registration-heading"
            class="min-w-0 space-y-4 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800"
        >
            <div class="flex min-w-0 flex-wrap items-center justify-between gap-3">
                <h2
                    id="email-registration-heading"
                    class="flex min-w-0 items-center gap-2 text-lg font-medium text-gray-900 dark:text-white"
                >
                    <Icon name=IconName::SignUp size=icon_size::CONTROL class="shrink-0 text-gray-400 dark:text-gray-500" />
                    <span class="min-w-0 break-words">"Registration with email"</span>
                </h2>
                {move || current.get().map(|answer| {
                    let (tone, label) = badge(answer.as_ref().ok());
                    view! { <StatusBadge tone label /> }
                })}
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">
                "Lets new people create an account with an email address and a password. Turn this off if new accounts should only be created through a sign-in provider such as Google. People who already have an account can still sign in as usual."
            </p>
            <div aria-live="polite">
                {move || {
                    let message = error.get();
                    (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                }}
            </div>
            {move || match current.get() {
                Some(Ok(status)) => view! {
                    <Controls status pending request confirm_open />
                }.into_any(),
                Some(Err(())) => view! {
                    <p class="text-sm text-gray-700 dark:text-gray-200">
                        "The current registration setting could not be read. Click Refresh to try again."
                    </p>
                }.into_any(),
                None => ().into_any(),
            }}
            <TurnOffConfirmDialog confirm_open pending request />
        </section>
    }
}

#[component]
fn TurnOffConfirmDialog(
    confirm_open: RwSignal<bool>,
    pending: Memo<bool>,
    request: Callback<bool>,
) -> impl IntoView {
    view! {
        <Dialog
            id="email-registration-off-dialog"
            title="Turn off registration with email"
            open=confirm_open
            busy=pending
        >
            <div class="space-y-3 text-sm text-gray-700 dark:text-gray-200">
                <p>"If you turn off registration with email:"</p>
                <ul class="list-disc space-y-1.5 pl-5">
                    <li>
                        "The sign-up page will only show sign-in providers that let new people in."
                    </li>
                    <li>
                        "Anyone who started signing up by email and has not verified their address yet cannot finish, and no more verification emails will be sent."
                    </li>
                    <li>
                        "Everyone who already has an account signs in as before. This setting stays off until an operator turns it back on."
                    </li>
                </ul>
            </div>
            <div class="mt-5 flex flex-wrap justify-end gap-2.5">
                <button
                    type="button"
                    class=SECONDARY
                    disabled=move || pending.get()
                    on:click=move |_| confirm_open.set(false)
                >
                    "Cancel"
                </button>
                <button
                    type="button"
                    class=DESTRUCTIVE
                    disabled=move || pending.get()
                    on:click=move |_| request.run(false)
                >
                    {move || if pending.get() { "Turning off…" } else { "Turn off registration" }}
                </button>
            </div>
        </Dialog>
    }
}

fn badge(status: Option<&EmailRegistration>) -> (StatusTone, &'static str) {
    match status {
        None => (StatusTone::Neutral, "Unavailable"),
        Some(status) if status.signup.mode == SignupMode::Closed => {
            (StatusTone::Neutral, "Closed by the server")
        }
        Some(status) if status.enabled => (StatusTone::Positive, "On"),
        Some(status) if !status.provider_accepts_new_people => {
            (StatusTone::Warning, "Off, nobody new can join")
        }
        Some(_) => (StatusTone::Neutral, "Off"),
    }
}

fn providers_link() -> impl IntoView {
    // Not the router's `<A>`, see `ElevationPrompt`.
    view! { <a href=paths::SIGN_IN_PROVIDERS class=LINK>"Sign-in providers"</a> }
}

#[component]
fn ClosedByServerNotice(provider: bool) -> impl IntoView {
    view! {
        <div class="space-y-1.5 rounded-lg border border-gray-200 bg-gray-50 px-3.5 py-3 text-sm text-gray-700 dark:border-gray-700 dark:bg-gray-900/50 dark:text-gray-200">
            <p class="min-w-0 break-words">
                "Email registration is closed by the server configuration ("
                <code class="break-all rounded bg-gray-200/70 px-1 py-0.5 font-mono text-xs dark:bg-gray-700">
                    "PERMESI_SIGNUP_MODE=closed"
                </code>
                "), so this switch cannot open it from here."
            </p>
            <p class="min-w-0 break-words text-xs text-gray-600 dark:text-gray-300">
                {if provider {
                    view! {
                        <span>
                            "New people can still join through "
                            {providers_link()}
                            "."
                        </span>
                    }
                    .into_any()
                } else {
                    view! {
                        <span>
                            "No provider lets new people in right now, so nobody new can join unless you allow one under "
                            {providers_link()}
                            "."
                        </span>
                    }
                    .into_any()
                }}
            </p>
        </div>
    }
}

/// Renders the current policy summary, any prerequisite or warning notice, and the toggle button.
#[component]
fn Controls(
    status: EmailRegistration,
    pending: Memo<bool>,
    request: Callback<bool>,
    confirm_open: RwSignal<bool>,
) -> impl IntoView {
    const NOTE: &str = "min-w-0 break-words text-sm text-gray-700 dark:text-gray-200";
    let EmailRegistration {
        enabled,
        provider_accepts_new_people: provider,
        signup,
    } = status;

    if signup.mode == SignupMode::Closed {
        return view! { <ClosedByServerNotice provider /> }.into_any();
    }

    let domain_note = (signup.mode == SignupMode::Restricted).then(|| {
        if signup.allowed_domains.is_empty() {
            "While this is on, email registration is restricted by server domain rules.".to_owned()
        } else {
            format!(
                "While this is on, only addresses at these domains can register: {}.",
                signup.allowed_domains.join(", ")
            )
        }
    });

    view! {
        {domain_note.map(|text| view! { <p class=NOTE>{text}</p> })}
        {(enabled && provider && signup.mode == SignupMode::Public).then(|| view! {
            <p class=NOTE>
                "New people can currently register with an email address or through an enabled sign-in provider."
            </p>
        })}
        {(enabled && !provider).then(|| view! {
            <p id="email-registration-needs-provider" class=NOTE>
                "You cannot turn this off yet because no provider lets new people in. First allow new accounts on at least one provider under "
                {providers_link()}
                "."
            </p>
        })}
        {(!enabled && provider).then(|| view! {
            <p class=NOTE>
                "Email sign-up is off. New people create an account through "
                {providers_link()}
                ", and existing accounts sign in as usual."
            </p>
        })}
        {(!enabled && !provider).then(|| view! {
            <div class="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                <Icon name=IconName::Warning size=icon_size::CONTROL class="mt-0.5 shrink-0" />
                <p class="min-w-0 break-words">
                    "Right now nobody new can join: email registration is off (it never turns on by itself), and no provider lets new people in. Allow new accounts under "
                    {providers_link()}
                    ", or turn registration with email on again."
                </p>
            </div>
        })}
        {if enabled {
            view! {
                <button
                    type="button"
                    class=SECONDARY
                    disabled=move || !provider || pending.get()
                    aria-describedby=(!provider).then_some("email-registration-needs-provider")
                    on:click=move |_| confirm_open.set(true)
                >
                    "Turn off registration with email"
                </button>
            }
            .into_any()
        } else {
            view! {
                <button
                    type="button"
                    class=SECONDARY
                    disabled=move || pending.get()
                    on:click=move |_| request.run(true)
                >
                    "Turn on registration with email"
                </button>
            }
            .into_any()
        }}
    }
    .into_any()
}
