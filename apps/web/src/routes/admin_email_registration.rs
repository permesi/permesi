//! Operator card for the switch that ends registration with an email address, so that new people
//! come in only with a sign-in provider. The server decides who may use it and when it can be
//! turned off; this card only shows and requests a state.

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

/// Shows whether people can register with an email address and lets an elevated operator change it.
/// An unreadable state is reported and never shown as on. The state is read again whenever
/// `refresh` changes.
#[component]
pub(super) fn EmailRegistrationCard(refresh: RwSignal<u32>) -> impl IntoView {
    let auth = use_auth();
    let confirm_open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let state = LocalResource::new(move || {
        refresh.track();
        super::admin::setting_request(auth, client::admin_email_registration())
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
            if let Err(err) = result {
                error.set(err.friendly_message(
                    "The change could not be confirmed. Check the state shown here.",
                ));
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
    let pending = change.pending();

    view! {
        <section id="email-registration" aria-labelledby="email-registration-heading"
            class="min-w-0 space-y-4 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex flex-wrap items-center justify-between gap-3">
                <h2 id="email-registration-heading" class="flex items-center gap-2 text-lg font-medium text-gray-900 dark:text-white">
                    <Icon name=IconName::SignUp size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                    "Registration with email"
                </h2>
                {move || state.get().map(|answer| {
                    let (tone, label) = badge(answer.as_ref().ok());
                    view! { <StatusBadge tone label /> }
                })}
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">
                "Lets people create an account with an email address and a password. Turn it off if new people should come in only with a sign-in provider such as Google. Accounts that exist are not affected."
            </p>
            <div aria-live="polite">
                {move || {
                    let message = error.get();
                    (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                }}
            </div>
            {move || state.get().and_then(Result::ok).map(|status| view! {
                <Controls status pending request confirm_open />
            })}
            <Dialog id="email-registration-off-dialog" title="Turn off registration with email" open=confirm_open busy=pending>
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "New people can then create an account only with a sign-in provider. People who signed up and have not confirmed their address yet can't finish, and get no more confirmation mails. Everybody who has an account signs in as before."
                </p>
                <div class="mt-4 flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || pending.get()
                        on:click=move |_| confirm_open.set(false)>"Cancel"</button>
                    <button type="button" class=DESTRUCTIVE disabled=move || pending.get()
                        on:click=move |_| request.run(false)>
                        {move || if pending.get() { "Turning off…" } else { "Turn off registration" }}
                    </button>
                </div>
            </Dialog>
        </section>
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

/// The button for a known state, and why it can't be used or what it means.
#[component]
fn Controls(
    status: EmailRegistration,
    pending: Memo<bool>,
    request: Callback<bool>,
    confirm_open: RwSignal<bool>,
) -> impl IntoView {
    const NOTE: &str = "text-sm text-gray-700 dark:text-gray-200";
    let EmailRegistration {
        enabled,
        provider_accepts_new_people: provider,
        signup,
    } = status;
    let providers_link = || {
        // Not the router's `<A>`, see `ElevationPrompt`.
        view! { <a href=paths::SIGN_IN_PROVIDERS class=LINK>"Sign-in providers"</a> }
    };
    view! {
        {match signup.mode {
            SignupMode::Closed => Some(view! {
                <p class=NOTE>"The settings of this server (PERMESI_SIGNUP_MODE) already refuse every registration with email, so this switch has no effect."</p>
            }.into_any()),
            SignupMode::Restricted => Some(view! {
                <p class=NOTE>"While it is on, only addresses of these domains can register: " {signup.allowed_domains.join(", ")} "."</p>
            }.into_any()),
            SignupMode::Public => None,
        }}
        {(enabled && !provider).then(|| view! {
            <p id="email-registration-needs-provider" class=NOTE>
                "It can't be turned off yet: no provider lets new people in. Turn one on under " {providers_link()} " and choose there who may come in."
            </p>
        })}
        {(!enabled && !provider).then(|| view! {
            <div class="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                "Nobody new can join: no provider lets new people in. Turn one on under " {providers_link()} ", or turn registration with email on again."
            </div>
        })}
        {if enabled {
            view! {
                <button type="button" class=SECONDARY disabled=move || !provider || pending.get()
                    aria-describedby=(!provider).then_some("email-registration-needs-provider")
                    on:click=move |_| confirm_open.set(true)>"Turn off registration with email"</button>
            }.into_any()
        } else {
            view! {
                <button type="button" class=SECONDARY disabled=move || pending.get()
                    on:click=move |_| request.run(true)>"Turn on registration with email"</button>
            }.into_any()
        }}
    }
}
