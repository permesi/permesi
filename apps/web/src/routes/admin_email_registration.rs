//! Operator card for the switch that controls registration with an email address and password,
//! so new people can be directed to sign-in providers instead. The server decides who may use it
//! and when it can be turned off; this card shows the current policy and requests changes.

use crate::{
    app_lib::AppError,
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
/// change it. An unreadable state is reported and never shown as on. Only one state is shown:
/// a read that began before the last change ended is ignored, because it can be older. After a
/// change without a clear answer nothing can be changed until the state was read again.
#[component]
pub(super) fn EmailRegistrationCard(refresh: RwSignal<u32>) -> impl IntoView {
    let auth = use_auth();
    let confirm_open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let shown = RwSignal::new(None::<Result<EmailRegistration, ()>>);
    let unconfirmed = RwSignal::new(false);
    let changes = StoredValue::new(0_u32);
    let toggle = NodeRef::<leptos::html::Button>::new();
    let state = LocalResource::new(move || {
        refresh.track();
        let began = changes.get_value();
        async move {
            let answer =
                super::admin::setting_request(auth, client::admin_email_registration()).await;
            (began, answer.map_err(|_| ()))
        }
    });
    Effect::new(move |_| {
        if let Some((began, answer)) = state.get()
            && began == changes.get_value()
        {
            shown.set(Some(answer));
            unconfirmed.set(false);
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
            changes.update_value(|count| *count = count.wrapping_add(1));
            confirm_open.set(false);
            match result {
                Ok(updated) => shown.set(Some(Ok(updated))),
                Err(err) => {
                    unconfirmed.set(true);
                    error.set(change_failure(&err));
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
    let pending = change.pending();
    let busy = Signal::derive(move || pending.get() || unconfirmed.get());
    focus_after(busy, toggle);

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
                {move || shown.get().map(|answer| {
                    let (tone, label) = if unconfirmed.get() {
                        (StatusTone::Neutral, "Checking…")
                    } else {
                        badge(answer.as_ref().ok())
                    };
                    view! { <StatusBadge tone label /> }
                })}
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">
                "Lets new people create an account with an email address and a password. Turn this off if new accounts should only be created through a sign-in provider such as Google. People who already have an account can still sign in as usual."
            </p>
            <ChangeError error shown unconfirmed />
            {move || match shown.get().filter(|_| !unconfirmed.get()) {
                Some(Ok(status)) => view! { <Policy status /> }.into_any(),
                Some(Err(())) => view! {
                    <p class="text-sm text-gray-700 dark:text-gray-200">
                        "The current registration setting could not be read. Click Refresh to try again."
                    </p>
                }.into_any(),
                None => ().into_any(),
            }}
            <Toggle shown busy confirm_open request toggle />
            <TurnOffConfirmDialog confirm_open pending request />
        </section>
    }
}

/// What went wrong with a change, and where the state on the card comes from. An answer that got
/// lost says nothing about the change, which can even end later.
#[component]
fn ChangeError(
    error: RwSignal<String>,
    shown: RwSignal<Option<Result<EmailRegistration, ()>>>,
    unconfirmed: RwSignal<bool>,
) -> impl IntoView {
    view! {
        <div aria-live="polite">
            {move || {
                let mut message = error.get();
                if message.is_empty() {
                    return None;
                }
                if unconfirmed.get() {
                    message.push_str(" Reading the current state…");
                } else if shown.with(|shown| matches!(shown, Some(Ok(_)))) {
                    message.push_str(" The state below was read afterwards.");
                }
                Some(view! { <Alert kind=AlertKind::Error message=message quiet=true /> })
            }}
        </div>
    }
}

/// A button that is switched off loses the keyboard focus, so it gets it back after a change,
/// unless the operator went on to something else meanwhile.
fn focus_after(busy: Signal<bool>, toggle: NodeRef<leptos::html::Button>) {
    Effect::new(move |was_busy: Option<bool>| {
        let busy = busy.get();
        if was_busy == Some(true) && !busy {
            request_animation_frame(move || {
                let lost = document()
                    .active_element()
                    .is_none_or(|element| element.tag_name() == "BODY");
                if lost && let Some(button) = toggle.try_get_untracked().flatten() {
                    let _ = button.focus();
                }
            });
        }
        busy
    });
}

/// The button for a known state. It is absent where the server's own settings decide.
#[component]
fn Toggle(
    shown: RwSignal<Option<Result<EmailRegistration, ()>>>,
    busy: Signal<bool>,
    confirm_open: RwSignal<bool>,
    request: Callback<bool>,
    toggle: NodeRef<leptos::html::Button>,
) -> impl IntoView {
    let switched = move || {
        shown
            .get()
            .and_then(Result::ok)
            .filter(|status| status.signup.mode != SignupMode::Closed)
    };
    // The button stays the same element while its state changes, so it can keep the focus.
    let switch = Memo::new(move |_| switched().map(|_| ()));
    let is_on = Memo::new(move |_| switched().is_some_and(|status| status.enabled));
    let can_change = Memo::new(move |_| {
        switched().is_some_and(|status| !status.enabled || status.provider_accepts_new_people)
    });
    view! {
        {move || switch.get().map(|()| view! {
                <button
                    node_ref=toggle
                    type="button"
                    class=SECONDARY
                    disabled=move || busy.get() || !can_change.get()
                    aria-describedby=move || (!can_change.get()).then_some("email-registration-needs-provider")
                    on:click=move |_| if is_on.get_untracked() {
                        confirm_open.set(true);
                    } else {
                        request.run(true);
                    }
                >
                    {move || if is_on.get() {
                        "Turn off registration with email"
                    } else {
                        "Turn on registration with email"
                    }}
                </button>
            })}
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
                        "Anyone who started signing up by email and has not verified their address yet cannot finish. Verification emails that still wait are not sent."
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

/// Says in own words why a change failed. The state is read again in any case.
fn change_failure(error: &AppError) -> String {
    match error {
        AppError::Http {
            code: Some(code), ..
        } if code == "no_provider_for_new_people" => {
            "Registration with email stays on: no sign-in provider lets new people in any more."
        }
        _ => "The change could not be confirmed.",
    }
    .to_owned()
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
                            "People whom one of the "
                            {providers_link()}
                            " lets in can still join."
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

/// Says what the current state means for somebody new, and what is needed to change it.
#[component]
fn Policy(status: EmailRegistration) -> impl IntoView {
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
                "Email sign-up is off. People whom one of the "
                {providers_link()}
                " lets in can create an account there. Existing accounts sign in as usual."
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
    }
    .into_any()
}
