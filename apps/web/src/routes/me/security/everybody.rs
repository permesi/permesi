//! Signing everybody out, for an emergency. Only platform operators see it.
//!
//! It is on their own security page, not among the administration pages, because some of those ask
//! for an OpenBao token first, and nobody should look for one in an emergency.
//!
//! Flow Overview: the operator types a fixed phrase and their own password. The password renews the
//! proof of the current session, and the change follows at once, because the server accepts it only
//! for two minutes. The operator is signed out as well and lands on the sign-in page.

use crate::{
    app_lib::AppError,
    components::{Icon, IconName, icon_size, ui::Dialog},
    features::{
        auth::{opaque::reauthenticate, state::use_auth},
        users::client,
    },
    routes::{
        oauth::common::{DESTRUCTIVE, FormError, INPUT, LABEL, SECONDARY, error_message},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::{NavigateOptions, hooks::use_navigate};

const PHRASE: &str = "sign everybody out";
const EFFECT: &str = "This ends every session of every person, also yours, and everything apps can do for them. Everybody has to sign in again. Accounts, passwords and connected apps stay.";

#[component]
pub(super) fn SignEverybodyOut() -> impl IntoView {
    let auth = use_auth();
    let open = RwSignal::new(false);
    let typed = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let navigate = use_navigate();
    let end = Action::new_local(move |password: &String| {
        let password = password.clone();
        let email = auth.session.get_untracked().map(|session| session.email);
        async move {
            let email = email.ok_or_else(|| {
                AppError::Config("Your session has expired. Sign in again.".to_owned())
            })?;
            reauthenticate(&email, password).await?;
            client::sign_everybody_out().await
        }
    });
    Effect::new(move |_| match end.value().get() {
        Some(Ok(())) => {
            // The dialog leaves with the page. Closing it here would report back to a page that is gone.
            auth.clear_session();
            navigate(paths::LOGIN, NavigateOptions::default());
        }
        Some(Err(AppError::Http { status: 401, .. })) => {
            error.set("That password is not correct, or your session has expired.".to_owned());
        }
        Some(Err(AppError::Config(message))) => error.set(message),
        Some(Err(err)) => error.set(error_message(&err)),
        None => {}
    });
    Effect::new(move |_| {
        if !open.get() {
            typed.set(String::new());
            password.set(String::new());
            error.set(String::new());
        }
    });
    let busy = end.pending();
    let ready =
        Signal::derive(move || !busy.get() && typed.get() == PHRASE && !password.get().is_empty());
    view! {
        <Show when=move || auth.is_operator.get()>
        <section aria-labelledby="everybody-title" class="space-y-3 rounded-lg border border-red-200 bg-white p-5 dark:border-red-900 dark:bg-gray-800">
            <h2 id="everybody-title" class="text-lg font-medium">"Sign everybody out"</h2>
            <p class="text-sm text-gray-600 dark:text-gray-300">"For an emergency: sessions or tokens leaked, and you don't know whose. For one person, use suspension instead."</p>
            <button type="button" class=DESTRUCTIVE on:click=move |_| open.set(true)>
                <Icon name=IconName::SignOut size=icon_size::INLINE />"Sign everybody out"
            </button>
        </section>
        </Show>
        <Dialog id="sign-everybody-out" title="Sign everybody out" icon=IconName::SignOut open busy>
            // A held Enter key must not confirm by repeating itself.
            <form class="space-y-4" on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                if ev.key() == "Enter" && ev.repeat() { ev.prevent_default(); }
            } on:submit=move |ev| {
                ev.prevent_default();
                if ready.get_untracked() {
                    error.set(String::new());
                    let value = password.get_untracked();
                    password.set(String::new());
                    end.dispatch(value);
                }
            }>
                <p class="text-sm">{EFFECT}</p>
                <p class="text-sm">"An app that checks only the signature of a token accepts it for a few more minutes. If a password or the signing key leaked, replace that too: this does not."</p>
                <div>
                    <label for="everybody-phrase" class=LABEL>"Type "<code>{PHRASE}</code>" to confirm"</label>
                    <input id="everybody-phrase" class=INPUT autofocus autocomplete="off" spellcheck="false" aria-describedby="everybody-error"
                        prop:value=move || typed.get() disabled=move || busy.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
                </div>
                <div>
                    <label for="everybody-password" class=LABEL>"Your password"</label>
                    <input id="everybody-password" type="password" class=INPUT autocomplete="current-password" aria-describedby="everybody-error"
                        prop:value=move || password.get() disabled=move || busy.get() on:input=move |ev| password.set(event_target_value(&ev)) />
                </div>
                <FormError id="everybody-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || !ready.get()>{move || if busy.get() { "Signing out…" } else { "Sign out all people" }}</button>
                </div>
            </form>
        </Dialog>
    }
}
