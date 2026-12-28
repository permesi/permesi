//! Deleting one's own account.
//!
//! Flow Overview: the person types their email address and confirms. If the server wants a recent
//! password or passkey, the password dialog opens and afterwards the confirmation comes back; the
//! deletion is never repeated on its own. Afterwards the whole page is loaded again at the start
//! page, so nothing of the account stays in this tab.

use crate::{
    app_lib::AppError,
    components::{Icon, IconName, icon_size, ui::Dialog},
    features::{auth::state::use_auth, me::client},
    routes::oauth::{
        common::{DESTRUCTIVE, FormError, INPUT, LABEL, SECONDARY, error_message},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

const EFFECT: &str = "This deletes your account for good: your profile and picture, passkeys, connected apps and all sign-ins. It cannot be undone.";

fn message(error: &AppError) -> String {
    match error {
        AppError::Http {
            code: Some(code), ..
        } if code == "last_operator" => {
            "You are the last platform operator. Make somebody else an operator first.".to_owned()
        }
        error => error_message(error),
    }
}

#[component]
pub(super) fn DeleteAccount() -> impl IntoView {
    let auth = use_auth();
    let email = Memo::new(move |_| {
        auth.session
            .with(|session| session.as_ref().map(|s| s.email.clone()))
    });
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let typed = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let delete = Action::new_local(|(): &()| client::delete_me());
    Effect::new(move |_| match delete.value().get() {
        Some(Ok(())) => {
            if let Some(window) = web_sys::window() {
                let _ = window.location().replace("/");
            }
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(err)) => error.set(message(&err)),
        None => {}
    });
    let busy = Signal::derive(move || {
        delete.pending().get() || delete.value().with(|value| matches!(value, Some(Ok(()))))
    });
    let ready = Signal::derive(move || {
        !busy.get() && email.get().is_some_and(|email| typed.get().trim() == email)
    });
    view! {
        <section aria-labelledby="delete-account-heading" class="space-y-3 rounded-lg border border-red-200 bg-white p-6 dark:border-red-900 dark:bg-gray-800">
            <h2 id="delete-account-heading" class="text-base font-semibold text-gray-900 dark:text-white">"Delete account"</h2>
            <p class="text-sm text-gray-600 dark:text-gray-300">{EFFECT}</p>
            <p class="text-sm text-gray-600 dark:text-gray-300">
                "Apps you used keep what they stored themselves. Ask them to delete it, too."
            </p>
            <button type="button" class=DESTRUCTIVE on:click=move |_| { typed.set(String::new()); error.set(String::new()); open.set(true); }>
                <Icon name=IconName::Delete size=icon_size::INLINE />"Delete account"
            </button>
        </section>
        <Dialog id="delete-account" title="Delete account" icon=IconName::Delete open busy>
            // A held Enter key must not confirm by repeating itself.
            <form class="space-y-4" on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                if ev.key() == "Enter" && ev.repeat() { ev.prevent_default(); }
            } on:submit=move |ev| {
                ev.prevent_default();
                if ready.get_untracked() { error.set(String::new()); delete.dispatch(()); }
            }>
                <p class="text-sm">{EFFECT}</p>
                <label for="delete-account-confirmation" class=LABEL>"Type "<span class="break-all font-semibold">{move || email.get()}</span>" to confirm"</label>
                <input id="delete-account-confirmation" class=INPUT autofocus autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="delete-account-error"
                    prop:value=move || typed.get() disabled=move || busy.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
                <FormError id="delete-account-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || !ready.get()>{move || if busy.get() { "Deleting…" } else { "Delete account" }}</button>
                </div>
            </form>
        </Dialog>
        <ReauthenticateDialog id="delete-account-reauth" error_id="delete-account-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}
