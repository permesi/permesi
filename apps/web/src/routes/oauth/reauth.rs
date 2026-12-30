//! Confirmation for changes that need a recent sign-in: the password, or a passkey for accounts
//! that have no password.
//!
//! Flow Overview: a form whose change was answered `reauthentication_required` opens the dialog
//! and keeps its draft. A correct password or passkey renews the time of the current session's sign-in on the
//! server and closes the dialog. The change itself is never sent again automatically: the person
//! submits it once more. The password lives only in the open dialog.

use super::common::{FormError, INPUT, LABEL, SECONDARY, error_message, forget};
use crate::{
    app_lib::AppError,
    components::{Button, ui::Dialog},
    features::auth::{proof::confirm, state::use_auth, types::AccountKind},
};
use leptos::prelude::*;

/// Tells whether the server refused a change only because the sign-in is too old.
pub(in crate::routes) fn needs_reauthentication(error: &AppError) -> bool {
    matches!(error, AppError::Http { status: 401, code: Some(code), .. } if code == "reauthentication_required")
}

/// Shows the field for the password to accounts that have one. The others learn that their browser
/// asks for the passkey next.
#[component]
pub(in crate::routes) fn PasswordOnly(children: ChildrenFn) -> impl IntoView {
    let auth = use_auth();
    view! {
        <Show when=move || auth.account.get() == AccountKind::Password fallback=|| view! {
            <p class="text-sm text-gray-600 dark:text-gray-300">"Your browser asks for your passkey next."</p>
        }>{children()}</Show>
    }
}

/// Asks the signed-in account to prove itself. `verified` runs after it did.
#[component]
pub(in crate::routes) fn ReauthenticateDialog(
    id: &'static str,
    error_id: &'static str,
    open: RwSignal<bool>,
    #[prop(into)] verified: Callback<()>,
) -> impl IntoView {
    let auth = use_auth();
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let verify = Action::new_local(move |password: &String| {
        let password = password.clone();
        confirm(auth, password)
    });
    Effect::new(move |_| {
        if !open.get() {
            password.set(String::new());
            error.set(String::new());
        }
    });
    Effect::new(move |_| match verify.value().get() {
        Some(Ok(())) => {
            open.set(false);
            verified.run(());
        }
        Some(Err(AppError::Http { status: 401, .. })) => {
            error.set("That password is not correct, or your session has expired.".to_owned());
        }
        Some(Err(AppError::Config(message))) => error.set(message),
        Some(Err(err)) => error.set(error_message(&err)),
        None => {}
    });
    on_cleanup(move || {
        forget(&password);
    });
    let input_id = StoredValue::new(format!("{id}-password"));
    let (title, action, asks) = if auth.account.get_untracked() == AccountKind::Password {
        (
            "Verify your password",
            "Verify Password",
            "Your last sign-in was a while ago. Verify the password for ",
        )
    } else {
        (
            "Confirm that it is you",
            "Use your passkey",
            // Only a passkey counts here, so this also appears right after signing in.
            "Signing in with a provider is not enough for this change. Use a passkey of ",
        )
    };
    view! {
        <Dialog id=id title open=open busy=verify.pending()>
            <form class="space-y-4" on:submit=move |ev| {
                ev.prevent_default();
                if verify.pending().get_untracked() || auth.lacks_password(&password.get_untracked()) { return; }
                error.set(String::new());
                let value = password.get_untracked();
                password.set(String::new());
                verify.dispatch(value);
            }>
                <p class="text-sm">{asks}<strong>{move || auth.session.get().map_or_default(|session| session.email)}</strong>", then submit the change again."</p>
                <PasswordOnly><div>
                    <label for=input_id.get_value() class=LABEL>"Password"</label>
                    <input id=input_id.get_value() type="password" class=INPUT autofocus autocomplete="current-password" aria-describedby=error_id prop:value=move || password.get()
                        disabled=move || verify.pending().get() on:input=move |ev| password.set(event_target_value(&ev)) />
                </div></PasswordOnly>
                <Show when=move || auth.account.get() != AccountKind::Password>
                    <p class="text-sm text-gray-600 dark:text-gray-300">"No passkey yet? Sign out, sign in again, and create one under Security within ten minutes."</p>
                </Show>
                <FormError id=error_id error=error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || verify.pending().get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <Button button_type="submit" disabled=Signal::derive(move || verify.pending().get() || auth.lacks_password(&password.get()))>{move || if verify.pending().get() { "Verifying…" } else { action }}</Button>
                </div>
            </form>
        </Dialog>
    }
}
