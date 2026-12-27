//! Password confirmation for changes that need a recent sign-in.
//!
//! Flow Overview: a form whose change was answered `reauthentication_required` opens the dialog
//! and keeps its draft. A correct password renews the time of the current session's sign-in on the
//! server and closes the dialog. The change itself is never sent again automatically: the person
//! submits it once more. The password lives only in the open dialog.

use super::common::{FormError, INPUT, LABEL, SECONDARY, error_message};
use crate::{
    app_lib::AppError,
    components::{Button, ui::Dialog},
    features::auth::{opaque::reauthenticate, state::use_auth},
};
use leptos::prelude::*;

/// Tells whether the server refused a change only because the sign-in is too old.
pub(in crate::routes) fn needs_reauthentication(error: &AppError) -> bool {
    matches!(error, AppError::Http { status: 401, code: Some(code), .. } if code == "reauthentication_required")
}

/// Asks for the signed-in account's password. `verified` runs after a correct one.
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
        let email = auth.session.get_untracked().map(|session| session.email);
        async move {
            let email = email.ok_or_else(|| {
                AppError::Config("Your session has expired. Sign in again.".to_owned())
            })?;
            reauthenticate(&email, password).await
        }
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
        password.try_set(String::new());
    });
    let input_id = format!("{id}-password");
    view! {
        <Dialog id=id title="Verify your password" open=open busy=verify.pending()>
            <form class="space-y-4" on:submit=move |ev| {
                ev.prevent_default();
                if verify.pending().get_untracked() || password.get_untracked().is_empty() { return; }
                error.set(String::new());
                let value = password.get_untracked();
                password.set(String::new());
                verify.dispatch(value);
            }>
                <p class="text-sm">"Your last sign-in was a while ago. Verify the password for "<strong>{move || auth.session.get().map_or_default(|session| session.email)}</strong>", then submit the change again."</p>
                <div>
                    <label for=input_id.clone() class=LABEL>"Password"</label>
                    <input id=input_id type="password" class=INPUT autofocus autocomplete="current-password" aria-describedby=error_id prop:value=move || password.get()
                        disabled=move || verify.pending().get() on:input=move |ev| password.set(event_target_value(&ev)) />
                </div>
                <FormError id=error_id error=error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || verify.pending().get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <Button button_type="submit" disabled=Signal::derive(move || verify.pending().get() || password.get().is_empty())>{move || if verify.pending().get() { "Verifying…" } else { "Verify Password" }}</Button>
                </div>
            </form>
        </Dialog>
    }
}
