//! The part of a passkey's row that says it opens the admin pages, and ends that.
//!
//! The server asks for a recent password or passkey. If that is missing, the password dialog opens
//! and the person tries again.

use crate::{
    app_lib::AppError,
    components::{IconName, StatusBadge, StatusTone, ui::Dialog},
    features::passkeys::{client, types::PasskeyCredentialListResponse},
    routes::oauth::{
        common::{DESTRUCTIVE, FormError, SECONDARY},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

/// Shown only for a passkey that opens the admin pages.
#[component]
pub(super) fn AdminTrust(
    credential_id: String,
    passkeys: LocalResource<Result<PasskeyCredentialListResponse, AppError>>,
) -> impl IntoView {
    let credential_id = StoredValue::new(credential_id);
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let end = Action::new_local(move |(): &()| {
        let id = credential_id.get_value();
        async move { client::untrust(&id).await }
    });
    Effect::new(move |_| match end.value().get() {
        Some(Ok(())) => {
            open.set(false);
            passkeys.refetch();
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(err)) => {
            error.set(err.friendly_message("That didn't work. Please try again in a moment."));
        }
        None => {}
    });
    let busy = end.pending();
    view! {
        <div class="mt-2 flex flex-wrap items-center gap-3">
            <StatusBadge tone=StatusTone::Positive label="Opens the admin pages" />
            <button type="button" class=SECONDARY on:click=move |_| { error.set(String::new()); open.set(true); }>
                "Stop"
            </button>
        </div>
        <Dialog id="untrust-passkey" title="Stop using this passkey for the admin pages" icon=IconName::Unlink open busy>
            <form class="space-y-4" on:submit=move |event| {
                event.prevent_default();
                if !busy.get_untracked() { error.set(String::new()); end.dispatch(()); }
            }>
                <p class="text-sm">"You can still sign in with it. Admin pages that it opened close at once, and you need an OpenBao token to open them again."</p>
                <FormError id="untrust-passkey-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || busy.get()>"Stop using it"</button>
                </div>
            </form>
        </Dialog>
        <ReauthenticateDialog id="untrust-reauth" error_id="untrust-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}
