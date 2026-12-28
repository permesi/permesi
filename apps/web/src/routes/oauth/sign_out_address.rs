//! The address at which an application learns that somebody's access ended.
//!
//! The server signs and delivers the messages (`docs/ending-access.md`). Changing the address needs a
//! recent sign-in, because it receives the account IDs of people.

use super::common::{CARD, FormError, INPUT, LABEL, error_message};
use super::reauth::{ReauthenticateDialog, needs_reauthentication};
use crate::{
    components::{Alert, AlertKind, Button, UnsavedChangesBanner},
    features::oauth::{
        client,
        paths::ApplicationPaths,
        types::{ClientResponse, PatchClientRequest},
    },
};
use leptos::prelude::*;

/// Edits one optional address; an empty field removes it.
#[component]
pub(super) fn SignOutAddress(
    paths: ApplicationPaths,
    client: RwSignal<ClientResponse>,
    dirty_out: RwSignal<bool>,
) -> impl IntoView {
    let paths = StoredValue::new(paths);
    let saved = move || client.get().backchannel_logout_uri.unwrap_or_default();
    let address = RwSignal::new(saved());
    let error = RwSignal::new(String::new());
    let message = RwSignal::new(String::new());
    let reauth = RwSignal::new(false);
    let dirty = Signal::derive(move || address.get().trim() != saved());
    Effect::new(move |_| dirty_out.set(dirty.get()));
    let save = Action::new_local(move |address: &String| {
        let path = paths.get_value();
        let id = client.get_untracked().client_id;
        let change = PatchClientRequest {
            backchannel_logout_uri: Some(address.clone()),
            ..PatchClientRequest::default()
        };
        async move { client::patch_client(&path, &id, &change).await }
    });
    Effect::new(move |_| {
        if let Some(result) = save.value().get() {
            match result {
                Ok(value) => {
                    let stored = value.backchannel_logout_uri.clone().unwrap_or_default();
                    message.set(
                        if stored.is_empty() {
                            "Sign-out address removed."
                        } else {
                            "Sign-out address saved."
                        }
                        .to_owned(),
                    );
                    address.set(stored);
                    client.set(value);
                    error.set(String::new());
                }
                Err(err) if needs_reauthentication(&err) => reauth.set(true),
                Err(err) => error.set(error_message(&err)),
            }
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if save.pending().get_untracked() || !dirty.get_untracked() {
            return;
        }
        error.set(String::new());
        message.set(String::new());
        save.dispatch(address.get_untracked().trim().to_owned());
    };
    view! { <section class=CARD aria-labelledby="sign-out-address-heading">
        <h3 id="sign-out-address-heading" class="text-lg font-medium">"Sign-out address"</h3>
        <p id="sign-out-address-help" class="my-3 text-sm text-gray-500 dark:text-gray-400">
            "Optional. We tell this address when somebody loses access or signs out everywhere, so your app can end their session at once. Your app has to support OpenID Connect Back-Channel Logout."
        </p>
        <form class="space-y-4" on:submit=submit>
            <div>
                <label for="sign-out-address" class=LABEL>"Address"</label>
                <input id="sign-out-address" class=INPUT type="text" maxlength="2048" autocomplete="off" spellcheck="false"
                    placeholder="https://example.com/oauth/signed-out"
                    aria-describedby="sign-out-address-help sign-out-address-error"
                    prop:value=move || address.get()
                    disabled=move || save.pending().get()
                    on:input=move |ev| { address.set(event_target_value(&ev)); message.set(String::new()); } />
            </div>
            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(|| "sign-out address modified".to_owned())
                busy=save.pending()
                on_discard=Callback::new(move |()| {
                    address.set(client.get_untracked().backchannel_logout_uri.unwrap_or_default());
                    error.set(String::new());
                    message.set(String::new());
                })
            />
            <FormError id="sign-out-address-error" error=error />
            <div aria-live="polite">{move || {
                let value = message.get();
                (!value.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=value /> })
            }}</div>
            <Button button_type="submit" disabled=Signal::derive(move || save.pending().get() || !dirty.get())>
                {move || if save.pending().get() { "Saving…" } else { "Save Sign-out Address" }}
            </Button>
        </form>
        <ReauthenticateDialog id="sign-out-address-reauth" error_id="sign-out-address-reauth-error" open=reauth verified=move |()| {
            message.set("Password verified. Save the sign-out address again.".to_owned());
        } />
    </section> }
}
