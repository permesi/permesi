//! Operators enter this instance's registration at a sign-in provider.
//!
//! Flow Overview: the page shows the return address to register at the provider. The operator
//! enters the client ID and secret the provider gave them and turns it on. The server encrypts
//! the secret and never sends it back, so the field is always empty. A change needs a recent
//! password or passkey, and the server checks the operator again for every request.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, Spinner, StatusBadge, StatusTone, ui::CopyValue},
    features::providers::{self, Change, Settings},
    routes::oauth::{
        common::{CARD, FormError, INPUT, LABEL, LINK, forget},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

const GUIDE: &str = "https://github.com/permesi/permesi/blob/main/docs/sign-in-providers.md";

/// The providers this server supports with their settings.
#[component]
pub(crate) fn SignInProvidersPage() -> impl IntoView {
    let list = LocalResource::new(|| async { providers::settings().await });
    view! {
        <div class="min-w-0 max-w-3xl space-y-6 text-gray-900 dark:text-white">
            <header>
                <h1 class="text-2xl font-semibold">"Sign-in providers"</h1>
                <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">
                    "Let people sign in with an account they already have. They connect it to their account here first, under Security. "
                    <a href=GUIDE target="_blank" rel="noopener noreferrer" class=LINK>"Read the guide"</a>
                </p>
            </header>
            {move || match list.get() {
                Some(Ok(list)) => list.into_iter().map(|settings| view! { <ProviderForm settings /> }).collect_view().into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=explain(&err) /> }.into_any(),
                None => view! { <Spinner /> }.into_any(),
            }}
        </div>
    }
}

fn explain(error: &AppError) -> String {
    error.friendly_message("The settings are not available right now. Try again in a moment.")
}

#[component]
fn ProviderForm(settings: Settings) -> impl IntoView {
    let label = settings.provider.label().to_owned();
    let provider = StoredValue::new(settings.provider);
    let redirect_uri = settings.redirect_uri;
    let id = RwSignal::new(settings.client_id.clone().unwrap_or_default());
    let secret = RwSignal::new(String::new());
    let enabled = RwSignal::new(settings.enabled);
    // What the server has: the badge and the secret's hint follow it, not the fields.
    let saved = RwSignal::new((settings.enabled, settings.client_id));
    let has_secret = RwSignal::new(settings.has_secret);
    let error = RwSignal::new(String::new());
    let notice = RwSignal::new(String::new());
    let reauth = RwSignal::new(false);
    let save = Action::new_local(move |change: &Change| {
        let change = change.clone();
        async move {
            match providers::change(&provider.get_value(), &change).await {
                Ok(stored) => {
                    secret.try_set(String::new());
                    has_secret.try_set(stored.has_secret);
                    saved.try_set((stored.enabled, stored.client_id));
                    notice.try_set("Saved.".to_owned());
                }
                Err(err) if needs_reauthentication(&err) => {
                    reauth.try_set(true);
                }
                Err(err) => {
                    error.try_set(explain(&err));
                }
            }
        }
    });
    on_cleanup(move || {
        forget(&secret);
    });
    let busy = save.pending();
    let needs_secret =
        move || !has_secret.get() || saved.get().1.as_deref() != Some(id.get().trim());
    view! {
        <form class=format!("space-y-5 {CARD}") autocomplete="off" on:submit=move |ev| {
            ev.prevent_default();
            if busy.get_untracked() { return; }
            error.set(String::new());
            notice.set(String::new());
            let typed = secret.get_untracked().trim().to_owned();
            save.dispatch(Change {
                enabled: enabled.get_untracked(),
                client_id: id.get_untracked().trim().to_owned(),
                client_secret: (!typed.is_empty()).then_some(typed),
            });
        }>
            <div class="flex flex-wrap items-center justify-between gap-3">
                <h2 class="text-lg font-medium">{label.clone()}</h2>
                {move || match saved.get() {
                    (true, _) => view! { <StatusBadge tone=StatusTone::Positive label="On" /> },
                    (false, Some(_)) => view! { <StatusBadge tone=StatusTone::Neutral label="Off" /> },
                    (false, None) => view! { <StatusBadge tone=StatusTone::Neutral label="Not set up" /> },
                }}
            </div>
            <div>
                <p class=LABEL>"Return address"</p>
                <CopyValue value=redirect_uri label="return address" code_id="provider-redirect" />
                <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">{format!("Enter exactly this address at {label}, which calls it an authorized redirect URI.")}</p>
            </div>
            <div>
                <label for="provider-client-id" class=LABEL>"Client ID"</label>
                <input id="provider-client-id" class=INPUT required maxlength="255" spellcheck="false" autocomplete="off" aria-describedby="provider-settings-error"
                    prop:value=move || id.get() disabled=move || busy.get() on:input=move |ev| id.set(event_target_value(&ev)) />
            </div>
            <div>
                <label for="provider-client-secret" class=LABEL>"Client secret"</label>
                <input id="provider-client-secret" type="password" class=INPUT maxlength="255" autocomplete="new-password" aria-describedby="provider-secret-help provider-settings-error"
                    required=needs_secret prop:value=move || secret.get() disabled=move || busy.get() on:input=move |ev| secret.set(event_target_value(&ev)) />
                <p id="provider-secret-help" class="mt-1 text-xs text-gray-500 dark:text-gray-400">{move || if needs_secret() {
                    "It is stored encrypted and never shown again."
                } else {
                    "A secret is stored. Leave this empty to keep it."
                }}</p>
            </div>
            <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-700/50">
                <input id="provider-enabled" type="checkbox" class="mt-1" prop:checked=move || enabled.get() disabled=move || busy.get() on:change=move |ev| enabled.set(event_target_checked(&ev)) />
                <span class="min-w-0"><span class="block text-sm font-medium">"People can use it"</span><span class="block text-sm text-gray-500 dark:text-gray-400">"Turning it off keeps their connections. Nobody can sign in with it until it is on again."</span></span>
            </label>
            <p class="text-sm text-emerald-700 dark:text-emerald-300" role="status">{move || notice.get()}</p>
            <FormError id="provider-settings-error" error />
            <div class="flex justify-end">
                <Button button_type="submit" disabled=busy>{move || if busy.get() { "Saving…" } else { "Save" }}</Button>
            </div>
        </form>
        <ReauthenticateDialog id="provider-settings-reauth" error_id="provider-settings-reauth-error" open=reauth verified=move |()| {
            notice.set("Password verified. Save again.".to_owned());
        } />
    }
}
