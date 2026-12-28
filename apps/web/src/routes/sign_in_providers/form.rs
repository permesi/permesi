//! The steps at the provider and the registration it gave out.
//!
//! The server encrypts the client secret and never sends it back, so its field is always empty. A
//! change needs a recent password or passkey.

use super::explain;
use crate::{
    components::{Button, ui::CopyValue},
    features::providers::{self, Change, Settings},
    routes::oauth::{
        common::{CARD, FormError, INPUT, LABEL, LINK, forget},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

const HELP: &str = "mt-1 text-xs text-gray-500 dark:text-gray-400";

/// What the operator typed. The secret leaves with the form.
#[derive(Clone, Copy)]
struct Draft {
    server: RwSignal<String>,
    id: RwSignal<String>,
    secret: RwSignal<String>,
    enabled: RwSignal<bool>,
}

impl Draft {
    /// Somebody who enters a registration wants to use it.
    fn of(settings: &Settings) -> Self {
        Self {
            server: RwSignal::new(settings.address.clone().unwrap_or_default()),
            id: RwSignal::new(settings.client_id.clone().unwrap_or_default()),
            secret: RwSignal::new(String::new()),
            enabled: RwSignal::new(settings.enabled || !settings.has_secret),
        }
    }

    fn change(self, asks_address: bool) -> Change {
        let secret = self.secret.get_untracked().trim().to_owned();
        let server = self.server.get_untracked();
        Change {
            enabled: self.enabled.get_untracked(),
            client_id: self.id.get_untracked().trim().to_owned(),
            // Copied from a browser, an address ends with a slash.
            address: asks_address.then(|| server.trim().trim_end_matches('/').to_owned()),
            client_secret: (!secret.is_empty()).then_some(secret),
        }
    }

    /// Whether the stored secret belongs to what the fields say now.
    fn keeps_secret(self, saved: &Settings) -> bool {
        saved.has_secret
            && saved.client_id.as_deref() == Some(self.id.get().trim())
            && (!saved.asks_address
                || saved.address.as_deref() == Some(self.server.get().trim().trim_end_matches('/')))
    }
}

/// `saved` is what the server has; the row above shows it too.
#[component]
pub(super) fn ProviderForm(saved: RwSignal<Settings>) -> impl IntoView {
    let settings = saved.get_untracked();
    let draft = Draft::of(&settings);
    let provider = StoredValue::new(settings.provider.clone());
    let asks_address = settings.asks_address;
    let error = RwSignal::new(String::new());
    let notice = RwSignal::new(String::new());
    let reauth = RwSignal::new(false);
    let save = Action::new_local(move |change: &Change| {
        let change = change.clone();
        async move {
            match providers::change(&provider.get_value(), &change).await {
                Ok(stored) => {
                    draft.secret.try_set(String::new());
                    saved.try_set(stored);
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
        forget(&draft.secret);
    });
    let busy = save.pending();
    view! {
        <form class=format!("mb-4 mt-1 space-y-5 {CARD}") autocomplete="off" on:submit=move |ev| {
            ev.prevent_default();
            if busy.get_untracked() { return; }
            error.set(String::new());
            notice.set(String::new());
            save.dispatch(draft.change(asks_address));
        }>
            <Steps settings />
            <Fields saved draft busy />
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

/// What to do at the provider, and the address it has to know.
#[component]
fn Steps(settings: Settings) -> impl IntoView {
    let name = settings.provider.name;
    view! {
        <div class="space-y-3">
            <h2 class="text-sm font-medium">{format!("Register this server at {name}")}</h2>
            <ol class="list-decimal space-y-1.5 pl-5 text-sm text-gray-700 marker:text-gray-400 dark:text-gray-300">
                {settings.setup.into_iter().map(|step| view! { <li>{step}</li> }).collect_view()}
            </ol>
            {settings.console.filter(|address| address.starts_with("https://")).map(|address| view! {
                <p class="text-sm"><a href=address target="_blank" rel="noopener noreferrer" class=LINK>{format!("Open {name}")}</a></p>
            })}
        </div>
        <div>
            <p class=LABEL>"Return address"</p>
            <CopyValue value=settings.redirect_uri label="return address" code_id="provider-redirect" />
            <p class=HELP>{format!("Copy exactly this address to {name}.")}</p>
        </div>
    }
}

/// Only one form is open at a time, so the identifiers are the same for every provider.
#[component]
fn Fields(
    saved: RwSignal<Settings>,
    draft: Draft,
    #[prop(into)] busy: Signal<bool>,
) -> impl IntoView {
    let needs_secret = Memo::new(move |_| !saved.with(|saved| draft.keeps_secret(saved)));
    view! {
        {saved.with_untracked(|saved| saved.asks_address).then(|| view! {
            <div>
                <label for="provider-server" class=LABEL>"Address of the server"</label>
                <input id="provider-server" type="url" class=INPUT required maxlength="255" spellcheck="false" autocomplete="off" placeholder="https://" aria-describedby="provider-server-help provider-settings-error"
                    prop:value=move || draft.server.get() disabled=move || busy.get() on:input=move |ev| draft.server.set(event_target_value(&ev)) />
                <p id="provider-server-help" class=HELP>"It can't change anymore while people are connected."</p>
            </div>
        })}
        <div>
            <label for="provider-client-id" class=LABEL>"Client ID"</label>
            <input id="provider-client-id" class=INPUT required maxlength="255" spellcheck="false" autocomplete="off" aria-describedby="provider-settings-error"
                prop:value=move || draft.id.get() disabled=move || busy.get() on:input=move |ev| draft.id.set(event_target_value(&ev)) />
        </div>
        <div>
            <label for="provider-client-secret" class=LABEL>"Client secret"</label>
            <input id="provider-client-secret" type="password" class=INPUT maxlength="255" autocomplete="new-password" aria-describedby="provider-secret-help provider-settings-error"
                required=move || needs_secret.get() prop:value=move || draft.secret.get() disabled=move || busy.get() on:input=move |ev| draft.secret.set(event_target_value(&ev)) />
            <p id="provider-secret-help" class=HELP>{move || if needs_secret.get() {
                "It is stored encrypted and never shown again."
            } else {
                "A secret is stored. Leave this empty to keep it."
            }}</p>
        </div>
        <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-700/50">
            <input id="provider-enabled" type="checkbox" class="mt-1" prop:checked=move || draft.enabled.get() disabled=move || busy.get() on:change=move |ev| draft.enabled.set(event_target_checked(&ev)) />
            <span class="min-w-0"><span class="block text-sm font-medium">"People can use it"</span><span class="block text-sm text-gray-500 dark:text-gray-400">"Turning it off keeps their connections. Nobody can sign in with it until it is on again."</span></span>
        </label>
    }
}
