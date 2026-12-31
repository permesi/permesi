//! Removing an added server.
//!
//! The server refuses while anything depends on it: the origin of an account and the identifiers of
//! connected people mean nothing without it. The page says what is in the way before anybody tries,
//! and asks for the identifier, because the stored client secret is gone afterwards.

use super::{
    Refusal,
    edit::{Page, Waiting},
};
use crate::{
    app_lib::AppError,
    components::{IconName, ui::Dialog},
    features::providers::servers::{self, obstacles},
    routes::{
        oauth::{
            common::{CARD, DESTRUCTIVE, INPUT, LABEL, SECONDARY},
            reauth::needs_reauthentication,
        },
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::{NavigateOptions, hooks::use_navigate};

#[component]
pub(super) fn RemoveServer(page: Page, open: RwSignal<bool>) -> impl IntoView {
    let typed = RwSignal::new(String::new());
    let error = RwSignal::new(None::<AppError>);
    let provider = StoredValue::new(page.settings.with_untracked(|it| it.provider.clone()));
    let id = provider.with_value(|it| it.id.clone());
    let list = Memo::new(move |_| {
        let enabled = page.settings.with(|it| it.enabled);
        page.custom.with(|custom| obstacles(enabled, custom))
    });
    let navigate = StoredValue::new_local(use_navigate());
    let remove = Action::new_local(move |(): &()| {
        let provider = provider.get_value();
        async move {
            match servers::remove(&provider).await {
                Ok(()) => {
                    open.try_set(false);
                    let options = NavigateOptions {
                        replace: true,
                        ..Default::default()
                    };
                    navigate.try_with_value(|navigate| navigate(paths::SIGN_IN_PROVIDERS, options));
                }
                Err(err) if needs_reauthentication(&err) => {
                    open.try_set(false);
                    page.ask_again(Waiting::Removal);
                }
                Err(err) => {
                    error.try_set(Some(err));
                    page.refresh().await;
                }
            }
        }
    });
    let busy = remove.pending();
    let confirmed = {
        let id = id.clone();
        Memo::new(move |_| typed.with(|typed| typed.trim() == id))
    };
    view! {
        <section id="server-removal" class=format!("space-y-4 {CARD}") aria-labelledby="server-removal-heading">
            <h2 id="server-removal-heading" class="text-lg font-medium">"Remove this server"</h2>
            {move || {
                let list = list.get();
                if list.is_empty() {
                    view! {
                        <p class="text-sm text-gray-600 dark:text-gray-300">"Nothing depends on it. Its stored client secret is deleted with it."</p>
                        <button type="button" class=DESTRUCTIVE on:click=move |_| { error.set(None); typed.set(String::new()); open.set(true); }>"Remove server"</button>
                    }.into_any()
                } else {
                    view! {
                        <p class="text-sm text-gray-600 dark:text-gray-300">"It can't be removed yet:"</p>
                        <ul class="list-disc space-y-1.5 pl-5 text-sm">{list.into_iter().map(|text| view! { <li>{text}</li> }).collect_view()}</ul>
                        <p class="text-sm text-gray-600 dark:text-gray-300">"To stop every sign-in with it now, turn it off. To end the open sessions of a company, remove its domain."</p>
                    }.into_any()
                }
            }}
        </section>
        <Dialog id="server-removal-dialog" title="Remove this server" icon=IconName::Delete open busy>
            <form class="space-y-4" autocomplete="off" on:submit=move |ev| {
                ev.prevent_default();
                if !busy.get_untracked() && confirmed.get_untracked() { error.set(None); remove.dispatch(()); }
            }>
                <p class="text-sm [overflow-wrap:anywhere]">{move || format!("This removes {} and deletes its client secret. Applications that ask for it show the usual sign-in page instead. It can't be undone.", page.settings.with(|it| it.provider.name.clone()))}</p>
                <div>
                    <label for="server-removal-id" class=format!("{LABEL} [overflow-wrap:anywhere]")>{format!("Type {id} to confirm")}</label>
                    <input id="server-removal-id" class=INPUT maxlength="32" spellcheck="false" autocapitalize="none" autocomplete="off"
                        prop:value=move || typed.get() disabled=move || busy.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
                </div>
                <Refusal id="server-removal-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || busy.get() || !confirmed.get()>{move || if busy.get() { "Removing…" } else { "Remove server" }}</button>
                </div>
            </form>
        </Dialog>
    }
}
