//! Deleting an application.
//!
//! Flow Overview: the operator types the exact name and confirms. If the server wants a recent
//! sign-in, the password dialog opens and afterwards the confirmation comes back with the typed
//! name; the deletion is never repeated on its own. The server checks the operator again and
//! deletes clients, secrets and approvals in the same transaction.

use crate::{
    components::{Icon, IconName, icon_size, ui::Dialog},
    features::applications::client,
    routes::{
        oauth::{
            common::{
                ApplicationContext, DESTRUCTIVE, FormError, INPUT, LABEL, SECONDARY, error_message,
            },
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::{NavigateOptions, hooks::use_navigate};

const EFFECT: &str = "This deletes the application with all its clients, machines and secrets, and ends the sessions of everybody who uses it. It cannot be undone.";

#[component]
pub(super) fn DeleteApplication(context: ApplicationContext) -> impl IntoView {
    let target = StoredValue::new(context.paths);
    let name = StoredValue::new(context.application.name);
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let typed = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let navigate = use_navigate();
    let delete = Action::new_local(move |(): &()| {
        let target = target.get_value();
        async move { client::delete(&target).await }
    });
    Effect::new(move |_| match delete.value().get() {
        Some(Ok(())) => {
            open.set(false);
            navigate(paths::APPLICATIONS, NavigateOptions::default());
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(err)) => error.set(error_message(&err)),
        None => {}
    });
    let busy = delete.pending();
    let ready = Signal::derive(move || !busy.get() && typed.get() == name.get_value());
    view! {
        <section aria-labelledby="danger-title" class="space-y-3 rounded-lg border border-red-200 bg-white p-5 dark:border-red-900 dark:bg-gray-800">
            <h2 id="danger-title" class="text-lg font-medium">"Delete application"</h2>
            <p class="text-sm text-gray-600 dark:text-gray-300">{EFFECT}</p>
            <button type="button" class=DESTRUCTIVE on:click=move |_| { typed.set(String::new()); error.set(String::new()); open.set(true); }>
                <Icon name=IconName::Delete size=icon_size::INLINE />"Delete application"
            </button>
        </section>
        <Dialog id="delete-application" title="Delete application" icon=IconName::Delete open busy>
            // A held Enter key must not confirm by repeating itself.
            <form class="space-y-4" on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                if ev.key() == "Enter" && ev.repeat() { ev.prevent_default(); }
            } on:submit=move |ev| {
                ev.prevent_default();
                if ready.get_untracked() { error.set(String::new()); delete.dispatch(()); }
            }>
                <p class="text-sm">{EFFECT}</p>
                <label for="delete-application-confirmation" class=LABEL>"Type "<code class="break-all">{name.get_value()}</code>" to confirm"</label>
                <input id="delete-application-confirmation" class=INPUT autofocus autocomplete="off" spellcheck="false" aria-describedby="delete-application-error"
                    prop:value=move || typed.get() disabled=move || busy.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
                <FormError id="delete-application-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || !ready.get()>{move || if busy.get() { "Deleting…" } else { "Delete application" }}</button>
                </div>
            </form>
        </Dialog>
        <ReauthenticateDialog id="delete-reauth" error_id="delete-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}
