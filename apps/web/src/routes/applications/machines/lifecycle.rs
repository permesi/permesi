//! Stopping, starting and deleting a machine.
//!
//! Stopping may be urgent, so the server never asks for the password before it. Starting does need a
//! recent sign-in and gives no old secret back.

use super::{LAST_TOKEN, LOOK, machine_error, unanswered};
use crate::{
    app_lib::AppError,
    components::{Button, Icon, IconName, icon_size, ui::Dialog},
    features::{
        machines::{
            client,
            types::{MachineDetail, PatchMachineRequest},
        },
        oauth::paths::ApplicationPaths,
    },
    routes::oauth::{
        common::{DESTRUCTIVE, FormError, INPUT, LABEL, SECONDARY},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;
use leptos_router::{NavigateOptions, hooks::use_navigate};

#[component]
pub(super) fn MachineLifecycle(
    paths: StoredValue<ApplicationPaths>,
    detail: RwSignal<MachineDetail>,
    stopped: Memo<bool>,
    reload: Callback<()>,
) -> impl IntoView {
    let delete_open = RwSignal::new(false);
    let notice = RwSignal::new(String::new());
    view! { <section class="min-w-0 space-y-4 rounded-lg border border-red-200 bg-white p-5 dark:border-red-900 dark:bg-gray-800" aria-labelledby="machine-end-heading">
        <h3 id="machine-end-heading" class="text-lg font-medium">"Stop or delete"</h3>
        <p class="text-sm text-gray-600 dark:text-gray-300">{move || if stopped.get() {
            "This machine is stopped and gets no tokens. After you start it, it needs a new secret."
        } else {
            "Stop the machine if something looks wrong. You can start it again later."
        }}</p>
        <div class="flex flex-wrap gap-3">
            <StopOrStart paths detail stopped reload notice />
            <button type="button" class=DESTRUCTIVE on:click=move |_| delete_open.set(true)><Icon name=IconName::Delete size=icon_size::INLINE />"Delete machine"</button>
        </div>
        <FormError id="machine-end-error" error=notice />
        <DeleteMachine paths detail open=delete_open reload notice />
    </section> }
}

#[component]
fn StopOrStart(
    paths: StoredValue<ApplicationPaths>,
    detail: RwSignal<MachineDetail>,
    stopped: Memo<bool>,
    reload: Callback<()>,
    notice: RwSignal<String>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let change = Action::new_local(move |stop: &bool| {
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        let request = PatchMachineRequest {
            disabled: Some(*stop),
            ..PatchMachineRequest::default()
        };
        async move { client::patch(&paths, &id, &request).await }
    });
    Effect::new(move |_| match change.value().get() {
        Some(Ok(machine)) => {
            open.set(false);
            detail.update(|detail| detail.machine = machine);
            // Stopping ended the secrets too.
            reload.run(());
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        // Close first: what the button does depends on the status that is read now.
        Some(Err(err)) if unanswered(&err) => {
            open.set(false);
            notice.set(LOOK.to_owned());
            reload.run(());
        }
        Some(Err(err)) => error.set(machine_error(&err)),
        None => {}
    });
    let busy = change.pending();
    let action = move || {
        if stopped.get() {
            "Start machine"
        } else {
            "Stop machine"
        }
    };
    view! {
        <button type="button" class=SECONDARY on:click=move |_| { error.set(String::new()); notice.set(String::new()); open.set(true); }>{action}</button>
        <Dialog id="machine-status" title=action icon=IconName::Machine open busy>
            <p class="mb-4 text-sm">{move || if stopped.get() {
                "The machine can get tokens again as soon as you create a new secret for it. Its old secrets stay ended.".to_owned()
            } else {
                format!("It gets no more tokens, and all its secrets end now. {LAST_TOKEN}")
            }}</p>
            <FormError id="machine-status-error" error />
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                <Button disabled=busy on_click=move |_| {
                    if busy.get_untracked() { return; }
                    error.set(String::new());
                    change.dispatch(!stopped.get_untracked());
                }>{move || if busy.get() { "Saving…" } else { action() }}</Button>
            </div>
        </Dialog>
        <ReauthenticateDialog id="machine-status-reauth" error_id="machine-status-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}

/// Asks for the name, so that nobody deletes the wrong one of many similar machines.
#[component]
fn DeleteMachine(
    paths: StoredValue<ApplicationPaths>,
    detail: RwSignal<MachineDetail>,
    open: RwSignal<bool>,
    reload: Callback<()>,
    notice: RwSignal<String>,
) -> impl IntoView {
    let name = move || detail.with(|detail| detail.machine.name.clone());
    let typed = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let navigate = use_navigate();
    let delete = Action::new_local(move |(): &()| {
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        async move {
            match client::delete(&paths, &id).await {
                // Without an answer, a machine that is gone was deleted.
                Err(err) if unanswered(&err) => match client::get(&paths, &id).await {
                    Err(AppError::Http { status: 404, .. }) => Ok(()),
                    _ => Err(err),
                },
                result => result,
            }
        }
    });
    Effect::new(move |_| {
        if open.get() {
            notice.set(String::new());
        } else {
            typed.set(String::new());
            error.set(String::new());
        }
    });
    Effect::new(move |_| match delete.value().get() {
        Some(Ok(())) => {
            open.set(false);
            navigate(
                &paths.with_value(ApplicationPaths::machines),
                NavigateOptions::default(),
            );
        }
        Some(Err(err)) if unanswered(&err) => {
            open.set(false);
            notice.set(LOOK.to_owned());
            reload.run(());
        }
        Some(Err(err)) => error.set(machine_error(&err)),
        None => {}
    });
    let busy = delete.pending();
    let ready = Signal::derive(move || !busy.get() && typed.get() == name());
    view! {
        <Dialog id="delete-machine" title="Delete machine" icon=IconName::Delete open busy>
            // A held Enter key must not confirm by repeating itself.
            <form class="space-y-4" on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                if ev.key() == "Enter" && ev.repeat() { ev.prevent_default(); }
            } on:submit=move |ev| {
                ev.prevent_default();
                if ready.get_untracked() { error.set(String::new()); delete.dispatch(()); }
            }>
                <p class="text-sm">"This ends all its secrets and can't be undone. Nothing gets its ID again. "{LAST_TOKEN}</p>
                <label for="delete-machine-confirmation" class=LABEL>"Type "<code class="whitespace-pre-wrap break-all">{name}</code>" to confirm"</label>
                <input id="delete-machine-confirmation" class=INPUT autofocus autocomplete="off" spellcheck="false" aria-describedby="delete-machine-error"
                    prop:value=move || typed.get() disabled=move || busy.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
                <FormError id="delete-machine-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || !ready.get()>{move || if busy.get() { "Deleting…" } else { "Delete machine" }}</button>
                </div>
            </form>
        </Dialog>
    }
}
