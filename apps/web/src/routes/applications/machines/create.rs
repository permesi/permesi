//! Adding a machine, with the only view of its first secret.
//!
//! Flow Overview: the dialog asks for a name and permissions. If the server wants a recent
//! sign-in, the password dialog opens and the draft comes back. The secret then takes the place of
//! the form. It is never part of an action result, an address or browser storage; closing the
//! dialog or leaving for another site drops it and opens the page of the machine.

use super::{
    machine_error,
    permissions::{Choice, PermissionFields, load, needs_shared_tick},
    reveal::{Guard, SecretHeading, SecretNotes, SecretValue},
    unanswered,
};
use crate::{
    app_lib::AppError,
    components::{Button, CopyValue, IconName, ui::Dialog},
    features::{
        machines::{
            client,
            types::{CreateMachineRequest, CreatedMachine},
        },
        oauth::paths::ApplicationPaths,
    },
    routes::oauth::{
        common::{FormError, INPUT, LABEL, SECONDARY, forget},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;
use leptos_router::{NavigateOptions, hooks::use_navigate};

/// What the answer to a request changes in the dialog.
#[derive(Clone, Copy)]
struct State {
    created: RwSignal<Option<CreatedMachine>>,
    choice: Choice,
    open: RwSignal<bool>,
    reauth: RwSignal<bool>,
    error: RwSignal<String>,
}

/// Sends one request and never repeats it. Writes to signals of a page that is gone do nothing,
/// which drops the secret.
async fn create_once(paths: &ApplicationPaths, request: &CreateMachineRequest, state: State) {
    match client::create(paths, request).await {
        Ok(machine) => {
            state.created.try_set(Some(machine));
        }
        Err(err) if needs_reauthentication(&err) => {
            state.open.try_set(false);
            state.reauth.try_set(true);
        }
        Err(err) if unanswered(&err) => {
            state.error.try_set("No answer arrived. Close this window and refresh the list before you try again: the machine may exist. If it does, open it and create a new secret.".to_owned());
        }
        // The other conflicts have a code. This one can also be the same request, sent twice by the
        // browser after its connection broke.
        Err(AppError::Http {
            status: 409,
            code: None,
            ..
        }) => {
            state.error.try_set("A machine with this name exists. If you just added it and saw no secret, open it and create a new secret. Otherwise choose another name.".to_owned());
        }
        Err(err) => {
            if needs_shared_tick(&err)
                && let Ok(scopes) = load(paths).await
            {
                state.choice.registry.try_set(scopes);
            }
            state.error.try_set(machine_error(&err));
        }
    }
}

#[component]
pub(super) fn AddMachineDialog(paths: StoredValue<ApplicationPaths>) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let choice = Choice::new(Vec::new(), Vec::new());
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let created = RwSignal::new(None::<CreatedMachine>);
    let state = State {
        created,
        choice,
        open,
        reauth,
        error,
    };
    let create = Action::new_local(move |request: &CreateMachineRequest| {
        let (paths, request) = (paths.get_value(), request.clone());
        async move { create_once(&paths, &request, state).await }
    });
    // The permissions are read when the dialog opens, so one that was just created is there.
    let loading = Action::new_local(move |(): &()| {
        let paths = paths.get_value();
        async move {
            match load(&paths).await {
                Ok(scopes) => {
                    choice.registry.try_set(scopes);
                }
                Err(err) => {
                    error.try_set(machine_error(&err));
                }
            }
        }
    });
    let navigate = use_navigate();
    Effect::new(move |_| {
        if !open.get()
            && let Some(machine) = created.try_update(Option::take).flatten()
        {
            let page = paths.with_value(|paths| paths.machine(&machine.machine.id));
            navigate(&page, NavigateOptions::default());
        }
    });
    on_cleanup(move || {
        forget(&created);
    });
    let guard = Guard::new(created, open);
    let busy = create.pending();
    let waiting = loading.pending();
    let blocked = Signal::derive(move || {
        busy.get() || waiting.get() || name.get().trim().is_empty() || choice.needs_tick()
    });
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if blocked.get_untracked() {
            return;
        }
        error.set(String::new());
        create.dispatch(CreateMachineRequest {
            name: name.get_untracked().trim().to_owned(),
            scopes: choice.selected.get_untracked(),
            shared_with_people: choice.shared_with_people.get_untracked(),
        });
    };
    view! {
        <Button on_click=move |_| { error.set(String::new()); loading.dispatch(()); open.set(true); }>"+ Add a machine"</Button>
        <Dialog id="add-machine" title="Add a machine" icon=IconName::Machine open busy leave=guard.leave(created)>
            <Show when=move || created.with(Option::is_some) fallback=move || view! {
                <form class="space-y-4" on:submit=submit>
                    <div>
                        <label for="machine-name" class=LABEL>"Name"</label>
                        <input id="machine-name" class=INPUT required maxlength="255" autofocus autocomplete="off" aria-describedby="machine-name-help add-machine-error"
                            prop:value=move || name.get() disabled=move || busy.get() on:input=move |ev| name.set(event_target_value(&ev)) />
                        <p id="machine-name-help" class="mt-1 text-xs text-gray-500 dark:text-gray-400">"Say where it runs, for example: Agent of server 12."</p>
                    </div>
                    <Show when=move || !waiting.get() fallback=|| view! { <p role="status" class="text-sm text-gray-500 dark:text-gray-400">"Loading permissions…"</p> }>
                        <PermissionFields choice scopes_page=paths.get_value().scopes() busy error_id="add-machine-error" />
                    </Show>
                    <FormError id="add-machine-error" error />
                    <div class="flex flex-wrap justify-end gap-3">
                        <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                        <Button button_type="submit" disabled=blocked>{move || if busy.get() { "Adding…" } else { "Add machine" }}</Button>
                    </div>
                </form>
            }>
                {move || created.get().map(|value| view! { <NewMachine value guard /> })}
                <div class="mt-4 flex justify-end"><Button on_click=move |_| open.set(false)>"I saved the secret"</Button></div>
            </Show>
        </Dialog>
        <ReauthenticateDialog id="add-machine-reauth" error_id="add-machine-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}

/// The values for the program. This is the only time that the secret is shown.
#[component]
fn NewMachine(value: CreatedMachine, guard: Guard) -> impl IntoView {
    view! { <div class="space-y-4">
        <SecretHeading text=format!("{} is added", value.machine.name) />
        <p class="text-sm">"Put these two values into the settings of the program."</p>
        <dl class="space-y-4">
            <div><dt class="mb-1 text-sm font-medium">"Machine ID"</dt><dd><CopyValue value=value.machine.id label="machine ID" code_id="new-machine-id" /></dd></div>
            <div><dt class="mb-1 text-sm font-medium">"Secret"</dt><dd><SecretValue value=value.credential.client_secret guard /></dd></div>
        </dl>
        <SecretNotes guard />
    </div> }
}
