//! One machine: what it is, what it may do, its secrets and where they were used.
//!
//! Flow Overview: one request reads the machine with its secrets and networks. Each section saves
//! alone and keeps the drafts of the others. A change that ends or adds a secret reads
//! everything again.

use super::{
    LastUsed, MachineStatus, PausedNotice,
    lifecycle::MachineLifecycle,
    machine_error,
    permissions::{MachinePermissions, load},
    reading::{Reading, UnknownStatus},
    secrets::{MachineNetworks, MachineSecrets},
    setup::MachineSetup,
};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, CopyValue, DateTime, EntityHeader, Icon, IconName, MetaItem,
        UnsavedChangesBanner, icon_size, use_unsaved_changes_guard,
    },
    features::{
        machines::{
            client,
            types::{MachineDetail, PatchMachineRequest},
        },
        oauth::{paths::ApplicationPaths, types::ScopeResponse},
    },
    routes::oauth::{
        common::{
            ApplicationContext, CARD, FormError, INPUT, LABEL, LINK, Loading, SECONDARY,
            application_context, error_message, on_page_return,
        },
        outdated::Changed,
    },
};
use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_params, params::Params};

#[derive(Params, Clone, PartialEq)]
struct MachineParams {
    machine_id: Option<String>,
}

/// Loads the machine that the address names.
#[component]
pub(crate) fn MachinePage() -> impl IntoView {
    let Some(context) = application_context() else {
        return view! { <Alert kind=AlertKind::Error message="Application unavailable.".to_owned() /> }.into_any();
    };
    let paths = StoredValue::new(context.paths.clone());
    let context = StoredValue::new(context);
    let params = use_params::<MachineParams>();
    let id = Memo::new(move |_| params.get().ok().and_then(|value| value.machine_id));
    let data = LocalResource::new(move || {
        let (paths, id) = (paths.get_value(), id.get());
        async move {
            let id = id
                .filter(|id| !id.is_empty())
                .ok_or_else(|| AppError::Config("Missing machine ID.".to_owned()))?;
            Ok((client::get(&paths, &id).await?, load(&paths).await?))
        }
    });
    view! { <div class="space-y-6"><A href=paths.get_value().machines() attr:class=format!("inline-block {LINK}")>"← Machines"</A>
        <Suspense fallback=|| view! { <Loading message="Loading machine…" /> }>
            {move || match data.get() {
                Some(Ok((detail, registry))) => view! { <MachineView context=context.get_value() detail registry /> }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                None => view! { <Loading message="Loading machine…" /> }.into_any(),
            }}
        </Suspense>
    </div> }.into_any()
}

#[component]
fn MachineView(
    context: ApplicationContext,
    detail: MachineDetail,
    registry: Vec<ScopeResponse>,
) -> impl IntoView {
    let application = context.application;
    let paths = StoredValue::new(context.paths);
    let id = detail.machine.id.clone();
    let created_at = detail.machine.created_at.clone();
    let detail = RwSignal::new(detail);
    let registry = RwSignal::new(registry);
    let error = RwSignal::new(String::new());
    let (pending, reads) = (RwSignal::new(false), RwSignal::new(0_u32));
    let read = Action::new_local(move |(): &()| {
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        async move {
            let scopes = load(&paths).await;
            match client::get(&paths, &id).await {
                Ok(value) => {
                    error.try_set(String::new());
                    if let Ok(scopes) = scopes {
                        registry.try_set(scopes);
                    }
                    detail.try_set(value);
                    reads.try_update(|reads| *reads += 1);
                }
                Err(err) => {
                    error.try_set(machine_error(&err));
                }
            }
            pending.try_set(false);
        }
    });
    let reload = Callback::new(move |()| {
        pending.set(true);
        read.dispatch(());
    });
    let reading = Reading::new(detail, pending, reads, reload);
    on_page_return(move || reload.run(()));
    let name_dirty = RwSignal::new(false);
    let permissions_dirty = RwSignal::new(false);
    use_unsaved_changes_guard(Signal::derive(move || {
        name_dirty.get() || permissions_dirty.get()
    }));
    let stopped = Memo::new(move |_| detail.with(|detail| detail.machine.disabled_at.is_some()));
    view! { <div class="space-y-6">
        <PausedNotice paused=application.disabled_at.is_some() />
        <div class=CARD>
            <EntityHeader icon=IconName::Machine>{move || detail.with(|detail| detail.machine.name.clone())}</EntityHeader>
            <dl class="mt-3">
                <MetaItem icon=IconName::Identifier label="Machine ID"><CopyValue value=id label="machine ID" compact=true /></MetaItem>
                <MetaItem icon=IconName::Info label="Status">{move || if reading.uncertain() {
                    view! { <UnknownStatus /> }.into_any()
                } else {
                    view! { <MachineStatus stopped=stopped.get() /> }.into_any()
                }}</MetaItem>
                <MetaItem icon=IconName::Clock label="Last used">{move || view! { <LastUsed at=detail.with(|detail| detail.machine.last_used_at.clone()) /> }}</MetaItem>
                <MetaItem icon=IconName::Calendar label="Created"><DateTime value=created_at /></MetaItem>
            </dl>
            <div class="mt-4 space-y-3">
                <button type="button" class=SECONDARY disabled=move || pending.get() on:click=move |_| reload.run(())><Icon name=IconName::Refresh size=icon_size::INLINE class="text-gray-400 dark:text-gray-500" />"Refresh"</button>
                <FormError id="machine-error" error />
            </div>
        </div>
        <MachineName paths reading dirty_out=name_dirty />
        <MachinePermissions paths reading registry dirty_out=permissions_dirty />
        <MachineSecrets paths reading stopped />
        <MachineNetworks detail />
        <MachineSetup application detail />
        <MachineLifecycle paths reading stopped />
    </div> }
}

/// The name is for people. The program never sends it.
#[component]
fn MachineName(
    paths: StoredValue<ApplicationPaths>,
    reading: Reading,
    dirty_out: RwSignal<bool>,
) -> impl IntoView {
    let detail = reading.detail;
    let present = Memo::new(move |_| detail.with(|detail| detail.machine.name.clone()));
    // What the draft started from.
    let seen = RwSignal::new(present.get_untracked());
    let name = RwSignal::new(detail.with_untracked(|detail| detail.machine.name.clone()));
    let error = RwSignal::new(String::new());
    let saved = RwSignal::new(false);
    let dirty = Signal::derive(move || name.get().trim() != seen.get());
    Effect::new(move |_| dirty_out.set(dirty.get()));
    let outdated = Memo::new(move |_| seen.get() != present.get());
    let follow = move || {
        seen.set(present.get_untracked());
        name.set(present.get_untracked());
    };
    // A name without changes follows every read.
    Effect::new(move |_| {
        if outdated.get() && (!dirty.get() || name.get().trim() == present.get()) {
            follow();
        }
    });
    let save = Action::new_local(move |name: &String| {
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        let request = PatchMachineRequest {
            name: Some(name.clone()),
            ..PatchMachineRequest::default()
        };
        async move { client::patch(&paths, &id, &request).await }
    });
    Effect::new(move |_| match save.value().get() {
        Some(Ok(machine)) => {
            seen.set(machine.name.clone());
            name.set(machine.name.clone());
            detail.update(|detail| detail.machine = machine);
            saved.set(true);
        }
        Some(Err(err)) => error.set(machine_error(&err)),
        None => {}
    });
    let busy = save.pending();
    let blocked =
        Signal::derive(move || busy.get() || !dirty.get() || name.get().trim().is_empty());
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if blocked.get_untracked() {
            return;
        }
        reading.begin();
        error.set(String::new());
        saved.set(false);
        save.dispatch(name.get_untracked().trim().to_owned());
    };
    view! { <section class=CARD aria-labelledby="machine-name-heading">
        <h3 id="machine-name-heading" class="mb-4 text-lg font-medium">"Name"</h3>
        <form class="space-y-4" on:submit=submit>
            <div>
                <label for="machine-edit-name" class=LABEL>"Name of the machine"</label>
                <input id="machine-edit-name" class=INPUT required maxlength="255" autocomplete="off" aria-describedby="machine-name-error"
                    prop:value=move || name.get() disabled=move || busy.get() on:input=move |ev| name.set(event_target_value(&ev)) />
            </div>
            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(|| "name".to_owned())
                busy
                on_discard=Callback::new(move |()| {
                    follow();
                    error.set(String::new());
                })
            />
            <Changed subject="machine" shown=outdated now=Signal::derive(move || format!("the name {}", present.get())) />
            <FormError id="machine-name-error" error />
            <div aria-live="polite">{move || (saved.get() && !dirty.get()).then(|| view! { <Alert kind=AlertKind::Success message="Name saved.".to_owned() /> })}</div>
            <Button button_type="submit" disabled=blocked>{move || if busy.get() { "Saving…" } else { "Save name" }}</Button>
        </form>
    </section> }
}
