//! Choosing the permissions of a machine: scopes that the application defines itself.
//!
//! An API that looks only at the scope can't tell a machine from a person. So a permission that a
//! client has too, which means that people can get it, needs a tick before it is added. The
//! server checks the same and refuses without it; the list here only says it in time.

use super::{LAST_TOKEN, has_code, machine_error, reading::Reading, unanswered};
use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, Icon, IconName, UnsavedChangesBanner, icon_size},
    features::{
        machines::{client, types::MachineScopesRequest},
        oauth::{
            client as oauth_client,
            model::{diff_scopes, scope_selection_matches},
            paths::ApplicationPaths,
            types::ScopeResponse,
        },
    },
    routes::oauth::{
        common::{CARD, FormError, LINK},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Whether the server refused because people can get one of the added permissions too.
pub(super) fn needs_shared_tick(error: &AppError) -> bool {
    matches!(error, AppError::Http { status: 409, code: Some(code), .. } if code == "scope_shared_with_people")
}

/// Loads the scopes that a machine can have. Those of `OpenID` Connect are about people.
pub(super) async fn load(paths: &ApplicationPaths) -> Result<Vec<ScopeResponse>, AppError> {
    let mut scopes = oauth_client::list_scopes(paths).await?;
    scopes.retain(ScopeResponse::editable);
    Ok(scopes)
}

/// A choice of permissions that is not saved yet.
#[derive(Clone, Copy)]
pub(super) struct Choice {
    pub registry: RwSignal<Vec<ScopeResponse>>,
    /// What the machine has now; nothing for a new one.
    pub saved: RwSignal<Vec<String>>,
    pub selected: RwSignal<Vec<String>>,
    pub shared_with_people: RwSignal<bool>,
}

impl Choice {
    pub(super) fn new(registry: Vec<ScopeResponse>, saved: Vec<String>) -> Self {
        Self {
            registry: RwSignal::new(registry),
            selected: RwSignal::new(saved.clone()),
            saved: RwSignal::new(saved),
            shared_with_people: RwSignal::new(false),
        }
    }

    /// Added permissions that people can get too.
    fn shared(self) -> Vec<String> {
        let (saved, selected) = (self.saved.get(), self.selected.get());
        self.registry.with(|registry| {
            registry
                .iter()
                .filter(|scope| {
                    scope.used_by_clients
                        && selected.contains(&scope.name)
                        && !saved.contains(&scope.name)
                })
                .map(|scope| scope.name.clone())
                .collect()
        })
    }

    /// Whether the tick is missing that a shared permission needs.
    pub(super) fn needs_tick(self) -> bool {
        !self.shared_with_people.get() && !self.shared().is_empty()
    }

    fn changed(self) -> bool {
        !scope_selection_matches(&self.selected.get(), &self.saved.get())
    }

    /// Drops what was not saved and starts from `scopes`.
    fn restart(self, scopes: Vec<String>) {
        self.saved.set(scopes.clone());
        self.selected.set(scopes);
        self.shared_with_people.set(false);
    }

    fn toggle(self, name: &str, chosen: bool) {
        // The tick was for the permissions that it named.
        self.shared_with_people.set(false);
        self.selected.update(|selected| {
            selected.retain(|selected| selected != name);
            if chosen {
                selected.push(name.to_owned());
            }
        });
    }
}

/// Whether the server refused because somebody else changed the permissions meanwhile.
fn outdated_list(error: &AppError) -> bool {
    has_code(error, "scopes_changed")
}

/// The list of permissions with the tick for shared ones.
#[component]
pub(super) fn PermissionFields(
    choice: Choice,
    scopes_page: String,
    #[prop(into)] busy: Signal<bool>,
    error_id: &'static str,
) -> impl IntoView {
    let scopes_page = StoredValue::new(scopes_page);
    let shared = Memo::new(move |_| choice.shared());
    view! {
        <fieldset disabled=move || busy.get() aria-describedby=error_id class="space-y-3">
            <legend class="mb-2 text-sm font-medium">"Permissions"</legend>
            <Show when=move || choice.registry.with(Vec::is_empty)>
                <p class="text-sm text-gray-600 dark:text-gray-300">"This application has no permissions for machines yet. Create one under "<A href=scopes_page.get_value() attr:class=LINK>"Scopes"</A>", for example metrics:write. A machine without a permission gets no token."</p>
            </Show>
            {move || choice.registry.get().into_iter().map(|scope| {
                let name = StoredValue::new(scope.name.clone());
                view! { <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-700">
                    <input type="checkbox" class="mt-1" name="machine-permission" value=scope.name.clone()
                        prop:checked=move || choice.selected.with(|selected| selected.contains(&name.get_value()))
                        on:change=move |ev| choice.toggle(&name.get_value(), event_target_checked(&ev)) />
                    <span class="min-w-0 flex-1">
                        <code class="block break-all text-sm font-medium">{scope.name}</code>
                        <span class="block break-words text-xs text-gray-500 dark:text-gray-400">{scope.description}</span>
                        {scope.used_by_clients.then(|| view! {
                            <span class="mt-1 flex items-center gap-1 text-xs text-amber-800 dark:text-amber-200"><Icon name=IconName::Users size=14 />"People can get this too"</span>
                        })}
                    </span>
                </label> }
            }).collect_view()}
        </fieldset>
        <Show when=move || !shared.with(Vec::is_empty)>
            <div class="space-y-3 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200">
                <p class="flex items-start gap-2"><Icon name=IconName::Warning size=icon_size::CONTROL class="mt-0.5" />
                    <span class="min-w-0 break-words">"People can get "<strong class="break-all">{move || shared.get().join(", ")}</strong>" too. Your API can't see the difference from the permission alone. It has to check that "<code>"principal_kind"</code>" is "<code>"machine"</code>"."</span>
                </p>
                <label class="flex cursor-pointer items-start gap-3 rounded p-1 hover:bg-amber-100 dark:hover:bg-amber-900/40">
                    <input id=format!("{error_id}-shared") type="checkbox" class="mt-0.5" disabled=move || busy.get() prop:checked=move || choice.shared_with_people.get() on:change=move |ev| choice.shared_with_people.set(event_target_checked(&ev)) />
                    <span>"I want both people and this machine to have it."</span>
                </label>
            </div>
        </Show>
    }
}

fn permission_list(scopes: &[String]) -> String {
    if scopes.is_empty() {
        "no permissions".to_owned()
    } else {
        scopes.join(", ")
    }
}

/// Says that somebody else changed the machine while this page had changes that are not saved.
#[component]
pub(super) fn Changed(
    #[prop(into)] shown: Signal<bool>,
    #[prop(into)] now: Signal<String>,
) -> impl IntoView {
    view! { <div aria-live="polite">{move || shown.get().then(|| view! {
        <Alert kind=AlertKind::Warning quiet=true message=format!("Somebody changed this machine meanwhile. It now has: {}. Discard your changes to start from there.", now.get()) />
    })}</div> }
}

/// Lets the choice follow every read, unless it has changes that are not saved. Those stay, but
/// they were made from older permissions and could give back what somebody else took away. The
/// result says so.
fn follow_reads(choice: Choice, present: Memo<Vec<String>>) -> Memo<bool> {
    let outdated =
        Memo::new(move |_| !scope_selection_matches(&choice.saved.get(), &present.get()));
    Effect::new(move |_| {
        let draft =
            choice.changed() && !scope_selection_matches(&choice.selected.get(), &present.get());
        if outdated.get() && !draft {
            choice.restart(present.get_untracked());
        }
    });
    outdated
}

/// Takes the demand to load the machine again away as soon as that happened. What still differs is
/// said by [`Changed`]. The result marks an error as such a demand.
fn clear_after_read(reading: Reading, error: RwSignal<String>) -> RwSignal<bool> {
    let conflict = RwSignal::new(false);
    Effect::new(move |_| {
        reading.reads.track();
        if conflict.get_untracked() {
            conflict.set(false);
            error.set(String::new());
        }
    });
    conflict
}

/// Changes what a machine may do. Only adding needs a recent sign-in.
#[component]
pub(super) fn MachinePermissions(
    paths: StoredValue<ApplicationPaths>,
    reading: Reading,
    registry: RwSignal<Vec<ScopeResponse>>,
    dirty_out: RwSignal<bool>,
) -> impl IntoView {
    let detail = reading.detail;
    let scopes = detail.with_untracked(|detail| detail.machine.scopes.clone());
    let choice = Choice {
        registry,
        ..Choice::new(Vec::new(), scopes)
    };
    let error = RwSignal::new(String::new());
    let conflict = clear_after_read(reading, error);
    let saved = RwSignal::new(false);
    let confirmed = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let dirty = Signal::derive(move || choice.changed());
    Effect::new(move |_| dirty_out.set(dirty.get()));
    let present = Memo::new(move |_| detail.with(|detail| detail.machine.scopes.clone()));
    let outdated = follow_reads(choice, present);
    let save = Action::new_local(move |request: &MachineScopesRequest| {
        let request = request.clone();
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        async move {
            let result = client::replace_scopes(&paths, &id, &request).await;
            // Somebody gave the permission to a client meanwhile. Load who has what again.
            if result.as_ref().is_err_and(needs_shared_tick)
                && let Ok(scopes) = load(&paths).await
            {
                choice.registry.try_set(scopes);
            }
            result
        }
    });
    Effect::new(move |_| match save.value().get() {
        Some(Ok(machine)) => {
            choice.restart(machine.scopes.clone());
            detail.update(|detail| detail.machine = machine);
            saved.set(true);
        }
        Some(Err(err)) if needs_reauthentication(&err) => reauth.set(true),
        Some(Err(err)) => {
            // Without an answer the change may have been made; after a conflict there is a newer list.
            if unanswered(&err) || outdated_list(&err) {
                reading.reload.run(());
            }
            conflict.set(outdated_list(&err));
            error.set(machine_error(&err));
        }
        None => {}
    });
    let busy = save.pending();
    let blocked =
        Signal::derive(move || busy.get() || !dirty.get() || outdated.get() || choice.needs_tick());
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if blocked.get_untracked() {
            return;
        }
        reading.begin();
        conflict.set(false);
        error.set(String::new());
        saved.set(false);
        confirmed.set(false);
        save.dispatch(MachineScopesRequest {
            expected_scopes: choice.saved.get_untracked(),
            scopes: choice.selected.get_untracked(),
            shared_with_people: choice.shared_with_people.get_untracked(),
        });
    };
    view! { <section class=CARD aria-labelledby="machine-permissions-heading">
        <h3 id="machine-permissions-heading" class="text-lg font-medium">"What it may do"</h3>
        <p class="my-3 text-sm text-gray-500 dark:text-gray-400">"The machine asks for these permissions when it gets a token. If you take one away, it gets no more tokens with it. "{LAST_TOKEN}</p>
        <form class="space-y-4" on:submit=submit>
            <PermissionFields choice scopes_page=paths.get_value().scopes() busy error_id="machine-permissions-error" />
            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(move || diff_scopes(&choice.saved.get(), &choice.selected.get()).describe())
                busy
                on_discard=Callback::new(move |()| {
                    choice.restart(present.get_untracked());
                    error.set(String::new());
                })
            />
            <Changed shown=outdated now=Signal::derive(move || permission_list(&present.get())) />
            <FormError id="machine-permissions-error" error />
            <div aria-live="polite">{move || {
                let text = match (dirty.get(), saved.get(), confirmed.get()) {
                    (false, true, _) => "Permissions saved.",
                    (true, _, true) => "Confirmed. Save the permissions again.",
                    _ => return None,
                };
                Some(view! { <Alert kind=AlertKind::Success message=text.to_owned() /> })
            }}</div>
            <Button button_type="submit" disabled=blocked>{move || if busy.get() { "Saving…" } else { "Save permissions" }}</Button>
        </form>
        <ReauthenticateDialog id="machine-permissions-reauth" error_id="machine-permissions-reauth-error" open=reauth verified=move |()| {
            confirmed.set(true);
        } />
    </section> }
}
