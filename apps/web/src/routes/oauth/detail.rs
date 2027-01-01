//! Public client detail and configuration editors.
//!
//! Flow Overview: load registration, redirect/scopes allow-lists and registry via
//! existing GETs; retain drafts on failure; replace one allow-list per explicit save.
//! Disabling/deleting are confirmed because they revoke stored authority permanently.

use super::common::{
    CARD, DESTRUCTIVE, FormError, INPUT, LABEL, LINK, Loading, ResourceParams, SECONDARY,
    application_context, error_message, on_page_return,
};
use super::outdated::{Changed, follow_reads, outdated_list, unanswered};
use super::reauth::{ReauthenticateDialog, needs_reauthentication};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, CopyValue, DateTime, DraftBadge, EntityHeader, Icon, IconName,
        MetaItem, StatusBadge, StatusTone, UnsavedChangesBanner, icon_size, ui::Dialog,
        use_unsaved_changes_guard,
    },
    features::oauth::{
        client,
        model::{
            DraftItemState, ScopeDraftState, add_redirect, diff_draft_list, diff_scopes,
            redirect_selection_matches, restore_draft_item, scope_draft_state,
            scope_selection_matches, toggle_scope,
        },
        paths::ApplicationPaths,
        scope::{ApplicationScopeParts, scope_assignment_groups, unavailable_scopes},
        types::{ClientResponse, ClientScopesRequest, PatchClientRequest, ScopeResponse},
    },
};
use leptos::prelude::*;
use leptos_router::{
    components::A,
    hooks::{use_navigate, use_params},
};

/// Loads all editable client configuration scoped by the public route identifier.
#[component]
pub fn ClientDetailPage() -> impl IntoView {
    let Some(context) = application_context() else {
        return view! { <Alert kind=AlertKind::Error message="Application unavailable.".to_owned() /> }.into_any();
    };
    let path = context.paths;
    let fetch_path = path.clone();
    let params = use_params::<ResourceParams>();
    let data = LocalResource::new(move || {
        let path = fetch_path.clone();
        let id = params
            .get()
            .ok()
            .and_then(|value| value.client_id)
            .unwrap_or_default();
        async move {
            if id.is_empty() {
                return Err(AppError::Config("Missing client ID.".to_owned()));
            }
            let registration = client::get_client(&path, &id).await?;
            let redirects = client::get_redirects(&path, &id).await?;
            let allowed = client::get_client_scopes(&path, &id).await?;
            let registry = client::list_scopes(&path).await?;
            Ok((registration, redirects, allowed, registry))
        }
    });
    view! { <div class="space-y-6"><A href=path.clients() attr:class=LINK>"← OAuth clients"</A>
        <Suspense fallback=|| view! { <Loading message="Loading OAuth client…" /> }>
            {move || match data.get() {
                Some(Ok((registration, redirects, allowed, registry))) => view! { <ClientConfiguration paths=path.clone() registration=registration redirects=redirects allowed=allowed registry=registry /> }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                None => view! { <Loading message="Loading OAuth client…" /> }.into_any(),
            }}
        </Suspense>
    </div> }.into_any()
}

/// Mounts independent configuration drafts; lifecycle/name saves preserve sibling drafts.
/// Registers a browser unload guard whenever any configuration section holds unsaved edits.
#[component]
fn ClientConfiguration(
    paths: ApplicationPaths,
    registration: ClientResponse,
    redirects: Vec<String>,
    allowed: Vec<String>,
    registry: Vec<ScopeResponse>,
) -> impl IntoView {
    let id = registration.client_id.clone();
    let client = RwSignal::new(registration);
    let credential_paths = paths.clone();
    let copy_id = id.clone();
    let name_dirty = RwSignal::new(false);
    let redirects_dirty = RwSignal::new(false);
    let scopes_dirty = RwSignal::new(false);
    let address_dirty = RwSignal::new(false);
    let any_dirty = Signal::derive(move || {
        name_dirty.get() || redirects_dirty.get() || scopes_dirty.get() || address_dirty.get()
    });
    use_unsaved_changes_guard(any_dirty);
    view! { <div class="space-y-6">
        <div class=CARD><EntityHeader icon=IconName::Clients>{move || client.get().name}</EntityHeader>
            <dl class="mt-3">
                <MetaItem icon=IconName::Identifier label="Client ID"><CopyValue value=copy_id label="client ID" /></MetaItem>
                <MetaItem icon=IconName::Clients label="Type">{move || client.get().client_type.label()}</MetaItem>
                <MetaItem icon=IconName::Info label="Status">{move || {
                    let current = client.get();
                    let tone = if current.disabled_at.is_some() {
                        StatusTone::Danger
                    } else {
                        StatusTone::Positive
                    };
                    view! { <StatusBadge tone=tone label=current.status() /> }
                }}</MetaItem>
                <MetaItem icon=IconName::Calendar label="Created">{move || view! { <DateTime value=client.get().created_at /> }}</MetaItem>
            </dl>
            <Show when=move || any_dirty.get()>
                <p role="status" class="mt-4 inline-flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-950 dark:border-amber-700/70 dark:bg-amber-950/40 dark:text-amber-100">
                    <Icon name=IconName::Warning size=icon_size::INLINE class="text-amber-700 dark:text-amber-300" />
                    "You have unsaved configuration changes below. Leaving this page will discard them."
                </p>
            </Show>
        </div>
        <ClientSettings paths=paths.clone() client=client dirty_out=name_dirty />
        <Show when=move || client.get().client_type == crate::features::oauth::types::ClientType::Confidential>
            <super::credentials::CredentialSection paths=credential_paths.clone() registration=client />
        </Show>
        <RedirectEditor paths=paths.clone() id=id.clone() initial=redirects dirty_out=redirects_dirty />
        <ScopeAssignment paths=paths.clone() id=id initial=allowed registry=registry dirty_out=scopes_dirty />
        <super::sign_out_address::SignOutAddress paths=paths.clone() client=client dirty_out=address_dirty />
        <ClientLifecycle paths=paths client=client />
    </div> }
}

/// Updates the display name without changing immutable identifiers or client type.
#[component]
fn ClientSettings(
    paths: ApplicationPaths,
    client: RwSignal<ClientResponse>,
    dirty_out: RwSignal<bool>,
) -> impl IntoView {
    let paths = StoredValue::new(paths);
    let id = StoredValue::new(client.get_untracked().client_id);
    let name = RwSignal::new(client.get_untracked().name);
    let error = RwSignal::new(String::new());
    let message = RwSignal::new(String::new());
    let dirty = Signal::derive(move || name.get().trim() != client.get().name);
    Effect::new(move |_| dirty_out.set(dirty.get()));
    let save = Action::new_local(move |name: &String| {
        let path = paths.get_value();
        let id = id.get_value();
        let name = name.clone();
        async move {
            client::patch_client(
                &path,
                &id,
                &PatchClientRequest {
                    name: Some(name),
                    ..PatchClientRequest::default()
                },
            )
            .await
        }
    });
    Effect::new(move |_| {
        if let Some(result) = save.value().get() {
            match result {
                Ok(value) => {
                    name.set(value.name.clone());
                    client.set(value);
                    message.set("Client name saved.".to_owned());
                    error.set(String::new());
                }
                Err(err) => error.set(error_message(&err)),
            }
        }
    });
    view! { <section class=CARD aria-labelledby="client-settings-heading"><h3 id="client-settings-heading" class="mb-4 text-lg font-medium">"Client name"</h3>
        <form class="space-y-4" on:submit=move |ev| { ev.prevent_default(); if save.pending().get_untracked() || !dirty.get_untracked() { return; } error.set(String::new()); message.set(String::new()); save.dispatch(name.get_untracked().trim().to_owned()); }>
            <div>
                <label for="client-edit-name" class=LABEL>"Name"</label>
                <input id="client-edit-name" required maxlength="255" class=INPUT prop:value=move || name.get() disabled=move || save.pending().get() aria-describedby="client-settings-error" on:input=move |ev| { name.set(event_target_value(&ev)); message.set(String::new()); } />
            </div>
            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(|| "name modified".to_owned())
                busy=save.pending()
                on_discard=Callback::new(move |()| {
                    name.set(client.get_untracked().name);
                    error.set(String::new());
                    message.set(String::new());
                })
            />
            <FormError id="client-settings-error" error=error />
            <div aria-live="polite">{move || {
                let value = message.get();
                (!value.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=value /> })
            }}</div>
            <Button button_type="submit" disabled=Signal::derive(move || save.pending().get() || !dirty.get() || name.get().trim().is_empty())>{move || if save.pending().get() { "Saving…" } else { "Save Name" }}</Button>
        </form>
    </section> }
}

/// Stages additions/removals with explicit persisted vs. pending status and saves the
/// full URI list atomically; failures preserve every draft byte.
#[component]
fn RedirectEditor(
    paths: ApplicationPaths,
    id: String,
    initial: Vec<String>,
    dirty_out: RwSignal<bool>,
) -> impl IntoView {
    let path = StoredValue::new(paths);
    let id = StoredValue::new(id);
    let saved = RwSignal::new(initial.clone());
    let values = RwSignal::new(initial);
    let candidate = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let message = RwSignal::new(String::new());
    let reauth = RwSignal::new(false);
    let diff = Memo::new(move |_| diff_draft_list(&saved.get(), &values.get()));
    let dirty = Signal::derive(move || diff.get().1.has_changes());
    Effect::new(move |_| dirty_out.set(dirty.get()));
    let save = Action::new_local(move |values: &Vec<String>| {
        let path = path.get_value();
        let id = id.get_value();
        let values = values.clone();
        async move { client::replace_redirects(&path, &id, values).await }
    });
    Effect::new(move |_| {
        if let Some(result) = save.value().get() {
            match result {
                Ok(result) => {
                    saved.set(result.clone());
                    values.set(result);
                    error.set(String::new());
                    message.set("Redirect URIs saved.".to_owned());
                }
                Err(err) if needs_reauthentication(&err) => reauth.set(true),
                Err(err) => error.set(error_message(&err)),
            }
        }
    });
    view! { <section class=CARD aria-labelledby="redirect-heading"><h3 id="redirect-heading" class="text-lg font-medium">"Redirect URIs"</h3>
        <p class="my-3 text-sm text-gray-500 dark:text-gray-400">"Exact matching applies. Use HTTPS; public clients may use HTTP with 127.0.0.1 or [::1]. Wildcards and fragments are rejected. Adding or removing URIs updates a local draft until you click Save Redirect URIs."</p>
        <fieldset disabled=move || save.pending().get() class="space-y-4"><legend class="sr-only">"Registered redirect URIs"</legend>
            <Show when=move || diff.get().0.is_empty()><p class="text-sm text-gray-500 dark:text-gray-400">"No redirect URIs configured."</p></Show>
            <Show when=move || !saved.get().is_empty() && values.get().is_empty()>
                <p class="text-sm text-amber-800 dark:text-amber-200">"All redirect URIs are staged for removal. Saving will leave this client with no registered redirect URIs."</p>
            </Show>
            <ul class="space-y-2"><For each=move || diff.get().0 key=|entry| (entry.value.clone(), entry.state as u8) children=move |entry| {
                let uri = entry.value.clone();
                let state = entry.state;
                let target = StoredValue::new(uri.clone());
                let row_class = match state {
                    DraftItemState::Saved => "flex min-w-0 flex-wrap items-center justify-between gap-2 rounded border border-gray-200 p-3 dark:border-gray-700",
                    DraftItemState::PendingAdd => "flex min-w-0 flex-wrap items-center justify-between gap-2 rounded border border-blue-300 bg-blue-50/50 p-3 dark:border-blue-700 dark:bg-blue-950/25",
                    DraftItemState::PendingRemove => "flex min-w-0 flex-wrap items-center justify-between gap-2 rounded border border-dashed border-amber-300 bg-amber-50/50 p-3 dark:border-amber-700 dark:bg-amber-950/25",
                };
                let code_class = if state == DraftItemState::PendingRemove {
                    "min-w-0 break-all text-sm line-through opacity-75"
                } else {
                    "min-w-0 break-all text-sm"
                };
                view! { <li class=row_class>
                    <div class="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                        <code class=code_class>{uri.clone()}</code>
                        <DraftBadge state=state />
                    </div>
                    {if state == DraftItemState::PendingRemove {
                        view! {
                            <button type="button" class=SECONDARY aria-label=format!("Restore redirect URI {uri}") on:click=move |_| {
                                values.set(restore_draft_item(&values.get_untracked(), &target.get_value()));
                                error.set(String::new());
                                message.set(String::new());
                            }>"Undo removal"</button>
                        }.into_any()
                    } else {
                        view! {
                            <button type="button" class=SECONDARY aria-label=format!("Remove redirect URI {uri}") on:click=move |_| {
                                values.update(|items| items.retain(|item| item != &target.get_value()));
                                error.set(String::new());
                                message.set(String::new());
                            }>"Remove"</button>
                        }.into_any()
                    }}
                </li> }
            } /></ul>
            <form class="space-y-3" on:submit=move |ev| { ev.prevent_default(); match add_redirect(&values.get_untracked(), &candidate.get_untracked()) { Ok(result) => { values.set(result); candidate.set(String::new()); error.set(String::new()); message.set(String::new()); }, Err(err) => error.set(err.to_owned()) } }>
                <label for="redirect-uri-input" class=LABEL>"Add redirect URI"</label>
                <div class="flex flex-col gap-2 sm:flex-row sm:items-center">
                    <input id="redirect-uri-input" class=INPUT type="text" required maxlength="2048" autocomplete="off" spellcheck="false" aria-describedby="redirect-error" prop:value=move || candidate.get() on:input=move |ev| candidate.set(event_target_value(&ev)) placeholder="https://example.com/oauth/callback" />
                    <button type="submit" class=format!("shrink-0 {SECONDARY}")>"Add URI"</button>
                </div>
            </form>
        </fieldset>
        <div class="mt-4 space-y-3">
            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(move || diff.get().1.describe())
                consequence="Saving replaces the full redirect URI list and revokes existing saved user grants for this client. Navigating away discards unsaved changes."
                busy=save.pending()
                on_discard=Callback::new(move |()| {
                    values.set(saved.get_untracked());
                    candidate.set(String::new());
                    error.set(String::new());
                    message.set(String::new());
                })
            />
            <FormError id="redirect-error" error=error />
            <div aria-live="polite">{move || {
                let value = message.get();
                (!value.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=value /> })
            }}</div>
            <Button disabled=Signal::derive(move || save.pending().get() || redirect_selection_matches(&values.get(), &saved.get())) on_click=move |_| { error.set(String::new()); message.set(String::new()); save.dispatch(values.get_untracked()); }>{move || if save.pending().get() { "Saving…" } else { "Save Redirect URIs" }}</Button>
        </div>
        <ReauthenticateDialog id="redirect-reauth" error_id="redirect-reauth-error" open=reauth verified=move |()| {
            message.set("Confirmed. Save the redirect URIs again.".to_owned());
        } />
    </section> }
}

/// Configures maximum requested scopes from the server registry; no user grants are created. Only this
/// list is read again, never the page, so the drafts of the other sections stay.
#[component]
fn ScopeAssignment(
    paths: ApplicationPaths,
    id: String,
    initial: Vec<String>,
    registry: Vec<ScopeResponse>,
    dirty_out: RwSignal<bool>,
) -> impl IntoView {
    let paths = StoredValue::new(paths);
    let id = StoredValue::new(id);
    let registry = RwSignal::new(registry);
    let present = RwSignal::new(initial.clone());
    let saved = RwSignal::new(initial.clone());
    let selected = RwSignal::new(initial);
    let error = RwSignal::new(String::new());
    let message = RwSignal::new(String::new());
    let summary = Memo::new(move |_| diff_scopes(&saved.get(), &selected.get()));
    let dirty = Signal::derive(move || summary.get().has_changes());
    Effect::new(move |_| dirty_out.set(dirty.get()));
    let restart = move |scopes: Vec<String>| {
        saved.set(scopes.clone());
        selected.set(scopes);
    };
    let outdated = follow_reads(saved, selected, present.into(), restart);
    let read = Action::new_local(move |(): &()| {
        let path = paths.get_value();
        let id = id.get_value();
        async move {
            let scopes = client::get_client_scopes(&path, &id).await?;
            Ok::<_, AppError>((scopes, client::list_scopes(&path).await?))
        }
    });
    let save = Action::new_local(move |request: &ClientScopesRequest| {
        let path = paths.get_value();
        let id = id.get_value();
        let request = request.clone();
        async move { client::replace_client_scopes(&path, &id, &request).await }
    });
    on_page_return(move || {
        if !save.pending().get_untracked() {
            read.dispatch(());
        }
    });
    let refused = RwSignal::new(false);
    Effect::new(move |_| {
        if let Some(Ok((scopes, known))) = read.value().get() {
            // What still differs is said below. Nothing is left to do if somebody saved the same.
            if refused.get_untracked()
                || scope_selection_matches(&scopes, &selected.get_untracked())
            {
                error.set(String::new());
            }
            refused.set(false);
            if registry.with_untracked(|registry| *registry != known) {
                registry.set(known);
            }
            present.set(scopes);
        }
    });
    Effect::new(move |_| {
        if let Some(result) = save.value().get() {
            match result {
                Ok(result) => {
                    restart(result.clone());
                    present.set(result);
                    error.set(String::new());
                    message.set("Allowed scopes saved.".to_owned());
                }
                Err(err) => {
                    // Without an answer the change may have been made; after a conflict there is a newer list.
                    refused.set(outdated_list(&err));
                    if unanswered(&err) || outdated_list(&err) {
                        read.dispatch(());
                    }
                    error.set(error_message(&err));
                }
            }
        }
    });
    let busy = Signal::derive(move || save.pending().get() || read.pending().get());
    view! { <section class=CARD aria-labelledby="allowed-scopes-heading"><h3 id="allowed-scopes-heading" class="text-lg font-medium">"Allowed Scopes"</h3>
        <p class="my-3 text-sm text-gray-500 dark:text-gray-400">"These scopes define the maximum permissions this client may request. Actual authorization will be determined during the OAuth flow. Assigning scopes here does not grant permissions to users."</p>
        <form class="space-y-4" on:submit=move |ev| {
            ev.prevent_default();
            if busy.get_untracked() || outdated.get_untracked() {
                return;
            }
            if !unavailable_scopes(&selected.get_untracked(), &registry.get_untracked()).is_empty() {
                error.set("Remove unavailable scopes before saving.".to_owned());
                return;
            }
            error.set(String::new());
            message.set(String::new());
            save.dispatch(ClientScopesRequest {
                expected_scopes: saved.get_untracked(),
                scopes: selected.get_untracked(),
            });
        }>
            <fieldset disabled=move || save.pending().get() aria-describedby="allowed-scopes-error" class="space-y-3"><legend class="sr-only">"Application and system OAuth scopes"</legend>
                {move || scope_assignment_groups(registry.get()).into_iter().map(|group| {
                    let label = group.label().to_owned();
                    view! { <fieldset class="space-y-2"><legend class="mb-2 text-sm font-semibold">{label}</legend>
                        {group.scopes.into_iter().map(|scope| view! { <ScopeChoice scope=scope registry=registry saved=saved selected=selected message=message /> }).collect_view()}
                    </fieldset> }
                }).collect_view()}
            </fieldset>
            <UnavailableScopes selected=selected registry=registry busy=save.pending() />
            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(move || summary.get().describe())
                consequence="Saving replaces the allowed scope list and revokes existing saved user grants for this client. Navigating away discards unsaved changes."
                busy=save.pending()
                on_discard=Callback::new(move |()| {
                    restart(present.get_untracked());
                    error.set(String::new());
                    message.set(String::new());
                })
            />
            <Changed subject="client" shown=outdated now=Signal::derive(move || {
                let scopes = present.get();
                if scopes.is_empty() { "no scopes".to_owned() } else { scopes.join(", ") }
            }) />
            <FormError id="allowed-scopes-error" error=error />
            <div aria-live="polite">{move || {
                let value = message.get();
                (!value.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=value /> })
            }}</div>
            <Button button_type="submit" disabled=Signal::derive(move || busy.get() || outdated.get() || !unavailable_scopes(&selected.get(), &registry.get()).is_empty() || scope_selection_matches(&selected.get(), &saved.get()))>{move || if save.pending().get() { "Saving…" } else { "Save Allowed Scopes" }}</Button>
        </form>
    </section> }
}

/// Keeps unsupported configured values visible and removable without granting new choices.
/// Removal changes only the draft; the existing explicit Save performs revocation.
#[component]
fn UnavailableScopes(
    selected: RwSignal<Vec<String>>,
    registry: RwSignal<Vec<ScopeResponse>>,
    #[prop(into)] busy: Signal<bool>,
) -> impl IntoView {
    let values = Signal::derive(move || unavailable_scopes(&selected.get(), &registry.get()));
    view! { <Show when=move || !values.get().is_empty()>
        <div class="space-y-2 rounded-lg border border-gray-300 p-3 dark:border-gray-600">
            <p class="text-sm">"These configured scopes are unavailable. Remove them before saving. Removal takes effect only when you save."</p>
            {move || values.get().into_iter().map(|name| {
                let value = StoredValue::new(name.clone());
                view! { <div class="flex flex-wrap items-center justify-between gap-2"><code class="min-w-0 break-all text-xs">{name.clone()}</code>
                    <button type="button" class=SECONDARY aria-label=format!("Remove unavailable scope {name}") disabled=move || busy.get() on:click=move |_| selected.update(|values| values.retain(|name| name != &value.get_value()))>"Remove"</button>
                </div> }
            }).collect_view()}
        </div>
    </Show> }
}

/// Displays an action within its resource group while submitting the original token.
/// Selection remains bound to the fetched registry and grants no user authority.
#[component]
fn ScopeChoice(
    scope: ScopeResponse,
    registry: RwSignal<Vec<ScopeResponse>>,
    saved: RwSignal<Vec<String>>,
    selected: RwSignal<Vec<String>>,
    message: RwSignal<String>,
) -> impl IntoView {
    let label = ApplicationScopeParts::from_scope(&scope)
        .map_or_else(|| scope.name.clone(), |parts| parts.action.to_owned());
    let kind = scope.kind_label();
    let name = StoredValue::new(scope.name);
    let draft_state =
        Signal::derive(move || scope_draft_state(&name.get_value(), &saved.get(), &selected.get()));
    let row_class = move || match draft_state.get() {
        ScopeDraftState::PendingAdd => {
            "flex cursor-pointer items-start gap-3 rounded border border-blue-300 bg-blue-50/50 p-3 hover:bg-blue-50 dark:border-blue-700 dark:bg-blue-950/25 dark:hover:bg-blue-950/40"
        }
        ScopeDraftState::PendingRemove => {
            "flex cursor-pointer items-start gap-3 rounded border border-dashed border-amber-300 bg-amber-50/50 p-3 hover:bg-amber-50 dark:border-amber-700 dark:bg-amber-950/25 dark:hover:bg-amber-950/40"
        }
        ScopeDraftState::Saved | ScopeDraftState::Unselected => {
            "flex cursor-pointer items-start gap-3 rounded border border-gray-200 p-3 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-700"
        }
    };
    view! { <label class=row_class>
        <input type="checkbox" class="mt-1" name="allowed-oauth-scope" value=name.get_value() prop:checked=move || selected.get().contains(&name.get_value()) on:change=move |ev| { selected.update(|values| toggle_scope(values, &registry.get_untracked(), &name.get_value(), event_target_checked(&ev))); message.set(String::new()); } />
        <span class="min-w-0 flex-1">
            <span class="flex flex-wrap items-center gap-2">
                <span class="break-all text-sm font-medium">{label}</span>
                <span class="text-xs text-gray-500 dark:text-gray-400">{kind}</span>
                {move || match draft_state.get() {
                    ScopeDraftState::Saved => view! { <DraftBadge state=DraftItemState::Saved /> }.into_any(),
                    ScopeDraftState::PendingAdd => view! { <DraftBadge state=DraftItemState::PendingAdd /> }.into_any(),
                    ScopeDraftState::PendingRemove => view! { <DraftBadge state=DraftItemState::PendingRemove /> }.into_any(),
                    ScopeDraftState::Unselected => ().into_any(),
                }}
            </span>
            <code class="block break-all text-xs">{name.get_value()}</code>
            <span class="block break-words text-xs text-gray-500 dark:text-gray-400">{scope.description}</span>
            {scope.used_by_machines.then(|| view! {
                <span class="mt-1 flex items-center gap-1 text-xs text-amber-800 dark:text-amber-200"><Icon name=IconName::Machine size=14 />"A machine has this too. Your API has to check the principal_kind to tell them apart."</span>
            })}
        </span>
    </label> }
}

/// Confirms lifecycle changes; deletion requires the full public client ID.
#[component]
fn ClientLifecycle(paths: ApplicationPaths, client: RwSignal<ClientResponse>) -> impl IntoView {
    let paths = StoredValue::new(paths);
    let id = StoredValue::new(client.get_untracked().client_id);
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let delete_open = RwSignal::new(false);
    let confirmation = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let delete_error = RwSignal::new(String::new());
    let navigate = use_navigate();
    let change = Action::new_local(move |disabled: &bool| {
        let path = paths.get_value();
        let id = id.get_value();
        let disabled = *disabled;
        async move {
            client::patch_client(
                &path,
                &id,
                &PatchClientRequest {
                    disabled: Some(disabled),
                    ..PatchClientRequest::default()
                },
            )
            .await
        }
    });
    let delete = Action::new_local(move |(): &()| {
        let path = paths.get_value();
        let id = id.get_value();
        async move { client::delete_client(&path, &id).await }
    });
    Effect::new(move |_| {
        if let Some(result) = change.value().get() {
            match result {
                Ok(value) => {
                    client.set(value);
                    open.set(false);
                    error.set(String::new());
                }
                Err(err) if needs_reauthentication(&err) => {
                    open.set(false);
                    reauth.set(true);
                }
                Err(err) => error.set(error_message(&err)),
            }
        }
    });
    Effect::new(move |_| {
        if let Some(result) = delete.value().get() {
            match result {
                Ok(()) => navigate(
                    &paths.get_value().clients(),
                    leptos_router::NavigateOptions::default(),
                ),
                Err(err) => delete_error.set(error_message(&err)),
            }
        }
    });
    view! { <section class="rounded-lg border border-red-200 p-6 dark:border-red-900" aria-labelledby="danger-heading"><h3 id="danger-heading" class="text-lg font-medium">"Danger Zone"</h3>
        <p class="my-3 text-sm text-gray-500 dark:text-gray-400">"Disabling or deleting a client revokes its saved grants and credentials. Re-enabling does not restore revoked authority."</p>
        <div class="flex flex-wrap gap-3"><button type="button" class=SECONDARY disabled=Signal::derive(move || change.pending().get() || delete.pending().get()) on:click=move |_| { error.set(String::new()); open.set(true); }>{move || if client.get().disabled_at.is_some() { "Enable Client" } else { "Disable Client" }}</button><button type="button" class=DESTRUCTIVE disabled=move || change.pending().get() || delete.pending().get() on:click=move |_| { confirmation.set(String::new()); delete_error.set(String::new()); delete_open.set(true); }><Icon name=IconName::Delete size=icon_size::INLINE />"Delete Client"</button></div>
        <Dialog id="client-lifecycle" title="Change client status" open=open busy=change.pending()>
            <p class="mb-4 text-sm">{move || if client.get().disabled_at.is_some() { "Enable this client? Previously revoked grants and credentials will remain revoked." } else { "Disable this client? It becomes inactive and its saved grants and credentials are revoked." }}</p><FormError id="lifecycle-error" error=error />
            <div class="mt-4 flex justify-end gap-3"><button type="button" class=SECONDARY disabled=move || change.pending().get() on:click=move |_| open.set(false)>"Cancel"</button><Button disabled=change.pending() on_click=move |_| { change.dispatch(client.get_untracked().disabled_at.is_none()); }>{move || if change.pending().get() { "Saving…" } else { "Confirm" }}</Button></div>
        </Dialog>
        <ReauthenticateDialog id="client-reauth" error_id="client-reauth-error" open=reauth verified=move |()| open.set(true) />
        <Dialog id="client-delete" title="Delete OAuth Client" open=delete_open busy=delete.pending()>
            <form class="space-y-4" on:submit=move |ev| { ev.prevent_default(); if confirmation.get_untracked() == id.get_value() && !delete.pending().get_untracked() { delete.dispatch(()); } }>
                <p class="text-sm">"This permanently removes the client from management and revokes its saved authority. This cannot be undone."</p>
                <label for="delete-client-confirmation" class=LABEL>"Type the full client ID to confirm"</label><CopyValue value=id.get_value() label="client ID" compact=true />
                <input id="delete-client-confirmation" class=INPUT autocomplete="off" spellcheck="false" aria-describedby="delete-client-error" prop:value=move || confirmation.get() disabled=move || delete.pending().get() on:input=move |ev| confirmation.set(event_target_value(&ev)) />
                <FormError id="delete-client-error" error=delete_error />
                <div class="flex justify-end gap-3"><button type="button" class=SECONDARY disabled=move || delete.pending().get() on:click=move |_| delete_open.set(false)>"Cancel"</button><button type="submit" class=DESTRUCTIVE disabled=move || delete.pending().get() || confirmation.get() != id.get_value()>{move || if delete.pending().get() { "Deleting…" } else { "Delete Client" }}</button></div>
            </form>
        </Dialog>
    </section> }
}
