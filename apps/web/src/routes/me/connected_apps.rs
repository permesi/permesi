//! Self-service view of OAuth consent granted by the current user.
//!
//! Flow Overview: Fetch server-filtered, tenant-bound grants in bounded pages.
//! Revocation uses a dedicated confirmation dialog and the server rechecks
//! session identity before permanently changing the grant. Contextual management
//! links appear only when the server includes owner/admin coordinates for the
//! grant's organization; browser state never selects a user, organization, role,
//! or extra scope.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, CopyValue, DateTime, EmptyValue, EntityHeader, Icon, IconName, MetaItem,
        Spinner, icon_size, ui::Dialog,
    },
    features::{
        me::{
            client,
            types::{SavedGrant, SavedGrantPage},
        },
        oauth::paths::GrantManagementLinks,
    },
    routes::oauth::common::LINK,
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Shows active saved grants and lets the current user revoke one at a time.
#[component]
pub fn ConnectedAppsPage() -> impl IntoView {
    let cursor = RwSignal::new(None::<String>);
    let history = RwSignal::new(Vec::<Option<String>>::new());
    let revoked_notice = RwSignal::new(String::new());
    let grants: LocalResource<Result<SavedGrantPage, AppError>> = LocalResource::new(move || {
        let after = cursor.get();
        async move { client::list_oauth_grants(after.as_deref()).await }
    });

    view! {
        <div class="space-y-6">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div class="min-w-0">
                    <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">"Connected apps"</h1>
                    <p class="mt-2 text-sm text-gray-600 dark:text-gray-300">
                        "Review the OAuth access you granted to applications in each organization. Revoking a grant stops future token refreshes and code redemptions for that client."
                    </p>
                </div>
                <button type="button" on:click=move |_| { revoked_notice.set(String::new()); grants.refetch(); }
                    class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-800">
                    <Icon name=IconName::Refresh size=icon_size::INLINE />"Refresh"
                </button>
            </div>
            <div aria-live="polite">
                {move || {
                    let msg = revoked_notice.get();
                    (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=msg /> })
                }}
            </div>
            <Suspense fallback=|| view! { <Spinner /> }>
                {move || match grants.get() {
                    Some(Ok(page)) => {
                        let next_cursor = page.next_cursor.clone();
                        let has_next = next_cursor.is_some();
                        let empty = page.grants.is_empty();
                        view! {
                            <div class="space-y-4">
                                {empty.then(|| view! {
                                    <div class="rounded-lg border border-dashed border-gray-300 bg-white px-5 py-8 text-center dark:border-gray-700 dark:bg-gray-800">
                                        <Icon name=IconName::ConnectedApps size=icon_size::EMPTY class="mx-auto mb-3 text-gray-400 dark:text-gray-500" />
                                        <p class="text-sm font-medium text-gray-900 dark:text-white">
                                            "No saved application access on this page."
                                        </p>
                                        <p class="mt-1 text-sm text-gray-600 dark:text-gray-300">
                                            "Applications you authorize via OAuth will appear here so you can review granted scopes or revoke access."
                                        </p>
                                    </div>
                                })}
                                {page.grants.into_iter().map(|grant| view! {
                                    <GrantCard grant refresh=grants revoked_notice=revoked_notice />
                                }).collect_view()}
                                <Show when=move || !history.get().is_empty() || has_next>
                                    <nav aria-label="Connected apps pages" class="flex items-center gap-3">
                                        <button type="button"
                                            class="cursor-pointer rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-800"
                                            disabled=move || history.get().is_empty()
                                            on:click=move |_| {
                                                if let Some(previous) = history.get_untracked().last().cloned() {
                                                    history.update(|items| { items.pop(); });
                                                    cursor.set(previous);
                                                }
                                            }>"Previous"</button>
                                        {next_cursor.clone().map(|next| view! {
                                            <button type="button"
                                                class="cursor-pointer rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-800"
                                                on:click=move |_| {
                                                    history.update(|items| items.push(cursor.get_untracked()));
                                                    cursor.set(Some(next.clone()));
                                                }>"Next"</button>
                                        })}
                                    </nav>
                                </Show>
                            </div>
                        }.into_any()
                    }
                    Some(Err(err)) => view! {
                        <Alert kind=AlertKind::Error message=err.to_string() />
                    }.into_any(),
                    None => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}

/// Displays one exact client/organization grant, contextual management links when
/// server-authorized, and its revoke confirmation dialog.
#[component]
fn GrantCard(
    grant: SavedGrant,
    refresh: LocalResource<Result<SavedGrantPage, AppError>>,
    revoked_notice: RwSignal<String>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let id = StoredValue::new(grant.id.clone());
    let client_name = grant.client_name.clone();
    let notice_name = StoredValue::new(grant.client_name.clone());
    let links = grant.management.as_ref().and_then(|mgmt| {
        GrantManagementLinks::from_ancestry(
            &grant.organization_slug,
            &mgmt.project_slug,
            &mgmt.environment_slug,
            &mgmt.application_id,
            &grant.client_id,
        )
    });
    let revoke = Action::new_local(move |(): &()| {
        let id = id.get_value();
        async move { client::revoke_oauth_grant(&id).await }
    });
    Effect::new(move |_| {
        if let Some(result) = revoke.value().get() {
            match result {
                Ok(()) => {
                    open.set(false);
                    revoked_notice.set(format!(
                        "Revoked saved access for {}.",
                        notice_name.get_value()
                    ));
                    refresh.refetch();
                }
                Err(err) => error.set(err.to_string()),
            }
        }
    });
    let org_label = format!("{} ({})", grant.organization_name, grant.organization_slug);
    let application_name = grant.application_name.clone();
    let management = grant.management;
    let client_href = links.as_ref().map(|item| item.client.clone());
    let app_href = links.as_ref().map(|item| item.application.clone());
    let org_href = links.as_ref().map(|item| item.organization.clone());
    let project_entry = management.as_ref().zip(links.as_ref()).map(|(m, l)| {
        (
            format!("{} ({})", m.project_name, m.project_slug),
            l.project.clone(),
        )
    });
    let env_entry = management.as_ref().zip(links.as_ref()).map(|(m, l)| {
        (
            format!("{} ({})", m.environment_name, m.environment_slug),
            l.environment.clone(),
        )
    });
    let scopes_empty = grant.scopes.is_empty();
    view! {
        <article class="min-w-0 rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex flex-wrap items-start justify-between gap-4">
                <div class="min-w-0 flex-1 space-y-1">
                    <EntityHeader icon=IconName::Clients>{grant.client_name}</EntityHeader>
                    <p class="pt-1 text-xs text-gray-500 dark:text-gray-400">
                        "Active OAuth consent grant for this client"
                    </p>
                    <dl class="mt-3 min-w-0">
                        <MetaItem icon=IconName::Overview label="Application">
                            {match app_href {
                                Some(href) => view! {
                                    <A href=href attr:class=LINK>{application_name}</A>
                                }.into_any(),
                                None => view! { <span>{application_name}</span> }.into_any(),
                            }}
                        </MetaItem>
                        <MetaItem icon=IconName::Organizations label="Organization">
                            {match org_href {
                                Some(href) => view! {
                                    <A href=href attr:class=LINK>{org_label}</A>
                                }.into_any(),
                                None => view! { <span>{org_label}</span> }.into_any(),
                            }}
                        </MetaItem>
                        {project_entry.map(|(label, href)| view! {
                            <MetaItem icon=IconName::Projects label="Project">
                                <A href=href attr:class=LINK>{label}</A>
                            </MetaItem>
                        })}
                        {env_entry.map(|(label, href)| view! {
                            <MetaItem icon=IconName::Environments label="Environment">
                                <A href=href attr:class=LINK>{label}</A>
                            </MetaItem>
                        })}
                        <MetaItem icon=IconName::Identifier label="Client ID">
                            <CopyValue value=grant.client_id label="client ID" compact=true />
                        </MetaItem>
                        <MetaItem icon=IconName::Calendar label="Granted">
                            <DateTime value=grant.created_at with_time=true />
                        </MetaItem>
                    </dl>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                    {client_href.map(|href| view! {
                        <A href=href
                            attr:class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-700">
                            <Icon name=IconName::Settings size=icon_size::INLINE />
                            "Manage OAuth client"
                        </A>
                    })}
                    <button type="button"
                        class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-red-300 px-3 py-2 text-sm font-medium text-red-700 hover:bg-red-50 focus:ring-2 focus:ring-red-500 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-900/20"
                        on:click=move |_| { error.set(String::new()); open.set(true); }>
                        <Icon name=IconName::Unlink size=icon_size::INLINE />
                        "Revoke access"
                    </button>
                </div>
            </div>
            <div class="mt-4">
                <p class="text-xs font-medium uppercase tracking-wide text-gray-500 dark:text-gray-400">"Granted OAuth scopes"</p>
                <div class="mt-2 flex flex-wrap gap-2">
                    {if scopes_empty {
                        view! { <EmptyValue text="No scopes" /> }.into_any()
                    } else {
                        grant.scopes.into_iter().map(|scope| view! {
                            <span class="min-w-0 break-words rounded border border-gray-200 px-2 py-1 font-mono text-xs text-gray-600 dark:border-gray-700 dark:text-gray-300">{scope}</span>
                        }).collect_view().into_any()
                    }}
                </div>
            </div>
            <Dialog id=format!("revoke-oauth-grant-{}", grant.id) title="Revoke application access" icon=IconName::Unlink open=open busy=revoke.pending()>
                <form class="space-y-4" on:submit=move |event| {
                    event.prevent_default();
                    if !revoke.pending().get_untracked() { revoke.dispatch(()); }
                }>
                    <p class="text-sm text-gray-700 dark:text-gray-200">
                        {format!("Revoke saved access for {client_name}?")}
                    </p>
                    <p class="text-sm text-gray-600 dark:text-gray-300">
                        "This stops new code redemptions and refreshes under this consent. Already-issued access tokens remain valid until they expire."
                    </p>
                    {move || (!error.get().is_empty()).then(|| view! {
                        <Alert kind=AlertKind::Error message=error.get() />
                    })}
                    <div class="flex justify-end gap-3">
                        <button type="button" disabled=move || revoke.pending().get()
                            class="cursor-pointer rounded-lg border border-gray-300 px-4 py-2 text-sm hover:bg-gray-50 disabled:opacity-50 dark:border-gray-600 dark:hover:bg-gray-700"
                            on:click=move |_| open.set(false)>"Cancel"</button>
                        <button type="submit" disabled=move || revoke.pending().get()
                            class="cursor-pointer rounded-lg bg-red-600 px-4 py-2 text-sm font-semibold text-white hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-50">
                            {move || if revoke.pending().get() { "Revoking…" } else { "Revoke access" }}
                        </button>
                    </div>
                </form>
            </Dialog>
        </article>
    }
}
