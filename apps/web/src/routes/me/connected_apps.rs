//! Self-service view of third-party applications connected to the user's Permesi Account.
//!
//! Flow Overview: Fetch server-filtered, tenant-bound grants in bounded pages.
//! Primary copy uses plain language for individuals ("What this app can access",
//! "Connected on"), while technical identifiers remain tucked behind a disclosure
//! and developer management links appear only when the server includes owner/admin
//! coordinates for that organization. Revocation uses a confirmation dialog and the
//! server rechecks session identity before permanently revoking the grant.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, CopyValue, DateTime, EmptyValue, EntityHeader, Icon, IconName, MetaItem,
        Spinner, icon_size, ui::Dialog,
    },
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{SavedGrant, SavedGrantPage},
        },
        navigation::human_scope_label,
        oauth::paths::GrantManagementLinks,
    },
    routes::oauth::common::LINK,
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Shows connected applications and lets the signed-in user revoke access one at a time.
#[component]
pub fn ConnectedAppsPage() -> impl IntoView {
    let auth = use_auth();
    let cursor = RwSignal::new(None::<String>);
    let history = RwSignal::new(Vec::<Option<String>>::new());
    let revoked_notice = RwSignal::new(String::new());
    let grants: LocalResource<Result<SavedGrantPage, AppError>> = LocalResource::new(move || {
        let after = cursor.get();
        async move {
            let result = client::list_oauth_grants(after.as_deref()).await;
            auth.reconcile_if_unauthorized(&result);
            result
        }
    });

    view! {
        <div class="space-y-6">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div class="min-w-0">
                    <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">"Connected apps"</h1>
                    <p class="mt-2 text-sm text-gray-600 dark:text-gray-300">
                        "Applications you signed in to with your Permesi Account. Review what each app can access or remove its access at any time."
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
                                            "When you use Sign in with Permesi on a third-party app, it will appear here so you can inspect or revoke its access."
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
                    Some(Err(err)) => {
                        let msg = err.friendly_message(
                            "We couldn't load your connected apps right now. Please try again in a moment.",
                        );
                        view! {
                            <div role="alert" class="rounded-lg border border-red-200 bg-white p-5 dark:border-red-900/50 dark:bg-gray-800 space-y-3">
                                <Alert kind=AlertKind::Error message=msg />
                                <button
                                    type="button"
                                    class="cursor-pointer rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-700"
                                    on:click=move |_| grants.refetch()
                                >
                                    "Try again"
                                </button>
                            </div>
                        }.into_any()
                    }
                    None => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}

/// Displays one connected app with plain-language permissions, a collapsible technical
/// identifier section, optional developer links when authorized, and revoke confirmation.
#[component]
fn GrantCard(
    grant: SavedGrant,
    refresh: LocalResource<Result<SavedGrantPage, AppError>>,
    revoked_notice: RwSignal<String>,
) -> impl IntoView {
    let auth = use_auth();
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
                Err(AppError::Http { status: 401, .. }) => {
                    open.set(false);
                    auth.reconcile_session_after_refusal();
                }
                Err(err) => error.set(err.friendly_message(
                    "We couldn't revoke app access right now. Please try again in a moment.",
                )),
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
    let client_id_for_details = grant.client_id;
    view! {
        <article class="min-w-0 rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex flex-wrap items-start justify-between gap-4">
                <div class="min-w-0 flex-1 space-y-1">
                    <EntityHeader icon=IconName::ConnectedApps>{grant.client_name}</EntityHeader>
                    <p class="pt-1 text-xs text-gray-500 dark:text-gray-400">
                        "Connected via Sign in with Permesi"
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
                        <MetaItem icon=IconName::Calendar label="Connected">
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
                <p class="text-xs font-medium uppercase tracking-wide text-gray-500 dark:text-gray-400">
                    "What this app can access"
                </p>
                <p class="mt-1.5 text-xs text-gray-600 dark:text-gray-300">
                    "Every approved connection receives your account ID (sub) in issued tokens."
                </p>
                {if scopes_empty {
                    view! { <div class="mt-2"><EmptyValue text="None" /></div> }.into_any()
                } else {
                    view! {
                        <ul class="mt-2 space-y-2">
                            {grant.scopes.into_iter().map(|scope| {
                                if let Some((title, description)) = human_scope_label(&scope) {
                                    view! {
                                        <li class="min-w-0 rounded-md border border-gray-200 bg-gray-50 px-3 py-2 text-xs text-gray-800 dark:border-gray-700 dark:bg-gray-900/50 dark:text-gray-200">
                                            <div class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                                                <span class="font-medium text-gray-900 dark:text-white">{title}</span>
                                                <code class="text-[11px] text-gray-500 dark:text-gray-400">{scope}</code>
                                            </div>
                                            <p class="mt-0.5 text-gray-600 dark:text-gray-300">{description}</p>
                                        </li>
                                    }.into_any()
                                } else {
                                    view! {
                                        <li class="min-w-0 rounded-md border border-gray-200 px-3 py-2 text-xs text-gray-700 dark:border-gray-700 dark:text-gray-300">
                                            <code class="break-words font-mono text-gray-900 dark:text-white">{scope}</code>
                                            <span class="ml-2 text-gray-500 dark:text-gray-400">"(application-specific permission)"</span>
                                        </li>
                                    }.into_any()
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any()
                }}
            </div>

            <details class="mt-4 border-t border-gray-100 pt-3 dark:border-gray-700">
                <summary class="cursor-pointer rounded text-xs font-medium text-gray-500 hover:text-gray-800 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-400 dark:hover:text-gray-200">
                    "Technical details"
                </summary>
                <dl class="mt-3 min-w-0">
                    <MetaItem icon=IconName::Identifier label="Client ID">
                        <CopyValue value=client_id_for_details label="client ID" compact=true />
                    </MetaItem>
                </dl>
            </details>

            <Dialog id=format!("revoke-oauth-grant-{}", grant.id) title="Revoke application access" icon=IconName::Unlink open=open busy=revoke.pending()>
                <form class="space-y-4" on:submit=move |event| {
                    event.prevent_default();
                    if !revoke.pending().get_untracked() { revoke.dispatch(()); }
                }>
                    <p class="text-sm text-gray-700 dark:text-gray-200">
                        {format!("Remove access for {client_name}?")}
                    </p>
                    <p class="text-sm text-gray-600 dark:text-gray-300">
                        "This removes saved approval and stops future refreshes for this connection. Permesi stops sharing profile data immediately, though apps that verify tokens offline may keep accepting already-issued tokens until they expire. The app will ask for your approval again if you sign in later."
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
