//! Sign-in activity pages: the account's own, one organization's and the whole platform's.
//!
//! Flow Overview: each page mounts [`ActivityList`] for its source. Filters live in the page
//! address, so a view can be linked to and the back button works; changing them starts again
//! at the newest records. Guards here only decide what to show. The server authorizes reads.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Breadcrumb, BreadcrumbItem, DateTime, Icon, IconName, MetaItem, Spinner,
        StatusBadge, StatusTone, icon_size,
    },
    features::{
        activity::{self, Entry, Filters, OUTCOMES, Page, Source},
        auth::{RequireAdmin, state::use_auth},
    },
    routes::{oauth::common::SECONDARY, paths},
};
use leptos::prelude::*;
use leptos_router::{
    NavigateOptions,
    components::A,
    hooks::{use_location, use_navigate, use_params_map, use_query_map},
};

const INPUT: &str = "block w-full rounded-lg border border-gray-300 bg-white p-2 text-sm text-gray-900 focus:border-blue-500 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-900 dark:text-white";
const LINK: &str = "cursor-pointer rounded underline decoration-gray-400 underline-offset-2 hover:text-blue-600 focus-visible:ring-2 focus-visible:ring-blue-500 dark:hover:text-blue-400";

/// The account's own recent activity, shown below its active sessions.
#[component]
pub(crate) fn MyActivitySection() -> impl IntoView {
    view! {
        <section aria-labelledby="recent-activity-heading" class="border border-gray-200 dark:border-gray-700 rounded-lg overflow-hidden bg-white dark:bg-gray-800">
            <div class="px-6 py-3 bg-gray-50 dark:bg-gray-900/50 border-b border-gray-200 dark:border-gray-700">
                <h2 id="recent-activity-heading" class="text-lg font-medium text-gray-900 dark:text-white">
                    "Recent activity"
                </h2>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                    "Sign-ins and security changes on your account. If you don't recognize one, change your password and sign out your other sessions."
                </p>
            </div>
            <div class="p-6">
                <ActivityList source=Source::Mine filters=Signal::stored(Filters::default()) />
            </div>
        </section>
    }
}

/// Everything recorded on the platform, for elevated operators.
#[component]
pub(crate) fn AdminActivityPage() -> impl IntoView {
    view! { <RequireAdmin children=move || view! {
        <FilteredActivity
            source=Source::Platform
            title="Sign-in activity"
            description="Sign-ins, refused attempts, password resets and revoked access for every account."
        />
    } /> }
}

/// Sign-ins to one organization's applications, for its owners and admins.
#[component]
pub(crate) fn OrgActivityPage() -> impl IntoView {
    let params = use_params_map();
    let slug = Memo::new(move |_| params.read().get("slug").unwrap_or_default());
    view! {
        <For each=move || [slug.get()] key=|slug| slug.clone() children=move |slug| view! {
            <div class="space-y-6">
                <Breadcrumb items=vec![
                    BreadcrumbItem::link("Organizations", paths::ORGS),
                    BreadcrumbItem::link(slug.clone(), paths::org_detail(&slug)),
                    BreadcrumbItem::current("Sign-in activity"),
                ] />
                <FilteredActivity
                    source=Source::Organization(slug)
                    title="Sign-in activity"
                    description="Sign-ins to this organization's applications. Other sign-ins of these people stay private, and you see an email address only if they share it with the application."
                />
            </div>
        } />
    }
}

/// A titled list with filters taken from the page address.
#[component]
fn FilteredActivity(
    source: Source,
    title: &'static str,
    description: &'static str,
) -> impl IntoView {
    let query = use_query_map();
    let filters = Memo::new(move |_| {
        let query = query.read();
        Filters::from_lookup(|name| query.get(name))
    });
    view! {
        <section class="space-y-6 text-gray-900 dark:text-white" aria-label=title>
            <div>
                <h1 class="text-2xl font-semibold">{title}</h1>
                <p class="text-sm text-gray-500 dark:text-gray-400">{description}</p>
            </div>
            <FilterForm filters />
            <div class="rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800">
                <ActivityList source filters=filters.into() />
            </div>
        </section>
    }
}

/// Edits outcome and dates. Account and application come from links in the list, because
/// people do not know their IDs.
#[component]
fn FilterForm(filters: Memo<Filters>) -> impl IntoView {
    let outcome = NodeRef::<leptos::html::Select>::new();
    let from = NodeRef::<leptos::html::Input>::new();
    let to = NodeRef::<leptos::html::Input>::new();
    let navigate = use_navigate();
    let location = use_location();
    let go = StoredValue::new(move |filters: Filters| {
        let path = location.pathname.get_untracked();
        navigate(
            &format!("{path}{}", filters.query(None)),
            NavigateOptions::default(),
        );
    });
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let current = filters.get_untracked();
        go.with_value(|go| {
            go(Filters {
                outcome: outcome
                    .get_untracked()
                    .map_or_default(|input| input.value()),
                from: from.get_untracked().map_or_default(|input| input.value()),
                to: to.get_untracked().map_or_default(|input| input.value()),
                ..current
            });
        });
    };
    view! {
        <form on:submit=submit class="flex flex-wrap items-end gap-4" aria-label="Filter activity">
            <div class="w-full sm:w-48">
                <label for="activity-outcome" class="mb-1 block text-sm font-medium">"Outcome"</label>
                <select id="activity-outcome" node_ref=outcome class=INPUT prop:value=move || filters.get().outcome>
                    <option value="">"Any outcome"</option>
                    {OUTCOMES.into_iter().map(|(value, label)| view! {
                        <option value=value selected=move || filters.get().outcome == value>{label}</option>
                    }).collect_view()}
                </select>
            </div>
            <div class="w-full sm:w-44">
                <label for="activity-from" class="mb-1 block text-sm font-medium">"From (UTC)"</label>
                <input id="activity-from" type="date" node_ref=from class=INPUT prop:value=move || filters.get().from />
            </div>
            <div class="w-full sm:w-44">
                <label for="activity-to" class="mb-1 block text-sm font-medium">"To (UTC)"</label>
                <input id="activity-to" type="date" node_ref=to class=INPUT prop:value=move || filters.get().to />
            </div>
            <button type="submit" class=SECONDARY>"Apply"</button>
            <Show when=move || !filters.get().is_empty()>
                <button type="button" class=SECONDARY on:click=move |_| go.with_value(|go| go(Filters::default()))>
                    "Clear filters"
                </button>
            </Show>
            {move || {
                let filters = filters.get();
                let narrowed = match (filters.account.is_empty(), filters.application.is_empty()) {
                    (true, true) => return None,
                    (false, true) => "Showing one account.",
                    (true, false) => "Showing one application.",
                    (false, false) => "Showing one account in one application.",
                };
                Some(view! { <p class="w-full text-sm text-gray-600 dark:text-gray-300" role="status">{narrowed}</p> })
            }}
        </form>
    }
}

/// Reads and pages through one source. New filters or another account start at the first page.
#[component]
fn ActivityList(source: Source, filters: Signal<Filters>) -> impl IntoView {
    let auth = use_auth();
    // Cursors of the pages before the current one; the last is the current page's own.
    let cursors = RwSignal::new(Vec::<String>::new());
    let identity = Memo::new(move |_| auth.session.get().map(|session| session.user_id));
    let view_key = Memo::new(move |_| (filters.get(), identity.get()));
    let shown = StoredValue::new(view_key.get_untracked());
    let filterable = source != Source::Mine;
    let data: LocalResource<Result<Page, AppError>> = LocalResource::new(move || {
        let source = source.clone();
        let key = view_key.get();
        // A cursor belongs to the list it came from.
        if shown.get_value() != key {
            shown.set_value(key.clone());
            cursors.set(Vec::new());
        }
        let after = cursors.get().last().cloned();
        async move {
            let result = activity::load(&source, &key.0, after.as_deref()).await;
            auth.reconcile_if_unauthorized(&result);
            result
        }
    });
    let refresh = move |_| {
        cursors.set(Vec::new());
        data.refetch();
    };
    view! {
        <div class="space-y-4">
            <Suspense fallback=move || view! { <Spinner /> }>
                {move || match data.get() {
                    Some(Ok(page)) if page.items.is_empty() => view! {
                        <p class="text-sm text-gray-500 dark:text-gray-400">"No activity found."</p>
                    }.into_any(),
                    Some(Ok(page)) => view! {
                        <ul class="divide-y divide-gray-200 dark:divide-gray-700" aria-label="Activity">
                            {page.items.into_iter().map(|entry| view! {
                                <EntryRow entry filters filterable />
                            }).collect_view()}
                        </ul>
                        {page.next_cursor.map(|cursor| view! {
                            <button type="button" class=SECONDARY on:click=move |_| cursors.update(|all| all.push(cursor.clone()))>
                                "Older"
                            </button>
                        })}
                    }.into_any(),
                    Some(Err(error)) => view! {
                        <div role="alert">
                            <Alert kind=AlertKind::Error message=error_message(&error) />
                        </div>
                    }.into_any(),
                    None => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>
            <div class="flex flex-wrap gap-3">
                <Show when=move || !cursors.get().is_empty()>
                    <button type="button" class=SECONDARY on:click=move |_| cursors.update(|all| { all.pop(); })>
                        "Newer"
                    </button>
                </Show>
                <button type="button" class=SECONDARY on:click=refresh>
                    <Icon name=IconName::Refresh size=icon_size::INLINE />
                    "Refresh"
                </button>
            </div>
            <p class="text-xs text-gray-500 dark:text-gray-400">
                "Records are deleted automatically after a limited time."
            </p>
        </div>
    }
}

fn error_message(error: &AppError) -> String {
    match error {
        AppError::Http { status: 400, .. } => {
            "This filter or page is not valid any more. Clear the filters or refresh.".to_owned()
        }
        AppError::Http { status: 404, .. } => {
            "Only owners and admins of this organization can see its activity.".to_owned()
        }
        error => error.friendly_message(
            "We couldn't load the activity right now. Please try again in a moment.",
        ),
    }
}

/// One record. Accounts and applications link to the same list narrowed to them.
#[component]
fn EntryRow(entry: Entry, filters: Signal<Filters>, filterable: bool) -> impl IntoView {
    let tone = match entry.outcome.as_str() {
        "success" => StatusTone::Positive,
        "failed" => StatusTone::Danger,
        "second_factor_required" => StatusTone::Warning,
        _ => StatusTone::Neutral,
    };
    let title = entry.title();
    let badge = entry.outcome_label();
    let attempts = entry.attempts;
    let account = entry.account.map(|account| {
        let label = account.email.unwrap_or_else(|| account.id.clone());
        let href = Filters {
            account: account.id,
            ..filters.get_untracked()
        }
        .query(None);
        view! { <A href attr:class=LINK>{label}</A> }
    });
    let unknown = filterable && account.is_none();
    let application = entry.application.map(|application| {
        let label = format!("{} ({})", application.name, application.organization_name);
        if filterable {
            let href = Filters {
                application: application.id,
                ..filters.get_untracked()
            }
            .query(None);
            view! { <A href attr:class=LINK>{label}</A> }.into_any()
        } else {
            label.into_any()
        }
    });
    view! {
        <li class="space-y-2 py-4 first:pt-0 last:pb-0">
            <div class="flex flex-wrap items-center gap-2">
                <p class="min-w-0 break-words text-sm font-medium text-gray-900 dark:text-white">{title}</p>
                <StatusBadge tone label=badge />
            </div>
            <dl class="min-w-0">
                <MetaItem icon=IconName::Clock label="Time"><DateTime value=entry.created_at with_time=true /></MetaItem>
                {(attempts > 1).then(|| view! {
                    <MetaItem icon=IconName::Info label="Attempts">
                        {attempts}" in this hour, the last at "<DateTime value=entry.last_at with_time=true />
                    </MetaItem>
                })}
                {account.map(|account| view! { <MetaItem icon=IconName::Person label="Account">{account}</MetaItem> })}
                {unknown.then(|| view! { <MetaItem icon=IconName::Person label="Account">"Unknown"</MetaItem> })}
                {application.map(|application| view! { <MetaItem icon=IconName::ConnectedApps label="Application">{application}</MetaItem> })}
                {entry.ip_address.map(|ip| view! { <MetaItem icon=IconName::Globe label="IP address" mono=true>{ip}</MetaItem> })}
                {entry.country.map(|country| view! { <MetaItem icon=IconName::Globe label="Country">{country}</MetaItem> })}
            </dl>
        </li>
    }
}
