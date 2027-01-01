//! The machines of an application: programs that sign in by themselves.
//!
//! Flow Overview: the list searches by name or ID and leads to one machine. Adding one shows its
//! secret once and then opens its page, which has everything else. A search becomes part of a
//! request address and so of logs; a secret in the search field is refused here and never sent.

mod create;
mod detail;
mod lifecycle;
mod permissions;
mod secrets;
mod setup;

pub(crate) use detail::MachinePage;

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, DateTime, EntityHeader, Icon, IconName, MetaItem, PageCursor,
        Pager, StatusBadge, StatusTone, icon_size,
    },
    features::{
        machines::{
            client,
            types::{Machine, holds_secret},
        },
        oauth::paths::ApplicationPaths,
    },
    routes::oauth::common::{
        EmptyState, FormError, INPUT, LABEL, Loading, SECONDARY, application_context, error_message,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Permissions that a card names before it only counts the rest.
const NAMED: usize = 5;

/// What the operator can do about a refused change. Codes of the machine endpoints come with a
/// text of the server that is made for this page.
fn machine_error(error: &AppError) -> String {
    match error {
        AppError::Throttled(_) => "Too many changes. Wait a few minutes and try again.".to_owned(),
        error => error_message(error),
    }
}

/// Whether a request may have worked although no answer says so.
fn unanswered(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Timeout(_)
            | AppError::Network(_)
            | AppError::Parse(_)
            | AppError::Http {
                status: 502..=504,
                ..
            }
    )
}

/// Lists the machines and offers to add one.
#[component]
pub(crate) fn MachinesPage() -> impl IntoView {
    let Some(context) = application_context() else {
        return view! { <Alert kind=AlertKind::Error message="Application unavailable.".to_owned() /> }.into_any();
    };
    let paused = context.application.disabled_at.is_some();
    let paths = StoredValue::new(context.paths);
    let cursor = PageCursor::new();
    let search = RwSignal::new(String::new());
    let machines = LocalResource::new(move || {
        let (paths, search, after) = (paths.get_value(), search.get(), cursor.after());
        async move { client::list(&paths, &search, after.as_deref()).await }
    });
    let any = RwSignal::new(false);
    Effect::new(move |_| {
        if let Some(Ok(page)) = machines.get()
            && !page.items.is_empty()
        {
            any.set(true);
        }
    });
    view! { <div class="space-y-6">
        <div class="flex flex-wrap items-center justify-between gap-4">
            <h2 class="text-xl font-semibold">"Machines"</h2>
            <div class="flex flex-wrap items-center gap-3">
                <button type="button" class=SECONDARY on:click=move |_| { cursor.restart(); machines.refetch(); }><Icon name=IconName::Refresh size=icon_size::INLINE class="text-gray-400 dark:text-gray-500" />"Refresh"</button>
                <create::AddMachineDialog paths />
            </div>
        </div>
        <p class="text-sm text-gray-500 dark:text-gray-400">"A machine is a program that signs in by itself, without a person. An example is an agent that sends metrics. Give each program its own machine, so that you can stop it alone."</p>
        <PausedNotice paused />
        <Show when=move || any.get()>
            <SearchForm on_search=Callback::new(move |text| { cursor.restart(); search.set(text); }) />
        </Show>
        <Suspense fallback=|| view! { <Loading message="Loading machines…" /> }>
            {move || match machines.get() {
                Some(Ok(page)) if cursor.nothing_listed(&page) => if search.get_untracked().is_empty() {
                    view! { <EmptyState title="No machines" message="Add one when a program needs access to your API." icon=IconName::Machine /> }.into_any()
                } else {
                    view! { <EmptyState title="Nothing found" message="No machine has this in its name, and no machine or secret has this ID." icon=IconName::Search /> }.into_any()
                },
                Some(Ok(page)) => view! {
                    <ul aria-label="Machines" class="space-y-3">{page.items.into_iter().map(|machine| view! { <MachineCard paths=paths.get_value() machine /> }).collect_view()}</ul>
                    <Pager cursor next=page.next_cursor />
                }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=machine_error(&err) /> }.into_any(),
                None => view! { <Loading message="Loading machines…" /> }.into_any(),
            }}
        </Suspense>
    </div> }.into_any()
}

/// Says why no machine gets a token while the application is paused.
#[component]
fn PausedNotice(paused: bool) -> impl IntoView {
    paused.then(|| view! {
        <Alert kind=AlertKind::Warning quiet=true message="This application is paused. Its machines get no tokens until you resume it.".to_owned() />
    })
}

#[component]
fn MachineStatus(stopped: bool) -> impl IntoView {
    if stopped {
        view! { <StatusBadge tone=StatusTone::Warning label="Stopped" /> }
    } else {
        view! { <StatusBadge tone=StatusTone::Positive label="Active" /> }
    }
}

/// The server forgets the use of a secret after 30 days, so an empty value is not "never".
#[component]
fn LastUsed(at: Option<String>) -> impl IntoView {
    match at {
        Some(at) => view! { <DateTime value=at /> }.into_any(),
        None => view! { <span>"Not in the last 30 days"</span> }.into_any(),
    }
}

/// Names a few permissions and counts the rest.
fn permissions(scopes: &[String]) -> String {
    let named = scopes.iter().take(NAMED).cloned().collect::<Vec<_>>();
    match scopes.len() {
        0 => "None".to_owned(),
        count if count > NAMED => format!("{} and {} more", named.join(", "), count - NAMED),
        _ => named.join(", "),
    }
}

#[component]
fn MachineCard(paths: ApplicationPaths, machine: Machine) -> impl IntoView {
    view! { <li>
        <A href=paths.machine(&machine.id) attr:class="block min-w-0 cursor-pointer rounded-lg border border-gray-200 bg-white p-5 hover:border-gray-400 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500 dark:hover:bg-gray-700/50">
            <EntityHeader icon=IconName::Machine navigable=true>{machine.name}</EntityHeader>
            <dl class="mt-3">
                <MetaItem icon=IconName::Info label="Status"><MachineStatus stopped=machine.disabled_at.is_some() /></MetaItem>
                <MetaItem icon=IconName::Scopes label="Permissions">{permissions(&machine.scopes)}</MetaItem>
                <MetaItem icon=IconName::Clock label="Last used"><LastUsed at=machine.last_used_at /></MetaItem>
            </dl>
        </A>
    </li> }
}

/// Searches when it is sent. Text that holds a secret stays in the field and goes nowhere.
#[component]
fn SearchForm(on_search: Callback<String>) -> impl IntoView {
    let text = RwSignal::new(String::new());
    let applied = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let wanted = text.get_untracked().trim().to_owned();
        if holds_secret(&wanted) {
            text.set(String::new());
            error.set("This looks like a secret, so it was not sent. Search for the ID in its middle, between the two dots.".to_owned());
            return;
        }
        error.set(String::new());
        applied.set(!wanted.is_empty());
        on_search.run(wanted);
    };
    view! { <form role="search" on:submit=submit class="space-y-3">
        <div class="flex flex-wrap items-end gap-3">
            <div class="min-w-0 flex-1 basis-60">
                <label for="machine-search" class=LABEL>"Search by name or ID"</label>
                <input id="machine-search" type="search" class=INPUT maxlength="255" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="machine-search-help machine-search-error"
                    prop:value=move || text.get() on:input=move |ev| text.set(event_target_value(&ev)) />
            </div>
            <Button button_type="submit">"Search"</Button>
            <Show when=move || applied.get()>
                <button type="button" class=SECONDARY on:click=move |_| { text.set(String::new()); error.set(String::new()); applied.set(false); on_search.run(String::new()); }>"Show all"</button>
            </Show>
        </div>
        <p id="machine-search-help" class="text-xs text-gray-500 dark:text-gray-400">"The ID of a secret also works. Never enter a whole secret."</p>
        <FormError id="machine-search-error" error />
    </form> }
}
