//! The machines of an application: programs that sign in by themselves.
//!
//! Flow Overview: the list searches by name or ID and leads to one machine. Adding one shows its
//! secret once and then opens its page, which has everything else. A search becomes part of a
//! request address and so of logs; a secret in the search field is refused here and never sent.

mod create;
mod detail;
mod lifecycle;
mod permissions;
mod reading;
mod reveal;
mod secrets;
mod setup;

pub(crate) use detail::MachinePage;

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, DateTime, Icon, IconName, PageCursor, Pager, StatusBadge,
        StatusTone, icon_size,
    },
    features::{
        machines::{
            client,
            types::{Machine, Shown, holds_secret},
        },
        oauth::paths::ApplicationPaths,
    },
    routes::oauth::common::{
        EmptyState, FormError, INPUT, LABEL, Loading, SECONDARY, application_context,
        error_message, on_page_return,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Permissions that a row names before it only counts the rest.
const NAMED: usize = 2;

/// Gateways check a token without asking, and accept it for a minute after its end.
const LAST_TOKEN: &str =
    "With the standard settings, a gateway can accept the last token for up to six more minutes.";

/// What the operator can do about a refused change. Codes of the machine endpoints come with a
/// text of the server that is made for this page.
fn machine_error(error: &AppError) -> String {
    match error {
        AppError::Throttled(_) => "Too many changes. Wait a few minutes and try again.".to_owned(),
        // A browser sends a request again when its connection breaks. The first one can have made a
        // secret that nobody saw, so nobody may be led to end the one that the program uses.
        error if has_code(error, "secret_changed") => "There is a new secret. If nobody saw it, end that one, not the old one, and create another.".to_owned(),
        error if has_code(error, "two_valid_secrets") => "Two secrets already work, and there can't be a third. Close this window and look at when each was created and last used. Don't end the one that the program still uses.".to_owned(),
        error => error_message(error),
    }
}

/// Whether the server refused with this reason.
fn has_code(error: &AppError, wanted: &str) -> bool {
    matches!(error, AppError::Http { status: 409, code: Some(code), .. } if code == wanted)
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
    let shown = RwSignal::new(Shown::All);
    let machines = LocalResource::new(move || {
        let (paths, search, shown) = (paths.get_value(), search.get(), shown.get());
        let after = cursor.after();
        async move { client::list(&paths, &search, shown, after.as_deref()).await }
    });
    let any = RwSignal::new(false);
    on_page_return(move || machines.refetch());
    // The machine that the next page started after was deleted meanwhile, so the list starts again.
    Effect::new(move |_| {
        if matches!(
            machines.get(),
            Some(Err(AppError::Http { status: 400, .. }))
        ) && untrack(|| cursor.after()).is_some()
        {
            cursor.restart();
        }
    });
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
            <div class="flex flex-wrap items-start gap-x-4 gap-y-3">
                <SearchForm on_search=Callback::new(move |text| { cursor.restart(); search.set(text); }) />
                <StateChoice shown on_change=Callback::new(move |state| { cursor.restart(); shown.set(state); }) />
            </div>
        </Show>
        <Suspense fallback=|| view! { <Loading message="Loading machines…" /> }>
            {move || match machines.get() {
                Some(Ok(page)) if cursor.nothing_listed(&page) => if search.get_untracked().is_empty() && shown.get_untracked() == Shown::All {
                    view! { <EmptyState title="No machines" message="Add one when a program needs access to your API." icon=IconName::Machine /> }.into_any()
                } else {
                    view! { <EmptyState title="Nothing found" message="No machine matches. Try a part of the name, or show all machines." icon=IconName::Search /> }.into_any()
                },
                Some(Ok(page)) => view! {
                    <Machines paths=paths.get_value() machines=page.items />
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
fn permissions(scopes: &[String]) -> (String, Option<String>) {
    let named = scopes.iter().take(NAMED).cloned().collect::<Vec<_>>();
    match scopes.len() {
        0 => ("No permissions".to_owned(), None),
        count => (
            named.join(", "),
            (count > NAMED).then(|| format!("and {} more", count - NAMED)),
        ),
    }
}

const HEAD: &str = "px-4 py-2 text-left text-xs font-medium text-gray-500 dark:text-gray-400";
const CELL: &str =
    "min-w-0 text-sm text-gray-500 dark:text-gray-400 lg:table-cell lg:px-4 lg:py-2.5";

/// One line for each machine. Below the `lg` width a line becomes a small card of three lines;
/// explicit roles keep it a table for screen readers there.
#[component]
fn Machines(paths: ApplicationPaths, machines: Vec<Machine>) -> impl IntoView {
    view! { <div class="rounded-lg border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
        <table role="table" aria-label="Machines" class="block w-full table-fixed divide-gray-200 dark:divide-gray-700 lg:table lg:divide-y">
            <thead role="rowgroup" class="hidden bg-gray-50 dark:bg-gray-900/50 lg:table-header-group">
                <tr role="row">
                    <th role="columnheader" scope="col" class=format!("{HEAD} w-[32%]")>"Name"</th>
                    <th role="columnheader" scope="col" class=format!("{HEAD} w-32")>"Status"</th>
                    <th role="columnheader" scope="col" class=HEAD>"Permissions"</th>
                    <th role="columnheader" scope="col" class=format!("{HEAD} w-56")>"Last used"</th>
                </tr>
            </thead>
            <tbody role="rowgroup" class="block divide-y divide-gray-200 dark:divide-gray-700 lg:table-row-group">
                {machines.into_iter().map(|machine| view! { <MachineRow href=paths.machine(&machine.id) machine /> }).collect_view()}
            </tbody>
        </table>
    </div> }
}

/// The link of the name covers the row, so there is one link to reach with the keyboard.
#[component]
fn MachineRow(href: String, machine: Machine) -> impl IntoView {
    let all = machine.scopes.join(", ");
    let title = machine.name.clone();
    let (named, more) = permissions(&machine.scopes);
    view! { <tr role="row" class="relative flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 transition-colors hover:bg-gray-50 dark:hover:bg-gray-700/50 lg:table-row lg:p-0">
        <td role="cell" class=format!("{CELL} flex-1 font-medium")>
            <A href attr:title=title attr:class="flex min-w-0 cursor-pointer items-center gap-2 rounded text-gray-900 outline-none after:absolute after:inset-0 after:rounded hover:text-blue-600 focus-visible:after:ring-2 focus-visible:after:ring-blue-500 dark:text-white dark:hover:text-blue-400">
                <Icon name=IconName::Machine size=icon_size::INLINE class="shrink-0 text-gray-400 dark:text-gray-500" />
                <span class="min-w-0 truncate">{machine.name}</span>
            </A>
        </td>
        <td role="cell" class=CELL><MachineStatus stopped=machine.disabled_at.is_some() /></td>
        <td role="cell" class=format!("{CELL} basis-full") title=all>
            <span class="flex min-w-0 gap-1"><span class="min-w-0 truncate">{named}</span>{more.map(|more| view! { <span class="shrink-0">{more}</span> })}</span>
        </td>
        <td role="cell" class=format!("{CELL} basis-full lg:whitespace-nowrap")>
            <span class="lg:hidden">"Last used: "</span><LastUsed at=machine.last_used_at />
        </td>
    </tr> }
}

/// Chooses between all machines and those with one state.
#[component]
fn StateChoice(shown: RwSignal<Shown>, on_change: Callback<Shown>) -> impl IntoView {
    view! { <div class="w-full sm:w-40">
        <label for="machine-state" class=LABEL>"Show"</label>
        <select id="machine-state" class=format!("cursor-pointer {INPUT}") on:change=move |ev| on_change.run(Shown::from_state(&event_target_value(&ev)))>
            {[(Shown::All, "All"), (Shown::Active, "Active"), (Shown::Stopped, "Stopped")].into_iter().map(|(choice, label)| view! {
                <option value=choice.state() selected=move || shown.get() == choice>{label}</option>
            }).collect_view()}
        </select>
    </div> }
}

/// Searches when it is sent. Text that holds a secret is taken out of the field and goes nowhere.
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
    view! { <form role="search" on:submit=submit class="min-w-0 flex-1 basis-72 space-y-3">
        <div class="flex flex-wrap items-end gap-3">
            <div class="min-w-0 flex-1 basis-60">
                <label for="machine-search" class=LABEL>"Search by name or ID"</label>
                <input id="machine-search" type="search" class=INPUT maxlength="255" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="machine-search-help machine-search-error"
                    prop:value=move || text.get() on:input=move |ev| text.set(event_target_value(&ev)) />
            </div>
            <Button button_type="submit">"Search"</Button>
            <Show when=move || applied.get()>
                <button type="button" class=SECONDARY on:click=move |_| { text.set(String::new()); error.set(String::new()); applied.set(false); on_search.run(String::new()); }>"Clear"</button>
            </Show>
        </div>
        <p id="machine-search-help" class="text-xs text-gray-500 dark:text-gray-400">"The ID of a secret also works. Never enter a whole secret."</p>
        <FormError id="machine-search-error" error />
    </form> }
}
