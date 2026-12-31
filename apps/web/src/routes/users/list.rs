//! Users list route guarded by the auth gate: search, order, linked providers and last login.
//!
//! Search and order are kept here and not in the page address, because a search is often an email
//! address and addresses stay in the browser history. Below the `lg` width every row turns into a
//! block with labels, so nothing scrolls sideways; explicit roles keep it a table for screen
//! readers there. Authorization remains enforced by the backend, which leaves out what somebody
//! may not see.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, DateTime, EmptyValue, Icon, IconName, Spinner, icon_size,
        ui::ProviderIcon,
    },
    features::{
        auth::RequireAdmin,
        providers,
        users::{
            client,
            types::{FoundUser, LinkedProvider, SignInSummary, UserOrder, UserPage, UserSearch},
        },
    },
    routes::{
        oauth::common::{INPUT, SECONDARY},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;
use std::collections::HashMap;

const HEAD: &str = "px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400";
const CELL: &str = "block min-w-0 break-words text-sm text-gray-500 dark:text-gray-400 lg:table-cell lg:px-6 lg:py-4";
/// Names a value where the column headings are not shown.
const CELL_LABEL: &str = "mr-2 text-xs font-medium text-gray-500 dark:text-gray-400 lg:hidden";

/// Icons of the providers by their ID. Missing ones get the common icon.
type Icons = Signal<HashMap<String, String>>;

/// Renders the users list view and fetches data on mount.
#[component]
pub fn UsersListPage() -> impl IntoView {
    view! {
        <RequireAdmin children=move || view! {
            <div class="space-y-6">
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                        "Users"
                    </h1>
                    <p class="text-sm text-gray-500 dark:text-gray-400">
                        "View and manage all registered platform users."
                    </p>
                </div>

                <UsersTable />
            </div>
        } />
    }
}

/// Loads the platform user table inside the existing administrator gate.
#[component]
fn UsersTable() -> impl IntoView {
    let wanted = RwSignal::new(UserSearch::default());
    let history = RwSignal::new(Vec::<Option<String>>::new());
    let users = LocalResource::new(move || {
        let wanted = wanted.get();
        async move { client::search_users(&wanted).await }
    });
    // The list works without them.
    let known = LocalResource::new(providers::settings);
    let icons = Signal::derive(move || {
        known
            .get()
            .and_then(Result::ok)
            .map_or_else(HashMap::new, |all| {
                all.into_iter()
                    .filter_map(|settings| {
                        let icon = settings.provider.icon()?;
                        Some((settings.provider.id, icon))
                    })
                    .collect()
            })
    });
    let restart = move |change: &dyn Fn(&mut UserSearch)| {
        history.set(Vec::new());
        wanted.update(|wanted| {
            change(wanted);
            wanted.after = None;
        });
    };
    let sign_ins = Signal::derive(move || {
        users
            .get()
            .and_then(Result::ok)
            .is_none_or(|page| page.users.iter().all(|user| user.sign_in.is_some()))
    });
    let next = Signal::derive(move || {
        users
            .get()
            .and_then(Result::ok)
            .and_then(|page| page.next_cursor)
    });
    view! {
        <div class="flex flex-wrap items-end justify-between gap-4">
            <SearchForm
                applied=Signal::derive(move || wanted.with(|wanted| wanted.search.clone()))
                on_search=Callback::new(move |search: String| restart(&|wanted| wanted.search.clone_from(&search)))
            />
            <div class="flex flex-wrap items-end gap-3">
                <Show when=move || sign_ins.get()>
                    <OrderChoice
                        order=Signal::derive(move || wanted.with(|wanted| wanted.order))
                        on_change=Callback::new(move |order| restart(&|wanted| wanted.order = order))
                    />
                </Show>
                <button type="button" class=SECONDARY on:click=move |_| restart(&|_| ())>
                    <Icon name=IconName::Refresh size=icon_size::INLINE />
                    "Refresh"
                </button>
            </div>
        </div>
        <p id="user-count" role="status" class="min-h-5 text-sm text-gray-600 dark:text-gray-300">
            {move || users.get().and_then(Result::ok).map(|page| {
                count_text(page.total, wanted.with_untracked(|wanted| !wanted.search.is_empty()))
            })}
        </p>
        <Suspense fallback=move || view! { <Waiting /> }>
            {move || match users.get() {
                Some(Ok(page)) if page.users.is_empty() => {
                    let searched = wanted.with_untracked(|wanted| !wanted.search.is_empty());
                    view! {
                        <p class="rounded-lg border border-gray-200 bg-white px-6 py-12 text-center text-sm text-gray-500 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-400">
                            {if searched {
                                "Nobody matches. Try a part of the email address or name."
                            } else {
                                "No users found."
                            }}
                        </p>
                    }.into_any()
                }
                Some(Ok(page)) => view! {
                    <Rows page icons order=wanted.with_untracked(|wanted| wanted.order) />
                }.into_any(),
                Some(Err(error)) => view! {
                    <Alert kind=AlertKind::Error message=error_message(&error) />
                }.into_any(),
                None => view! { <Waiting /> }.into_any(),
            }}
        </Suspense>
        <PageControls wanted history next />
    }
}

/// "1 user", "2 users", and "2 users match" while a search is applied.
fn count_text(total: u64, searched: bool) -> String {
    match (total, searched) {
        (1, false) => "1 user".to_owned(),
        (1, true) => "1 user matches".to_owned(),
        (total, false) => format!("{total} users"),
        (total, true) => format!("{total} users match"),
    }
}

fn error_message(error: &AppError) -> String {
    match error {
        AppError::Http { status: 400, .. } => {
            "This search or page is not valid any more. Choose Refresh to start again.".to_owned()
        }
        error => error.friendly_message(
            "We couldn't load the users right now. Please try again in a moment.",
        ),
    }
}

#[component]
fn Waiting() -> impl IntoView {
    view! { <div class="flex justify-center py-12"><Spinner /></div> }
}

/// Searches when it is sent, not with every key, because each search reads every account.
#[component]
fn SearchForm(applied: Signal<String>, on_search: Callback<String>) -> impl IntoView {
    let text = RwSignal::new(String::new());
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        on_search.run(text.get_untracked().trim().to_owned());
    };
    view! {
        <form role="search" on:submit=submit class="flex w-full flex-wrap items-end gap-3 lg:w-auto">
            <div class="min-w-0 flex-1 lg:w-80 lg:flex-none">
                <label for="user-search" class="mb-1 block text-sm font-medium text-gray-900 dark:text-white">
                    "Email or display name"
                </label>
                <input id="user-search" type="search" maxlength="255" autocomplete="off" autocapitalize="none" spellcheck="false"
                    class=INPUT prop:value=move || text.get() on:input=move |event| text.set(event_target_value(&event)) />
            </div>
            <button type="submit" class=format!("{SECONDARY} text-gray-900 dark:text-white")>
                <Icon name=IconName::Search size=icon_size::INLINE />
                "Search"
            </button>
            <Show when=move || !applied.get().is_empty()>
                <button type="button" class=format!("{SECONDARY} text-gray-900 dark:text-white") on:click=move |_| {
                    text.set(String::new());
                    on_search.run(String::new());
                }>"Clear"</button>
            </Show>
        </form>
    }
}

#[component]
fn OrderChoice(order: Signal<UserOrder>, on_change: Callback<UserOrder>) -> impl IntoView {
    view! {
        <div>
            <label for="user-order" class="mb-1 block text-sm font-medium text-gray-900 dark:text-white">"Sort by"</label>
            <select id="user-order" class=format!("{INPUT} cursor-pointer")
                on:change=move |event| on_change.run(match event_target_value(&event).as_str() {
                    "newest" => UserOrder::Newest,
                    _ => UserOrder::LastLogin,
                })>
                <option value="last_login" selected=move || order.get() == UserOrder::LastLogin>"Last login"</option>
                <option value="newest" selected=move || order.get() == UserOrder::Newest>"Newest account"</option>
            </select>
        </div>
    }
}

/// The two sign-in columns are there only if the server sent them.
#[component]
fn Rows(page: UserPage, icons: Icons, order: UserOrder) -> impl IntoView {
    let sign_ins = page.users.iter().all(|user| user.sign_in.is_some());
    view! {
        <div class="rounded-lg border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
            <table role="table" aria-label="Users" class="block w-full table-fixed divide-gray-200 dark:divide-gray-700 lg:table lg:divide-y">
                <thead role="rowgroup" class="hidden bg-gray-50 dark:bg-gray-900/50 lg:table-header-group">
                    <tr role="row">
                        <th role="columnheader" scope="col" class=format!("{HEAD} w-[30%]")>"Email"</th>
                        <th role="columnheader" scope="col" class=HEAD>"Display Name"</th>
                        {sign_ins.then(|| view! {
                            <th role="columnheader" scope="col" class=format!("{HEAD} w-[24%]")>"Sign-in Providers"</th>
                            <th role="columnheader" scope="col" class=format!("{HEAD} w-[18%]")
                                aria-sort=(order == UserOrder::LastLogin).then_some("descending")>"Last Login"</th>
                        })}
                        <th role="columnheader" scope="col" class=format!("{HEAD} w-24 text-right")>"Actions"</th>
                    </tr>
                </thead>
                <tbody role="rowgroup" class="block divide-y divide-gray-200 dark:divide-gray-700 lg:table-row-group">
                    {page.users.into_iter().map(|user| view! { <UserRow user icons /> }).collect_view()}
                </tbody>
            </table>
        </div>
    }
}

#[component]
fn UserRow(user: FoundUser, icons: Icons) -> impl IntoView {
    let details = paths::user_detail(&user.id);
    let label = format!("View {}", user.email);
    view! {
        <tr role="row" class="block space-y-2 px-4 py-4 transition-colors hover:bg-gray-50 dark:hover:bg-gray-700/50 lg:table-row lg:p-0">
            <td role="cell" class=format!("{CELL} font-medium text-gray-900 dark:text-white")>
                <A
                    href=details.clone()
                    attr:class="inline-flex min-w-0 max-w-full cursor-pointer items-start gap-2 rounded hover:text-blue-600 focus-visible:ring-2 focus-visible:ring-blue-500 dark:hover:text-blue-400"
                >
                    <Icon name=IconName::Person size=icon_size::INLINE class="mt-0.5 shrink-0 text-gray-400 dark:text-gray-500" />
                    <span class="min-w-0 break-words">{user.email}</span>
                </A>
            </td>
            <td role="cell" class=CELL>
                <span class=CELL_LABEL>"Display Name"</span>
                {user.display_name.map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}
            </td>
            {user.sign_in.map(|sign_in| view! { <SignInCells sign_in icons /> })}
            <td role="cell" class=format!("{CELL} font-medium lg:text-right")>
                <A
                    href=details
                    attr:aria-label=label
                    attr:class="cursor-pointer rounded text-gray-600 underline underline-offset-2 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-400 dark:hover:text-white lg:no-underline lg:hover:underline"
                >
                    "View"
                </A>
            </td>
        </tr>
    }
}

/// A missing login is "Never" only if the recording covers the whole life of the account.
#[component]
fn SignInCells(sign_in: SignInSummary, icons: Icons) -> impl IntoView {
    let SignInSummary {
        providers,
        last_login_at,
        login_tracking_complete,
    } = sign_in;
    let missing = if login_tracking_complete {
        "Never"
    } else {
        "Not recorded"
    };
    view! {
        <td role="cell" class=CELL>
            <span class=CELL_LABEL>"Sign-in Providers"</span>
            {if providers.is_empty() {
                view! { <EmptyValue text="None" /> }.into_any()
            } else {
                view! {
                    <ul class="inline-flex max-w-full flex-wrap gap-1.5 align-middle">
                        {providers.into_iter().map(|linked| view! { <ProviderChip linked icons /> }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </td>
        <td role="cell" class=CELL>
            <span class=CELL_LABEL>"Last Login"</span>
            {last_login_at.map_or_else(
                || view! { <EmptyValue text=missing /> }.into_any(),
                |value| view! { <DateTime value with_time=true /> }.into_any(),
            )}
        </td>
    }
}

/// The name of a linked provider with its icon, or a key when there is none.
#[component]
fn ProviderChip(linked: LinkedProvider, icons: Icons) -> impl IntoView {
    let LinkedProvider { id, name } = linked;
    view! {
        <li class="inline-flex min-w-0 max-w-full items-center gap-1 rounded-full border border-gray-200 bg-gray-100 py-0.5 pl-1 pr-2 text-xs font-medium text-gray-700 dark:border-gray-600 dark:bg-gray-700 dark:text-gray-200">
            {move || icons.with(|icons| icons.get(&id).cloned()).map_or_else(
                || view! { <Icon name=IconName::KeyRound size=14 class="mx-0.5 shrink-0" /> }.into_any(),
                |icon| view! { <ProviderIcon icon=Some(icon) size="size-5 p-0.5 border-0" /> }.into_any(),
            )}
            <span class="min-w-0 break-words">{name}</span>
        </li>
    }
}

/// Previous and next page buttons, shown only when there is more than one page.
#[component]
fn PageControls(
    wanted: RwSignal<UserSearch>,
    history: RwSignal<Vec<Option<String>>>,
    next: Signal<Option<String>>,
) -> impl IntoView {
    view! {
        <Show when=move || !history.get().is_empty() || next.get().is_some()>
            <nav aria-label="User pages" class="flex items-center gap-3">
                <button type="button" class=SECONDARY disabled=move || history.get().is_empty()
                    on:click=move |_| {
                        if let Some(Some(previous)) = history.try_update(Vec::pop) {
                            wanted.update(|wanted| wanted.after = previous);
                        }
                    }>"Previous"</button>
                <button type="button" class=SECONDARY disabled=move || next.get().is_none()
                    on:click=move |_| {
                        if let Some(cursor) = next.get_untracked() {
                            history.update(|pages| pages.push(wanted.with_untracked(|wanted| wanted.after.clone())));
                            wanted.update(|wanted| wanted.after = Some(cursor));
                        }
                    }>"Next"</button>
            </nav>
        </Show>
    }
}

#[cfg(test)]
mod tests {
    use super::count_text;

    #[test]
    fn count_text_says_what_was_counted() {
        assert_eq!(count_text(0, false), "0 users");
        assert_eq!(count_text(1, false), "1 user");
        assert_eq!(count_text(1, true), "1 user matches");
        assert_eq!(count_text(120, true), "120 users match");
    }
}
