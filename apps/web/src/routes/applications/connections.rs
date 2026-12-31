//! Who is connected to the application right now, below who may sign in.
//!
//! Connected means that the person's consent is valid. The list says so, because neither being
//! allowed nor having used the application lately is the same.

use crate::{
    components::{Alert, AlertKind, DateTime, IconName, PageCursor, Pager},
    features::{
        applications::{client, types::ConnectedPerson},
        oauth::paths::ApplicationPaths,
    },
    routes::{
        oauth::common::{EmptyState, LINK, Loading, error_message},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Lists the connected people page by page. `reload` changes when a decision about access may
/// have ended connections.
#[component]
pub(super) fn ConnectedPeople(
    paths: StoredValue<ApplicationPaths>,
    reload: Signal<u32>,
) -> impl IntoView {
    let cursor = PageCursor::new();
    let people = LocalResource::new(move || {
        reload.track();
        let after = cursor.after();
        let paths = paths.get_value();
        async move { client::list_connections(&paths, after.as_deref()).await }
    });
    view! {
        <section class="space-y-3" aria-labelledby="connected-heading">
            <div>
                <h2 id="connected-heading" class="text-lg font-medium">"Connected now"</h2>
                <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"People who signed in and whose consent is still valid. It does not mean that they used the application lately."</p>
            </div>
            <Suspense fallback=|| view! { <Loading message="Loading connected people…" /> }>
                {move || people.get().map(|result| match result {
                    Ok(page) if cursor.nothing_listed(&page) => view! {
                        <EmptyState title="Nobody is connected" message="People appear here after they signed in to the application and gave consent." icon=IconName::Users />
                    }.into_any(),
                    Ok(page) => view! {
                        <ul aria-label="Connected people" class="divide-y divide-gray-200 rounded-xl border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-800">
                            {page.items.into_iter().map(|person| view! { <ConnectedRow person /> }).collect_view()}
                        </ul>
                        <Pager cursor next=page.next_cursor />
                    }.into_any(),
                    Err(err) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                })}
            </Suspense>
        </section>
    }
}

/// One connected person, with the way to their page.
#[component]
fn ConnectedRow(person: ConnectedPerson) -> impl IntoView {
    view! {
        <li class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3.5 sm:px-5">
            <div class="min-w-0 flex-1 basis-60">
                <A href=paths::user_detail(&person.user_id) attr:class=format!("break-all text-sm font-medium {LINK}")>{person.email}</A>
            </div>
            <p class="text-xs text-gray-500 dark:text-gray-400">"Connected since "<DateTime value=person.connected_at /></p>
        </li>
    }
}
