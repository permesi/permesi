//! The applications one person is connected to, for operators.
//!
//! The page is also open to administrators who are no operators. The server refuses them this
//! list, and the card then stays away instead of showing an error they can do nothing about.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, DateTime, PageCursor, Pager},
    features::{oauth::paths::ApplicationPaths, users::client},
    routes::oauth::common::{LINK, Loading, error_message},
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Lists the applications page by page, by name.
#[component]
pub(super) fn ConnectedApplications(user_id: String) -> impl IntoView {
    let cursor = PageCursor::new();
    let applications = LocalResource::new(move || {
        let (id, after) = (user_id.clone(), cursor.after());
        async move { client::list_applications(&id, after.as_deref()).await }
    });
    let refused = move || {
        matches!(
            applications.get(),
            Some(Err(AppError::Http { status: 403, .. }))
        )
    };
    view! {
        <Show when=move || !refused()>
            <section aria-labelledby="connected-applications" class="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 shadow-sm overflow-hidden">
                <div class="px-6 py-4 border-b border-gray-100 dark:border-gray-700 bg-gray-50/50 dark:bg-gray-900/20">
                    <h2 id="connected-applications" class="text-sm font-semibold text-gray-900 dark:text-white">"Connected Applications"</h2>
                </div>
                <div class="space-y-4 p-6">
                    <p class="text-sm text-gray-500 dark:text-gray-400">"Applications this person signed in to and whose consent is still valid. It does not mean that they used them lately."</p>
                    <Suspense fallback=|| view! { <Loading message="Loading applications…" /> }>
                        {move || applications.get().map(|result| match result {
                            Ok(page) if cursor.nothing_listed(&page) => view! {
                                <p class="text-sm text-gray-700 dark:text-gray-300">"Not connected to any application."</p>
                            }.into_any(),
                            Ok(page) => view! {
                                <ul aria-label="Connected applications" class="divide-y divide-gray-200 dark:divide-gray-700">
                                    {page.items.into_iter().map(|item| view! {
                                        <li class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 py-3">
                                            <div class="min-w-0 flex-1 basis-48">
                                                <A href=ApplicationPaths::new(&item.application_id).console() attr:class=format!("break-words text-sm font-medium {LINK}")>{item.name}</A>
                                            </div>
                                            <p class="text-xs text-gray-500 dark:text-gray-400">"Connected since "<DateTime value=item.connected_at /></p>
                                        </li>
                                    }).collect_view()}
                                </ul>
                                <Pager cursor next=page.next_cursor />
                            }.into_any(),
                            Err(err) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                        })}
                    </Suspense>
                </div>
            </section>
        </Show>
    }
}
