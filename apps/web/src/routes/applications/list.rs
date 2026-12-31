//! The list of applications, in the same row style as the account overview.

use super::ApplicationStatus;
use crate::{
    components::{Alert, AlertKind, Icon, IconName, PageCursor, Pager, icon_size},
    features::{applications::client, oauth::paths::ApplicationPaths},
    routes::{
        oauth::common::{EmptyState, Loading, SECONDARY, error_message},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

const ROW: &str = "group flex min-h-[56px] w-full min-w-0 cursor-pointer items-center gap-3.5 rounded-[inherit] px-4 py-3.5 transition-colors hover:bg-gray-50 focus-visible:relative focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none sm:px-5 dark:hover:bg-gray-700/50";
pub(crate) const PRIMARY_LINK: &str = "inline-flex w-full cursor-pointer items-center justify-center rounded-lg bg-blue-700 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-800 focus-visible:ring-4 focus-visible:ring-blue-300 focus-visible:outline-none sm:w-auto dark:bg-blue-600 dark:hover:bg-blue-700 dark:focus-visible:ring-blue-800";

/// Lists every application of this instance, newest first.
#[component]
pub(crate) fn ApplicationsPage() -> impl IntoView {
    let cursor = PageCursor::new();
    let applications = LocalResource::new(move || {
        let after = cursor.after();
        async move { client::list(after.as_deref()).await }
    });
    view! {
        <div class="mx-auto w-full max-w-3xl space-y-6 text-gray-900 dark:text-white">
            <header class="flex flex-wrap items-start justify-between gap-4">
                <div class="min-w-0 space-y-1">
                    <h1 class="text-2xl font-semibold">"Applications"</h1>
                    <p class="text-sm text-gray-500 dark:text-gray-400">"Websites and apps that use Permesi for sign-in."</p>
                </div>
                <div class="flex flex-wrap items-center gap-3">
                    <button type="button" class=SECONDARY on:click=move |_| { cursor.restart(); applications.refetch(); }>
                        <Icon name=IconName::Refresh size=icon_size::INLINE class="text-gray-400 dark:text-gray-500" />"Refresh"
                    </button>
                    <A href=paths::APPLICATION_NEW attr:class=PRIMARY_LINK>"Create application"</A>
                </div>
            </header>
            <Suspense fallback=|| view! { <Loading message="Loading applications…" /> }>
                {move || match applications.get() {
                    Some(Ok(page)) if cursor.nothing_listed(&page) => view! {
                        <EmptyState title="No applications yet" message="Create an application to let people sign in to your website or app with Permesi." icon=IconName::AppWindow />
                    }.into_any(),
                    Some(Ok(page)) => view! {
                        <ul aria-label="Applications" class="divide-y divide-gray-200 rounded-xl border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-800">
                            {page.items.into_iter().map(|application| view! {
                                <li class="min-w-0 first:rounded-t-xl last:rounded-b-xl">
                                    <A href=ApplicationPaths::new(&application.id).console() attr:class=ROW>
                                        <span class="flex size-10 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                                            <Icon name=IconName::AppWindow size=icon_size::CARD />
                                        </span>
                                        <span class="flex min-w-0 flex-1 flex-col items-start gap-2 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                                            <span class="w-full min-w-0 sm:flex-1">
                                                <span class="block break-words text-base font-medium">{application.name.clone()}</span>
                                                <span class="mt-0.5 block text-sm text-gray-600 dark:text-gray-300">{application.access.label()}</span>
                                            </span>
                                            <ApplicationStatus application />
                                        </span>
                                        <Icon name=IconName::ChevronRight size=icon_size::CONTROL class="text-gray-400 group-hover:text-gray-600 dark:text-gray-500 dark:group-hover:text-gray-300" />
                                    </A>
                                </li>
                            }).collect_view()}
                        </ul>
                        <Pager cursor next=page.next_cursor />
                    }.into_any(),
                    Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                    None => view! { <Loading message="Loading applications…" /> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}
