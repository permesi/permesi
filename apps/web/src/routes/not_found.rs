//! Minimalistic and clean 404 page for unknown or unauthorized routes.

use crate::components::{BrandWordmark, Icon, IconName, icon_size, layout::AppShell};
use crate::features::auth::state::use_auth;
use crate::routes::paths;
use leptos::prelude::*;
use leptos_router::components::A;

/// Renders a polished, minimalistic not-found page.
/// It wraps content in AppShell only if the user is authenticated.
#[component]
pub fn NotFoundPage() -> impl IntoView {
    let auth = use_auth();

    view! {
        <Show
            when=move || auth.is_authenticated.get()
            fallback=|| view! {
                <main class="min-h-screen bg-white dark:bg-gray-900 flex items-center justify-center">
                    <NotFoundContent show_brand=true />
                </main>
            }
        >
            <AppShell>
                <NotFoundContent />
            </AppShell>
        </Show>
    }
}

/// Inner 404 content without layout wrappers.
#[component]
pub fn NotFoundContent(#[prop(default = false)] show_brand: bool) -> impl IntoView {
    view! {
        <div class="flex flex-col items-center justify-center min-h-[50vh] text-center px-4">
            {show_brand.then(|| view! {
                <div class="mb-4">
                    <BrandWordmark mark_size=24 />
                </div>
            })}
            <div class="relative">
                <h1 class="text-9xl font-black text-gray-100 dark:text-gray-800 select-none">
                    "404"
                </h1>
                <p class="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 text-2xl font-bold text-gray-900 dark:text-white whitespace-nowrap">
                    "Page not found"
                </p>
            </div>

            <div class="mt-4 space-y-6">
                <p class="text-gray-500 dark:text-gray-400 max-w-sm mx-auto">
                    "The resource you requested is missing or you don't have permission to view it."
                </p>

                <div class="flex flex-col sm:flex-row items-center justify-center gap-4">
                    <A
                        href={paths::LANDING}
                        {..}
                        class="inline-flex items-center px-5 py-2.5 text-sm font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 focus:ring-4 focus:outline-none focus:ring-blue-300 dark:bg-blue-600 dark:hover:bg-blue-700 dark:focus:ring-blue-800 transition-all"
                    >
                        <Icon name=IconName::Home size=icon_size::INLINE class="mr-2" />
                        "Go Home"
                    </A>
                    <button
                        on:click=move |_| {
                            if let Some(window) = web_sys::window()
                                && let Ok(history) = window.history()
                            {
                                let _ = history.back();
                            }
                        }
                        class="inline-flex items-center px-5 py-2.5 text-sm font-medium text-gray-900 bg-white border border-gray-200 rounded-lg hover:bg-gray-100 hover:text-blue-700 focus:z-10 focus:ring-4 focus:ring-gray-100 dark:focus:ring-gray-700 dark:bg-gray-800 dark:text-gray-400 dark:border-gray-600 dark:hover:text-white dark:hover:bg-gray-700 transition-all cursor-pointer"
                    >
                        <Icon name=IconName::Back size=icon_size::INLINE class="mr-2" />
                        "Go Back"
                    </button>
                </div>
            </div>
        </div>
    }
}
