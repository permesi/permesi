//! What people see while `config.js` does not name the servers of this instance.

use crate::components::BrandWordmark;
use leptos::prelude::*;

/// Names the `missing` settings. Replaces the whole application: without its servers nothing on it could work.
#[component]
pub fn NotConfigured(missing: String) -> impl IntoView {
    view! {
        <main class="min-h-screen bg-white dark:bg-gray-900 flex flex-col items-center justify-center gap-6 px-4 text-center">
            <BrandWordmark mark_size=24 />
            <div role="alert" class="max-w-md space-y-2">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white">"This site is not set up yet"</h1>
                <p class="text-gray-600 dark:text-gray-300">
                    "Its config.js does not set "
                    <code class="font-mono text-sm">{missing}</code>
                    "."
                </p>
            </div>
        </main>
    }
}
