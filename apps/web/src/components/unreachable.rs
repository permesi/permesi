//! Shown when the server gave no answer. "Page not found" would be wrong then: nobody knows yet
//! whether the page exists for this person.

use crate::components::Button;
use leptos::prelude::*;

/// Says that the server can't be reached and offers another attempt.
#[component]
pub(crate) fn Unreachable(#[prop(into)] retry: Callback<()>) -> impl IntoView {
    view! {
        <div role="alert" class="mx-auto flex min-h-[50vh] max-w-sm flex-col items-center justify-center gap-4 px-4 text-center">
            <h1 class="text-xl font-bold text-gray-900 dark:text-white">"We can't reach the server"</h1>
            <p class="text-gray-500 dark:text-gray-400">
                "You may still be signed in. Please try again in a moment."
            </p>
            <Button on:click=move |_| retry.run(())>"Try again"</Button>
        </div>
    }
}
