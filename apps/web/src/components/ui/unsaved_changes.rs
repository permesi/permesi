//! Reusable dirty-state indicators, draft badges, and unload protection for explicit-save forms.
//!
//! Forms that mutate security-sensitive configuration (such as OAuth redirect URIs or
//! allowed scopes) keep edits in a local draft until explicitly saved. These components
//! make persisted vs. pending state unmistakable, surface operational consequences
//! before save, offer one-click discard, and warn on browser unload when dirty.

use super::{Icon, IconName, icon_size};
use crate::features::oauth::model::DraftItemState;
use leptos::prelude::*;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};

/// Displays an accessible banner summarizing pending local edits, operational
/// consequences, and a discard control when a form has unsaved changes.
#[component]
pub fn UnsavedChangesBanner(
    #[prop(into)] visible: Signal<bool>,
    #[prop(into)] summary: Signal<String>,
    #[prop(optional)] consequence: Option<&'static str>,
    #[prop(into)] busy: Signal<bool>,
    #[prop(into)] on_discard: Callback<()>,
) -> impl IntoView {
    view! {
        <div role="status" aria-live="polite">
            <Show when=move || visible.get()>
                <div class="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-700/70 dark:bg-amber-950/40 dark:text-amber-100">
                    <div class="flex min-w-0 flex-1 items-start gap-2.5">
                        <Icon name=IconName::Warning size=icon_size::CONTROL class="mt-0.5 text-amber-700 dark:text-amber-300" />
                        <div class="min-w-0 space-y-1">
                            <p class="font-medium">
                                "Unsaved changes"
                                {move || {
                                    let text = summary.get();
                                    if text.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ({text})")
                                    }
                                }}
                            </p>
                            <p class="text-xs text-amber-900 dark:text-amber-200">
                                {consequence.unwrap_or("Changes remain in your draft until you save. Leaving this page discards unsaved edits.")}
                            </p>
                        </div>
                    </div>
                    <button
                        type="button"
                        disabled=move || busy.get()
                        class="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-amber-400 bg-white px-3 py-1.5 text-xs font-medium text-amber-950 hover:bg-amber-100 focus-visible:ring-2 focus-visible:ring-amber-500 disabled:cursor-not-allowed disabled:opacity-50 dark:border-amber-600 dark:bg-gray-900 dark:text-amber-100 dark:hover:bg-amber-900/50"
                        on:click=move |_| on_discard.run(())
                    >
                        <Icon name=IconName::Recovery size=icon_size::INLINE />
                        "Discard changes"
                    </button>
                </div>
            </Show>
        </div>
    }
}

/// Renders an explicit text-plus-style badge indicating whether an item is
/// persisted, staged for addition, or staged for removal.
#[component]
pub fn DraftBadge(state: DraftItemState) -> impl IntoView {
    let (class, label) = match state {
        DraftItemState::Saved => (
            "inline-flex shrink-0 items-center gap-1 rounded-full border border-gray-200 bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700 dark:border-gray-600 dark:bg-gray-700 dark:text-gray-200",
            "Saved",
        ),
        DraftItemState::PendingAdd => (
            "inline-flex shrink-0 items-center gap-1 rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 text-xs font-medium text-blue-800 dark:border-blue-700 dark:bg-blue-950/60 dark:text-blue-200",
            "Pending add",
        ),
        DraftItemState::PendingRemove => (
            "inline-flex shrink-0 items-center gap-1 rounded-full border border-amber-300 bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-900 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-200",
            "Pending removal",
        ),
    };
    view! {
        <span class=class>{label}</span>
    }
}

/// Registers a browser `beforeunload` warning while `dirty` is `true` and cleans
/// up the listener automatically when the owning reactive scope unmounts.
pub fn use_beforeunload_guard(dirty: Signal<bool>) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let handler = Closure::<dyn FnMut(web_sys::Event)>::new(move |event: web_sys::Event| {
        if dirty.try_get_untracked().unwrap_or(false) {
            event.prevent_default();
            let _ = js_sys::Reflect::set(
                event.as_ref(),
                &JsValue::from_str("returnValue"),
                &JsValue::from_str(""),
            );
        }
    });
    let _ =
        window.add_event_listener_with_callback("beforeunload", handler.as_ref().unchecked_ref());
    let stored = StoredValue::new_local(handler);
    on_cleanup(move || {
        if let Some(window) = web_sys::window() {
            let _ = stored.try_with_value(|closure| {
                let _ = window.remove_event_listener_with_callback(
                    "beforeunload",
                    closure.as_ref().unchecked_ref(),
                );
            });
        }
    });
}
