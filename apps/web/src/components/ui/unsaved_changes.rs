//! Reusable dirty-state indicators, draft badges, and unload protection for explicit-save forms.
//!
//! Forms that mutate security-sensitive configuration (such as OAuth redirect URIs or
//! allowed scopes) keep edits in a local draft until explicitly saved. These components
//! make persisted vs. pending state unmistakable, surface operational consequences
//! before save, offer one-click discard, and ask before the page is left when dirty.

use super::{Icon, IconName, icon_size};
use crate::features::oauth::model::DraftItemState;
use leptos::prelude::*;
use std::cell::Cell;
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

thread_local! {
    /// Set when a document navigation the user agreed to begins.
    static LEAVING: Cell<bool> = const { Cell::new(false) };
}

/// Asks before `dirty` edits are lost by reloading, closing the tab, following a link or
/// using a control marked `data-leaves-page`, such as Sign Out.
///
/// The browser asks on unload. The router follows links inside the console without
/// unloading, and signing out ends the session before it unloads, so those clicks are
/// caught before anything else handles them. The browser's Back button cannot be caught
/// this way and still discards the draft. Both listeners are removed with the owning
/// reactive scope.
pub fn use_unsaved_changes_guard(dirty: Signal<bool>) {
    let is_dirty = move || dirty.try_get_untracked().unwrap_or(false);
    listen_on_window("beforeunload", move |event| {
        if is_dirty() && !LEAVING.get() {
            event.prevent_default();
            let _ = js_sys::Reflect::set(
                event.as_ref(),
                &JsValue::from_str("returnValue"),
                &JsValue::from_str(""),
            );
        }
    });
    listen_on_window("click", move |event| {
        if is_dirty() && leaves_page(&event) && !confirm_discard() {
            event.prevent_default();
            event.stop_immediate_propagation();
        }
    });
}

/// Leaves the console for `path` without the browser's own unsaved-changes question. Call it
/// only from a control marked `data-leaves-page`, whose click the guard already asked about.
/// The document is replaced, so later pages start with their warnings armed.
pub fn leave_console(path: &str) {
    if let Some(window) = web_sys::window() {
        LEAVING.set(true);
        if window.location().set_href(path).is_err() {
            LEAVING.set(false);
        }
    }
}

/// Whether this click makes the current tab leave the page.
fn leaves_page(event: &web_sys::Event) -> bool {
    let Some(target) = event
        .target()
        .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
    else {
        return false;
    };
    if matches!(target.closest("[data-leaves-page]"), Ok(Some(_))) {
        return true;
    }
    let Ok(Some(link)) = target.closest("a[href]") else {
        return false;
    };
    let Some(click) = event.dyn_ref::<web_sys::MouseEvent>() else {
        return false;
    };
    // The browser opens these in another tab or window, or not at all.
    if click.button() != 0
        || click.ctrl_key()
        || click.meta_key()
        || click.shift_key()
        || click.alt_key()
    {
        return false;
    }
    let same_tab = link
        .get_attribute("target")
        .is_none_or(|target| target.is_empty() || target == "_self");
    same_tab && !link.has_attribute("download") && !stays_on_page(&link)
}

/// Whether a link leads to the page already shown. A different query or fragment keeps the
/// page and its draft in place.
fn stays_on_page(link: &web_sys::Element) -> bool {
    let current = web_sys::window().and_then(|window| window.location().href().ok());
    let (Some(current), Some(href)) = (current, link.get_attribute("href")) else {
        return false;
    };
    let (Ok(target), Ok(current)) = (
        web_sys::Url::new_with_base(&href, &current),
        web_sys::Url::new(&current),
    ) else {
        return false;
    };
    target.origin() == current.origin() && target.pathname() == current.pathname()
}

/// Asks the user; without a usable dialog the navigation goes ahead as it did before.
fn confirm_discard() -> bool {
    web_sys::window().is_none_or(|window| {
        window
            .confirm_with_message("You have unsaved changes. Leave this page and discard them?")
            .unwrap_or(true)
    })
}

/// Adds a capturing window listener that lives as long as the owning reactive scope.
fn listen_on_window(name: &'static str, handler: impl FnMut(web_sys::Event) + 'static) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let handler = Closure::<dyn FnMut(web_sys::Event)>::new(handler);
    let _ = window.add_event_listener_with_callback_and_bool(
        name,
        handler.as_ref().unchecked_ref(),
        true,
    );
    let stored = StoredValue::new_local(handler);
    on_cleanup(move || {
        if let Some(window) = web_sys::window() {
            let _ = stored.try_with_value(|closure| {
                let _ = window.remove_event_listener_with_callback_and_bool(
                    name,
                    closure.as_ref().unchecked_ref(),
                    true,
                );
            });
        }
    });
}
