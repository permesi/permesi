//! Reusable dirty-state indicators, draft badges, and unload protection for explicit-save forms.
//!
//! Forms that mutate security-sensitive configuration (such as OAuth redirect URIs or
//! allowed scopes) keep edits in a local draft until explicitly saved. These components
//! make persisted vs. pending state unmistakable, surface operational consequences
//! before save, offer one-click discard, and ask before the page is left when dirty.

use super::{Icon, IconName, icon_size};
use crate::features::{auth::state::AccountChanged, oauth::model::DraftItemState};
use leptos::prelude::*;
use leptos_router::{hooks::use_location, location::Location};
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
                    <div class="flex min-w-0 flex-[1_1_14rem] items-start gap-2.5">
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

/// Asks before `dirty` edits are lost by reloading, closing the tab, following a link,
/// going back or forward, or using a control marked `data-leaves-page`, such as Sign Out.
///
/// The browser asks on unload. The router follows links inside the console without
/// unloading, and signing out ends the session before it unloads, so those clicks are
/// caught before anything else handles them. Back and Forward inside the console change
/// the address before anyone is told: when the user stays, the router never hears of it
/// and the address is put back. Nobody is asked when another account signed in: the draft
/// belongs to the previous one and must not be saved. The listeners are removed with the
/// owning reactive scope.
pub fn use_unsaved_changes_guard(dirty: Signal<bool>) {
    let account_changed = use_context::<AccountChanged>();
    let is_dirty = move || {
        dirty.try_get_untracked().unwrap_or(false)
            && !account_changed
                .is_some_and(|changed| changed.0.try_get_untracked().unwrap_or(false))
    };
    listen_on_window("beforeunload", move |event| {
        if is_dirty() {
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
    let Some(HistoryGuard(guarded)) = use_context::<HistoryGuard>() else {
        return;
    };
    let location = use_location();
    let position = StoredValue::new(None::<i32>);
    guarded.set_value(Some(GuardedPage {
        dirty,
        location: location.clone(),
        position,
    }));
    Effect::new(move |_| {
        location.pathname.track();
        location.search.track();
        location.hash.track();
        position.set_value(history_position());
    });
}

/// The page that asks before Back or Forward leaves it. A page that is gone reads as clean.
#[derive(Clone)]
struct GuardedPage {
    dirty: Signal<bool>,
    location: Location,
    /// Where the page sits in the tab's history, to find the way back to it.
    position: StoredValue<Option<i32>>,
}

#[derive(Clone, Copy)]
struct HistoryGuard(StoredValue<Option<GuardedPage>>);

/// Lets `use_unsaved_changes_guard` stop Back and Forward. Call it before the router is
/// created: browsers tell window listeners about a history move in registration order, and
/// the router replaces the page as soon as it hears of one.
pub fn provide_history_guard() {
    let guarded = StoredValue::new(None::<GuardedPage>);
    provide_context(HistoryGuard(guarded));
    let mut returning = false;
    listen_on_window("popstate", move |event| {
        if returning {
            returning = false;
            event.stop_immediate_propagation();
            return;
        }
        let Some(page) = guarded.get_value() else {
            return;
        };
        let here = web_sys::window().and_then(|window| window.location().pathname().ok());
        let shown = page.location.pathname.get_untracked();
        if page.dirty.try_get_untracked().unwrap_or(false)
            && here.is_some_and(|here| here != shown)
            && !confirm_discard()
        {
            event.stop_immediate_propagation();
            let address = format!(
                "{shown}{}{}",
                page.location.search.get_untracked(),
                page.location.hash.get_untracked()
            );
            returning = return_to_page(page.position.try_get_value().flatten(), &address);
        }
    });
}

/// Undoes a Back or Forward the user declined. Returns whether the browser will report
/// another history move for it.
fn return_to_page(position: Option<i32>, page: &str) -> bool {
    let Some(history) = web_sys::window().and_then(|window| window.history().ok()) else {
        return false;
    };
    if let (Some(page), Some(now)) = (position, history_position())
        && page != now
    {
        return history.go_with_delta(page - now).is_ok();
    }
    // Without a known position the address can still be restored, as a new history entry.
    let _ = history.push_state_with_url(&JsValue::NULL, "", Some(page));
    false
}

/// Index of the current entry in the tab's history, where the browser exposes it.
fn history_position() -> Option<i32> {
    let window = web_sys::window()?;
    let read = |object: &JsValue, name: &str| js_sys::Reflect::get(object, &name.into()).ok();
    let navigation = read(window.as_ref(), "navigation").filter(JsValue::is_object)?;
    let entry = read(&navigation, "currentEntry").filter(JsValue::is_object)?;
    let index = read(&entry, "index")?.as_f64()?;
    // Indexes are small whole numbers; anything else is treated as unknown.
    format!("{index:.0}").parse().ok()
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
