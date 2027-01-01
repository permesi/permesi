//! Native modal using the console's existing card styles. The browser traps focus,
//! handles Escape, and restores focus; pending mutations block dismissal.

use super::{Icon, IconName, icon_size};
use leptos::prelude::*;

/// Opens a named modal with native keyboard semantics; busy actions prevent dismissal.
///
/// `leave` is asked when a person closes the dialog with Escape or its close button, for example
/// to warn once about something that would be lost. `false` keeps it open.
#[component]
pub fn Dialog(
    #[prop(into)] id: String,
    #[prop(into)] title: TextProp,
    #[prop(optional)] icon: Option<IconName>,
    open: RwSignal<bool>,
    #[prop(into)] busy: Signal<bool>,
    #[prop(optional, into)] leave: Option<Callback<(), bool>>,
    children: Children,
) -> impl IntoView {
    let dialog = NodeRef::<leptos::html::Dialog>::new();
    let may_leave = move || leave.is_none_or(|leave| leave.run(()));
    let title_id = format!("{id}-title");
    Effect::new(move |_| {
        if let Some(node) = dialog.get() {
            if open.get() && !node.open() {
                let _ = node.show_modal();
            } else if !open.get() && node.open() {
                node.close();
            }
        }
    });
    view! {
        <dialog node_ref=dialog id=id aria-labelledby=title_id.clone()
            on:cancel=move |ev: leptos::ev::Event| { if busy.get_untracked() || !may_leave() { ev.prevent_default(); } else { open.set(false); } }
            on:close=move |_| {
                // Native close events are queued. Ignore an earlier opening's
                // event if the dialog has already been opened again.
                if dialog.get_untracked().is_some_and(|node| node.open()) { return; }
                // A close by the page has set `open` to false before; only one that the browser forced
                // is undone, even if the page became busy meanwhile.
                if open.get_untracked() && (busy.get_untracked() || !may_leave()) {
                    // Repeated Escape can force a non-cancelable browser close.
                    // Keep the action and its eventual error visible until it settles.
                    if let Some(node) = dialog.get_untracked() { let _ = node.show_modal(); }
                } else { open.set(false); }
            }
            class="inset-0 m-auto w-[calc(100%-2rem)] max-w-lg max-h-[90vh] overflow-y-auto rounded-xl border border-gray-200 bg-white p-6 text-gray-900 shadow-xl backdrop:bg-black/50 dark:border-gray-700 dark:bg-gray-800 dark:text-white">
            <div class="mb-4 flex items-center justify-between gap-4">
                <h2 id=title_id.clone() class="flex items-center gap-2 text-lg font-semibold">
                    {icon.map(|name| view! { <Icon name=name size=icon_size::CARD /> })}
                    {move || title.get()}
                </h2>
                <button type="button" aria-label="Close dialog" title="Close dialog" disabled=move || busy.get()
                    class="cursor-pointer rounded p-1 text-gray-500 hover:bg-gray-100 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50 dark:hover:bg-gray-700"
                    on:click=move |_| if may_leave() { open.set(false); }><Icon name=IconName::Cancel size=icon_size::CONTROL /></button>
            </div>
            {children()}
        </dialog>
    }
}
