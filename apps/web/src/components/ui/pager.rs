//! Previous/Next navigation for listings that the API returns one page at a time.
//!
//! The API only hands out the position of the next page, so the positions already visited are
//! kept here to walk back. A position can stop existing when its row is deleted; restarting
//! from the first page always works.

use crate::app_lib::Page;
use leptos::prelude::*;

const BUTTON: &str = "cursor-pointer rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-800";

/// Where the visitor is in one listing.
#[derive(Clone, Copy)]
pub(crate) struct PageCursor {
    after: RwSignal<Option<String>>,
    visited: RwSignal<Vec<Option<String>>>,
}

impl PageCursor {
    /// Starts on the first page.
    pub(crate) fn new() -> Self {
        Self {
            after: RwSignal::new(None),
            visited: RwSignal::new(Vec::new()),
        }
    }

    /// Value for `after`; tracks changes, so a resource reading it reloads on navigation.
    pub(crate) fn after(self) -> Option<String> {
        self.after.get()
    }

    /// Goes back to the first page.
    pub(crate) fn restart(self) {
        self.visited.set(Vec::new());
        self.after.set(None);
    }

    /// Whether the whole collection is known to be empty. An empty later page only means its
    /// rows are gone, so it proves nothing about the pages before it.
    pub(crate) fn nothing_listed<T>(self, page: &Page<T>) -> bool {
        page.items.is_empty() && self.visited.with(Vec::is_empty)
    }

    fn next(self, cursor: String) {
        self.visited
            .update(|visited| visited.push(self.after.get_untracked()));
        self.after.set(Some(cursor));
    }

    fn previous(self) {
        if let Some(previous) = self.visited.try_update(Vec::pop).flatten() {
            self.after.set(previous);
        }
    }
}

/// Renders nothing while a listing fits on one page.
#[component]
pub(crate) fn Pager(cursor: PageCursor, next: Option<String>) -> impl IntoView {
    let has_next = next.is_some();
    let next = StoredValue::new(next);
    view! {
        <Show when=move || has_next || !cursor.visited.with(Vec::is_empty)>
            <nav aria-label="Pages" class="mt-4 flex items-center gap-3">
                <Show when=move || !cursor.visited.with(Vec::is_empty)>
                    <button type="button" class=BUTTON on:click=move |_| cursor.previous()>"Previous"</button>
                </Show>
                {next.get_value().map(|next| view! {
                    <button type="button" class=BUTTON on:click=move |_| cursor.next(next.clone())>"Next"</button>
                })}
            </nav>
        </Show>
    }
}

#[cfg(test)]
mod tests {
    use super::PageCursor;
    use crate::app_lib::Page;
    use leptos::prelude::Owner;

    #[test]
    fn page_cursor_walks_back_and_knows_an_empty_collection() {
        let owner = Owner::new();
        owner.set();
        let empty = Page::<()> {
            items: Vec::new(),
            next_cursor: None,
        };
        let cursor = PageCursor::new();
        assert!(cursor.nothing_listed(&empty));
        cursor.next("a".to_owned());
        cursor.next("b".to_owned());
        assert_eq!(cursor.after(), Some("b".to_owned()));
        assert!(!cursor.nothing_listed(&empty));
        cursor.previous();
        assert_eq!(cursor.after(), Some("a".to_owned()));
        cursor.restart();
        assert_eq!(cursor.after(), None);
        assert!(cursor.nothing_listed(&empty));
    }
}
