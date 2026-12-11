//! Shared Tailwind styles and the browser's light or dark preference.
//! The chosen mode is restored before mount and applied to the document root.
//! CSS follows the system preference until the user chooses a mode. Storage
//! holds only the presentation preference and is independent of authentication.

use leptos::prelude::{document, window};

const STORAGE_KEY: &str = "permesi.theme";
const THEME_ATTRIBUTE: &str = "data-theme";

/// Restores a valid preference before the app renders, when storage is available.
pub(crate) fn restore_preference() {
    let preference = window()
        .local_storage()
        .ok()
        .flatten()
        .and_then(|storage| storage.get_item(STORAGE_KEY).ok().flatten());
    if let (Some(root), Some(mode @ ("light" | "dark"))) =
        (document().document_element(), preference.as_deref())
    {
        let _ = root.set_attribute(THEME_ATTRIBUTE, mode);
    }
}

/// Switches away from the displayed mode and saves the choice if storage is available.
pub(crate) fn toggle_preference() {
    let Some(root) = document().document_element() else {
        return;
    };
    let window = window();
    let dark = match root.get_attribute(THEME_ATTRIBUTE).as_deref() {
        Some("dark") => true,
        Some("light") => false,
        _ => window
            .match_media("(prefers-color-scheme: dark)")
            .ok()
            .flatten()
            .is_some_and(|query| query.matches()),
    };
    let mode = if dark { "light" } else { "dark" };
    let _ = root.set_attribute(THEME_ATTRIBUTE, mode);
    if let Ok(Some(storage)) = window.local_storage() {
        let _ = storage.set_item(STORAGE_KEY, mode);
    }
}

pub struct Theme;

impl Theme {
    /// Container for a row that reacts to hover signaling its children (via the `group` class).
    pub const ROW: &'static str = "px-6 py-4 group transition-colors";

    /// Standard icon style that transitions from gray to dark/white on parent hover.
    pub const ICON: &'static str = "inline-flex text-gray-400 dark:text-gray-500 group-hover:text-gray-900 dark:group-hover:text-white transition-colors";

    /// Flat list item variant without drop shadow.
    pub const LIST_ITEM_FLAT: &'static str = "flex items-center justify-between bg-gray-50 dark:bg-gray-900/50 p-3 rounded-lg border border-gray-200 dark:border-gray-700 transition-colors";
}
