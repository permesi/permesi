//! Takes the one-time token out of a mailed link before a page does anything else.
//!
//! Mailed links carry their token in the URL fragment so it stays out of server and
//! proxy logs. A fragment still sits in the address bar and in history, where a
//! later navigation, a shared screen or a synced history would copy it. Pages that
//! open such links therefore move the token into memory and remove the fragment
//! first, and fail closed when the browser will not let them: continuing would leave
//! a live capability in the URL.
//!
//! Reading the token is passive. Nothing here sends a request; the owning page
//! decides when the user has confirmed and only then submits the token.

use leptos::{ev::hashchange, prelude::on_cleanup};
use leptos_dom::helpers::window_event_listener;
use wasm_bindgen::JsValue;
use web_sys::{UrlSearchParams, window};

/// The browser refused to remove the link fragment from the URL.
pub struct FragmentNotCleared;

/// Moves the `token` fragment parameter into memory and replaces the current history
/// entry with `path`, the page's own fragment-free path, so the link survives in
/// neither the address bar nor back/forward history.
///
/// The fragment is removed before the token is handed out: when the browser refuses
/// the history rewrite, or the fragment cannot be read at all, this returns
/// `FragmentNotCleared` and no token. The entry is replaced, never pushed, and no
/// navigation is attempted, because either would keep a copy of the link in history.
/// Returns `Ok(None)` when there is no fragment or it carries no non-empty `token`.
/// The caller must keep the token in memory only and never log or persist it.
pub fn take_link_token(path: &str) -> Result<Option<String>, FragmentNotCleared> {
    let Some(window) = window() else {
        return Ok(None);
    };
    reload_for_another_link();
    let hash = window.location().hash().map_err(|_| FragmentNotCleared)?;
    let fragment = hash.trim_start_matches('#');
    if fragment.is_empty() {
        return Ok(None);
    }
    window
        .history()
        .and_then(|history| history.replace_state_with_url(&JsValue::NULL, "", Some(path)))
        .map_err(|_| FragmentNotCleared)?;

    Ok(UrlSearchParams::new_with_str(fragment)
        .ok()
        .and_then(|params| params.get("token"))
        .filter(|token| !token.is_empty()))
}

/// Starts the page again when another link is opened in its tab. Only the fragment changes then,
/// so the browser keeps the page, which would ignore the link and leave its token in the address.
fn reload_for_another_link() {
    let listener = window_event_listener(hashchange, |_| {
        if let Some(location) = window().map(|window| window.location())
            && location
                .hash()
                .is_ok_and(|fragment| fragment.contains("token="))
        {
            // A refused reload leaves the page as it was; the person can reload it.
            let _ = location.reload();
        }
    });
    on_cleanup(move || listener.remove());
}
