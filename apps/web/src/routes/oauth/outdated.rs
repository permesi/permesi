//! What a page does when somebody else changed a list of permissions meanwhile.
//!
//! Flow Overview: a list without changes follows every read. One with changes stays as it is and
//! says what happened, because it was made from older permissions and could give back what somebody
//! else took away. Each request names the permissions that the page started from, and the server
//! refuses an outdated one.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind},
    features::oauth::model::scope_selection_matches,
};
use leptos::prelude::*;

/// Whether the server refused with this reason.
pub fn has_code(error: &AppError, wanted: &str) -> bool {
    matches!(error, AppError::Http { status: 409, code: Some(code), .. } if code == wanted)
}

/// Whether the server refused because somebody else changed the permissions meanwhile.
pub fn outdated_list(error: &AppError) -> bool {
    has_code(error, "scopes_changed")
}

/// Whether a request may have worked although no answer says so.
pub fn unanswered(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Timeout(_)
            | AppError::Network(_)
            | AppError::Parse(_)
            | AppError::Http {
                status: 502..=504,
                ..
            }
    )
}

/// Says that somebody else changed the `subject` while this page had changes that are not saved.
#[component]
pub fn Changed(
    subject: &'static str,
    #[prop(into)] shown: Signal<bool>,
    #[prop(into)] now: Signal<String>,
) -> impl IntoView {
    view! { <div aria-live="polite">{move || shown.get().then(|| view! {
        <Alert kind=AlertKind::Warning quiet=true message=format!("Somebody changed this {subject} meanwhile. It now has: {}. Discard your changes to start from there.", now.get()) />
    })}</div> }
}

/// Lets `selected` follow every read, unless it has changes that are not saved. Those stay, but
/// they were made from older permissions and could give back what somebody else took away. The
/// result says so.
pub fn follow_reads(
    saved: RwSignal<Vec<String>>,
    selected: RwSignal<Vec<String>>,
    present: Signal<Vec<String>>,
    restart: impl Fn(Vec<String>) + 'static,
) -> Memo<bool> {
    let outdated = Memo::new(move |_| !scope_selection_matches(&saved.get(), &present.get()));
    Effect::new(move |_| {
        let selected = selected.get();
        let draft = !scope_selection_matches(&selected, &saved.get())
            && !scope_selection_matches(&selected, &present.get());
        if outdated.get() && !draft {
            restart(present.get_untracked());
        }
    });
    outdated
}
