//! Pure configuration edit transitions used by browser forms and regression tests.
//!
//! Failed API requests leave drafts intact. Redirect edits preserve registered
//! bytes, while checkbox changes are restricted to the fetched scope registry.

use super::types::{ScopeKind, ScopeResponse};

pub const NO_CLIENTS: &str = "No OAuth clients";
pub const NO_APPLICATION_SCOPES: &str = "No application scopes";

/// Marks a console section active on exact paths or slash-delimited descendants.
/// This is presentation only; it does not authorize access to any resource.
#[must_use]
pub fn navigation_active(current: &str, target: &str, descendants: bool) -> bool {
    let current = current.trim_end_matches('/');
    let target = target.trim_end_matches('/');
    current == target
        || (descendants
            && current
                .strip_prefix(target)
                .is_some_and(|suffix| suffix.starts_with('/')))
}

/// Adds a draft URI, trimming surrounding whitespace only. Complex URI validation
/// stays on the server. Existing values are never normalized or deduplicated.
///
/// # Errors
/// Rejects an empty candidate or an exact duplicate without changing the draft.
pub fn add_redirect(existing: &[String], candidate: &str) -> Result<Vec<String>, &'static str> {
    let candidate = candidate.trim();
    if candidate.is_empty() {
        return Err("Enter a redirect URI.");
    }
    if existing.iter().any(|uri| uri == candidate) {
        return Err("Duplicate redirect URI.");
    }
    let mut result = existing.to_vec();
    result.push(candidate.to_owned());
    Ok(result)
}

/// Changes a checkbox only for a scope in the current server registry. This UX
/// helper does not grant authority or interpret internal Principal permissions.
pub fn toggle_scope(
    selected: &mut Vec<String>,
    registry: &[ScopeResponse],
    name: &str,
    checked: bool,
) {
    if !registry
        .iter()
        .any(|scope| scope.name == name && scope.kind != ScopeKind::Unknown)
    {
        return;
    }
    selected.retain(|scope| scope != name);
    if checked {
        selected.push(name.to_owned());
    }
}

/// Preserves useful validation messages while hiding server/SQL response details.
#[must_use]
pub fn http_message(status: u16, body: &str) -> String {
    match status {
        400 | 409 if !body.trim_start().starts_with('<') => body.to_owned(),
        401 => "Your session has expired. Sign in again.".to_owned(),
        403 | 404 => "This resource is unavailable, or your organization role does not permit this operation.".to_owned(),
        422 => "Check the form fields and try again.".to_owned(),
        429 => "Too many attempts. Please wait and try again.".to_owned(),
        _ => "The request could not be completed. Please try again.".to_owned(),
    }
}

/// Compares case-sensitive scope selections as sets so toggling a choice off/on
/// does not trigger an unnecessary replacement and saved-grant revocation.
#[must_use]
pub fn scope_selection_matches(left: &[String], right: &[String]) -> bool {
    left.len() == right.len() && left.iter().all(|name| right.contains(name))
}

/// Identifies the application-scope empty state independently of seeded OIDC rows.
/// Unknown kinds and protocol scopes are not application-defined API authority.
#[must_use]
pub fn application_scopes_empty(registry: &[ScopeResponse]) -> bool {
    !registry.iter().any(ScopeResponse::editable)
}

/// Compares exact URI registrations independently of display order. Both lists
/// contain unique original strings; no normalization or prefix matching occurs.
#[must_use]
pub fn redirect_selection_matches(left: &[String], right: &[String]) -> bool {
    left.len() == right.len() && left.iter().all(|uri| right.contains(uri))
}

/// Visual and persistence state of one item inside an explicit-save list editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftItemState {
    /// Persisted on the server and retained in the current draft.
    Saved,
    /// Staged in the local draft only; not persisted until the user saves.
    PendingAdd,
    /// Currently persisted on the server and staged for removal when saved.
    PendingRemove,
}

/// One displayed row in a list editor, preserving exact byte values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftListEntry {
    pub value: String,
    pub state: DraftItemState,
}

/// Pending addition/removal counts between saved server values and a local draft.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DraftChangeSummary {
    pub added: usize,
    pub removed: usize,
}

impl DraftChangeSummary {
    /// Returns `true` when the local draft diverges from persisted server state.
    #[must_use]
    pub const fn has_changes(self) -> bool {
        self.added > 0 || self.removed > 0
    }

    /// Formats a concise human-readable summary of pending additions and removals.
    #[must_use]
    pub fn describe(self) -> String {
        match (self.added, self.removed) {
            (0, 0) => String::new(),
            (added, 0) => format!("{added} to add"),
            (0, removed) => format!("{removed} to remove"),
            (added, removed) => format!("{added} to add, {removed} to remove"),
        }
    }
}

/// Computes exact persisted, pending-add, and pending-remove rows for a string list.
/// Order keeps persisted items first (so pending removals stay in place and undoable),
/// followed by newly staged additions. No URI normalization or folding occurs.
#[must_use]
pub fn diff_draft_list(
    saved: &[String],
    draft: &[String],
) -> (Vec<DraftListEntry>, DraftChangeSummary) {
    let mut entries = Vec::with_capacity(saved.len() + draft.len());
    let mut removed = 0usize;
    for item in saved {
        let state = if draft.contains(item) {
            DraftItemState::Saved
        } else {
            removed += 1;
            DraftItemState::PendingRemove
        };
        entries.push(DraftListEntry {
            value: item.clone(),
            state,
        });
    }
    let mut added = 0usize;
    for item in draft {
        if !saved.contains(item) {
            added += 1;
            entries.push(DraftListEntry {
                value: item.clone(),
                state: DraftItemState::PendingAdd,
            });
        }
    }
    (entries, DraftChangeSummary { added, removed })
}

/// Restores a persisted item that was staged for removal back into the local draft
/// without duplicating existing entries or normalizing bytes.
#[must_use]
pub fn restore_draft_item(draft: &[String], value: &str) -> Vec<String> {
    if draft.iter().any(|item| item == value) {
        return draft.to_vec();
    }
    let mut result = draft.to_vec();
    result.push(value.to_owned());
    result
}

/// Per-scope diff state for checkbox-based allow-list editors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeDraftState {
    Unselected,
    Saved,
    PendingAdd,
    PendingRemove,
}

/// Returns whether a scope is saved, staged for addition, staged for removal, or unselected.
#[must_use]
pub fn scope_draft_state(name: &str, saved: &[String], draft: &[String]) -> ScopeDraftState {
    match (
        saved.iter().any(|item| item == name),
        draft.iter().any(|item| item == name),
    ) {
        (true, true) => ScopeDraftState::Saved,
        (false, true) => ScopeDraftState::PendingAdd,
        (true, false) => ScopeDraftState::PendingRemove,
        (false, false) => ScopeDraftState::Unselected,
    }
}

/// Summarizes pending scope additions and removals using exact case-sensitive matching.
#[must_use]
pub fn diff_scopes(saved: &[String], draft: &[String]) -> DraftChangeSummary {
    let added = draft.iter().filter(|item| !saved.contains(item)).count();
    let removed = saved.iter().filter(|item| !draft.contains(item)).count();
    DraftChangeSummary { added, removed }
}
