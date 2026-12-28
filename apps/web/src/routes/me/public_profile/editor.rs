//! State of the public profile page: what the server has, and how one field of it changes.

use crate::{
    app_lib::AppError,
    features::{
        auth::state::AuthContext,
        me::{
            client,
            types::{
                MePublicProfileResponse, MePublicProfileUpdateRequest,
                profile_fields::{Field, unchanged},
            },
        },
    },
};
use leptos::prelude::*;

/// Where the page shows the outcome of a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    Status,
    Username,
    Field(Field),
}

/// Shared by every line. Only one change runs at a time.
#[derive(Clone, Copy)]
pub(super) struct Editor {
    pub(super) auth: AuthContext,
    /// What the server has; every answer replaces it.
    pub(super) saved: RwSignal<MePublicProfileResponse>,
    pub(super) busy: RwSignal<bool>,
    /// Where the last change was saved.
    pub(super) confirmed: RwSignal<Option<Place>>,
    /// Why the last change was refused, and where.
    refused: RwSignal<Option<(Place, String)>>,
    drafts: RwSignal<Vec<Place>>,
}

impl Editor {
    pub(super) fn new(auth: AuthContext, saved: MePublicProfileResponse) -> Self {
        Self {
            auth,
            saved: RwSignal::new(saved),
            busy: RwSignal::new(false),
            confirmed: RwSignal::new(None),
            refused: RwSignal::new(None),
            drafts: RwSignal::new(Vec::new()),
        }
    }

    /// Whether any open line holds something that is not saved.
    pub(super) fn dirty(self) -> Signal<bool> {
        Signal::derive(move || self.drafts.with(|drafts| !drafts.is_empty()))
    }

    /// Keeps track of the line's draft while its editor exists.
    pub(super) fn track_draft(self, place: Place, changed: Signal<bool>) {
        let mark = move |dirty: bool| {
            let known = self
                .drafts
                .try_with_untracked(|drafts| drafts.contains(&place));
            if known == Some(!dirty) {
                self.drafts.try_update(|drafts| {
                    drafts.retain(|draft| *draft != place);
                    if dirty {
                        drafts.push(place);
                    }
                });
            }
        };
        Effect::new(move |_| mark(changed.get()));
        on_cleanup(move || mark(false));
    }

    pub(super) fn refusal(self, place: Place) -> Option<String> {
        self.refused
            .get()
            .and_then(|(at, message)| (at == place).then_some(message))
    }

    /// Shows a refusal that needed no request.
    pub(super) fn refuse(self, place: Place, message: &str) {
        self.confirmed.try_set(None);
        self.refused.try_set(Some((place, message.to_owned())));
    }

    pub(super) fn forget_refusal(self, place: Place) {
        self.refused.update(|refused| {
            if refused.as_ref().is_some_and(|(at, _)| *at == place) {
                *refused = None;
            }
        });
    }

    /// Saves the last known profile with one change and tells whether that worked. When the
    /// profile changed elsewhere, nothing is saved and the page shows what the server has now.
    pub(super) async fn change(
        self,
        place: Place,
        apply: impl FnOnce(&mut MePublicProfileUpdateRequest),
    ) -> bool {
        let base = self.saved.get_untracked();
        let mut request = unchanged(&base);
        apply(&mut request);
        self.confirmed.set(None);
        self.refused.set(None);
        self.busy.set(true);
        let result = client::update_public_profile_settings(&request).await;
        let saved = match result {
            Ok(saved) => {
                self.saved.try_set(saved);
                self.confirmed.try_set(Some(place));
                true
            }
            Err(AppError::Http { status: 401, .. }) => {
                self.auth.reconcile_session_after_refusal();
                false
            }
            Err(err) => {
                let conflict = matches!(err, AppError::Http { status: 409, .. });
                let elsewhere = conflict
                    && self
                        .reload()
                        .await
                        .is_some_and(|version| version != base.profile_version);
                let message = if elsewhere {
                    "Your profile was changed somewhere else in the meantime. This page now shows how it is. Nothing of yours is lost: look at it and save again.".to_owned()
                } else {
                    err.friendly_message(
                        "This could not be saved right now. Your change is still here, try again.",
                    )
                };
                self.refuse(place, &message);
                false
            }
        };
        self.busy.try_set(false);
        saved
    }

    /// Fetches the profile again and returns its version. An answer that is older than what the
    /// page already shows changes nothing.
    pub(super) async fn reload(self) -> Option<i64> {
        let current = client::fetch_public_profile_settings().await.ok()?;
        let version = current.profile_version;
        self.saved.try_update(|saved| {
            if version >= saved.profile_version {
                *saved = current;
            }
        });
        Some(version)
    }

    /// Creates the profile, private and empty, for changes that need one to exist.
    pub(super) async fn ensure_exists(self) -> bool {
        let exists = self
            .saved
            .with_untracked(|saved| saved.state.is_initialized())
            || self.change(Place::Status, |_| {}).await;
        // The person changed something else, which shows its own outcome.
        self.confirmed.try_set(None);
        exists
    }
}
