//! What the page of a machine knows, and what it says when an answer got lost.

use crate::{
    components::{Alert, AlertKind, StatusBadge, StatusTone},
    features::machines::types::MachineDetail,
};
use leptos::prelude::*;

/// The section whose change got no answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    Secrets,
    End,
}

/// The machine as it was last read, shared by all sections of its page.
#[derive(Clone, Copy)]
pub(super) struct Reading {
    pub detail: RwSignal<MachineDetail>,
    /// Counts the reads that worked.
    pub reads: RwSignal<u32>,
    pub pending: RwSignal<bool>,
    pub reload: Callback<()>,
    /// A change may have been made that no read has shown yet.
    uncertain: RwSignal<bool>,
    lost: RwSignal<Option<Place>>,
}

impl Reading {
    pub(super) fn new(
        detail: RwSignal<MachineDetail>,
        pending: RwSignal<bool>,
        reads: RwSignal<u32>,
        reload: Callback<()>,
    ) -> Self {
        let uncertain = RwSignal::new(false);
        Effect::new(move |_| {
            if reads.get() > 0 {
                uncertain.set(false);
            }
        });
        Self {
            detail,
            reads,
            pending,
            reload,
            uncertain,
            lost: RwSignal::new(None),
        }
    }

    /// No answer arrived: the change may have been made, so the machine is read again.
    pub(super) fn lose(self, place: Place) {
        self.uncertain.set(true);
        self.lost.set(Some(place));
        self.reload.run(());
    }

    /// The next action makes the message about the one before pointless.
    pub(super) fn begin(self) {
        self.lost.set(None);
    }

    pub(super) fn uncertain(self) -> bool {
        self.uncertain.get()
    }
}

/// Tells what to do after a change without an answer, once it is clear whether the page is up to date.
#[component]
pub(super) fn LostAnswer(id: &'static str, reading: Reading, place: Place) -> impl IntoView {
    let message = move || {
        if reading.lost.get() != Some(place) || reading.pending.get() {
            None
        } else if reading.uncertain() {
            Some("No answer arrived. Refresh, then look at the status.")
        } else {
            Some("No answer arrived. Look at the status.")
        }
    };
    view! { <div id=id aria-live="polite">{move || message().map(|message| view! { <Alert kind=AlertKind::Error message=message.to_owned() /> })}</div> }
}

/// Stands for a status that the page could not read after a change.
#[component]
pub(super) fn UnknownStatus() -> impl IntoView {
    view! { <StatusBadge tone=StatusTone::Neutral label="Not known" /> }
}
