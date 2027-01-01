//! The only view of a new secret, and what guards it while it is open.

use crate::{
    components::{Alert, AlertKind, CopyValue},
    routes::oauth::common::on_page_hidden,
};
use leptos::prelude::*;

/// Whether somebody may close the dialog with the secret in it.
#[derive(Clone, Copy)]
pub(super) struct Guard {
    copied: RwSignal<bool>,
    asked: RwSignal<bool>,
}

impl Guard {
    /// Drops the secret too when the browser may keep the page: it would show it again with its Back
    /// button. A dialog that still waits for its secret stays open, or nobody would see it.
    pub(super) fn new<T: Send + Sync + 'static>(
        secret: RwSignal<Option<T>>,
        open: RwSignal<bool>,
    ) -> Self {
        on_page_hidden(move || {
            if secret.with_untracked(Option::is_some) {
                secret.set(None);
                open.set(false);
            }
        });
        let guard = Self {
            copied: RwSignal::new(false),
            asked: RwSignal::new(false),
        };
        Effect::new(move |_| {
            if secret.with(Option::is_none) {
                guard.copied.set(false);
                guard.asked.set(false);
            }
        });
        guard
    }

    /// Asks once when the secret was not copied. Somebody who wrote it down closes again.
    pub(super) fn leave<T: Send + Sync + 'static>(
        self,
        secret: RwSignal<Option<T>>,
    ) -> Callback<(), bool> {
        Callback::new(move |()| {
            if secret.with_untracked(Option::is_none)
                || self.copied.get_untracked()
                || self.asked.get_untracked()
            {
                return true;
            }
            self.asked.set(true);
            false
        })
    }
}

/// Takes the focus, so that a screen reader starts here and not at the button that is gone.
#[component]
pub(super) fn SecretHeading(#[prop(into)] text: String) -> impl IntoView {
    let heading = NodeRef::<leptos::html::H3>::new();
    Effect::new(move |_| {
        if let Some(heading) = heading.get() {
            request_animation_frame(move || {
                let _ = heading.focus();
            });
        }
    });
    view! { <h3 node_ref=heading tabindex="-1" class="break-words text-sm font-medium outline-none">{text}</h3> }
}

#[component]
pub(super) fn SecretValue(value: String, guard: Guard) -> impl IntoView {
    view! { <CopyValue value label="secret" code_id="one-time-machine-secret" button_text="Copy secret" done=guard.copied /> }
}

/// Says that the secret can't be shown again, and asks before it is lost.
#[component]
pub(super) fn SecretNotes(guard: Guard) -> impl IntoView {
    view! {
        <Alert kind=AlertKind::Warning quiet=true message="The secret is shown only now. Save it before you close this window. If it gets lost, create a new one.".to_owned() />
        {move || guard.asked.get().then(|| view! {
            <Alert kind=AlertKind::Error message="You did not copy the secret yet. Close the window again if you don't need it.".to_owned() />
        })}
    }
}
