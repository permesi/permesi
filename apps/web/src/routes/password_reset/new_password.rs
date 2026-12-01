//! New-password form for the reset page: collects the password twice, checks it
//! locally and hands the agreed value to its owner.
//!
//! The form is deliberately ignorant of the reset link. It holds no token, sends no
//! request and decides nothing about the account, so the plaintext stays in the two
//! field signals until the owning page starts the ceremony. It stays mounted while a
//! submission is pending or has failed, which keeps typed input, focus and layout
//! in place across a retry.

use super::{INPUT, LABEL, LEAD};
use crate::components::{Alert, AlertKind, Button, Spinner};
use leptos::{ev::SubmitEvent, prelude::*};

/// Minimum password length enforced by the client for early UX feedback.
const MIN_PASSWORD_LENGTH: usize = 12;

/// Renders the form and calls `on_confirm` with a password that passed the local
/// checks. `failure` is the owner's retryable error; a local validation message
/// takes its place until the next valid submission.
#[component]
pub(super) fn NewPasswordForm(
    #[prop(into)] pending: Signal<bool>,
    #[prop(into)] failure: Signal<Option<String>>,
    on_confirm: Callback<String>,
) -> impl IntoView {
    let (password, set_password) = signal(String::new());
    let (confirmation, set_confirmation) = signal(String::new());
    let (invalid, set_invalid) = signal::<Option<String>>(None);

    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        match validate_new_password(&password.get_untracked(), &confirmation.get_untracked()) {
            Ok(password) => {
                set_invalid.set(None);
                on_confirm.run(password);
            }
            Err(message) => set_invalid.set(Some(message)),
        }
    };

    view! {
        <p class=LEAD>"Choose a new password. You will sign in with it afterwards."</p>
        <form class="mt-6" on:submit=on_submit>
            <div class="space-y-4">
                <div>
                    <label class=LABEL for="new_password">
                        "New password"
                    </label>
                    <input
                        id="new_password"
                        type="password"
                        autofocus
                        class=INPUT
                        autocomplete="new-password"
                        aria-describedby="new_password_hint"
                        required
                        on:input=move |event| set_password.set(event_target_value(&event))
                    />
                    <p id="new_password_hint" class="mt-2 text-xs text-gray-500 dark:text-gray-400">
                        {format!("At least {MIN_PASSWORD_LENGTH} characters.")}
                    </p>
                </div>
                <div>
                    <label class=LABEL for="confirm_password">
                        "Confirm new password"
                    </label>
                    <input
                        id="confirm_password"
                        type="password"
                        class=INPUT
                        autocomplete="new-password"
                        required
                        on:input=move |event| set_confirmation.set(event_target_value(&event))
                    />
                </div>
            </div>
            <div class="mt-6">
                <Button button_type="submit" disabled=pending>
                    "Reset password"
                </Button>
            </div>
        </form>
        <div class="mt-4 min-h-7">
            {move || {
                if pending.get() {
                    view! { <Spinner /> }.into_any()
                } else if let Some(message) = invalid.get().or_else(|| failure.get()) {
                    view! { <Alert kind=AlertKind::Error message=message /> }.into_any()
                } else {
                    ().into_any()
                }
            }}
        </div>
    }
}

/// Gives immediate form feedback; the server still enforces the reset itself.
/// Returns the password to register once both entries agree.
fn validate_new_password(password: &str, confirmation: &str) -> Result<String, String> {
    if password.trim().is_empty() || confirmation.trim().is_empty() {
        return Err("Both password fields are required.".to_owned());
    }
    if password != confirmation {
        return Err("Passwords do not match.".to_owned());
    }
    if password.trim().len() < MIN_PASSWORD_LENGTH {
        return Err(format!(
            "Password must be at least {MIN_PASSWORD_LENGTH} characters."
        ));
    }
    Ok(password.to_owned())
}
