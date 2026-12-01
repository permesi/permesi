//! Forgot-password page: asks the API to mail a reset link to a typed address.
//!
//! The page cannot tell whether the address has an account and must not appear to.
//! Every accepted request ends in the same acknowledgement, whether the server mailed
//! a link, found no account, found an unverified one, throttled the request or has
//! reset switched off. A request that did not get through shows fixed copy; the typed
//! address and the server's reply are never echoed.
//!
//! Flow Overview: validate the address locally, fetch a zero token from genesis, POST
//! the address without cookies, then acknowledge. Nothing is sent before the press.

use super::{HEADING, INPUT, LABEL, LEAD, TEXT_LINK};
use crate::{
    components::{Alert, AlertKind, Button, Spinner},
    features::auth::{client, opaque::normalize_email, token, types::PasswordResetRequest},
    routes::paths,
};
use leptos::{ev::SubmitEvent, prelude::*};
use leptos_router::components::A;

/// Shown for every accepted request, so it never confirms that an account exists.
const ACKNOWLEDGEMENT: &str = "If that email belongs to an account, a reset link is on the way.";
/// Shown when the request did not reach the API or the API could not take it.
const REQUEST_FAILED: &str = "The request could not be sent. Try again in a moment.";

/// Where the request for a reset link stands. Failures carry fixed copy only.
#[derive(Clone, Copy, Debug, PartialEq)]
enum RequestStatus {
    Idle,
    Pending,
    Sent,
    Failed(&'static str),
}

impl RequestStatus {
    /// Step name published as `data-state`; it never varies with the address typed.
    fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Failed(_) => "failed",
        }
    }
}

/// Renders the forgot-password form. One press sends one request; the outcome shown
/// is the same for every address the server accepts, so it discloses no account.
#[component]
pub fn ForgotPasswordPage() -> impl IntoView {
    let (email, set_email) = signal(String::new());
    let (status, set_status) = signal(RequestStatus::Idle);

    let request_action = Action::new_local(|email: &String| {
        let request = PasswordResetRequest {
            email: email.clone(),
        };
        async move {
            let zero_token = token::fetch_zero_token().await?;
            client::password_reset_request(&request, &zero_token).await
        }
    });

    Effect::new(move |_| {
        if let Some(result) = request_action.value().get() {
            set_status.set(match result {
                Ok(()) => RequestStatus::Sent,
                Err(_) => RequestStatus::Failed(REQUEST_FAILED),
            });
        }
    });

    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        if status.get_untracked() == RequestStatus::Pending {
            return;
        }
        match validate_email(&email.get_untracked()) {
            Ok(email) => {
                set_status.set(RequestStatus::Pending);
                request_action.dispatch(email);
            }
            Err(message) => set_status.set(RequestStatus::Failed(message)),
        }
    };

    view! {
        <section
            id="forgot-password"
            class="max-w-lg mx-auto"
            data-state=move || status.get().name()
        >
            <h1 class=HEADING>"Forgot password"</h1>
            <p class=LEAD>
                "Enter your account email and we will send a link to choose a new password."
            </p>
            <form class="mt-6" on:submit=on_submit>
                <label class=LABEL for="forgot_email">
                    "Email"
                </label>
                <input
                    id="forgot_email"
                    type="email"
                    autofocus
                    class=INPUT
                    autocomplete="email"
                    inputmode="email"
                    placeholder="name@inbox.im"
                    required
                    on:input=move |event| set_email.set(event_target_value(&event))
                />
                <div class="mt-4">
                    <Button
                        button_type="submit"
                        disabled=Signal::derive(move || status.get() == RequestStatus::Pending)
                    >
                        "Send reset link"
                    </Button>
                </div>
            </form>
            <div class="mt-4 min-h-7">
                {move || match status.get() {
                    RequestStatus::Idle => ().into_any(),
                    RequestStatus::Pending => view! { <Spinner /> }.into_any(),
                    RequestStatus::Sent => view! {
                        <Alert kind=AlertKind::Success message=ACKNOWLEDGEMENT.to_owned() />
                    }
                    .into_any(),
                    RequestStatus::Failed(message) => view! {
                        <Alert kind=AlertKind::Error message=message.to_owned() />
                    }
                    .into_any(),
                }}
            </div>
            <p class="mt-4">
                <A href={paths::LOGIN} {..} class=TEXT_LINK>
                    "Back to sign in"
                </A>
            </p>
        </section>
    }
}

/// Gives immediate feedback on an address that cannot be one; the server still decides
/// what, if anything, is mailed. Returns the normalized address to submit.
fn validate_email(email: &str) -> Result<String, &'static str> {
    let email = normalize_email(email);
    if email.is_empty() {
        return Err("Email is required.");
    }
    if !email.contains('@') {
        return Err("Email address looks invalid.");
    }
    Ok(email)
}
