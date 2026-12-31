//! Forgot-password page: asks the API to mail a reset link to a typed address.
//!
//! The page cannot tell whether the address has an account and must not appear to.
//! Every accepted request ends in the same acknowledgement, whether the server mailed
//! a link, found no account, found an unverified one or throttled the request. Only
//! a server with reset switched off shows no form, which says nothing about an account. A request that did not get through shows fixed copy; the typed
//! address and the server's reply are never echoed.
//!
//! Flow Overview: validate the address locally, fetch a zero token from genesis, POST
//! the address without cookies, then acknowledge. Nothing is sent before the press.

use super::{HEADING, INPUT, LABEL, LEAD, ResetOffer, TEXT_LINK, use_reset_offer};
use crate::{
    app_lib::errors::{Challenge, Wait},
    components::{Alert, AlertKind, Button, HumanCheck, Spinner, WaitNotice},
    features::auth::{client, opaque::normalize_email, token, types::PasswordResetRequest},
    routes::paths,
};
use leptos::{ev::SubmitEvent, prelude::*};
use leptos_router::components::A;

/// Shown for every accepted request, so it never confirms that an account exists.
const ACKNOWLEDGEMENT: &str = "If that email belongs to an account, a reset link is on the way. If you already asked, use the link from the earlier email.";
/// Shown when the request did not reach the API or the API could not take it.
const REQUEST_FAILED: &str = "The request could not be sent. Try again in a moment.";

/// Where the request for a reset link stands. Failures carry fixed copy only.
#[derive(Clone, Debug, PartialEq)]
enum RequestStatus {
    Idle,
    Pending,
    /// This network asked too often, whatever the addresses were.
    Waiting(Wait),
    /// This network has to pass the human check first.
    Checking(Challenge),
    Sent,
    Failed(&'static str),
}

impl RequestStatus {
    /// Whether another request has to wait.
    fn is_busy(&self) -> bool {
        matches!(self, Self::Pending | Self::Waiting(_))
    }

    /// Step name published as `data-state`; it never varies with the address typed.
    fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Pending => "pending",
            Self::Waiting(_) => "waiting",
            Self::Checking(_) => "confirming",
            Self::Sent => "sent",
            Self::Failed(_) => "failed",
        }
    }
}

/// Renders the page for what the server offers: the request form, or a note that password
/// reset is switched off.
#[component]
pub fn ForgotPasswordPage() -> impl IntoView {
    let (status, set_status) = signal(RequestStatus::Idle);
    let (offer, check_again) = use_reset_offer();

    view! {
        <section
            id="forgot-password"
            class="max-w-lg mx-auto"
            data-state=move || match offer.get() {
                ResetOffer::Checking => "checking",
                ResetOffer::Off => "unavailable",
                ResetOffer::Unknown => "unknown",
                ResetOffer::Available => status.get().name(),
            }
        >
            <h1 class=HEADING>"Forgot password"</h1>
            {move || match offer.get() {
                ResetOffer::Checking => view! { <div class="mt-4"><Spinner /></div> }.into_any(),
                ResetOffer::Off => view! {
                    <p class=LEAD>
                        "Password reset is not available on this server. Contact its operator to regain access."
                    </p>
                }
                .into_any(),
                ResetOffer::Unknown => view! {
                    <p class=LEAD>
                        "We could not check whether this server offers password reset."
                    </p>
                    <div class="mt-4">
                        <Button on_click=move |_| check_again.run(())>"Try again"</Button>
                    </div>
                }
                .into_any(),
                ResetOffer::Available => view! {
                    <RequestForm status=status set_status=set_status />
                }
                .into_any(),
            }}
            <p class="mt-4">
                <A href={paths::LOGIN} {..} class=TEXT_LINK>
                    "Back to sign in"
                </A>
            </p>
        </section>
    }
}

/// Asks for the address. One press sends one request; the outcome shown is the same for
/// every address the server accepts, so it discloses no account.
#[component]
fn RequestForm(
    status: ReadSignal<RequestStatus>,
    set_status: WriteSignal<RequestStatus>,
) -> impl IntoView {
    let (email, set_email) = signal(String::new());
    let solving = RwSignal::new(false);

    let request_action = Action::new_local(|(email, token): &(String, Option<String>)| {
        let request = PasswordResetRequest {
            email: email.clone(),
            challenge_token: token.clone(),
        };
        async move {
            let zero_token = token::fetch_zero_token(token::Purpose::Reset).await?;
            client::password_reset_request(&request, &zero_token).await
        }
    });

    Effect::new(move |_| {
        if let Some(result) = request_action.value().get() {
            set_status.set(match result {
                Ok(()) => RequestStatus::Sent,
                Err(err) => match (err.wait(), err.challenge()) {
                    (Some(wait), _) => RequestStatus::Waiting(wait),
                    (None, Some(challenge)) => RequestStatus::Checking(challenge.clone()),
                    (None, None) => RequestStatus::Failed(REQUEST_FAILED),
                },
            });
        }
    });

    let submit = move |token: Option<String>| {
        if status.get_untracked().is_busy() {
            return;
        }
        match validate_email(&email.get_untracked()) {
            Ok(email) => {
                set_status.set(RequestStatus::Pending);
                request_action.dispatch((email, token));
            }
            Err(message) => set_status.set(RequestStatus::Failed(message)),
        }
    };
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        submit(None);
    };

    view! {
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
                disabled=solving
                on:input=move |event| set_email.set(event_target_value(&event))
            />
            <div class="mt-4">
                <Button
                    button_type="submit"
                    disabled=Signal::derive(move || status.get().is_busy() || solving.get())
                >
                    "Send reset link"
                </Button>
            </div>
        </form>
        <div class="mt-4 min-h-7">
            {move || match status.get() {
                RequestStatus::Idle => ().into_any(),
                RequestStatus::Pending => view! { <Spinner /> }.into_any(),
                RequestStatus::Waiting(wait) => view! {
                    <WaitNotice wait on_end=move |()| set_status.set(RequestStatus::Idle) />
                }
                .into_any(),
                RequestStatus::Checking(challenge) => view! {
                    <HumanCheck action="reset" challenge working=solving on_token=move |token| submit(Some(token)) />
                }
                .into_any(),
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
