//! Reset-password page: turns a mailed reset link into a new password on an explicit
//! press. Opening the link is passive: mail scanners, link previews and prefetchers
//! load URLs with no person behind them, so loading this page sends nothing. The
//! token travels in the URL fragment; it is moved into memory and the fragment is
//! removed from history before anything else happens. If the browser refuses that
//! rewrite the page fails closed and offers no form. The token never reaches storage,
//! a request URL, the document or a log.
//!
//! The token stays in memory while the form is open, so a mistyped confirmation or a
//! dropped connection can be retried without another email. It is discarded on success
//! and as soon as the server refuses it. A refusal always shows the same guidance: the
//! server answers alike for an unknown, expired, used or superseded link, and this page
//! adds no detail of its own. Other failures show fixed copy, never server text.
//!
//! Success never signs the browser in. The server clears any session cookie, this page
//! drops the matching in-memory session, and the user continues at the ordinary
//! sign-in, where the account's second factor is still required.
//!
//! Flow Overview: on mount, take the token from the fragment and replace the history
//! entry. With a token held, show the new-password form. On submit, validate locally,
//! then run the OPAQUE registration ceremony: zero token, start, zero token, finish.
//! Show success with a sign-in link, the unusable-link guidance with a way to request
//! a new link, or a retryable failure beside the form.

use super::{HEADING, TEXT_LINK, new_password::NewPasswordForm};
use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind},
    features::auth::{
        link_token::{FragmentNotCleared, take_link_token},
        opaque::{PasswordResetError, reset_password},
        state::{AuthContext, use_auth},
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::components::A;

/// One message for every link the server will not honour, and for a missing token.
const LINK_UNUSABLE: &str = "This reset link is invalid or has expired. Request a new link, or sign in if you already changed your password.";
const LINK_NOT_CLEARED: &str = "This link could not be opened safely. Close this tab and open the link from your email again, or request a new link.";
const RESET_INTERRUPTED: &str = "The password could not be reset. Try again in a moment.";
const RESET_THROTTLED: &str = "Too many attempts. Please wait a moment and try again.";
/// Navigation styled as the primary action, matching `Button`.
const PRIMARY_LINK: &str = "inline-flex w-full cursor-pointer items-center justify-center rounded-lg bg-blue-700 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-800 focus:outline-none focus:ring-4 focus:ring-blue-300 sm:w-auto dark:bg-blue-600 dark:hover:bg-blue-700 dark:focus:ring-blue-800";

/// Where the reset stands. The first three variants are what mount can decide from
/// the link; a press then moves between `Ready`, `Pending` and one of the endings.
#[derive(Clone, Copy, Debug, PartialEq)]
enum ResetStatus {
    /// A link token is held in memory and waits for a confirmed new password.
    Ready,
    /// No token arrived, or the server refused the one held; either way it is gone.
    Unusable,
    /// The fragment could not be removed from the URL, so the token was dropped.
    FragmentNotCleared,
    Pending,
    Success,
}

impl ResetStatus {
    /// Step name published as `data-state`; it names the step and nothing about the account.
    fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Unusable => "unusable",
            Self::FragmentNotCleared => "unsafe",
        }
    }

    /// Whether the new-password form is on offer or its submission is in flight.
    fn offers_form(self) -> bool {
        match self {
            Self::Ready | Self::Pending => true,
            Self::Unusable | Self::FragmentNotCleared | Self::Success => false,
        }
    }
}

/// One confirmed submission: the held link token and the validated new password.
struct ResetInput {
    token: String,
    password: String,
}

/// Renders the reset-password page. The link token is taken from the URL fragment at
/// mount and held in memory only. Nothing is sent before the user submits a confirmed
/// new password, and a successful reset leaves the browser signed out.
#[component]
pub fn ResetPasswordPage() -> impl IntoView {
    let auth = use_auth();
    let (initial_status, link_token) = match take_link_token(paths::RESET_PASSWORD) {
        Ok(Some(token)) => (ResetStatus::Ready, Some(token)),
        Ok(None) => (ResetStatus::Unusable, None),
        Err(FragmentNotCleared) => (ResetStatus::FragmentNotCleared, None),
    };
    let (status, set_status) = signal(initial_status);
    let link_token = StoredValue::new(link_token);
    let (failure, set_failure) = signal::<Option<String>>(None);

    let reset_action = Action::new_local(|input: &ResetInput| {
        reset_password(input.token.clone(), input.password.clone())
    });

    // The token outlives a retryable failure only; success and refusal both drop it.
    Effect::new(move |_| {
        let Some(result) = reset_action.value().get() else {
            return;
        };
        match result {
            Ok(()) => {
                link_token.set_value(None);
                forget_local_session(auth);
                set_status.set(ResetStatus::Success);
            }
            Err(PasswordResetError::Refused) => {
                link_token.set_value(None);
                set_status.set(ResetStatus::Unusable);
            }
            Err(PasswordResetError::Interrupted(err)) => {
                set_failure.set(Some(retry_message(&err).to_owned()));
                set_status.set(ResetStatus::Ready);
            }
        }
    });

    // Only a press on a ready form starts the ceremony, so a second press while one
    // is in flight sends nothing.
    let on_confirm = Callback::new(move |password: String| {
        if status.get_untracked() != ResetStatus::Ready {
            return;
        }
        let Some(token) = link_token.get_value() else {
            set_status.set(ResetStatus::Unusable);
            return;
        };
        set_failure.set(None);
        set_status.set(ResetStatus::Pending);
        reset_action.dispatch(ResetInput { token, password });
    });

    view! {
        <section
            id="reset-password"
            class="max-w-lg mx-auto"
            data-state=move || status.get().name()
        >
            <h1 class=HEADING>"Reset your password"</h1>
            <Show when=move || status.get().offers_form()>
                <NewPasswordForm
                    pending=Signal::derive(move || status.get() == ResetStatus::Pending)
                    failure
                    on_confirm
                />
            </Show>
            <ResetOutcome status />
        </section>
    }
}

/// Presents the outcomes that end the form: success, or a link that cannot be used.
#[component]
fn ResetOutcome(status: ReadSignal<ResetStatus>) -> impl IntoView {
    view! {
        {move || match status.get() {
            ResetStatus::Ready | ResetStatus::Pending => ().into_any(),
            ResetStatus::Success => view! {
                <div class="mt-4">
                    <Alert
                        kind=AlertKind::Success
                        message="Password updated. Sign in with your new password.".to_owned()
                    />
                    <div class="mt-4">
                        <A href={paths::LOGIN} {..} class=PRIMARY_LINK>
                            "Continue to sign in"
                        </A>
                    </div>
                </div>
            }
            .into_any(),
            ResetStatus::Unusable => view! { <DeadLink message=LINK_UNUSABLE /> }.into_any(),
            ResetStatus::FragmentNotCleared => {
                view! { <DeadLink message=LINK_NOT_CLEARED /> }.into_any()
            }
        }}
    }
}

/// Explains a link that cannot be used and offers the two ways forward.
#[component]
fn DeadLink(message: &'static str) -> impl IntoView {
    view! {
        <div class="mt-4">
            <Alert kind=AlertKind::Error message=message.to_owned() />
            <p class="mt-2 flex flex-wrap gap-x-6">
                <A href={paths::FORGOT_PASSWORD} {..} class=TEXT_LINK>
                    "Request a new link"
                </A>
                <A href={paths::LOGIN} {..} class=TEXT_LINK>
                    "Back to sign in"
                </A>
            </p>
        </div>
    }
}

/// Picks fixed copy for a failure that left the token usable. The error's own text is
/// never shown: it may quote a server reply.
fn retry_message(err: &AppError) -> &'static str {
    match err {
        AppError::Http { status: 429, .. } => RESET_THROTTLED,
        AppError::Http { .. }
        | AppError::Config(_)
        | AppError::Network(_)
        | AppError::Timeout(_)
        | AppError::Parse(_)
        | AppError::Serialization(_) => RESET_INTERRUPTED,
    }
}

/// Brings this tab in line with the server, which cleared the session cookie when it
/// accepted the reset. Only the in-memory session and the sign-in marker are removed;
/// nothing is written.
fn forget_local_session(auth: AuthContext) {
    auth.clear_session();
    if let Some(storage) = web_sys::window()
        .and_then(|window| window.local_storage().ok())
        .flatten()
    {
        let _ = storage.remove_item("permesi_logged_in");
    }
}
