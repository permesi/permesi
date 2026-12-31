//! Verify-email route that confirms a mailed verification link on an explicit
//! press and offers resend. Opening the link is passive: mail scanners, link
//! previews and prefetchers load URLs with no person behind them, so loading
//! this page must never activate an account. The token travels in the URL
//! fragment to stay out of server logs; it is moved into memory and the
//! fragment is removed from history before anything else happens. The token
//! never reaches storage, a request URL or a log, and it is dropped after one
//! submission, so a second press or a reload has nothing to send. It is kept
//! when it was never submitted, because Genesis gave no admission token.
//!
//! If the browser refuses to rewrite history the page fails closed: the token
//! is discarded and no action is offered. Continuing would leave the link in
//! the address bar, and navigating away from it would copy it into history.
//!
//! Flow Overview: on mount, take the token from the fragment and replace the
//! history entry. With a token held and no session, show `Verify email`. On
//! press, fetch a zero token from genesis and POST the link token to the API
//! with credentials, so the signup-binding cookie of the browser that
//! registered travels with it, then show success or the server's refusal. If
//! the link is missing, unusable or refused, allow the user to request a new
//! one. Signed-in browsers get the not-found page and no action.

use crate::{
    app_lib::{
        AppError,
        errors::{Challenge, Wait},
    },
    components::{Alert, AlertKind, Button, HumanCheck, Spinner, WaitNotice},
    features::auth::{
        client,
        link_token::{FragmentNotCleared, take_link_token},
        state::use_auth,
        token,
        types::{ResendVerificationRequest, VerifyEmailRequest},
    },
    routes::{not_found::NotFoundContent, paths},
};
use leptos::{ev::MouseEvent, prelude::*};
use leptos_router::{NavigateOptions, hooks::use_navigate};

/// UI state for the email verification flow. The first three variants are
/// decided once at mount from the link; the rest follow the user's press.
#[derive(Clone, Debug, PartialEq)]
enum VerifyStatus {
    /// A link token is held in memory and waits for the user's press.
    Ready,
    MissingToken,
    /// The fragment could not be removed from the URL, so the token was dropped.
    FragmentNotCleared,
    Pending,
    /// The server refused to look at the token for a while; it is still held.
    Waiting(Wait),
    /// The server refused for now without saying how long; the token is still held.
    Busy,
    /// Genesis gave no admission token, so nothing was sent; the token is still held.
    Unsent,
    Success,
    Error(String),
}

/// How far one press got.
#[derive(Clone)]
enum Attempt {
    /// The link never left the browser.
    Unsent(AppError),
    Answered(Result<(), AppError>),
}

impl VerifyStatus {
    /// Whether the press that submits the link token is on offer or in flight.
    fn offers_verification(&self) -> bool {
        match self {
            Self::Ready | Self::Pending | Self::Waiting(_) | Self::Busy | Self::Unsent => true,
            Self::MissingToken | Self::FragmentNotCleared | Self::Success | Self::Error(_) => false,
        }
    }

    /// Whether this link cannot verify the account, so a new one is worth requesting.
    fn needs_new_link(&self) -> bool {
        match self {
            Self::MissingToken | Self::FragmentNotCleared | Self::Error(_) => true,
            Self::Ready
            | Self::Pending
            | Self::Waiting(_)
            | Self::Busy
            | Self::Unsent
            | Self::Success => false,
        }
    }
}

/// UI state for the resend verification flow.
#[derive(Clone, Debug, PartialEq)]
enum ResendStatus {
    Idle,
    Pending,
    Waiting(Wait),
    /// This network has to pass the human check first.
    Checking(Challenge),
    Success,
    Error(String),
}

/// Renders the verify-email page and manages verification and resend actions.
/// The link token is taken from the URL fragment at mount, held in memory only and
/// submitted once, when the user presses `Verify email`. Nothing is sent before
/// that press, and a signed-in browser is offered no action.
#[component]
pub fn VerifyEmailPage() -> impl IntoView {
    let auth = use_auth();
    let (initial_status, link_token) = match take_link_token(paths::VERIFY_EMAIL) {
        Ok(Some(token)) => (VerifyStatus::Ready, Some(token)),
        Ok(None) => (VerifyStatus::MissingToken, None),
        Err(FragmentNotCleared) => (VerifyStatus::FragmentNotCleared, None),
    };
    let (status, set_status) = signal(initial_status);
    let link_token = StoredValue::new(link_token);

    let verify_action = Action::new_local(move |token_value: &String| {
        let token_value = token_value.clone();
        async move {
            let request = VerifyEmailRequest { token: token_value };
            match token::fetch_zero_token(token::Purpose::Signup).await {
                Ok(zero_token) => {
                    Attempt::Answered(client::verify_email(&request, &zero_token).await)
                }
                Err(err) => Attempt::Unsent(err),
            }
        }
    });

    Effect::new(move |_| {
        if let Some(attempt) = verify_action.value().get() {
            if status.get_untracked() == VerifyStatus::Success {
                return;
            }
            let result = match attempt {
                Attempt::Answered(result) => result,
                Attempt::Unsent(err) => {
                    set_status.set(
                        err.wait()
                            .map_or(VerifyStatus::Unsent, VerifyStatus::Waiting),
                    );
                    return;
                }
            };
            if let Err(Some(wait)) = result.as_ref().map_err(AppError::wait) {
                set_status.set(VerifyStatus::Waiting(wait));
                return;
            }
            if let Err(AppError::Http { status: 429, .. }) = &result {
                set_status.set(VerifyStatus::Busy);
                return;
            }
            link_token.set_value(None);
            set_status.set(match result {
                Ok(()) => VerifyStatus::Success,
                Err(err) => VerifyStatus::Error(err.to_string()),
            });
        }
    });

    // Only a press on a ready page submits, and any answer but "later" drops the token: a second
    // press, a re-render or a reload has nothing left to send.
    let on_verify = Callback::new(move |_: MouseEvent| {
        if !matches!(
            status.get_untracked(),
            VerifyStatus::Ready | VerifyStatus::Busy | VerifyStatus::Unsent
        ) {
            return;
        }
        let Some(token) = link_token.get_value() else {
            return;
        };
        set_status.set(VerifyStatus::Pending);
        verify_action.dispatch(token);
    });

    view! {
        <Show
            when=move || !auth.is_loading.get()
            fallback=move || view! { <Spinner /> }
        >
            {move || {
                if auth.is_authenticated.get() {
                    view! { <NotFoundContent /> }.into_any()
                } else {
                    view! {
                        <div class="max-w-lg mx-auto">
                            <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                                "Verify your email"
                            </h1>
                            <Show when=move || status.get().offers_verification()>
                                <VerifyAction
                                    pending=Signal::derive(move || status.get() == VerifyStatus::Pending)
                                    waiting=Signal::derive(move || matches!(status.get(), VerifyStatus::Waiting(_)))
                                    on_verify
                                />
                            </Show>
                            <VerificationResult status set_status />
                            <Show when=move || status.get().needs_new_link()>
                                <ResendVerification />
                            </Show>
                        </div>
                    }
                    .into_any()
                }
            }}
        </Show>
    }
}

/// Offers the single explicit press that submits the held link token. The button
/// stays mounted while the request is pending, so focus and layout do not move.
#[component]
fn VerifyAction(
    #[prop(into)] pending: Signal<bool>,
    #[prop(into)] waiting: Signal<bool>,
    on_verify: Callback<MouseEvent>,
) -> impl IntoView {
    view! {
        <div class="mt-4">
            <p class="text-sm text-gray-600 dark:text-gray-300">
                "Confirm this email address to finish creating your account."
            </p>
            <div class="mt-4">
                <Button button_type="button" disabled=Signal::derive(move || pending.get() || waiting.get()) on_click=on_verify>
                    "Verify email"
                </Button>
            </div>
            {move || pending.get().then_some(view! { <div class="mt-4"><Spinner /></div> })}
        </div>
    }
}

/// Presents verification outcomes without taking ownership of the token-bearing action.
#[component]
fn VerificationResult(
    status: ReadSignal<VerifyStatus>,
    set_status: WriteSignal<VerifyStatus>,
) -> impl IntoView {
    let navigate_for_success = StoredValue::new(use_navigate());
    view! {
                            {move || match status.get() {
                                VerifyStatus::Ready | VerifyStatus::Pending => ().into_any(),
                                VerifyStatus::Waiting(wait) => view! {
                                    <div class="mt-4">
                                        <WaitNotice wait on_end=move |()| set_status.set(VerifyStatus::Ready) />
                                    </div>
                                }
                                .into_any(),
                                VerifyStatus::Busy => view! {
                                    <div class="mt-4">
                                        <Alert
                                            kind=AlertKind::Error
                                            message="Too many attempts right now. Your link still works: try again in a few minutes.".to_string()
                                        />
                                    </div>
                                }
                                .into_any(),
                                VerifyStatus::Unsent => view! {
                                    <div class="mt-4">
                                        <Alert
                                            kind=AlertKind::Error
                                            message="Your email could not be verified right now. Your link still works: try again in a moment.".to_string()
                                        />
                                    </div>
                                }
                                .into_any(),
                                VerifyStatus::Success => view! {
                                    <div class="mt-4">
                                        <Alert
                                            kind=AlertKind::Success
                                            message="Email verified. You can sign in now.".to_string()
                                        />
                                        <div class="mt-4">
                                            <Button
                                                button_type="button"
                                                on_click=move |_| {
                                                    navigate_for_success.get_value()(
                                                        "/login",
                                                        NavigateOptions::default(),
                                                    );
                                                }
                                            >
                                                "Continue to sign in"
                                            </Button>
                                        </div>
                                    </div>
                                }
                                .into_any(),
                                VerifyStatus::MissingToken => view! {
                                    <div class="mt-4">
                                        <Alert
                                            kind=AlertKind::Error
                                            message="Missing verification token. Check your email link.".to_string()
                                        />
                                    </div>
                                }
                                .into_any(),
                                VerifyStatus::FragmentNotCleared => view! {
                                    <div class="mt-4">
                                        <Alert
                                            kind=AlertKind::Error
                                            message="This link could not be opened safely. Close this tab and open the link from your email again, or request a new link.".to_string()
                                        />
                                    </div>
                                }
                                .into_any(),
                                VerifyStatus::Error(message) => view! {
                                    <div class="mt-4">
                                        <Alert kind=AlertKind::Error message=message />
                                    </div>
                                }
                                .into_any(),
                            }}
    }
}

/// Keeps resend state separate from the one-shot verification-token flow.
#[component]
fn ResendVerification() -> impl IntoView {
    let (resend_email, set_resend_email) = signal(String::new());
    let (resend_status, set_resend_status) = signal(ResendStatus::Idle);
    let resend_action = Action::new_local(move |(email, token): &(String, Option<String>)| {
        let request = ResendVerificationRequest {
            email: email.clone(),
            challenge_token: token.clone(),
        };
        async move {
            let zero_token = token::fetch_zero_token(token::Purpose::Signup).await?;
            client::resend_verification(&request, &zero_token).await
        }
    });

    Effect::new(move |_| {
        if let Some(result) = resend_action.value().get() {
            match result {
                Ok(()) => set_resend_status.set(ResendStatus::Success),
                Err(err) => set_resend_status.set(match (err.wait(), err.challenge()) {
                    (Some(wait), _) => ResendStatus::Waiting(wait),
                    (None, Some(challenge)) => ResendStatus::Checking(challenge.clone()),
                    (None, None) => ResendStatus::Error(err.to_string()),
                }),
            }
        }
    });

    let solving = RwSignal::new(false);
    let resend = move |token: Option<String>| {
        if resend_action.pending().get_untracked() {
            return;
        }
        let email_value = resend_email.get_untracked().trim().to_string();
        if email_value.is_empty() {
            set_resend_status.set(ResendStatus::Error(
                "Email is required to resend verification.".to_string(),
            ));
            return;
        }
        if !email_value.contains('@') {
            set_resend_status.set(ResendStatus::Error(
                "Email address looks invalid.".to_string(),
            ));
            return;
        }

        set_resend_status.set(ResendStatus::Pending);
        resend_action.dispatch((email_value, token));
    };

    view! {
                                <div class="mt-8 rounded-lg border border-neutral-200 bg-white p-5 dark:border-neutral-700 dark:bg-neutral-800">
                                    <h2 class="text-sm font-semibold text-gray-900 dark:text-white">
                                        "Need a new link?"
                                    </h2>
                                    <p class="mt-1 text-sm text-gray-600 dark:text-gray-300">
                                        "Enter your email to resend the verification link."
                                    </p>
                                    <div class="mt-4">
                                        <label
                                            class="block mb-2 text-sm font-medium text-gray-900 dark:text-white"
                                            for="resend_email"
                                        >
                                            "Email"
                                        </label>
                                        <input
                                            id="resend_email"
                                            type="email"
                                            class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                                            autocomplete="email"
                                            placeholder="name@inbox.im"
                                            disabled=solving
                                            on:input=move |event| set_resend_email.set(event_target_value(&event))
                                        />
                                    </div>
                                    <div class="mt-4">
                                        <Button
                                            button_type="button"
                                            disabled=Signal::derive(move || resend_action.pending().get() || solving.get() || matches!(resend_status.get(), ResendStatus::Waiting(_)))
                                            on_click=move |_| resend(None)
                                        >
                                            "Resend verification"
                                        </Button>
                                    </div>
                                    {move || {
                                        resend_action
                                            .pending()
                                            .get()
                                            .then_some(view! { <div class="mt-4"><Spinner /></div> })
                                    }}
                                    {move || match resend_status.get() {
                                        ResendStatus::Idle | ResendStatus::Pending => None,
                                        ResendStatus::Waiting(wait) => Some(view! {
                                            <div class="mt-4">
                                                <WaitNotice wait on_end=move |()| set_resend_status.set(ResendStatus::Idle) />
                                            </div>
                                        }.into_any()),
                                        ResendStatus::Checking(challenge) => Some(view! {
                                            <HumanCheck action="resend" challenge working=solving on_token=move |token| resend(Some(token)) />
                                        }.into_any()),
                                        ResendStatus::Success => Some(view! {
                                            <div class="mt-4">
                                                <Alert
                                                    kind=AlertKind::Success
                                                    message="If that email exists, a new link is on the way."
                                                        .to_string()
                                                />
                                            </div>
                                        }.into_any()),
                                        ResendStatus::Error(message) => Some(view! {
                                            <div class="mt-4">
                                                <Alert kind=AlertKind::Error message=message />
                                            </div>
                                        }.into_any()),
                                    }}
                                </div>
    }
}
