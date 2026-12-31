//! Signup route that implements the client-side OPAQUE registration exchange. It
//! validates inputs locally, sends only OPAQUE messages to the API, and prompts
//! the user to verify their email before signing in. Requests are zero-token
//! gated to avoid unauthenticated abuse.
//!
//! Flow Overview: Start OPAQUE registration, finish the exchange, then display
//! the verification prompt. Where the server takes no registration with an email address, the page
//! offers the sign-in providers instead.

use crate::{
    app_lib::{AppError, config::AppConfig},
    components::{
        Alert, AlertKind, AlreadySignedInPanel, Button, ErrorNotice, HumanCheck, Spinner,
    },
    features::auth::{
        client,
        opaque::{OpaqueSuite, crypto_rng, identifiers, ksf, normalize_email},
        state::use_auth,
        token,
        types::{OpaqueSignupFinishRequest, OpaqueSignupStartRequest},
    },
    routes::{login::ProviderSignIn, paths},
};
use base64::Engine;
use leptos::{ev::SubmitEvent, prelude::*};
use leptos_router::components::A;
use opaque_ke::{ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse};

/// Minimum password length enforced by the client for early UX feedback.
const MIN_PASSWORD_LENGTH: usize = 12;
#[derive(Clone)]
/// Captures signup form input for the async action without borrowing signals.
struct SignupInput {
    email: String,
    password: String,
    challenge_token: Option<String>,
}

/// Renders the signup form and drives the OPAQUE registration flow.
/// On success it prompts the user to verify their email.
#[component]
pub fn SignUpPage() -> impl IntoView {
    let auth = use_auth();
    let is_loading = auth.is_loading;
    let settings = LocalResource::new(client::auth_settings);
    view! {
        <Show
            when=move || !is_loading.get()
            fallback=|| view! {
                <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
                    <Spinner />
                </div>
            }
        >
            {move || {
                if auth.is_full_session.get() {
                    view! { <AlreadySignedInPanel /> }.into_any()
                } else {
                    match settings.get() {
                        None => view! {
                            <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
                                <Spinner />
                            </div>
                        }.into_any(),
                        Some(Ok(settings)) if !settings.email_registration_enabled => {
                            view! { <WithProviderOnly /> }.into_any()
                        }
                        // A server from before this setting takes registrations with email.
                        Some(Ok(_) | Err(AppError::Http { status: 404, .. })) => {
                            view! { <SignupForm /> }.into_any()
                        }
                        Some(Err(_)) => view! {
                            <SettingsUnreadable retry=move |()| { settings.refetch(); } />
                        }.into_any(),
                    }
                }
            }}
        </Show>
    }
}

/// What a first-time visitor sees when email registration is off and new accounts use providers.
#[component]
fn WithProviderOnly() -> impl IntoView {
    view! {
        <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
            <section
                id="signup-provider-only"
                class="min-w-0 w-full max-w-md space-y-5 rounded-2xl border border-slate-200 bg-white/95 p-5 shadow-[0_20px_60px_-40px_rgba(15,23,42,0.35)] backdrop-blur sm:p-8 dark:border-slate-700 dark:bg-slate-900 dark:shadow-none"
            >
                <div class="space-y-2">
                    <h1 class="text-2xl font-semibold text-slate-900 dark:text-white">
                        "Create account"
                    </h1>
                    <p class="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                        "New accounts here use a sign-in provider instead of an email address and password."
                    </p>
                </div>
                <ProviderSignIn
                    new_people=true
                    when_none="Registration is closed right now. No sign-in provider is currently open to new accounts."
                />
                <p class="border-t border-slate-100 pt-4 text-sm text-slate-600 dark:border-slate-700/80 dark:text-slate-300">
                    "Already have an account? "
                    <A
                        href={paths::LOGIN}
                        {..}
                        class="cursor-pointer rounded font-medium text-blue-700 hover:text-blue-800 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400 dark:hover:text-blue-300"
                    >
                        "Sign in"
                    </A>
                </p>
            </section>
        </div>
    }
}

/// Without the setting the page can't know whether an email address is taken, so it asks again
/// instead of offering a form that may lead nowhere. Providers work without the setting.
#[component]
fn SettingsUnreadable(#[prop(into)] retry: Callback<()>) -> impl IntoView {
    // The next answer builds this page anew.
    let trying_again = RwSignal::new(false);
    view! {
        <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
            <section
                id="signup-unreadable"
                class="min-w-0 w-full max-w-md space-y-5 rounded-2xl border border-slate-200 bg-white/95 p-5 shadow-[0_20px_60px_-40px_rgba(15,23,42,0.35)] backdrop-blur sm:p-8 dark:border-slate-700 dark:bg-slate-900 dark:shadow-none"
            >
                <h1 class="text-2xl font-semibold text-slate-900 dark:text-white">"Create account"</h1>
                <Alert
                    kind=AlertKind::Info
                    message="We could not check how to create an account here. Please try again.".to_owned()
                />
                <Button
                    disabled=trying_again
                    on_click=move |_| {
                        trying_again.set(true);
                        retry.run(());
                    }
                >
                    "Try again"
                </Button>
                <ProviderSignIn
                    new_people=true
                    when_none="No sign-in provider is currently open to new accounts."
                />
            </section>
        </div>
    }
}

/// Owns browser-local form state and dispatches the OPAQUE registration action.
#[component]
fn SignupForm() -> impl IntoView {
    let (email, set_email) = signal(String::new());
    let (password, set_password) = signal(String::new());
    let (confirm_password, set_confirm_password) = signal(String::new());
    let (error, set_error) = signal::<Option<AppError>>(None);
    let (success, set_success) = signal(false);

    let signup_action = Action::new_local(move |input: &SignupInput| perform_signup(input.clone()));

    Effect::new(move |_| {
        if let Some(result) = signup_action.value().get() {
            match result {
                Ok(()) => {
                    set_success.set(true);
                }
                Err(err) => set_error.set(Some(err)),
            }
        }
    });

    let submit = move |challenge_token: Option<String>| {
        if signup_action.pending().get_untracked() {
            return;
        }
        set_error.set(None);
        set_success.set(false);

        match validate_signup_input(
            &email.get_untracked(),
            &password.get_untracked(),
            &confirm_password.get_untracked(),
        ) {
            Ok(input) => {
                signup_action.dispatch(SignupInput {
                    challenge_token,
                    ..input
                });
            }
            Err(err) => set_error.set(Some(err)),
        }
    };
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        submit(None);
    };

    let action_pending = signup_action.pending();
    let solving = RwSignal::new(false);
    let form_busy = Signal::derive(move || {
        action_pending.get() || solving.get() || error.get().is_some_and(|err| err.wait().is_some())
    });
    let on_challenge = Callback::new(move |token| submit(Some(token)));

    view! {
        <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
            <form
                class="min-w-0 w-full max-w-md rounded-2xl border border-slate-200 bg-white/95 p-5 shadow-[0_20px_60px_-40px_rgba(15,23,42,0.35)] backdrop-blur sm:p-8 dark:border-slate-700 dark:bg-slate-900 dark:shadow-none"
                on:submit=on_submit
            >
                <div class="space-y-1.5">
                    <h1 class="text-2xl font-semibold text-slate-900 dark:text-white">
                        "Create account"
                    </h1>
                    <p class="text-sm text-slate-600 dark:text-slate-300">
                        "Start with a password. You can add passkeys after signing in."
                    </p>
                </div>

                <SignupFields set_email set_password set_confirm_password pending=form_busy />
                <SignupFeedback pending=action_pending.into() success error set_error solving on_challenge />
            </form>
        </div>
    }
}

#[component]
fn SignupFeedback(
    pending: Signal<bool>,
    success: ReadSignal<bool>,
    error: ReadSignal<Option<AppError>>,
    set_error: WriteSignal<Option<AppError>>,
    solving: RwSignal<bool>,
    on_challenge: Callback<String>,
) -> impl IntoView {
    view! {
        {move || pending.get().then_some(view! { <div class="mt-4"><Spinner /></div> })}
        {move || {
            success.get().then_some(view! {
                <div class="mt-4">
                    <Alert
                        kind=AlertKind::Success
                        message="Check your email to verify your account. Open the link in this browser. If nothing arrives, you may already have an account or have asked a moment ago.".to_string()
                    />
                </div>
            })
        }}
        {move || {
            error.get().map(|err| {
                if let Some(challenge) = err.challenge().cloned() {
                    return view! {
                        <HumanCheck action="signup" challenge working=solving on_token=move |token| on_challenge.run(token) />
                    }
                    .into_any();
                }
                let message = err.signup_message();
                view! {
                    <div class="mt-4">
                        <ErrorNotice error=err message=message on_end=move |()| set_error.set(None) />
                    </div>
                }
                .into_any()
            })
        }}
    }
}

/// Renders the registration inputs while the parent owns validation and submission.
#[component]
fn SignupFields(
    set_email: WriteSignal<String>,
    set_password: WriteSignal<String>,
    set_confirm_password: WriteSignal<String>,
    pending: Signal<bool>,
) -> impl IntoView {
    const LABEL_CLASS: &str = "mb-2 block text-sm font-medium text-slate-700 dark:text-slate-200";
    const INPUT_CLASS: &str = "w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2.5 text-sm text-slate-900 placeholder:text-slate-500 focus:border-slate-400 focus:ring-2 focus:ring-slate-200 focus:outline-none dark:border-slate-500 dark:bg-slate-800 dark:text-white dark:placeholder:text-slate-400 dark:focus:border-blue-400 dark:focus:ring-blue-500/30";

    view! {
        <div class="mt-6 space-y-4">
            <div>
                <label class=LABEL_CLASS for="email">
                    "Email"
                </label>
                <input
                    id="email"
                    type="email"
                    autofocus
                    class=INPUT_CLASS
                    autocomplete="email"
                    inputmode="email"
                    placeholder="name@inbox.im"
                    required
                    on:input=move |event| set_email.set(event_target_value(&event))
                />
            </div>
            <div>
                <label class=LABEL_CLASS for="password">
                    "Password"
                </label>
                <input
                    id="password"
                    type="password"
                    class=INPUT_CLASS
                    autocomplete="new-password"
                    required
                    on:input=move |event| set_password.set(event_target_value(&event))
                />
            </div>
            <div>
                <label class=LABEL_CLASS for="confirm_password">
                    "Confirm password"
                </label>
                <input
                    id="confirm_password"
                    type="password"
                    class=INPUT_CLASS
                    autocomplete="new-password"
                    required
                    on:input=move |event| {
                        set_confirm_password.set(event_target_value(&event));
                    }
                />
            </div>

            <Button button_type="submit" disabled=pending>
                "Create account"
            </Button>
        </div>
    }
}

/// Gives immediate form feedback; the server still enforces registration policy.
fn validate_signup_input(
    email: &str,
    password: &str,
    confirmation: &str,
) -> Result<SignupInput, AppError> {
    let email = normalize_email(email);
    if email.is_empty() || password.trim().is_empty() || confirmation.trim().is_empty() {
        return Err(AppError::Config(
            "Email and both password fields are required.".to_string(),
        ));
    }
    if !email.contains('@') {
        return Err(AppError::Config("Email address looks invalid.".to_string()));
    }
    if password != confirmation {
        return Err(AppError::Config("Passwords do not match.".to_string()));
    }
    if password.trim().len() < MIN_PASSWORD_LENGTH {
        return Err(AppError::Config(format!(
            "Password must be at least {MIN_PASSWORD_LENGTH} characters."
        )));
    }
    Ok(SignupInput {
        email,
        password: password.to_string(),
        challenge_token: None,
    })
}

/// Completes OPAQUE registration locally; only protocol messages leave the browser.
async fn perform_signup(input: SignupInput) -> Result<(), AppError> {
    let config = AppConfig::load();
    let client_id = normalize_email(&input.email);
    let server_id = config.opaque_server_id;

    let mut rng = crypto_rng()?;
    let start = ClientRegistration::<OpaqueSuite>::start(&mut rng, input.password.as_bytes())
        .map_err(|_| AppError::Config("Unable to start secure signup.".to_string()))?;
    let start_request = OpaqueSignupStartRequest {
        email: input.email.clone(),
        registration_request: base64::engine::general_purpose::STANDARD
            .encode(start.message.serialize()),
        challenge_token: input.challenge_token,
    };
    let zero_token = token::fetch_zero_token(token::Purpose::Signup).await?;
    let start_response = client::opaque_signup_start(&start_request, &zero_token).await?;

    let response_bytes = base64::engine::general_purpose::STANDARD
        .decode(start_response.registration_response)
        .map_err(|_| AppError::Config("Invalid signup response.".to_string()))?;
    let registration_response =
        RegistrationResponse::<OpaqueSuite>::deserialize(&response_bytes)
            .map_err(|_| AppError::Config("Unable to complete secure signup.".to_string()))?;
    let ksf_params = ksf();
    let params = ClientRegistrationFinishParameters::new(
        identifiers(client_id.as_bytes(), server_id.as_bytes()),
        Some(&ksf_params),
    );
    let finish = start
        .state
        .finish(
            &mut rng,
            input.password.as_bytes(),
            registration_response,
            params,
        )
        .map_err(|_| AppError::Config("Unable to complete secure signup.".to_string()))?;
    let finish_request = OpaqueSignupFinishRequest {
        email: input.email,
        registration_record: base64::engine::general_purpose::STANDARD
            .encode(finish.message.serialize()),
        signup_ticket: start_response.signup_ticket,
    };
    let zero_token = zero_token.for_next_step().await?;
    client::opaque_signup_finish(&finish_request, &zero_token).await
}
