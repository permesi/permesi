//! MFA Setup route.
//!
//! Handles TOTP enrollment:
//! 1. Fetch enrollment data (secret + QR code).
//! 2. Display QR code to the user.
//! 3. Verify the first TOTP token.
//! 4. Display recovery codes and wait for acknowledgement before OAuth resume or dashboard navigation.
//!
//! The codes appear as soon as the server sends them; the new session is read when the person continues.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, ErrorNotice, Spinner},
    features::auth::{
        client,
        state::use_auth,
        types::{MfaTotpEnrollFinishRequest, RecoveryCodesResponse},
    },
    routes::{
        oauth::reauth::{ReauthenticateDialog, needs_reauthentication},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;

/// Displays enrollment recovery codes only in this view and waits for acknowledgement.
/// Session authority stays server-side; OAuth navigation never preempts the one-time display.
#[component]
pub fn MfaSetupPage() -> impl IntoView {
    let (code, set_code) = signal(String::new());

    let (error, set_error) = signal::<Option<AppError>>(None);
    let (recovery_codes, set_recovery_codes) = signal::<Option<RecoveryCodesResponse>>(None);

    let enroll_data =
        LocalResource::new(move || async move { client::mfa_totp_enroll_start().await });

    let enroll_finish_action =
        Action::new_local(move |(code, credential_id): &(String, String)| {
            let code = code.clone();
            let credential_id = credential_id.clone();
            async move {
                client::mfa_totp_enroll_finish(&MfaTotpEnrollFinishRequest {
                    code,
                    credential_id,
                })
                .await
            }
        });

    Effect::new(move |_| {
        if let Some(Ok(codes)) = enroll_finish_action.value().get() {
            // The codes exist only in this answer, so nothing that can fail may come before them.
            set_recovery_codes.set(Some(codes));
        } else if let Some(Err(err)) = enroll_finish_action.value().get() {
            set_error.set(Some(err));
        }
    });

    let reauth = RwSignal::new(false);

    view! {
        <div class="max-w-md mx-auto space-y-8 py-8">
            <ReauthenticateDialog id="mfa-setup-reauth" error_id="mfa-setup-reauth-error" open=reauth verified=move |()| enroll_data.refetch() />
            <div class="text-center">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white">
                    "Setup Multi-Factor Authentication"
                </h1>
                <p class="mt-2 text-gray-600 dark:text-gray-400">
                    "Protect your account with a second factor."
                </p>
            </div>

            {move || {
                if let Some(codes) = recovery_codes.get() {
                    view! { <RecoveryCodesPanel codes=codes /> }.into_any()
                } else {
                    match enroll_data.get() {
                        Some(Ok(data)) => {
                            let credential_id = data.credential_id.clone();
                            view! {
                                <div class="space-y-6">
                                    {authenticator_secret(data.qr_code_url, data.secret)}

                                    <div class="space-y-4">
                                        <div>
                                            <label for="mfa_setup_code" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">
                                                "Verification Code"
                                            </label>
                                            <input
                                                id="mfa_setup_code"
                                                type="text"
                                                inputmode="numeric"
                                                autocomplete="one-time-code"
                                                class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:text-white"
                                                on:input=move |ev| set_code.set(event_target_value(&ev))
                                            />
                                        </div>
                                        <Button
                                            disabled=Signal::derive(move || enroll_finish_action.pending().get() || error.get().is_some_and(|err| err.wait().is_some()))
                                            on:click={
                                                let credential_id = credential_id.clone();
                                                move |_| { enroll_finish_action.dispatch((code.get(), credential_id.clone())); }
                                            }
                                        >
                                            "Verify and Enable"
                                        </Button>

                                        {move || {
                                            enroll_finish_action.pending().get().then_some(view! { <Spinner /> })
                                        }}
                                        {move || {
                                            error.get().map(|err| view! { <ErrorNotice error=err on_end=move |()| set_error.set(None) /> })
                                        }}
                                    </div>
                                </div>
                            }.into_any()
                        }
                        Some(Err(err)) if needs_reauthentication(&err) => {
                            view! {
                                <div class="space-y-4 text-center">
                                    <p class="text-sm text-gray-600 dark:text-gray-400">"Your last sign-in was a while ago. Verify your password to continue."</p>
                                    <Button on:click=move |_| reauth.set(true)>"Verify Password"</Button>
                                </div>
                            }.into_any()
                        }
                        Some(Err(err)) => {
                            view! { <Alert kind=AlertKind::Error message=err.to_string() /> }.into_any()
                        }
                        None => {
                            view! { <Spinner /> }.into_any()
                        }
                    }
                }
            }}
        </div>
    }
}

/// Shows the new secret as a picture and as text, for apps that cannot scan.
fn authenticator_secret(qr_code_url: String, secret: String) -> impl IntoView {
    view! {
                                    <div class="flex justify-center bg-white p-4 rounded-lg">
                                        <img src=qr_code_url alt="MFA QR Code" class="w-64 h-64" />
                                    </div>
                                    <div class="text-center space-y-1">
                                        <p class="text-sm text-gray-600 dark:text-gray-400">
                                            "Scan this QR code with your authenticator"
                                        </p>
                                        <p class="text-xs text-gray-500 dark:text-gray-400">
                                            "(like "
                                            <a href="https://ente.io/auth" target="_blank" rel="noopener noreferrer" class="text-blue-500 hover:underline">"Ente Auth"</a>
                                            ", "
                                            <a href="https://authy.com/" target="_blank" rel="noopener noreferrer" class="text-blue-500 hover:underline">"Authy"</a>
                                            ")"
                                        </p>
                                        <p class="text-xs font-mono text-gray-500 break-all pt-2">
                                            "Secret: " {secret}
                                        </p>
                                    </div>
    }
}

/// Keeps one-time recovery codes visible until the user explicitly continues.
#[component]
fn RecoveryCodesPanel(codes: RecoveryCodesResponse) -> impl IntoView {
    let auth = use_auth();
    let navigate = use_navigate();
    // Enrollment replaced the session, possibly a limited one, so its new state is needed first.
    let proceed = Action::new_local(move |(): &()| async move {
        client::fetch_session()
            .await?
            .ok_or_else(|| AppError::Config("Your session has ended. Sign in again.".to_string()))
    });
    Effect::new(move |_| {
        if let Some(Ok(session)) = proceed.value().get() {
            auth.set_session_preserving_mfa(session);
            if !auth.is_full_session.get_untracked()
                || !crate::features::auth::authorization::resume_after_authentication(
                    &crate::app_lib::config::AppConfig::load().api_base_url,
                )
            {
                navigate(paths::ACCOUNT, leptos_router::NavigateOptions::default());
            }
        }
    });
    view! {
        <div class="space-y-6">
            <Alert kind=AlertKind::Info message="MFA has been successfully enabled. Please save these recovery codes in a safe place. You will need them if you lose access to your authenticator app.".to_string() />
            <div class="bg-gray-50 dark:bg-gray-800 p-4 rounded-lg border border-gray-200 dark:border-gray-700">
                <div class="grid grid-cols-2 gap-2 font-mono text-sm">
                    {codes.codes.into_iter().map(|code| view! { <div class="p-2 bg-white dark:bg-gray-900 rounded border border-gray-100 dark:border-gray-700 shadow-sm">{code}</div> }).collect::<Vec<_>>()}
                </div>
            </div>
            <Button disabled=proceed.pending() on:click=move |_| { proceed.dispatch(()); }>
                "I've saved my codes - Continue"
            </Button>
            {move || proceed.value().get().and_then(Result::err).map(|err| view! { <Alert kind=AlertKind::Error message=err.to_string() /> })}
        </div>
    }
}
