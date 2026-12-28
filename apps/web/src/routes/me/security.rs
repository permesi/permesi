//! Security settings route for the authenticated user. Small sections own password
//! rotation, passkeys, authenticator settings, hardware keys and recovery codes.
//! The route resolves the current profile and passes only its presentation state.
//!
//! Flow Overview: Password and factor mutations first prove the current password
//! through OPAQUE or a `WebAuthn` ceremony, then call the server mutation API.
//! Server-side recent-authentication and factor policy remain authoritative;
//! browser state never grants permission. Password rotation clears the old session.

mod authenticator;
mod everybody;
mod passkeys;
mod password;
mod providers;
mod recovery;
mod security_keys;
mod sessions;

use self::{
    authenticator::AuthenticatorSection, everybody::SignEverybodyOut, passkeys::PasskeysSection,
    password::PasswordSection, providers::ProvidersSection, recovery::RecoveryCodesSection,
    security_keys::SecurityKeysSection, sessions::SessionsSection,
};
use crate::{
    app_lib::{AppError, theme::Theme},
    components::{Alert, AlertKind, Icon, IconName, Spinner, icon_size},
    features::{auth::state::use_auth, me::client},
    routes::{activity::MyActivitySection, paths},
};
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;

/// Gives a useful recovery path when the server's recent-authentication guard rejects a factor change.
fn factor_mutation_error(error: &AppError) -> String {
    if matches!(error, AppError::Http { status: 401, .. }) {
        "Sign in again before changing authentication factors.".to_string()
    } else {
        error.to_string()
    }
}

/// What a form that asks for the password says when the server refuses.
fn password_error(error: &AppError) -> String {
    if matches!(error, AppError::Http { status: 401, .. }) {
        "That password is not correct, or your session has expired.".to_owned()
    } else {
        error.to_string()
    }
}

/// The second factors of the account, as far as this page shows them.
#[derive(Clone, PartialEq)]
struct SecurityStatus {
    two_factor_enabled: bool,
    totp_enabled: bool,
    recovery_codes_left: Option<u32>,
}

#[derive(Clone)]
struct MfaAuthInput {
    email: String,
    password: String,
}

#[component]
pub fn MeSecurityPage() -> impl IntoView {
    let auth = use_auth();
    let profile = LocalResource::new(move || async move {
        let result = client::fetch_me().await;
        auth.reconcile_if_unauthorized(&result);
        result
    });
    let security_status = Memo::new(move |_| {
        profile
            .get()
            .and_then(std::result::Result::ok)
            .map(|me| SecurityStatus {
                two_factor_enabled: me.mfa_enabled,
                totp_enabled: me.totp_enabled,
                recovery_codes_left: me.recovery_codes_left,
            })
    });

    view! {
        <div class="space-y-8">
            <div>
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white">
                    "Security"
                </h1>
                <p class="text-gray-500 dark:text-gray-400">
                    "Manage your account security and authentication methods."
                </p>
            </div>

            <Suspense fallback=move || view! { <Spinner /> }>
                {move || match (profile.get(), security_status.get()) {
                    (Some(Ok(me)), Some(status)) => {
                        let email = StoredValue::new(me.email.clone());

                        view! {
                            <div class="space-y-8">
                                // Sign-in methods section
                                <section class="space-y-4">
                                    <h2 class="text-lg font-medium text-gray-900 dark:text-white px-1">
                                        "Sign-in methods"
                                    </h2>
                                    <div class="border border-gray-200 dark:border-gray-700 rounded-lg overflow-hidden bg-white dark:bg-gray-800 divide-y divide-gray-200 dark:divide-gray-700">
                                        <PasswordSection email />

                                        <PasskeysSection />

                                        <ProvidersSection />
                                    </div>
                                </section>

                                // Two-factor authentication section
                                <TwoFactorSection email status profile />

                                <SessionsSection />

                                <MyActivitySection />

                                <SignEverybodyOut />
                            </div>
                        }.into_any()
                    }
                    (Some(Err(err)), _) => {
                        let msg = err.friendly_message(
                            "We couldn't load your security settings right now. Please try again in a moment.",
                        );
                        view! {
                            <div role="alert" class="rounded-lg border border-red-200 bg-white p-5 dark:border-red-900/50 dark:bg-gray-800 space-y-3">
                                <Alert kind=AlertKind::Error message=msg />
                                <button
                                    type="button"
                                    class="cursor-pointer rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-700"
                                    on:click=move |_| profile.refetch()
                                >
                                    "Try again"
                                </button>
                            </div>
                        }.into_any()
                    }
                    _ => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}

/// Groups two-factor status, authenticator app, security keys, and recovery codes.
#[component]
fn TwoFactorSection(
    email: StoredValue<String>,
    status: SecurityStatus,
    profile: LocalResource<Result<crate::features::me::types::MeProfile, AppError>>,
) -> impl IntoView {
    view! {
        <section class="border border-gray-200 dark:border-gray-700 rounded-lg overflow-visible bg-white dark:bg-gray-800">
            <div class="px-6 py-3 bg-gray-50 dark:bg-gray-900/50 border-b border-gray-200 dark:border-gray-700">
                <h2 class="text-lg font-medium text-gray-900 dark:text-white">
                    "Two-factor authentication"
                </h2>
            </div>

            <div class="divide-y divide-gray-200 dark:divide-gray-700">
                // Status Row
                <div class=Theme::ROW>
                    <div class="flex items-center justify-between">
                        <div class="flex items-center space-x-3">
                            <Icon name=IconName::PhoneLock size=icon_size::CARD class=Theme::ICON />
                            <div>
                                <p class="text-sm font-medium text-gray-900 dark:text-white">
                                    "Two-factor methods"
                                </p>
                                <p class="text-xs text-gray-500 dark:text-gray-400">
                                    {if status.two_factor_enabled {
                                        "Two-factor authentication is enabled."
                                    } else {
                                        "Two-factor authentication is not enabled."
                                    }}
                                </p>
                            </div>
                        </div>
                        <Show when=move || !status.two_factor_enabled>
                            {
                                let navigate = use_navigate();
                                view! {
                                    <button
                                        on:click=move |_| {
                                            navigate(paths::MFA_SETUP, leptos_router::NavigateOptions::default());
                                        }
                                        class="text-sm font-medium text-gray-700 dark:text-gray-200 bg-white dark:bg-gray-900 border border-gray-300 dark:border-gray-600 rounded-md px-3 py-1.5 hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors cursor-pointer"
                                    >
                                        "Add"
                                    </button>
                                }
                            }
                        </Show>
                    </div>
                </div>

                <AuthenticatorSection email enabled=status.two_factor_enabled totp_enabled=status.totp_enabled profile />

                <SecurityKeysSection profile />

                // Codes belong to the account, not to the authenticator app: they also help after a lost key.
                {status.two_factor_enabled.then(|| view! { <RecoveryCodesSection email left=status.recovery_codes_left profile /> })}
            </div>
        </section>
    }
}
