//! Data & privacy hub explaining visibility boundaries for a user's Permesi identity.
//!
//! Clearly separates private account data, information shared with approved apps, and
//! public profile visibility (off by default). Only links to real, implemented controls—
//! no non-functional switches or fabricated backend actions are rendered.

use crate::{
    app_lib::{AppError, Page},
    components::{Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{MePublicProfileResponse, SavedGrantPage, SessionSummary},
        },
    },
    routes::{oauth::common::LINK, paths},
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Renders the personal Data & privacy page at `/account/privacy`.
#[component]
pub fn DataPrivacyPage() -> impl IntoView {
    let auth = use_auth();
    let grants: LocalResource<Result<SavedGrantPage, AppError>> =
        LocalResource::new(move || async move {
            let result = client::list_oauth_grants(None).await;
            auth.reconcile_if_unauthorized(&result);
            result
        });
    let sessions: LocalResource<Result<Page<SessionSummary>, AppError>> =
        LocalResource::new(move || async move {
            let result = client::list_sessions(None).await;
            auth.reconcile_if_unauthorized(&result);
            result
        });
    let public_profile: LocalResource<Result<MePublicProfileResponse, AppError>> =
        LocalResource::new(move || async move {
            let result = client::fetch_public_profile_settings().await;
            auth.reconcile_if_unauthorized(&result);
            result
        });

    view! {
        <div class="space-y-6">
            <header class="space-y-1">
                <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                    "Data & privacy"
                </h1>
                <p class="text-sm text-gray-600 dark:text-gray-300">
                    "Privacy is the default in Permesi. Review what stays private to you, what is shared with apps you approve, and what is publicly visible."
                </p>
            </header>

            <VisibilityTiersSection grants=grants sessions=sessions public_profile=public_profile />

            <section
                aria-labelledby="identity-ownership-heading"
                class="rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-3"
            >
                <h2 id="identity-ownership-heading" class="text-base font-semibold text-gray-900 dark:text-white">
                    "Your Permesi identity belongs to you"
                </h2>
                <p class="text-sm text-gray-600 dark:text-gray-300">
                    "Your Permesi Account is your primary digital identity. Third-party apps you sign in to are separate from your account and cannot change your password, security methods, or organization memberships."
                </p>
                <p class="text-sm text-gray-600 dark:text-gray-300">
                    "If you also build software with Permesi, the applications and organizations you administer live separately inside the "
                    <A href=paths::ORGS attr:class=LINK>"Developer console"</A>
                    "."
                </p>
            </section>
        </div>
    }
}

/// Renders the three-tier visibility breakdown: Private, Shared with apps, and Public profile.
#[component]
fn VisibilityTiersSection(
    grants: LocalResource<Result<SavedGrantPage, AppError>>,
    sessions: LocalResource<Result<Page<SessionSummary>, AppError>>,
    public_profile: LocalResource<Result<MePublicProfileResponse, AppError>>,
) -> impl IntoView {
    let sessions_note = Signal::derive(move || match sessions.get() {
        Some(Ok(list)) if list.items.len() == 1 => "1 active sign-in session.".to_owned(),
        Some(Ok(list)) => format!("{} active sign-in sessions.", list.count_label()),
        _ => "Active sessions can be reviewed and signed out anytime.".to_owned(),
    });
    let apps_note = Signal::derive(move || match grants.get() {
        Some(Ok(page)) if page.grants.is_empty() => "0 active app connections.".to_owned(),
        Some(Ok(page)) => {
            let suffix = if page.next_cursor.is_some() { "+" } else { "" };
            let noun = if page.grants.len() == 1 && page.next_cursor.is_none() {
                "active app connection"
            } else {
                "active app connections"
            };
            format!("{}{suffix} {noun}.", page.grants.len())
        }
        _ => "Review connected apps to inspect or revoke access.".to_owned(),
    });
    view! {
        <section aria-labelledby="visibility-tiers-heading" class="space-y-4">
            <h2 id="visibility-tiers-heading" class="text-lg font-semibold text-gray-900 dark:text-white">
                "How your information is used"
            </h2>
            <div class="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <article class="flex min-w-0 flex-col justify-between rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-gray-800">
                    <div class="space-y-3">
                        <div class="flex items-center justify-between gap-2">
                            <h3 class="inline-flex items-center gap-2 text-base font-semibold text-gray-900 dark:text-white">
                                <Icon name=IconName::LockedKey size=icon_size::CARD class="text-gray-500 dark:text-gray-400" />
                                "Private to you"
                            </h3>
                            <StatusBadge tone=StatusTone::Positive label="Default" />
                        </div>
                        <p class="text-sm text-gray-600 dark:text-gray-300">
                            "Your password, passkeys, two-factor methods, recovery codes, and active sessions stay private to your account. Your email, display name, and language preference are not public, and language preference is not shared with connected apps; authorized Permesi administrators can view your email and view or update your display name and language. They can also see your recent sign-ins, including IP addresses and countries, which are deleted automatically after a limited time."
                        </p>
                        <p class="text-xs text-gray-500 dark:text-gray-400">{move || sessions_note.get()}</p>
                    </div>
                    <div class="mt-4 flex flex-wrap gap-3 text-sm">
                        <A href=paths::ACCOUNT_PROFILE attr:class=LINK>"Personal info →"</A>
                        <A href=paths::ACCOUNT_SECURITY attr:class=LINK>"Security & sessions →"</A>
                    </div>
                </article>

                <article class="flex min-w-0 flex-col justify-between rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-gray-800">
                    <div class="space-y-3">
                        <div class="flex items-center justify-between gap-2">
                            <h3 class="inline-flex items-center gap-2 text-base font-semibold text-gray-900 dark:text-white">
                                <Icon name=IconName::ConnectedApps size=icon_size::CARD class="text-gray-500 dark:text-gray-400" />
                                "Shared with apps"
                            </h3>
                            <StatusBadge tone=StatusTone::Neutral label="By approval" />
                        </div>
                        <p class="text-sm text-gray-600 dark:text-gray-300">
                            "When you approve an app via Sign in with Permesi, it receives only what you allow—such as your account ID (sub), display name, or email address. Owners and admins of the organization that owns an app can see when you signed in to it, with your account ID, and your email address while you let that app see it. Revoking access stops future refreshes, though it does not erase data an app already stored."
                        </p>
                        <p class="text-xs text-gray-500 dark:text-gray-400">{move || apps_note.get()}</p>
                    </div>
                    <div class="mt-4 text-sm">
                        <A href=paths::ACCOUNT_APPS attr:class=LINK>"Review connected apps →"</A>
                    </div>
                </article>

                <article class="flex min-w-0 flex-col justify-between rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-gray-800">
                    <div class="space-y-3">
                        <div class="flex items-center justify-between gap-2">
                            <h3 class="inline-flex items-center gap-2 text-base font-semibold text-gray-900 dark:text-white">
                                <Icon name=IconName::Globe size=icon_size::CARD class="text-gray-500 dark:text-gray-400" />
                                "Public profile"
                            </h3>
                            {move || match public_profile.get() {
                                Some(Ok(p)) if p.profile_public => view! {
                                    <StatusBadge tone=StatusTone::Positive label="Published" />
                                }.into_any(),
                                Some(Ok(p)) if p.avatar_public => view! {
                                    <StatusBadge tone=StatusTone::Neutral label="Avatar only" />
                                }.into_any(),
                                Some(Ok(_)) => view! {
                                    <StatusBadge tone=StatusTone::Neutral label="Off" />
                                }.into_any(),
                                Some(Err(_)) => view! {
                                    <StatusBadge tone=StatusTone::Warning label="Status unavailable" />
                                }.into_any(),
                                None => view! {
                                    <StatusBadge tone=StatusTone::Neutral label="Checking…" />
                                }.into_any(),
                            }}
                        </div>
                        <p class="text-sm text-gray-600 dark:text-gray-300">
                            "Nothing is published unless you explicitly turn on your public profile or universal avatar. You choose each attribute individually and can disable publication at any time."
                        </p>
                        <p class="text-xs text-gray-500 dark:text-gray-400">
                            {move || match public_profile.get() {
                                Some(Ok(p)) if p.profile_public => {
                                    let handle = p.username.unwrap_or_default();
                                    format!("Public profile is active at /{handle}.")
                                }
                                Some(Ok(p)) if p.avatar_public => {
                                    "Your public profile page is off, while your universal avatar is published.".to_owned()
                                }
                                Some(Ok(_)) => "Your public profile and universal avatar are currently off.".to_owned(),
                                Some(Err(_)) => "Could not confirm your public profile status right now. Open Public profile to check.".to_owned(),
                                None => "Checking your current public profile status…".to_owned(),
                            }}
                        </p>
                    </div>
                    <div class="mt-4 text-sm">
                        <A href=paths::ACCOUNT_PUBLIC attr:class=LINK>"Manage public profile →"</A>
                    </div>
                </article>
            </div>
        </section>
    }
}
