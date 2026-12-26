//! Personal Account overview—the default post-login experience for every Permesi user.
//!
//! Designed for individuals first: summarizes identity details, account security,
//! connected applications, active sessions, and privacy boundaries using plain language.
//! Developer tools are progressively disclosed in a quiet footer section without
//! crowding ordinary account workflows or requiring organizations.

use crate::{
    app_lib::{AppError, Page},
    components::{EntityHeader, Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{MeProfile, MePublicProfileResponse, SavedGrantPage, SessionSummary},
        },
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::components::A;

const CARD_LINK: &str = "flex min-w-0 flex-col justify-between cursor-pointer rounded-lg border border-gray-200 bg-white p-5 transition-colors hover:border-gray-400 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500 dark:hover:bg-gray-700/50";

/// Renders the personal account home screen at `/account` (and legacy `/console/dashboard`).
#[component]
pub fn DashboardPage() -> impl IntoView {
    let auth = use_auth();
    let profile: LocalResource<Result<MeProfile, AppError>> =
        LocalResource::new(move || async move {
            let result = client::fetch_me().await;
            auth.reconcile_if_unauthorized(&result);
            result
        });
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

    let greeting = move || {
        profile
            .get()
            .and_then(Result::ok)
            .and_then(|me| me.display_name)
            .filter(|name| !name.trim().is_empty())
            .map_or_else(
                || "Welcome to your Permesi Account".to_owned(),
                |name| format!("Welcome, {name}"),
            )
    };
    let account_email = move || {
        profile
            .get()
            .and_then(Result::ok)
            .map(|me| me.email)
            .or_else(|| auth.session.get().map(|session| session.email))
            .unwrap_or_default()
    };

    view! {
        <div class="space-y-8">
            <header class="rounded-xl border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800">
                <div class="flex flex-wrap items-start justify-between gap-4">
                    <div class="flex min-w-0 items-start gap-4">
                        <div class="flex size-12 shrink-0 items-center justify-center rounded-full bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300">
                            <Icon name=IconName::Account size=28 />
                        </div>
                        <div class="min-w-0 space-y-1">
                            <h1 class="break-words text-2xl font-semibold text-gray-900 dark:text-white">
                                {greeting}
                            </h1>
                            <p class="break-all text-sm font-medium text-gray-700 dark:text-gray-200">
                                {account_email}
                            </p>
                            <p class="pt-1 text-sm text-gray-500 dark:text-gray-400">
                                "Manage your personal information, account security, and the apps you sign in to with Permesi."
                            </p>
                        </div>
                    </div>
                    <StatusBadge tone=StatusTone::Neutral label="Private by default" />
                </div>
            </header>

            <section aria-label="Account sections" class="grid grid-cols-1 gap-4 md:grid-cols-2">
                <PersonalInfoCard profile=profile />
                <PublicProfileSummaryCard public_profile=public_profile />
                <SecuritySummaryCard profile=profile sessions=sessions />
                <ConnectedAppsCard grants=grants />
                <PrivacySummaryCard grants=grants public_profile=public_profile />
            </section>

            <DeveloperEntryCard is_operator=auth.is_operator />
        </div>
    }
}

/// Summarizes editable identity attributes with a direct path to Personal info.
#[component]
fn PersonalInfoCard(profile: LocalResource<Result<MeProfile, AppError>>) -> impl IntoView {
    view! {
        <A href=paths::ACCOUNT_PROFILE attr:class=CARD_LINK>
            <div class="min-w-0">
                <EntityHeader icon=IconName::Identity navigable=true>"Personal info"</EntityHeader>
                <p class="mt-3 break-words text-sm text-gray-600 dark:text-gray-300">
                    {move || match profile.get() {
                        Some(Ok(me)) => {
                            let name = me
                                .display_name
                                .filter(|value| !value.trim().is_empty())
                                .unwrap_or_else(|| "No display name added yet".to_owned());
                            let locale = me
                                .locale
                                .filter(|value| !value.trim().is_empty())
                                .map_or_else(String::new, |value| format!(" · {value}"));
                            format!("{name}{locale}")
                        }
                        Some(Err(_)) => "View and update your name, email, and language preference.".to_owned(),
                        None => "Loading your personal information…".to_owned(),
                    }}
                </p>
            </div>
            <p class="mt-4 text-xs font-medium text-blue-600 dark:text-blue-400">
                "Manage personal info →"
            </p>
        </A>
    }
}

/// Summarizes two-factor protection and active sessions with a path to Security.
#[component]
fn SecuritySummaryCard(
    profile: LocalResource<Result<MeProfile, AppError>>,
    sessions: LocalResource<Result<Page<SessionSummary>, AppError>>,
) -> impl IntoView {
    view! {
        <A href=paths::ACCOUNT_SECURITY attr:class=CARD_LINK>
            <div>
                <EntityHeader icon=IconName::Security navigable=true>"Security"</EntityHeader>
                <div class="mt-3 flex flex-wrap items-center gap-2">
                    {move || match profile.get() {
                        Some(Ok(me)) if me.mfa_enabled => view! {
                            <StatusBadge tone=StatusTone::Positive label="Two-factor enabled" />
                        }.into_any(),
                        Some(Ok(_)) => view! {
                            <StatusBadge tone=StatusTone::Warning label="Add two-factor protection" />
                        }.into_any(),
                        _ => ().into_any(),
                    }}
                </div>
                <p class="mt-2 text-sm text-gray-600 dark:text-gray-300">
                    {move || match sessions.get() {
                        Some(Ok(list)) if list.items.len() == 1 => {
                            "1 active session. Manage your password, passkeys, and sign-in methods.".to_owned()
                        }
                        Some(Ok(list)) if !list.items.is_empty() => {
                            format!("{} active sessions. Manage your password, passkeys, and sign-in methods.", list.count_label())
                        }
                        _ => "Manage your password, passkeys, two-factor authentication, and active sessions.".to_owned(),
                    }}
                </p>
            </div>
            <p class="mt-4 text-xs font-medium text-blue-600 dark:text-blue-400">
                "Review security & sessions →"
            </p>
        </A>
    }
}

/// Summarizes connected applications without exposing developer OAuth jargon.
#[component]
fn ConnectedAppsCard(grants: LocalResource<Result<SavedGrantPage, AppError>>) -> impl IntoView {
    view! {
        <A href=paths::ACCOUNT_APPS attr:class=CARD_LINK>
            <div class="min-w-0">
                <EntityHeader icon=IconName::ConnectedApps navigable=true>"Connected apps"</EntityHeader>
                <p class="mt-3 break-words text-sm text-gray-600 dark:text-gray-300">
                    {move || match grants.get() {
                        Some(Ok(page)) if page.grants.is_empty() => {
                            "No apps connected yet. When you use Sign in with Permesi, approved apps appear here.".to_owned()
                        }
                        Some(Ok(page)) => {
                            let count = page.grants.len();
                            let suffix = if page.next_cursor.is_some() { "+" } else { "" };
                            let noun = if count == 1 && page.next_cursor.is_none() {
                                "active connection"
                            } else {
                                "active connections"
                            };
                            let names = page
                                .grants
                                .iter()
                                .take(2)
                                .map(|grant| grant.client_name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ");
                            format!("{count}{suffix} {noun} ({names}).")
                        }
                        Some(Err(_)) => "Review which applications can access your account or remove access anytime.".to_owned(),
                        None => "Checking connected apps…".to_owned(),
                    }}
                </p>
            </div>
            <p class="mt-4 text-xs font-medium text-blue-600 dark:text-blue-400">
                "Manage connected apps →"
            </p>
        </A>
    }
}

/// Summarizes optional public profile and universal avatar status.
#[component]
fn PublicProfileSummaryCard(
    public_profile: LocalResource<Result<MePublicProfileResponse, AppError>>,
) -> impl IntoView {
    view! {
        <A href=paths::ACCOUNT_PUBLIC attr:class=CARD_LINK>
            <div class="min-w-0">
                <EntityHeader icon=IconName::Globe navigable=true>"Public profile"</EntityHeader>
                <div class="mt-3 flex flex-wrap items-center gap-2">
                    {move || match public_profile.get() {
                        Some(Ok(p)) if p.profile_public => view! {
                            <StatusBadge tone=StatusTone::Positive label="Published" />
                        }.into_any(),
                        Some(Ok(p)) if p.avatar_public => view! {
                            <StatusBadge tone=StatusTone::Neutral label="Avatar published" />
                        }.into_any(),
                        Some(Ok(_)) => view! {
                            <StatusBadge tone=StatusTone::Neutral label="Private" />
                        }.into_any(),
                        _ => ().into_any(),
                    }}
                </div>
                <p class="mt-2 break-words text-sm text-gray-600 dark:text-gray-300">
                    {move || match public_profile.get() {
                        Some(Ok(p)) if p.profile_public => {
                            let handle = p.username.unwrap_or_default();
                            format!("Your public identity card is live at /{handle}.")
                        }
                        Some(Ok(p)) if p.avatar_public => {
                            "Your universal avatar is published while your profile page stays private.".to_owned()
                        }
                        Some(Ok(_)) => {
                            "Optional public profile card and universal avatar for the web. Off by default.".to_owned()
                        }
                        Some(Err(_)) => "Claim a public username, upload a universal avatar, and choose what you publish.".to_owned(),
                        None => "Checking public profile settings…".to_owned(),
                    }}
                </p>
            </div>
            <p class="mt-4 text-xs font-medium text-blue-600 dark:text-blue-400">
                "Manage public profile & avatar →"
            </p>
        </A>
    }
}

/// Summarizes default privacy posture and links to Data & privacy.
#[component]
fn PrivacySummaryCard(
    grants: LocalResource<Result<SavedGrantPage, AppError>>,
    public_profile: LocalResource<Result<MePublicProfileResponse, AppError>>,
) -> impl IntoView {
    view! {
        <A href=paths::ACCOUNT_PRIVACY attr:class=CARD_LINK>
            <div>
                <EntityHeader icon=IconName::Shield navigable=true>"Data & privacy"</EntityHeader>
                <p class="mt-3 text-sm text-gray-600 dark:text-gray-300">
                    {move || {
                        let public_note = match public_profile.get() {
                            Some(Ok(p)) if p.profile_public => "Public profile is on.",
                            Some(Ok(p)) if p.avatar_public => "Public profile is off (avatar published).",
                            Some(Ok(_)) => "Public profile is off.",
                            Some(Err(_)) => "Public profile status could not be loaded.",
                            None => "Checking public profile status…",
                        };
                        match grants.get() {
                            Some(Ok(page)) if page.grants.is_empty() => {
                                format!("No saved app connections right now. {public_note}")
                            }
                            Some(Ok(_)) => {
                                format!("Only information you approved is shared with connected apps. {public_note}")
                            }
                            _ => "See what stays private, what you share with apps, and how Permesi protects your identity.".to_owned(),
                        }
                    }}
                </p>
            </div>
            <p class="mt-4 text-xs font-medium text-blue-600 dark:text-blue-400">
                "Review data & privacy →"
            </p>
        </A>
    }
}

/// Quiet, progressive-disclosure entry point to the Developer Console and operator tools.
#[component]
fn DeveloperEntryCard(is_operator: Signal<bool>) -> impl IntoView {
    view! {
        <section
            aria-labelledby="developer-tools-heading"
            class="rounded-xl border border-gray-200 bg-gray-50/70 p-5 dark:border-gray-700 dark:bg-gray-800/50"
        >
            <div class="flex flex-wrap items-center justify-between gap-4">
                <div class="min-w-0 flex-1 space-y-1">
                    <h2 id="developer-tools-heading" class="text-base font-semibold text-gray-900 dark:text-white">
                        "Building applications with Permesi?"
                    </h2>
                    <p class="text-sm text-gray-600 dark:text-gray-300">
                        "Use the Developer console to create organizations, register applications, and integrate Sign in with Permesi—using this same account."
                    </p>
                </div>
                <div class="flex flex-wrap items-center gap-3">
                    <A
                        href=paths::ORGS
                        attr:class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-800 hover:bg-gray-100 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-100 dark:hover:bg-gray-700"
                    >
                        <Icon name=IconName::Organizations size=icon_size::INLINE />
                        "Open Developer console"
                    </A>
                    <Show when=move || is_operator.get()>
                        <A
                            href=paths::ADMIN
                            attr:class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-800 hover:bg-gray-100 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-100 dark:hover:bg-gray-700"
                        >
                            <Icon name=IconName::AdminPanel size=icon_size::INLINE />
                            "Platform admin"
                        </A>
                    </Show>
                </div>
            </div>
        </section>
    }
}
