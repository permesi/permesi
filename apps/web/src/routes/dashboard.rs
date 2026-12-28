//! Personal Account overview—the default post-login experience for every Permesi user.
//!
//! Designed for individuals first: summarizes identity details, account security,
//! connected applications, public profile visibility, and privacy boundaries in one
//! scannable settings list using plain language. Platform operators
//! get a second list for administration below it.

use crate::{
    app_lib::{AppError, Page},
    components::{Icon, IconName, StatusBadge, StatusTone, icon_size},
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

const ROW_LINK: &str = "group flex min-h-[56px] w-full min-w-0 cursor-pointer items-center gap-3.5 rounded-[inherit] px-4 py-3.5 transition-colors hover:bg-gray-50 focus-visible:relative focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none sm:px-5 dark:hover:bg-gray-700/50 dark:focus-visible:ring-blue-400";

const LIST: &str = "divide-y divide-gray-200 rounded-xl border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-800";

/// Optional status pill paired with an account overview row.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SectionBadge {
    tone: StatusTone,
    label: &'static str,
}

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
        <div class="mx-auto w-full max-w-3xl space-y-6">
            <header class="min-w-0 space-y-1">
                <h1 class="break-words text-2xl font-semibold text-gray-900 dark:text-white">
                    {greeting}
                </h1>
                <p class="break-all text-sm text-gray-600 dark:text-gray-300">
                    {account_email}
                </p>
            </header>

            <section aria-label="Account sections">
                <ul class=LIST>
                    <AccountSectionRow
                        href=paths::ACCOUNT_PROFILE
                        icon=IconName::Identity
                        title="Personal info"
                        status=personal_info_status(profile)
                    />
                    <AccountSectionRow
                        href=paths::ACCOUNT_SECURITY
                        icon=IconName::Security
                        title="Security"
                        status=security_status(sessions)
                        badge=security_badge(profile)
                    />
                    <AccountSectionRow
                        href=paths::ACCOUNT_APPS
                        icon=IconName::ConnectedApps
                        title="Connected apps"
                        status=connected_apps_status(grants)
                    />
                    <AccountSectionRow
                        href=paths::ACCOUNT_PUBLIC
                        icon=IconName::Globe
                        title="Public profile"
                        status=public_profile_status(public_profile)
                        badge=public_profile_badge(public_profile)
                    />
                    <AccountSectionRow
                        href=paths::ACCOUNT_PRIVACY
                        icon=IconName::Shield
                        title="Data & privacy"
                        status=privacy_status(grants, public_profile)
                    />
                </ul>
            </section>

            <Show when=move || auth.is_operator.get()><AdministrationList /></Show>
        </div>
    }
}

/// Renders one full-row navigation link inside the account overview list.
#[component]
fn AccountSectionRow(
    href: &'static str,
    icon: IconName,
    title: &'static str,
    status: Signal<String>,
    #[prop(optional)] badge: Option<Signal<Option<SectionBadge>>>,
) -> impl IntoView {
    view! {
        <li class="min-w-0 first:rounded-t-xl last:rounded-b-xl">
            <A href=href attr:class=ROW_LINK>
                <span class="flex size-10 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-blue-700 transition-colors group-hover:bg-blue-100 dark:bg-blue-950/60 dark:text-blue-300 dark:group-hover:bg-blue-900/50">
                    <Icon name=icon size=icon_size::CARD />
                </span>
                <span class="flex min-w-0 flex-1 flex-col items-start gap-2 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                    <span class="w-full min-w-0 sm:flex-1">
                        <span class="block break-words text-base font-medium text-gray-900 dark:text-white">
                            {title}
                        </span>
                        <span class="mt-0.5 block break-words text-sm text-gray-600 dark:text-gray-300">
                            {move || status.get()}
                        </span>
                    </span>
                    {badge.map(|signal| {
                        move || {
                            signal.get().map(|item| {
                                view! {
                                    <span class="max-w-full shrink-0">
                                        <StatusBadge tone=item.tone label=item.label />
                                    </span>
                                }
                            })
                        }
                    })}
                </span>
                <Icon
                    name=IconName::ChevronRight
                    size=icon_size::CONTROL
                    class="text-gray-400 transition-colors group-hover:text-gray-600 dark:text-gray-500 dark:group-hover:text-gray-300"
                />
            </A>
        </li>
    }
}

/// Summarizes display name and language preference with loading and error fallbacks.
fn personal_info_status(profile: LocalResource<Result<MeProfile, AppError>>) -> Signal<String> {
    Signal::derive(move || match profile.get() {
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
    })
}

/// Summarizes active session count and sign-in method controls.
fn security_status(
    sessions: LocalResource<Result<Page<SessionSummary>, AppError>>,
) -> Signal<String> {
    Signal::derive(move || match sessions.get() {
        Some(Ok(list)) if list.items.len() == 1 => {
            "1 active session · Password, passkeys, and sign-in methods".to_owned()
        }
        Some(Ok(list)) if !list.items.is_empty() => {
            let count = list.count_label();
            format!("{count} active sessions · Password, passkeys, and sign-in methods")
        }
        Some(Ok(_) | Err(_)) => {
            "Password, passkeys, two-factor authentication, and sessions".to_owned()
        }
        None => "Checking active sessions…".to_owned(),
    })
}

/// Reports whether multi-factor authentication is enabled once the profile loads.
fn security_badge(
    profile: LocalResource<Result<MeProfile, AppError>>,
) -> Signal<Option<SectionBadge>> {
    Signal::derive(move || match profile.get() {
        Some(Ok(me)) if me.mfa_enabled => Some(SectionBadge {
            tone: StatusTone::Positive,
            label: "Two-factor enabled",
        }),
        Some(Ok(_)) => Some(SectionBadge {
            tone: StatusTone::Warning,
            label: "Add two-factor protection",
        }),
        Some(Err(_)) | None => None,
    })
}

/// Summarizes approved third-party applications without OAuth protocol jargon.
fn connected_apps_status(
    grants: LocalResource<Result<SavedGrantPage, AppError>>,
) -> Signal<String> {
    Signal::derive(move || match grants.get() {
        Some(Ok(page)) if page.grants.is_empty() => {
            "No apps connected yet. Approved Sign in with Permesi apps appear here.".to_owned()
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
        Some(Err(_)) => {
            "Review which apps can access your account or remove access anytime.".to_owned()
        }
        None => "Checking connected apps…".to_owned(),
    })
}

/// Summarizes public profile card and universal avatar visibility.
fn public_profile_status(
    public_profile: LocalResource<Result<MePublicProfileResponse, AppError>>,
) -> Signal<String> {
    Signal::derive(move || match public_profile.get() {
        Some(Ok(p)) if p.profile_public => {
            let handle = p.username.or(p.public_id).unwrap_or_default();
            format!("Your public identity card is live at /{handle}.")
        }
        Some(Ok(p)) if p.avatar_public => {
            "Universal avatar is published; profile page stays private.".to_owned()
        }
        Some(Ok(_)) => {
            "Optional public profile card and universal avatar, off by default.".to_owned()
        }
        Some(Err(_)) => {
            "Claim a username, upload a universal avatar, and choose what you publish.".to_owned()
        }
        None => "Checking public profile settings…".to_owned(),
    })
}

/// Reports the publication state pill for the account's public profile.
fn public_profile_badge(
    public_profile: LocalResource<Result<MePublicProfileResponse, AppError>>,
) -> Signal<Option<SectionBadge>> {
    Signal::derive(move || match public_profile.get() {
        Some(Ok(p)) if p.profile_public => Some(SectionBadge {
            tone: StatusTone::Positive,
            label: "Published",
        }),
        Some(Ok(p)) if p.avatar_public => Some(SectionBadge {
            tone: StatusTone::Neutral,
            label: "Avatar published",
        }),
        Some(Ok(_)) => Some(SectionBadge {
            tone: StatusTone::Neutral,
            label: "Private",
        }),
        Some(Err(_)) | None => None,
    })
}

/// Summarizes app-sharing posture alongside public profile visibility.
fn privacy_status(
    grants: LocalResource<Result<SavedGrantPage, AppError>>,
    public_profile: LocalResource<Result<MePublicProfileResponse, AppError>>,
) -> Signal<String> {
    Signal::derive(move || {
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
                format!("Only information you approved is shared with apps. {public_note}")
            }
            Some(Err(_)) => {
                "See what stays private, what you share, and how Permesi protects you.".to_owned()
            }
            None => format!("Checking privacy and app-sharing status. {public_note}"),
        }
    })
}

/// The same kind of list for platform operators, below their own account.
#[component]
fn AdministrationList() -> impl IntoView {
    view! {
        <section aria-labelledby="administration-heading" class="space-y-3">
            <h2 id="administration-heading" class="px-1 text-sm font-semibold text-gray-600 dark:text-gray-300">
                "Administration"
            </h2>
            <ul class=LIST>
                <AccountSectionRow
                    href=paths::APPLICATIONS
                    icon=IconName::AppWindow
                    title="Applications"
                    status=Signal::stored("Websites and apps people sign in to".to_owned())
                />
                <AccountSectionRow
                    href=paths::ADMIN
                    icon=IconName::AdminPanel
                    title="Platform admin"
                    status=Signal::stored("System status, users, and sign-in activity".to_owned())
                />
            </ul>
        </section>
    }
}
