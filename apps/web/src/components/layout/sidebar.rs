//! Context-aware side navigation separating the Personal Account from the Developer Console.
//!
//! Individuals land in the Personal Account context (`Overview`, `Personal info`,
//! `Security`, `Connected apps`, `Data & privacy`) without developer jargon crowding
//! primary navigation. A dedicated context switcher opens the Developer Console
//! (`/console/orgs`) and returns to the Personal Account in one click. Platform
//! Admin links appear only when the server marks the session as an operator.

use crate::app_lib::theme::Theme;
use crate::components::{Icon, IconName, icon_size};
use crate::features::{
    auth::{client, state::use_auth},
    navigation::{NavigationContext, PersonalSection},
};
use crate::routes::paths;
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{components::A, hooks::use_location};

/// Renders context-aware sidebar navigation for authenticated full sessions.
#[component]
pub fn Sidebar() -> impl IntoView {
    let auth = use_auth();
    let location = use_location();
    let nav_context =
        Signal::derive(move || NavigationContext::from_path(&location.pathname.get()));
    // True = Operational (Green), False = Offline (Red)
    let (is_healthy, set_is_healthy) = signal(false);

    Effect::new(move |_| {
        spawn_local(async move {
            if client::fetch_health().await.is_ok() {
                set_is_healthy.set(true);
            }
        });
    });

    view! {
        <aside class="w-64 flex-shrink-0 hidden md:flex flex-col border-r border-gray-200 dark:border-gray-800 bg-white dark:bg-gray-900 overflow-y-auto">
            <nav aria-label="Primary" class="flex-1 px-4 py-6 space-y-6">
                <Show
                    when=move || nav_context.get() == NavigationContext::PersonalAccount
                    fallback=move || view! { <DeveloperConsoleNav is_operator=auth.is_operator /> }
                >
                    <PersonalAccountNav is_operator=auth.is_operator />
                </Show>
            </nav>

            // Footer / Build Info
            <div class="border-t border-gray-100 dark:border-gray-800">
                <div class="mx-auto flex items-center justify-center px-4 py-2 font-mono text-gray-400">
                    <A
                        href=paths::HEALTH
                        attr:class="flex items-center gap-2 hover:text-gray-800 dark:hover:text-gray-300 transition-colors"
                    >
                        <span class="text-[10px]">{concat!("v", env!("CARGO_PKG_VERSION"))}</span>
                        <span class="text-[10px] mx-1">"|"</span>
                        <span
                            class="text-[10px]"
                            class:text-green-500=move || is_healthy.get()
                            class:text-red-500=move || !is_healthy.get()
                            aria-hidden="true"
                        >
                            "●"
                        </span>
                        <span class="sr-only">
                            {move || if is_healthy.get() { "System status: operational" } else { "System status: offline" }}
                        </span>
                    </A>
                </div>
            </div>
        </aside>
    }
}

/// Primary sidebar links for an individual's Permesi account, with progressive disclosure
/// to the Developer Console and operator tools below a clear boundary.
#[component]
fn PersonalAccountNav(is_operator: Signal<bool>) -> impl IntoView {
    view! {
        <div class="space-y-6">
            <div>
                <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                    "Personal Account"
                </h3>
                <div class="mt-2 space-y-1">
                    <PersonalLink section=PersonalSection::Overview href=paths::ACCOUNT icon=IconName::Home label="Overview" />
                    <PersonalLink section=PersonalSection::PersonalInfo href=paths::ACCOUNT_PROFILE icon=IconName::Identity label="Personal info" />
                    <PersonalLink section=PersonalSection::PublicProfile href=paths::ACCOUNT_PUBLIC icon=IconName::Globe label="Public profile" />
                    <PersonalLink section=PersonalSection::Security href=paths::ACCOUNT_SECURITY icon=IconName::Security label="Security" />
                    <PersonalLink section=PersonalSection::ConnectedApps href=paths::ACCOUNT_APPS icon=IconName::ConnectedApps label="Connected apps" />
                    <PersonalLink section=PersonalSection::DataPrivacy href=paths::ACCOUNT_PRIVACY icon=IconName::Shield label="Data & privacy" />
                </div>
            </div>

            <div class="border-t border-gray-100 pt-5 dark:border-gray-800">
                <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                    "Developer"
                </h3>
                <div class="mt-2 space-y-1">
                    <SidebarLink
                        href=paths::ORGS
                        icon=IconName::Organizations
                        label="Developer console"
                    />
                </div>
            </div>

            <Show when=move || is_operator.get()>
                <PlatformAdminSection />
            </Show>
        </div>
    }
}

/// Sidebar navigation for developer/organization and platform-admin workflows with a
/// one-click return path to the user's Personal Account.
#[component]
fn DeveloperConsoleNav(is_operator: Signal<bool>) -> impl IntoView {
    view! {
        <div class="space-y-6">
            <div class="border-b border-gray-100 pb-4 dark:border-gray-800">
                <A
                    href=paths::ACCOUNT
                    attr:class="group flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-sm font-medium text-gray-600 transition hover:bg-gray-100 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-300 dark:hover:bg-gray-800 dark:hover:text-white"
                >
                    <Icon name=IconName::Back size=icon_size::INLINE class=Theme::ICON />
                    "Personal account"
                </A>
            </div>

            <div>
                <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                    "Developer Console"
                </h3>
                <div class="mt-2 space-y-1">
                    <SidebarLink
                        href=paths::ORGS
                        icon=IconName::Organizations
                        label="Organizations"
                    />
                </div>
            </div>

            <Show when=move || is_operator.get()>
                <PlatformAdminSection />
            </Show>
        </div>
    }
}

/// Operator-only platform administration links; backend endpoints enforce elevation independently.
#[component]
fn PlatformAdminSection() -> impl IntoView {
    view! {
        <div class="border-t border-gray-100 pt-5 dark:border-gray-800">
            <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                "Platform Admin"
            </h3>
            <div class="mt-2 space-y-1">
                <SidebarLink
                    href=paths::ADMIN
                    icon=IconName::AdminPanel
                    label="Admin Overview"
                />
                <SidebarLink
                    href=paths::ADMIN_ORGS
                    icon=IconName::Organizations
                    label="Global Organizations"
                />
                <SidebarLink
                    href=paths::USERS
                    icon=IconName::Users
                    label="Global Users"
                />
                <SidebarLink
                    href=paths::ADMIN_ACTIVITY
                    icon=IconName::Health
                    label="Sign-in Activity"
                />
                <SidebarLink
                    href=paths::ADMIN_NETWORK_LIMITS
                    icon=IconName::Waiting
                    label="Network Limits"
                />
            </div>
        </div>
    }
}

/// Highlights one personal account section across canonical `/account/*` and legacy `/console/*` paths.
#[component]
fn PersonalLink(
    section: PersonalSection,
    href: &'static str,
    icon: IconName,
    label: &'static str,
) -> impl IntoView {
    let location = use_location();
    let active = move || PersonalSection::from_path(&location.pathname.get()) == Some(section);

    view! {
        <a
            href=href
            class="group relative flex cursor-pointer items-center gap-3 rounded-lg px-3 py-1.5 text-sm transition focus-visible:ring-2 focus-visible:ring-blue-500"
            class:bg-slate-200=active
            class:text-slate-900=active
            class:font-medium=active
            class:text-slate-700=move || !active()
            class:hover:bg-slate-50=move || !active()
            class:dark:bg-gray-700=active
            class:dark:text-white=active
            class:dark:text-gray-300=move || !active()
            class:dark:hover:bg-gray-800=move || !active()
            class:dark:hover:text-white=move || !active()
            aria-current=move || active().then_some("page")
        >
            <Show when=active>
                <span class="absolute -left-3 top-0.5 bottom-0.5 w-1 rounded bg-blue-600"></span>
            </Show>
            <span
                class=Theme::ICON
                class:text-slate-700=active
                class:text-slate-400=move || !active()
            >
                <Icon name=icon size=icon_size::NAV />
            </span>
            {label}
        </a>
    }
}

/// Highlights one developer or admin section; overview/claim retain their own state outside inspection.
#[component]
fn SidebarLink(href: &'static str, icon: IconName, label: &'static str) -> impl IntoView {
    let location = use_location();
    let is_active = move || {
        let pathname = location.pathname.get();
        if href == paths::ADMIN {
            pathname == paths::ADMIN || pathname == paths::ADMIN_CLAIM
        } else {
            pathname == href || pathname.starts_with(&format!("{href}/"))
        }
    };

    view! {
        <a
            href=href
            class="group relative flex cursor-pointer items-center gap-3 rounded-lg px-3 py-1.5 text-sm transition focus-visible:ring-2 focus-visible:ring-blue-500"
            class:bg-slate-200=is_active
            class:text-slate-900=is_active
            class:font-medium=is_active
            class:text-slate-700=move || !is_active()
            class:hover:bg-slate-50=move || !is_active()
            class:dark:bg-gray-700=is_active
            class:dark:text-white=is_active
            class:dark:text-gray-300=move || !is_active()
            class:dark:hover:bg-gray-800=move || !is_active()
            class:dark:hover:text-white=move || !is_active()
            aria-current=move || is_active().then_some("page")
        >
            <Show when=is_active>
                <span class="absolute -left-3 top-0.5 bottom-0.5 w-1 rounded bg-blue-600"></span>
            </Show>
            <span
                class=Theme::ICON
                class:text-slate-700=is_active
                class:text-slate-400=move || !is_active()
            >
                <Icon name=icon size=icon_size::NAV />
            </span>
            {label}
        </a>
    }
}
