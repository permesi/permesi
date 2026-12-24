//! Side navigation for authenticated users.
//!
//! Organized by domain hierarchy:
//! 1. Personal (Dashboard, Profile)
//! 2. Workspace (Organizations, Projects)
//! 3. Platform Admin (Users, Global Settings - Operator only)

use crate::app_lib::theme::Theme;
use crate::components::{Icon, IconName, icon_size};
use crate::features::auth::{client, state::use_auth};
use crate::routes::paths;
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{components::A, hooks::use_location};

#[component]
pub fn Sidebar() -> impl IntoView {
    let auth = use_auth();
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
            <nav class="flex-1 px-4 py-6 space-y-8">
                // --- Section: Personal ---
                <div>
                    <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                        "Personal"
                    </h3>
                    <div class="mt-2 space-y-1">
                        <SidebarLink
                            href={paths::DASHBOARD}
                            icon=IconName::Dashboard
                            label="Dashboard"
                        />

                        <ProfileNavigation />
                    </div>
                </div>

                // --- Section: Workspace ---
                <div>
                    <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                        "Workspace"
                    </h3>
                    <div class="mt-2 space-y-1">
                        <SidebarLink
                            href={paths::ORGS}
                            icon=IconName::Organizations
                            label="Organizations"
                        />
                    </div>
                </div>

                // --- Section: Platform Admin (Role-Gated) ---
                <Show when=move || auth.is_operator.get()>
                    <div>
                        <h3 class="px-2 text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                            "Platform Admin"
                        </h3>
                        <div class="mt-2 space-y-1">
                            <SidebarLink
                                href={paths::ADMIN}
                                icon=IconName::AdminPanel
                                label="Admin Overview"
                            />
                            <SidebarLink
                                href={paths::ADMIN_ORGS}
                                icon=IconName::Organizations
                                label="Global Organizations"
                            />
                            <SidebarLink
                                href={paths::USERS}
                                icon=IconName::Users
                                label="Global Users"
                            />
                        </div>
                    </div>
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

/// Keeps the profile submenu expanded on its own routes without changing navigation authority.
#[component]
fn ProfileNavigation() -> impl IntoView {
    let location = use_location();
    let (is_open, set_open) = signal(false);
    Effect::new(move |_| {
        if location.pathname.get().starts_with("/console/me") {
            set_open.set(true);
        }
    });

    view! {
        <div>
            <button
                on:click=move |_| set_open.update(|open| *open = !*open)
                class="w-full group flex items-center justify-between px-2 py-2 text-sm font-medium rounded-md transition-colors text-gray-600 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-800 hover:text-gray-900 dark:hover:text-white focus-visible:ring-2 focus-visible:ring-blue-500 cursor-pointer"
                class:text-gray-900=move || is_open.get()
                class:dark:text-white=move || is_open.get()
                aria-expanded=move || if is_open.get() { "true" } else { "false" }
            >
                <div class="flex items-center">
                    <Icon name=IconName::Profile size=icon_size::NAV class=format!("mr-2 {}", Theme::ICON) />
                    "My Profile"
                </div>
                <span class="inline-flex text-gray-400 transition-transform duration-200 motion-reduce:transition-none"
                    class:rotate-180=move || is_open.get()><Icon name=IconName::Expand size=icon_size::INLINE /></span>
            </button>
            <div class="mt-1 space-y-1 transition-all duration-300 ease-in-out"
                class:max-h-0=move || !is_open.get()
                class:max-h-40=move || is_open.get()
                class:opacity-0=move || !is_open.get()
                class:opacity-100=move || is_open.get()
                class:overflow-hidden=move || !is_open.get()
                class:overflow-visible=move || is_open.get()>
                <ProfileSubLink href=paths::ME icon=IconName::Identity label="Overview" />
                <ProfileSubLink href=paths::ME_SECURITY icon=IconName::Security label="Security" />
                <ProfileSubLink href=paths::ME_CONNECTED_APPS icon=IconName::ConnectedApps label="Connected apps" />
            </div>
        </div>
    }
}

/// Marks only the exact active profile route while retaining keyboard navigation.
#[component]
fn ProfileSubLink(href: &'static str, icon: IconName, label: &'static str) -> impl IntoView {
    let location = use_location();
    let active = move || location.pathname.get() == href;
    view! {
        <A href=move || href.to_string() {..}
            attr:class="group relative flex items-center gap-3 rounded-lg pl-10 pr-3 py-1 text-sm transition cursor-pointer focus-visible:ring-2 focus-visible:ring-blue-500"
            class:bg-slate-200=active
            class:text-slate-900=active
            class:font-medium=active
            class:text-slate-600=move || !active()
            class:hover:bg-slate-100=move || !active()
            class:hover:text-slate-900=move || !active()
            class:dark:bg-gray-700=active
            class:dark:text-white=active
            class:dark:text-gray-300=move || !active()
            class:dark:hover:bg-gray-800=move || !active()
            class:dark:hover:text-white=move || !active()
            aria-current=move || active().then_some("page")>
            <Show when=active>
                <span class="absolute -left-3 top-0.5 bottom-0.5 w-1 rounded bg-blue-600"></span>
            </Show>
            <span class=Theme::ICON
                class:text-slate-700=active
                class:text-slate-400=move || !active()><Icon name=icon size=icon_size::CONTROL /></span>
            {label}
        </A>
    }
}

/// Highlights one section; overview/claim retain their own state outside the inspection subtree.
#[component]
fn SidebarLink(href: &'static str, icon: IconName, label: &'static str) -> impl IntoView {
    let location = use_location();
    let is_active = move || {
        let pathname = location.pathname.get();
        if href == paths::ADMIN {
            pathname == paths::ADMIN || pathname == paths::ADMIN_CLAIM
        } else {
            pathname.starts_with(href)
        }
    };
    let active_1 = is_active;
    let active_4 = is_active;

    view! {
        <A
            href=move || href.to_string()
            {..}
            attr:class="group relative flex cursor-pointer items-center gap-3 rounded-lg px-3 py-1 text-sm transition focus-visible:ring-2 focus-visible:ring-blue-500"
            class:bg-slate-200=move || active_1()
            class:text-slate-900=move || active_4()
            class:text-slate-700=move || !is_active()
            class:hover:bg-slate-50=move || !is_active()
            class:dark:bg-gray-700=move || is_active()
            class:dark:text-white=move || is_active()
            class:dark:text-gray-300=move || !is_active()
            class:dark:hover:bg-gray-800=move || !is_active()
            class:dark:hover:text-white=move || !is_active()
            aria-current=move || if is_active() { Some("page") } else { None }
        >
            <Show when=move || is_active()>
                <span class="absolute -left-3 top-0.5 bottom-0.5 w-1 rounded bg-blue-600"></span>
            </Show>
            <span
                class=Theme::ICON
                class:text-slate-700=move || is_active()
                class:text-slate-400=move || !is_active()
            >
                <Icon name=icon size=icon_size::NAV />
            </span>
            {label}
        </A>
    }
}
