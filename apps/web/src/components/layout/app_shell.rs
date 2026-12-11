//! Shared layout wrapper with navigation and content container. It centralizes
//! header markup, theme control and mobile menu so routes can focus on content.
//! Navigation remains client-side; backend routes must enforce access control.

use crate::app_lib::theme;
use crate::components::{Icon, IconName, icon_size, layout::Sidebar};
use crate::features::auth::{client, state::use_auth};
use crate::routes::paths;
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{components::A, hooks::use_location};

const HEADER_DIVIDER: &str = "hidden h-3.5 w-px shrink-0 bg-gray-300 md:block dark:bg-gray-600";

fn breadcrumbs(path: &str) -> Vec<String> {
    // Strip the /console prefix for breadcrumb matching
    let path = path.strip_prefix("/console").unwrap_or(path);

    if path == "/" || path.is_empty() || path == "/dashboard" {
        return vec!["Dashboard".to_string()];
    }

    match path {
        "/me" => return vec!["Me".to_string()],
        "/orgs" => return vec!["Organizations".to_string()],
        "/users" => return vec!["Users".to_string()],
        "/admin" => return vec!["Admin".to_string()],
        "/admin/claim" => return vec!["Admin".to_string(), "Claim".to_string()],
        // Public routes usually don't have AppShell, but for completeness:
        "/login" => return vec!["Sign In".to_string()],
        "/signup" => return vec!["Sign Up".to_string()],
        "/verify-email" => return vec!["Verify Email".to_string()],
        "/health" => return vec!["Health".to_string()],
        _ => {}
    }

    if let Some(rest) = path.strip_prefix("/orgs/")
        && !rest.is_empty()
    {
        let mut segments = vec!["Organizations".to_string()];
        let parts: Vec<&str> = rest.split('/').collect();
        if let Some(org_slug) = parts.first() {
            segments.push(org_slug.to_string());
        }
        if parts.get(1) == Some(&"projects") {
            segments.push("Projects".to_string());
            if let Some(project_slug) = parts.get(2) {
                segments.push(project_slug.to_string());
            }
        }
        return segments;
    }

    if let Some(rest) = path.strip_prefix("/users/")
        && !rest.is_empty()
    {
        return vec!["Users".to_string(), "User".to_string()];
    }

    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|segment| {
            segment
                .split('-')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let mut chars = s.chars();
                    match chars.next() {
                        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// Wraps routes with a header and main content container.
#[component]
pub fn AppShell(children: Children) -> impl IntoView {
    let is_full_session = use_auth().is_full_session;

    view! {
        <div class="min-h-screen flex flex-col bg-white dark:bg-gray-900">
            <AppHeader />

            <div class="flex flex-1 overflow-hidden">
                <Show when=move || is_full_session.get()>
                    <Sidebar />
                </Show>

                <main class="flex-1 overflow-y-auto">
                    <div class="max-w-screen-xl mx-auto px-4 py-6">
                        {children()}
                    </div>
                </main>
            </div>
        </div>
    }
}

/// Renders the responsive account header and its browser-only menu state.
#[component]
fn AppHeader() -> impl IntoView {
    let (menu_open, set_menu_open) = signal(false);
    let is_full_session = use_auth().is_full_session;
    let toggle_menu = move |_| {
        set_menu_open.update(|open| *open = !*open);
    };
    view! {
            <header class="z-30 border-b border-gray-200 bg-slate-50 dark:border-gray-700 dark:bg-gray-800">
                <div class="flex w-full flex-wrap items-center gap-x-2 gap-y-2 px-4 py-2.5 sm:gap-x-4 sm:px-6">
                    <HeaderBrand set_menu_open=set_menu_open />
                    <button
                        type="button"
                        class="inline-flex size-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-gray-600 hover:bg-gray-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 md:hidden dark:text-gray-200 dark:hover:bg-gray-700 dark:focus-visible:outline-blue-400"
                        data-collapse-toggle="navbar-default"
                        aria-controls="navbar-default"
                        aria-expanded=move || menu_open.get().to_string()
                        on:click=toggle_menu
                    >
                        <span class="sr-only">
                            {move || if menu_open.get() { "Close main menu" } else { "Open main menu" }}
                        </span>
                        <svg
                            class="w-5 h-5"
                            aria-hidden="true"
                            xmlns="http://www.w3.org/2000/svg"
                            fill="none"
                            viewBox="0 0 17 14"
                        >
                            <path
                                stroke="currentColor"
                                stroke-linecap="round"
                                stroke-linejoin="round"
                                stroke-width="2"
                                d="M1 1h15M1 7h15M1 13h15"
                            ></path>
                        </svg>
                    </button>
                    <div class="contents md:flex md:items-center">
                        <ThemeToggle />
                        <Show when=move || is_full_session.get()>
                            <span class=format!("{HEADER_DIVIDER} ml-1 mr-3") aria-hidden="true"></span>
                        </Show>
                        <HeaderNavigation menu_open=menu_open set_menu_open=set_menu_open />
                    </div>
                </div>
            </header>
    }
}

/// Offers the opposite theme with a 44px target around the smaller hover and focus circle.
#[component]
fn ThemeToggle() -> impl IntoView {
    view! {
        <button
            id="theme-toggle"
            type="button"
            class="group inline-flex size-11 shrink-0 cursor-pointer items-center justify-center rounded-full text-gray-700 focus-visible:outline-none dark:text-gray-100"
            on:click=move |_| theme::toggle_preference()
        >
            <span class="inline-flex size-9 items-center justify-center rounded-full group-hover:bg-gray-200 group-focus-visible:outline-2 group-focus-visible:-outline-offset-2 group-focus-visible:outline-blue-600 dark:group-hover:bg-gray-700 dark:group-focus-visible:outline-blue-400">
                <span class="inline-flex dark:hidden">
                    <Icon name=IconName::Moon size=icon_size::CONTROL />
                    <span class="sr-only">"Switch to dark mode"</span>
                </span>
                <span class="hidden dark:inline-flex">
                    <Icon name=IconName::Sun size=icon_size::CONTROL />
                    <span class="sr-only">"Switch to light mode"</span>
                </span>
            </span>
        </button>
    }
}

/// Shows the current route breadcrumb without exposing a partial-session sidebar.
#[component]
fn HeaderBrand(set_menu_open: WriteSignal<bool>) -> impl IntoView {
    let auth = use_auth();
    let is_authenticated = auth.is_authenticated;
    let is_full_session = auth.is_full_session;
    let location = use_location();
    let breadcrumb_segments = Memo::new(move |_| breadcrumbs(&location.pathname.get()));
    view! {
                    {move || {
                        let target = if is_authenticated.get() { paths::DASHBOARD } else { paths::LANDING };
                        view! {
                            <A
                                href=target.to_string()
                                attr:class="group flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 rounded-lg cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:focus-visible:outline-blue-400"
                                on:click=move |_| set_menu_open.set(false)
                            >
                                <span class="inline-flex shrink-0 items-center gap-1.5 font-semibold whitespace-nowrap text-gray-900 group-hover:text-blue-700 dark:text-white dark:group-hover:text-blue-300">
                                    <img src="/logo.svg" class="size-7 dark:invert" alt="" />
                                    "Permesi"
                                </span>
                                <Show when=move || is_full_session.get()>
                                    <For
                                        each=move || breadcrumb_segments.get().into_iter().enumerate()
                                        key=|(_, segment)| segment.clone()
                                        children=move |(_, segment)| {
                                            view! {
                                                <span class="text-sm text-gray-500 dark:text-gray-400" aria-hidden="true">"/"</span>
                                                <span class="break-all text-sm font-medium text-gray-700 dark:text-gray-200">
                                                    {segment}
                                                </span>
                                            }
                                        }
                                    />
                                </Show>
                            </A>
                        }
                    }}
    }
}

/// Renders login, account and sign-out actions for the current session state.
#[component]
fn HeaderNavigation(
    menu_open: ReadSignal<bool>,
    set_menu_open: WriteSignal<bool>,
) -> impl IntoView {
    let auth = use_auth();
    let is_authenticated = auth.is_authenticated;
    let is_full_session = auth.is_full_session;
    let location = use_location();
    let on_login = move || location.pathname.get() == paths::LOGIN;
    let user_info = Signal::derive(move || {
        auth.session
            .get()
            .map(|session| (session.user_id.clone(), session.email.clone()))
    });

    view! {
                    <nav
                        id="navbar-default"
                        aria-label="Account"
                        class="w-full border-t border-gray-200 pt-2 md:w-auto md:border-0 md:pt-0 md:block dark:border-gray-700"
                        class:hidden=move || !menu_open.get()
                    >
                        <ul class="flex flex-col gap-2 md:flex-row md:items-center">
                            <li>
                                <Show
                                    when=move || is_authenticated.get()
                                    fallback=move || {
                                        view! {
                                            <Show
                                                when=on_login
                                                fallback=move || {
                                                    view! {
                                                        <A
                                                            href={paths::LOGIN}
                                                            {..}
                                                            class="block py-2 text-sm font-medium text-gray-700 hover:text-black md:p-0 dark:text-gray-200 dark:hover:text-white cursor-pointer"
                                                            on:click=move |_| set_menu_open.set(false)
                                                        >
                                                            "Sign In"
                                                        </A>
                                                    }
                                                }
                                            >
                                                <A
                                                    href={paths::SIGNUP}
                                                    {..}
                                                    class="block py-2 text-sm font-medium text-gray-700 hover:text-black md:p-0 dark:text-gray-200 dark:hover:text-white cursor-pointer"
                                                    on:click=move |_| set_menu_open.set(false)
                                                >
                                                    "Sign Up"
                                                </A>
                                            </Show>
                                        }
                                    }
                                >
                                    <div class="flex flex-col gap-2 md:flex-row md:items-center md:gap-3">
                                        {move || {
                                            if is_full_session.get() {
                                                user_info.get().map(|(_user_id, email)| {
                                                    view! {
                                                        <A
                                                            href={paths::ME}
                                                            {..}
                                                            class="text-sm font-medium text-gray-700 hover:text-black dark:text-gray-200 dark:hover:text-white cursor-pointer"
                                                            on:click=move |_| set_menu_open.set(false)
                                                        >
                                                            {email}
                                                        </A>
                                                        <span class=HEADER_DIVIDER aria-hidden="true"></span>
                                                    }
                                                })
                                            } else {
                                                None
                                            }
                                        }}
                                        <button
                                            type="button"
                                            class="inline-flex items-center gap-1 text-sm font-medium text-gray-700 hover:text-black dark:text-gray-200 dark:hover:text-white cursor-pointer"
                                            on:click=move |_| {
                                                spawn_local(async move {
                                                    let _ = client::logout().await;
                                                    auth.clear_session();
                                                    if let Some(window) = web_sys::window() {
                                                        let _ = window.location().set_href("/");
                                                    }
                                                });
                                                set_menu_open.set(false);
                                            }
                                        >
                                            "Sign Out"
                                            <Icon name=IconName::SignOut size=icon_size::INLINE />
                                        </button>
                                    </div>
                                </Show>
                            </li>
                        </ul>
                    </nav>
    }
}
