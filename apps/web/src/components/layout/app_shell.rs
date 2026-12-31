//! Shared layout wrapper with navigation and content container. It centralizes
//! header markup, theme control and mobile menu so routes can focus on content.
//! Only platform operators get the side navigation. Everybody else moves between the account home
//! and its sections, which lead back to it.
//! A server that is older than this web app is announced above every page.
//! Navigation remains client-side; backend routes must enforce access control.

use crate::app_lib::theme;
use crate::components::{
    Alert, AlertKind, BrandMark, Icon, IconName, SIGN_OUT_FAILED, icon_size, layout::Sidebar,
};
use crate::features::{
    auth::state::use_auth,
    navigation::{PersonalSection, header_breadcrumbs, leads_back_to_account},
    server_status::use_server_status,
};
use crate::routes::paths;
use gloo_timers::future::TimeoutFuture;
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{components::A, hooks::use_location};

const HEADER_DIVIDER: &str = "hidden h-3.5 w-px shrink-0 bg-gray-300 md:block dark:bg-gray-600";

const SERVER_OUTDATED: &str = "The server runs an older version than this page, so some things may not work yet. Reload the page once the server is updated.";

/// Wraps routes with a header and main content container.
#[component]
pub fn AppShell(children: Children) -> impl IntoView {
    let auth = use_auth();
    let location = use_location();
    let server = use_server_status();
    let server_outdated = Memo::new(move |_| server.is_outdated());
    let side_navigation = Memo::new(move |_| auth.is_full_session.get() && auth.is_operator.get());
    let back_link = Memo::new(move |_| {
        auth.is_full_session.get()
            && !auth.is_operator.get()
            && leads_back_to_account(&location.pathname.get())
    });

    view! {
        <div class="min-h-screen flex flex-col bg-white dark:bg-gray-900">
            <AppHeader />

            <div class="flex flex-1 overflow-hidden">
                <Show when=move || side_navigation.get()>
                    <Sidebar />
                </Show>

                <main class="flex-1 overflow-y-auto">
                    <div class="max-w-screen-xl mx-auto px-4 py-6">
                        <Show when=move || server_outdated.get()>
                            <div class="mb-4">
                                <Alert kind=AlertKind::Info message=SERVER_OUTDATED.to_string() />
                            </div>
                        </Show>
                        <Show when=move || back_link.get()><AccountBackLink /></Show>
                        {children()}
                    </div>
                </main>
            </div>
        </div>
    }
}

/// Leads from a section back to the account home, for people without the side navigation.
#[component]
fn AccountBackLink() -> impl IntoView {
    view! {
        <A href=paths::ACCOUNT
            attr:class="mb-4 inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg px-2 text-sm font-medium text-gray-600 hover:bg-gray-100 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-300 dark:hover:bg-gray-800 dark:hover:text-white">
            <Icon name=IconName::Back size=icon_size::INLINE />
            "Account"
        </A>
    }
}

/// Renders the responsive account header and its browser-only menu state.
#[component]
fn AppHeader() -> impl IntoView {
    let (menu_open, set_menu_open) = signal(false);
    let sign_out_failed = RwSignal::new(false);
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
                        <HeaderNavigation menu_open=menu_open set_menu_open=set_menu_open sign_out_failed />
                    </div>
                </div>
                {move || sign_out_failed.get().then(|| view! {
                    <div class="px-4 pb-2.5 sm:px-6"><Alert kind=AlertKind::Error message=SIGN_OUT_FAILED.to_owned() /></div>
                })}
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
    let breadcrumb_segments = Memo::new(move |_| header_breadcrumbs(&location.pathname.get()));
    view! {
                    {move || {
                        let target = if is_authenticated.get() { paths::ACCOUNT } else { paths::LANDING };
                        view! {
                            <A
                                href=target.to_string()
                                exact=true
                                attr:class="group flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 rounded-lg cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:focus-visible:outline-blue-400"
                                on:click=move |_| set_menu_open.set(false)
                            >
                                <span class="inline-flex shrink-0 items-center gap-1.5 font-semibold whitespace-nowrap text-gray-900 group-hover:text-blue-700 dark:text-white dark:group-hover:text-blue-300">
                                    <BrandMark size=24 />
                                    "Permesi"
                                </span>
                                <Show when=move || is_full_session.get()>
                                    <For
                                        each=move || breadcrumb_segments.get().into_iter().enumerate()
                                        key=|(index, segment)| (*index, segment.clone())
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
    sign_out_failed: RwSignal<bool>,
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
                            <Show when=move || is_full_session.get() && auth.is_operator.get()>
                                <li class="border-b border-gray-200 pb-2 md:hidden dark:border-gray-700">
                                    <MobileMenuLinks set_menu_open=set_menu_open />
                                </li>
                            </Show>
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
                                                            "Sign in"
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
                                                    "Create account"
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
                                                        // A plain link: the menu entry alone names the current page.
                                                        <a
                                                            href={paths::ACCOUNT_PROFILE}
                                                            class="text-sm font-medium text-gray-700 hover:text-black dark:text-gray-200 dark:hover:text-white cursor-pointer"
                                                            on:click=move |_| set_menu_open.set(false)
                                                        >
                                                            {email}
                                                        </a>
                                                        <span class=HEADER_DIVIDER aria-hidden="true"></span>
                                                    }
                                                })
                                            } else {
                                                None
                                            }
                                        }}
                                        <button
                                            type="button"
                                            data-leaves-page=""
                                            class="inline-flex items-center gap-1 text-sm font-medium text-gray-700 hover:text-black dark:text-gray-200 dark:hover:text-white cursor-pointer"
                                            on:click=move |_| {
                                                sign_out_failed.set(false);
                                                spawn_local(async move {
                                                    if auth.sign_out().await.is_err() {
                                                        sign_out_failed.set(true);
                                                        return;
                                                    }
                                                    // Clearing the session closes any editor. Let that
                                                    // finish, so its warning does not ask a second time.
                                                    TimeoutFuture::new(0).await;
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

/// Mobile-only primary navigation mirroring the sidebar, for platform operators.
#[component]
fn MobileMenuLinks(set_menu_open: WriteSignal<bool>) -> impl IntoView {
    view! {
        <div class="space-y-1">
            <p class="px-2 pt-1 text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-gray-400">"Personal Account"</p>
            <MobilePersonalLink section=PersonalSection::Overview href=paths::ACCOUNT icon=IconName::Home label="Overview" set_menu_open=set_menu_open />
            <MobilePersonalLink section=PersonalSection::PersonalInfo href=paths::ACCOUNT_PROFILE icon=IconName::Identity label="Personal info" set_menu_open=set_menu_open />
            <MobilePersonalLink section=PersonalSection::PublicProfile href=paths::ACCOUNT_PUBLIC icon=IconName::Globe label="Public profile" set_menu_open=set_menu_open />
            <MobilePersonalLink section=PersonalSection::Security href=paths::ACCOUNT_SECURITY icon=IconName::Security label="Security" set_menu_open=set_menu_open />
            <MobilePersonalLink section=PersonalSection::ConnectedApps href=paths::ACCOUNT_APPS icon=IconName::ConnectedApps label="Connected apps" set_menu_open=set_menu_open />
            <MobilePersonalLink section=PersonalSection::DataPrivacy href=paths::ACCOUNT_PRIVACY icon=IconName::Shield label="Data & privacy" set_menu_open=set_menu_open />
                <div class="mt-2 border-t border-gray-200 pt-2 dark:border-gray-700">
                    <p class="px-2 pt-1 text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-gray-400">"Platform Admin"</p>
                    <MobileSectionLink href=paths::ADMIN icon=IconName::AdminPanel label="Admin Overview" set_menu_open=set_menu_open />
                    <MobileSectionLink href=paths::APPLICATIONS icon=IconName::AppWindow label="Applications" set_menu_open=set_menu_open />
                    <MobileSectionLink href=paths::USERS icon=IconName::Users label="Users" set_menu_open=set_menu_open />
                    <MobileSectionLink href=paths::SIGN_IN_PROVIDERS icon=IconName::KeyRound label="Sign-in Providers" set_menu_open=set_menu_open />
                    <MobileSectionLink href=paths::ADMIN_ACTIVITY icon=IconName::Health label="Sign-in Activity" set_menu_open=set_menu_open />
                    <MobileSectionLink href=paths::ADMIN_TRAFFIC icon=IconName::Raise label="Traffic & Limits" set_menu_open=set_menu_open />
                    <MobileSectionLink href=paths::ADMIN_NETWORK_LIMITS icon=IconName::Waiting label="Network Limits" set_menu_open=set_menu_open />
                </div>
        </div>
    }
}

/// Mobile Personal Account link with a single `aria-current="page"`.
#[component]
fn MobilePersonalLink(
    section: PersonalSection,
    href: &'static str,
    icon: IconName,
    label: &'static str,
    set_menu_open: WriteSignal<bool>,
) -> impl IntoView {
    let location = use_location();
    let active = move || PersonalSection::from_path(&location.pathname.get()) == Some(section);
    view! {
        <a
            href=href
            class="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-2 text-sm font-medium focus-visible:ring-2 focus-visible:ring-blue-500"
            class:bg-slate-200=active
            class:text-slate-900=active
            class:text-gray-700=move || !active()
            class:hover:bg-gray-100=move || !active()
            class:hover:text-gray-900=move || !active()
            class:dark:bg-gray-700=active
            class:dark:text-white=active
            class:dark:text-gray-200=move || !active()
            class:dark:hover:bg-gray-700=move || !active()
            class:dark:hover:text-white=move || !active()
            aria-current=move || active().then_some("page")
            on:click=move |_| set_menu_open.set(false)
        >
            <Icon name=icon size=icon_size::INLINE />
            {label}
        </a>
    }
}

/// Mobile Platform Admin link with exact-section `aria-current="page"`.
#[component]
fn MobileSectionLink(
    href: &'static str,
    icon: IconName,
    label: &'static str,
    set_menu_open: WriteSignal<bool>,
) -> impl IntoView {
    let location = use_location();
    let active = move || {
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
            class="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-2 text-sm font-medium focus-visible:ring-2 focus-visible:ring-blue-500"
            class:bg-slate-200=active
            class:text-slate-900=active
            class:text-gray-700=move || !active()
            class:hover:bg-gray-100=move || !active()
            class:hover:text-gray-900=move || !active()
            class:dark:bg-gray-700=active
            class:dark:text-white=active
            class:dark:text-gray-200=move || !active()
            class:dark:hover:bg-gray-700=move || !active()
            class:dark:hover:text-white=move || !active()
            aria-current=move || active().then_some("page")
            on:click=move |_| set_menu_open.set(false)
        >
            <Icon name=icon size=icon_size::INLINE />
            {label}
        </a>
    }
}
