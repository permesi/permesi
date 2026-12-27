//! Frontend route definitions wired into the root `App` component. Routing is
//! client-side only, so backend endpoints must enforce access control.

mod activity;
mod admin;
mod admin_claim;
mod admin_human_check;
mod admin_network_bans;
mod admin_network_limits;
mod admin_tenants;
mod admin_user_images;
mod dashboard;
mod health;
mod login;
mod me;
mod mfa;
mod not_found;
mod oauth;
mod orgs;
mod password_reset;
mod public_profile;
mod signup;
mod users;
mod verify_email;

pub(crate) use admin::AdminPage;
pub(crate) use admin_claim::AdminClaimPage;
pub(crate) use dashboard::DashboardPage;
pub(crate) use health::HealthPage;
pub(crate) use login::LoginPage;
pub(crate) use me::{
    ConnectedAppsPage, DataPrivacyPage, MePage, MeSecurityPage, PublicProfileSettingsPage,
};
pub(crate) use mfa::{MfaChallengePage, MfaSetupPage};
pub(crate) use not_found::{NotFoundContent, NotFoundPage};
use oauth::{ClientDetailPage, ClientsPage, OAuthOverviewPage, ScopesPage};
use orgs::application::{ApplicationLayout, ApplicationOverviewPage, EnvironmentDetailPage};
pub(crate) use orgs::{OrgDetailPage, OrgsListPage, ProjectDetailPage};
pub(crate) use password_reset::{ForgotPasswordPage, ResetPasswordPage};
pub(crate) use public_profile::PublicProfilePage;
pub(crate) use signup::SignUpPage;
pub(crate) use users::{UserDetailPage, UsersListPage};
pub(crate) use verify_email::VerifyEmailPage;

use crate::components::{
    BRAND_TAGLINE, BrandMark, Icon, IconName, icon_size,
    layout::{AdminLayout, AuthLayout, PublicLayout},
};
use leptos::prelude::*;
use leptos_router::{
    NavigateOptions,
    components::{ParentRoute, Redirect, Route, Routes},
    path,
};

/// Type-safe route definitions and helpers.
#[allow(dead_code)]
pub mod paths {
    pub const LANDING: &str = "/";
    pub const LOGIN: &str = "/login";
    pub const SIGNUP: &str = "/signup";
    pub const VERIFY_EMAIL: &str = "/verify-email";
    pub const FORGOT_PASSWORD: &str = "/forgot-password";
    pub const RESET_PASSWORD: &str = "/reset-password";
    pub const HEALTH: &str = "/health";

    // Personal account routes (primary user-facing experience)
    pub const ACCOUNT: &str = "/account";
    pub const ACCOUNT_PROFILE: &str = "/account/profile";
    pub const ACCOUNT_PUBLIC: &str = "/account/public";
    pub const ACCOUNT_SECURITY: &str = "/account/security";
    pub const ACCOUNT_APPS: &str = "/account/apps";
    pub const ACCOUNT_PRIVACY: &str = "/account/privacy";

    // Legacy & developer console routes under /console prefix
    pub const DASHBOARD: &str = "/console/dashboard";
    pub const ME: &str = "/console/me";
    pub const ME_SECURITY: &str = "/console/me/security";
    pub const ME_CONNECTED_APPS: &str = "/console/me/connected-apps";
    pub const MFA_SETUP: &str = "/console/mfa/setup";
    pub const MFA_CHALLENGE: &str = "/console/mfa/challenge";
    pub const ADMIN: &str = "/console/admin";
    pub const ADMIN_CLAIM: &str = "/console/admin/claim";
    pub const ADMIN_ORGS: &str = "/console/admin/orgs";
    pub const ADMIN_ACTIVITY: &str = "/console/admin/activity";
    pub const ADMIN_NETWORK_LIMITS: &str = "/console/admin/network-limits";
    pub const ORGS: &str = "/console/orgs";
    pub const USERS: &str = "/console/users";

    /// Public profile page, by public ID or username.
    pub fn public_profile(profile: &str) -> String {
        format!("/{profile}")
    }

    pub fn org_detail(slug: &str) -> String {
        format!("/console/orgs/{slug}")
    }

    pub fn org_activity(slug: &str) -> String {
        format!("/console/orgs/{slug}/activity")
    }

    pub fn project_detail(org_slug: &str, project_slug: &str) -> String {
        format!("/console/orgs/{org_slug}/projects/{project_slug}")
    }

    pub fn user_detail(id: &str) -> String {
        format!("/console/users/{id}")
    }
}

/// Declares the application route tree.
#[component]
pub fn AppRoutes() -> impl IntoView {
    let location = leptos_router::hooks::use_location();
    Effect::new(move |_| {
        crate::features::auth::authorization::abandon_if_outside_flow(&location.pathname.get());
    });
    view! {
        <Routes fallback=|| view! { <NotFoundPage /> }>
            // Public routes
            <ParentRoute path=path!("") view=|| view! { <PublicLayout/> }>
                <Route path=path!("") view=LandingPage />
                <Route path=path!("health") view=HealthPage />
                <Route path=path!("login") view=LoginPage />
                <Route path=path!("signup") view=SignUpPage />
                <Route path=path!("verify-email") view=VerifyEmailPage />
                <Route path=path!("forgot-password") view=ForgotPasswordPage />
                <Route path=path!("reset-password") view=ResetPasswordPage />
            </ParentRoute>

            // Personal account routes (default authenticated experience)
            <ParentRoute path=path!("account") view=|| view! { <AuthLayout/> }>
                <Route path=path!("") view=DashboardPage />
                <Route path=path!("profile") view=MePage />
                <Route path=path!("public") view=PublicProfileSettingsPage />
                <Route path=path!("security") view=MeSecurityPage />
                <Route path=path!("apps") view=ConnectedAppsPage />
                <Route path=path!("privacy") view=DataPrivacyPage />
            </ParentRoute>

            // Protected console routes (developer console, admin, MFA, and legacy personal aliases)
            <ParentRoute path=path!("console") view=|| view! { <AuthLayout/> }>
                <Route path=path!("") view=ConsoleIndex />
                <Route path=path!("dashboard") view=DashboardPage />
                <Route path=path!("me") view=MePage />
                <Route path=path!("me/security") view=MeSecurityPage />
                <Route path=path!("me/connected-apps") view=ConnectedAppsPage />
                <Route path=path!("mfa/setup") view=MfaSetupPage />
                <Route path=path!("mfa/challenge") view=MfaChallengePage />

                // Admin subtree (nested)
                <ParentRoute path=path!("admin") view=|| view! { <AdminLayout/> }>
                    <Route path=path!("") view=AdminPage />
                    <Route path=path!("claim") view=AdminClaimPage />
                    <Route path=path!("activity") view=activity::AdminActivityPage />
                    <Route path=path!("network-limits") view=admin_network_limits::AdminNetworkLimitsPage />
                    <Route path=path!("orgs") view=admin_tenants::AdminTenantsPage />
                    <Route path=path!("orgs/:slug") view=admin_tenants::AdminTenantsPage />
                    <Route path=path!("orgs/:slug/projects/:project_slug") view=admin_tenants::AdminTenantsPage />
                    <Route path=path!("orgs/:slug/projects/:project_slug/envs/:env_slug") view=admin_tenants::AdminTenantsPage />
                    <Route path=path!("orgs/:slug/projects/:project_slug/envs/:env_slug/apps/:app_id") view=admin_tenants::AdminTenantsPage />
                </ParentRoute>

                <Route path=path!("orgs") view=OrgsListPage />
                <Route path=path!("orgs/:slug") view=OrgDetailPage />
                <Route path=path!("orgs/:slug/activity") view=activity::OrgActivityPage />
                <Route path=path!("orgs/:slug/projects/:project_slug") view=ProjectDetailPage />
                <Route path=path!("orgs/:slug/projects/:project_slug/envs/:env_slug") view=EnvironmentDetailPage />
                <ParentRoute path=path!("orgs/:slug/projects/:project_slug/envs/:env_slug/apps/:app_id") view=ApplicationLayout>
                    <Route path=path!("") view=ApplicationOverviewPage />
                    <Route path=path!("oauth") view=OAuthOverviewPage />
                    <Route path=path!("oauth/clients") view=ClientsPage />
                    <Route path=path!("oauth/clients/:client_id") view=ClientDetailPage />
                    <Route path=path!("oauth/scopes") view=ScopesPage />
                </ParentRoute>
                <Route path=path!("users") view=UsersListPage />
                <Route path=path!("users/:id") view=UserDetailPage />
            </ParentRoute>

            // Shareable profiles share the root namespace, so they come after every page.
            // New top-level pages must also be reserved in the backend's username rules.
            <ParentRoute path=path!("") view=|| view! { <PublicLayout/> }>
                <Route path=path!(":profile") view=PublicProfilePage />
            </ParentRoute>

            <Route path=path!("/*any") view=NotFoundPage />
        </Routes>
    }
}

/// Sends the bare `/console` entry point to the console's home without leaving it in history.
#[component]
fn ConsoleIndex() -> impl IntoView {
    let options = NavigateOptions {
        replace: true,
        ..Default::default()
    };
    view! { <Redirect path=paths::ORGS options=options /> }
}

/// Landing page - shows dashboard for authenticated users, welcome for guests.
#[component]
fn LandingPage() -> impl IntoView {
    use crate::components::ui::Spinner;
    use crate::features::auth::state::use_auth;
    use leptos_router::hooks::use_navigate;

    let auth = use_auth();
    let navigate = use_navigate();

    view! {
        {move || {
            if auth.is_loading.get() {
                view! {
                    <div class="flex justify-center items-center min-h-screen">
                        <Spinner />
                    </div>
                }.into_any()
            } else if auth.is_authenticated.get() {
                // Redirect to personal account overview if authenticated
                navigate(paths::ACCOUNT, leptos_router::NavigateOptions::default());
                ().into_any()
            } else {
                view! { <WelcomePage /> }.into_any()
            }
        }}
    }
}

/// Public welcome page for unauthenticated visitors.
#[component]
fn WelcomePage() -> impl IntoView {
    // AppShell is now provided by PublicLayout, so we just render content.
    use crate::features::auth::client;
    use leptos::task::spawn_local;
    use leptos_router::components::A;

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
        <div class="flex flex-col items-center justify-center py-20 text-center px-6">
            <div class="mx-auto flex w-full max-w-[28rem] items-center justify-center mb-4">
                <div class="flex items-center gap-3 sm:gap-4 text-gray-900 dark:text-white">
                    <BrandMark size=64 class="size-11 sm:size-16" />
                    <h1 class="text-4xl sm:text-5xl font-space-mono font-normal tracking-[0.14em] sm:tracking-[0.22em]">
                        "Permesi"
                    </h1>
                </div>
            </div>
            <p class="text-lg font-medium text-gray-900 dark:text-white mb-2">
                {BRAND_TAGLINE}
            </p>
            <p class="text-sm text-gray-600 dark:text-gray-400 mb-8 max-w-md">
                "Own your digital identity with optional public profiles, universal avatars, and privacy-first Sign in with Permesi."
            </p>
            <div class="mx-auto flex w-full max-w-sm flex-col gap-3 sm:flex-row justify-center">
                <A
                    href={paths::LOGIN}
                    {..}
                    class="w-full px-4 py-2.5 bg-blue-600 text-white text-sm font-semibold rounded-xl hover:bg-blue-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 transition-all flex items-center justify-center gap-2 shadow-sm active:scale-95 whitespace-nowrap cursor-pointer"
                >
                    <Icon name=IconName::SignIn size=icon_size::CONTROL />
                    "Sign in"
                </A>
                <A
                    href={paths::SIGNUP}
                    {..}
                    class="w-full px-4 py-2.5 bg-gray-100 text-gray-900 text-sm font-semibold rounded-xl hover:bg-gray-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:bg-gray-800 dark:text-white dark:hover:bg-gray-700 dark:focus-visible:outline-blue-400 transition-all flex items-center justify-center gap-2 shadow-sm active:scale-95 whitespace-nowrap cursor-pointer"
                >
                    <Icon name=IconName::SignUp size=icon_size::CONTROL />
                    "Create account"
                </A>
            </div>

        </div>
        <div class="fixed inset-x-0 bottom-0 hidden border-t border-gray-200 bg-white/80 text-xs text-gray-500 backdrop-blur dark:border-gray-800 dark:bg-gray-900/80 sm:block">
            <div class="mx-auto flex max-w-3xl items-center justify-center px-4 py-2 font-mono">
                <A href={paths::HEALTH} attr:class="flex items-center gap-2 hover:text-gray-800 dark:hover:text-gray-300 transition-colors">
                    <span>{concat!("v", env!("CARGO_PKG_VERSION"))}</span>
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
    }
}
