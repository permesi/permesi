//! Pages that need a session: account, console and second-factor steps.

use crate::components::{Unreachable, layout::AppShell};
use crate::features::auth::state::use_auth;
use crate::routes::{NotFoundPage, paths};
use leptos::prelude::*;
use leptos_router::components::Outlet;
use leptos_router::hooks::{use_location, use_navigate};

/// Keeps limited sessions on their factor routes and restarts missing MFA challenges at login.
#[component]
pub fn AuthLayout() -> impl IntoView {
    let auth = use_auth();
    let location = use_location();
    let navigate = use_navigate();

    // Funnel restricted sessions to the correct page.
    // This runs reactively whenever the session or path changes.
    Effect::new(move |_| {
        let session = auth.session.get();
        let path = location.pathname.get();
        if path != paths::MFA_CHALLENGE && path != paths::LOGIN {
            auth.oauth_resuming.set(false);
        }
        if let Some(session) = session {
            match session.session_kind {
                crate::features::auth::types::SessionKind::MfaChallenge => {
                    if path != paths::MFA_CHALLENGE {
                        navigate(
                            paths::MFA_CHALLENGE,
                            leptos_router::NavigateOptions::default(),
                        );
                    }
                }
                crate::features::auth::types::SessionKind::MfaBootstrap => {
                    if path != paths::MFA_SETUP {
                        navigate(paths::MFA_SETUP, leptos_router::NavigateOptions::default());
                    }
                }
                crate::features::auth::types::SessionKind::Full => {
                    // Only redirect away from challenge if we are fully authenticated and not
                    // already resuming a pending third-party OAuth authorization flow.
                    // Allow setup page for re-enrollment.
                    if path == paths::MFA_CHALLENGE && !auth.oauth_resuming.get_untracked() {
                        navigate(paths::ACCOUNT, leptos_router::NavigateOptions::default());
                    }
                }
            }
        } else if !auth.is_loading.get()
            && !auth.is_unreachable.get()
            && path == paths::MFA_CHALLENGE
        {
            // An exhausted or expired challenge cannot resolve a session on reload.
            navigate(paths::LOGIN, leptos_router::NavigateOptions::default());
        }
    });

    let is_loading = auth.is_loading;
    let has_session = Signal::derive(move || auth.session.get().is_some());

    view! {
        <Show
            when=move || !is_loading.get()
            fallback=|| view! {
                <div class="flex justify-center items-center min-h-screen bg-white dark:bg-gray-900">
                    <div class="animate-pulse text-gray-400">"Loading..."</div>
                </div>
            }
        >
            <Show
                when=move || has_session.get()
                fallback=move || if auth.is_unreachable.get() {
                    view! { <Unreachable retry=move |()| auth.load_session() /> }.into_any()
                } else {
                    view! { <NotFoundPage /> }.into_any()
                }
            >
                // AppShell and Outlet must remain stable to avoid re-mounting nested routes
                // when session properties change.
                <AppShell>
                    <Outlet />
                </AppShell>
            </Show>
        </Show>
    }
}
