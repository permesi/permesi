//! Default authenticated landing hub with contextual shortcuts to daily IAM workflows.
//!
//! Navigation cards link only to existing client routes; backend endpoints continue to
//! enforce every session, tenant, and operator authorization check independently.

use crate::{
    components::{EntityHeader, IconName},
    features::auth::state::use_auth,
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::components::A;

const CARD_LINK: &str = "block min-w-0 cursor-pointer rounded-lg border border-gray-200 bg-white p-5 transition-colors hover:border-gray-400 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500 dark:hover:bg-gray-700/50";

/// Renders the authenticated dashboard with quick access to core workflows.
#[component]
pub fn DashboardPage() -> impl IntoView {
    let auth = use_auth();
    view! {
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">"Dashboard"</h1>
                <p class="text-sm text-gray-500 dark:text-gray-400">
                    {move || match auth.session.get() {
                        Some(session) => format!("Signed in as {}. Choose a workspace or personal account section to continue.", session.email),
                        None => "Manage your organizations, applications, OAuth clients, and account security.".to_owned(),
                    }}
                </p>
            </div>

            <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
                <A href=paths::ORGS attr:class=CARD_LINK>
                    <EntityHeader icon=IconName::Organizations navigable=true>"Organizations"</EntityHeader>
                    <p class="mt-3 text-sm text-gray-600 dark:text-gray-300">
                        "Manage tenants, projects, environments, applications, and OAuth clients."
                    </p>
                </A>
                <A href=paths::ME_CONNECTED_APPS attr:class=CARD_LINK>
                    <EntityHeader icon=IconName::ConnectedApps navigable=true>"Connected apps"</EntityHeader>
                    <p class="mt-3 text-sm text-gray-600 dark:text-gray-300">
                        "Review active OAuth consent grants, inspect authorized scopes, or revoke access."
                    </p>
                </A>
                <A href=paths::ME_SECURITY attr:class=CARD_LINK>
                    <EntityHeader icon=IconName::Security navigable=true>"Account security"</EntityHeader>
                    <p class="mt-3 text-sm text-gray-600 dark:text-gray-300">
                        "Update your password, register passkeys, manage two-factor methods, and view recovery codes."
                    </p>
                </A>
                <A href=paths::ME attr:class=CARD_LINK>
                    <EntityHeader icon=IconName::Identity navigable=true>"My profile"</EntityHeader>
                    <p class="mt-3 text-sm text-gray-600 dark:text-gray-300">
                        "Inspect your account identity, email, roles, and user identifier."
                    </p>
                </A>
                <Show when=move || auth.is_operator.get()>
                    <A href=paths::ADMIN attr:class=CARD_LINK>
                        <EntityHeader icon=IconName::AdminPanel navigable=true>"Platform admin"</EntityHeader>
                        <p class="mt-3 text-sm text-gray-600 dark:text-gray-300">
                            "Monitor system health, inspect global organizations, and manage platform users."
                        </p>
                    </A>
                </Show>
            </div>
        </div>
    }
}
