//! Access to the operator pages, as the server reports it.

use crate::app_lib::AppError;
use crate::components::{
    Unreachable,
    ui::{ElevationPrompt, Spinner},
};
use crate::features::auth::{client, state::use_auth};
use crate::routes::{NotFoundContent, paths};
use leptos::prelude::*;
use leptos_router::components::Outlet;
use leptos_router::hooks::use_location;

/// Layout wrapper for the admin subtree. It enforces access control based on
/// operator status or bootstrap mode.
#[component]
pub fn AdminLayout() -> impl IntoView {
    let auth = use_auth();
    let location = use_location();
    let status_key = Signal::derive(move || auth.session.get().map(|session| session.user_id));

    // Resource to fetch admin status (bootstrap mode and operator status).
    let status = LocalResource::new(move || {
        let user_id = status_key.get();
        async move {
            if user_id.is_none() {
                return Err(AppError::Config("Sign in required.".to_string()));
            }
            client::admin_status().await
        }
    });

    view! {
        {move || {
            view! {
                <Suspense fallback=|| {
                    view! {
                        <div class="flex justify-center items-center min-h-[50vh]">
                            <Spinner />
                        </div>
                    }
                }>
                    {move || {
                        match status.get() {
                            // Access control: allowed if bootstrap is open or user is an operator.
                            Some(Ok(res)) if res.bootstrap_open || res.operator => {
                                let is_claim_page = location.pathname.get() == paths::ADMIN_CLAIM;
                                let has_token = auth.admin_elevation.get().is_some_and(|token| {
                                    !client::is_token_expired(&token.expires_at)
                                });

                                if is_claim_page || has_token {
                                    // Already elevated or on the claim page.
                                    view! { <Outlet /> }.into_any()
                                } else {
                                    // Operator but not elevated, and not on the claim page.
                                    view! { <ElevationPrompt /> }.into_any()
                                }
                            }
                            // No answer is not a refusal.
                            Some(Err(AppError::Timeout(_) | AppError::Network(_) | AppError::Http { status: 429 | 500.., .. })) => {
                                view! { <Unreachable retry=move |()| status.refetch() /> }.into_any()
                            }
                            // Deny access with a 404 UX if not allowed.
                            Some(_) => view! { <NotFoundContent /> }.into_any(),
                            // Loading state (should be handled by Suspense).
                            None => {
                                view! {
                                    <div class="flex justify-center items-center min-h-[50vh]">
                                        <Spinner />
                                    </div>
                                }
                                .into_any()
                            }
                        }
                    }}
                </Suspense>
            }
            .into_any()
        }}
    }
}
