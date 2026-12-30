//! Access to the operator pages, as the server reports it.

use crate::app_lib::AppError;
use crate::components::{Unreachable, ui::Spinner};
use crate::features::auth::{client, state::use_auth};
use crate::routes::NotFoundContent;
use leptos::prelude::*;
use leptos_router::components::Outlet;

/// Opens the operator pages for operators, and for everybody while nobody operates this instance.
/// Each page asks for the elevation itself: with the page replaced from here, the router would
/// never finish going to it and the address bar would keep the previous one. Showing a page grants
/// nothing, because each endpoint checks its own authority.
#[component]
pub fn AdminLayout() -> impl IntoView {
    let auth = use_auth();
    let status_key = Memo::new(move |_| {
        auth.session
            .get()
            .map(|session| (session.user_id, session.is_operator))
    });

    // Resource to fetch admin status (bootstrap mode and operator status).
    let status = LocalResource::new(move || {
        let session = status_key.get();
        async move {
            if session.is_none() {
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
                                view! { <Outlet /> }.into_any()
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
