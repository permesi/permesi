//! Root UI component that wires providers and routing.
//!
//! ## Application Structure
//!
//! - **`src/routes/`**: Page-level components and route definitions.
//! - **`src/components/`**: Shared UI pieces and layout templates.
//! - **`src/features/`**: Domain-specific logic (e.g., Auth state, User lists).
//! - **`src/lib/`**: Configuration, API wrappers, and error handling.
//!
//! ## Defined Routes
//!
//! - `/`: Dashboard (Home)
//! - `/login` / `/signup`: Authentication flows.
//! - `/verify-email`: Token consumption and resend logic.
//! - `/forgot-password` / `/reset-password`: Request a reset link and use one; neither signs in.
//! - `/users` / `/users/:id`: User management.
//! - `/console/admin/claim`: Administrative elevation (operator step-up).
//!
//! Global context is managed here so routes can stay focused on UI handling.
//! Session state is propagated via the `AuthProvider`. The server is asked for its version here.

use crate::{features::auth::state::AuthProvider, routes::AppRoutes};
use leptos::prelude::*;
use leptos_router::components::Router;

/// Renders the root auth provider and router for the CSR app.
#[component]
pub fn App() -> impl IntoView {
    crate::components::ui::provide_history_guard();
    crate::features::server_status::provide_server_status();
    view! {
        <AuthProvider>
            <Router>
                <AppRoutes />
            </Router>
        </AuthProvider>
    }
}
