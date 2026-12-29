//! What the server says about itself: whether it answers, and which version it runs.
//!
//! The web app and the server are published separately. A page that is newer than its server can
//! ask for something the server doesn't have yet, so the app compares both versions once per page
//! load. An answer without a version comes from a server older than this comparison. No answer says
//! nothing about the version. A newer server is normal while an upgrade is under way. All values
//! are public and decide nothing about access.

use crate::{
    app_lib::version::is_older,
    features::auth::{client, types::HealthResponse},
};
use leptos::{prelude::*, task::spawn_local};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The answer of `/health`, shared by the whole app; empty until the server gave one.
#[derive(Clone, Copy)]
pub(crate) struct ServerStatus(RwSignal<Option<HealthResponse>>);

impl ServerStatus {
    /// True once the server answered that it can serve requests.
    pub(crate) fn is_operational(self) -> bool {
        self.0.with(Option::is_some)
    }

    /// True once the server answered with an older version than this web app.
    pub(crate) fn is_outdated(self) -> bool {
        self.0.with(|health| {
            health
                .as_ref()
                .is_some_and(|health| is_older(health.version.as_deref(), APP_VERSION))
        })
    }
}

/// Asks the server once and shares the answer. Call it at the root of the app.
pub(crate) fn provide_server_status() {
    let health = RwSignal::new(None);
    provide_context(ServerStatus(health));
    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(answer) = client::fetch_health().await {
                health.set(Some(answer));
            }
        });
    });
}

/// Returns the shared answer, or one that stays empty outside the app root.
pub(crate) fn use_server_status() -> ServerStatus {
    use_context().unwrap_or_else(|| ServerStatus(RwSignal::new(None)))
}
