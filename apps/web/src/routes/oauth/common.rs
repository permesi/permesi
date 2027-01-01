//! Shared application context and presentation helpers for OAuth configuration.
//!
//! Context is supplied only after the server returned the application.
//! Error text preserves backend validation while hiding persistence details.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Icon, IconName, Spinner, icon_size},
    features::{
        applications::types::ApplicationResponse,
        oauth::{model, paths::ApplicationPaths},
    },
};
use leptos::prelude::*;
use leptos_dom::helpers::window_event_listener;
use leptos_router::{components::A, hooks::use_location, params::Params};

pub const CARD: &str =
    "min-w-0 rounded-lg border border-gray-200 bg-white p-5 dark:border-gray-700 dark:bg-gray-800";
pub const INPUT: &str = "block w-full rounded-lg border border-gray-300 bg-gray-50 p-2.5 text-sm text-gray-900 focus:border-blue-500 focus:ring-blue-500 disabled:opacity-60 dark:border-gray-600 dark:bg-gray-700 dark:text-white";
pub const LABEL: &str = "mb-2 block text-sm font-medium text-gray-900 dark:text-white";
pub const LINK: &str = "cursor-pointer rounded text-blue-600 hover:text-blue-800 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400 dark:hover:text-blue-300";
pub const SECONDARY: &str = "inline-flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-gray-300 px-4 py-2 text-sm hover:bg-gray-100 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50 dark:border-gray-600 dark:hover:bg-gray-700";

pub const DESTRUCTIVE: &str = "inline-flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-red-300 px-4 py-2 text-sm font-medium text-red-700 hover:bg-red-50 focus-visible:ring-2 focus-visible:ring-red-500 disabled:cursor-not-allowed disabled:opacity-50 dark:border-red-700 dark:text-red-300 dark:hover:bg-red-900/30";

#[derive(Params, Clone, PartialEq)]
pub struct ResourceParams {
    pub app_id: Option<String>,
    pub client_id: Option<String>,
}

impl ResourceParams {
    /// The application of the current route; none for an empty segment.
    pub fn application(&self) -> Option<ApplicationPaths> {
        self.app_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .map(ApplicationPaths::new)
    }
}

/// The loaded application, shared with the pages below its layout.
#[derive(Clone)]
pub struct ApplicationContext {
    pub paths: ApplicationPaths,
    pub application: ApplicationResponse,
    /// Loads the application again after a saved change.
    pub changed: Callback<()>,
}

/// Returns the application its layout loaded. Absence fails closed.
pub fn application_context() -> Option<ApplicationContext> {
    use_context()
}

/// Maps shared network errors to safe administrator feedback without SQL details.
pub fn error_message(error: &AppError) -> String {
    match error {
        AppError::Http {
            status, message, ..
        } => model::http_message(*status, message),
        AppError::Timeout(_) => {
            "Request timed out. Your changes were kept; please try again.".to_owned()
        }
        AppError::Network(_) => {
            "Unable to reach the server. Your changes were kept; please try again.".to_owned()
        }
        _ => "Unable to load this configuration. Check the selected resource and try again."
            .to_owned(),
    }
}

/// Keeps a stable error element for input aria-describedby and live announcements.
#[component]
pub fn FormError(id: &'static str, error: RwSignal<String>) -> impl IntoView {
    view! { <div id=id aria-live="polite">{move || { let value = error.get(); if value.is_empty() { ().into_any() } else { view! { <Alert kind=AlertKind::Error message=value /> }.into_any() } }}</div> }
}

/// Announces resource loading with the existing spinner styling.
#[component]
pub fn Loading(message: &'static str) -> impl IntoView {
    view! { <div class="flex items-center gap-3 py-6" role="status"><Spinner /><span class="text-sm text-gray-500 dark:text-gray-400">{message}</span></div> }
}

/// Presents a quiet, semantic empty state without suggesting a protocol action.
#[component]
pub fn EmptyState(
    title: &'static str,
    message: &'static str,
    #[prop(default = IconName::Clients)] icon: IconName,
) -> impl IntoView {
    view! { <div class="rounded-lg border border-dashed border-gray-300 px-5 py-8 text-center dark:border-gray-700"><Icon name=icon size=icon_size::EMPTY class="mx-auto mb-3 text-gray-400 dark:text-gray-500" /><h3 class="font-medium">{title}</h3><p class="mt-2 text-sm text-gray-500 dark:text-gray-400">{message}</p></div> }
}

/// Drops a private value when its page goes away. Nothing is notified: parts of the page that
/// show the value may already be gone, and waking them stops the whole console.
pub fn forget<S>(value: &S)
where
    S: Update,
    S::Value: Default,
{
    value.try_maybe_update(|value| {
        *value = S::Value::default();
        (false, ())
    });
}

/// Runs when somebody leaves the whole console, before the browser may keep the page to show it
/// again as it was. A private value has to be gone by then, or the Back button brings it back.
pub fn on_page_hidden(run: impl Fn() + 'static) {
    let listener = window_event_listener(leptos::ev::pagehide, move |_| run());
    on_cleanup(move || listener.remove());
}

/// Runs when the browser shows a kept page again, whose values may be old.
pub fn on_page_return(run: impl Fn() + 'static) {
    let listener = window_event_listener(leptos::ev::pageshow, move |event| {
        if event.persisted() {
            run();
        }
    });
    on_cleanup(move || listener.remove());
}

/// Renders one labelled section link. The active look says nothing about authorization.
#[component]
fn NavigationLink(
    href: String,
    label: &'static str,
    icon: IconName,
    #[prop(default = false)] descendants: bool,
) -> impl IntoView {
    let location = use_location();
    let href = StoredValue::new(href);
    let active = Signal::derive(move || {
        model::navigation_active(&location.pathname.get(), &href.get_value(), descendants)
    });
    let class = move || {
        if active.get() {
            "inline-flex cursor-pointer items-center gap-2 border-b-2 border-gray-900 px-3 py-3 text-sm font-medium text-gray-900 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-200 dark:text-white dark:hover:bg-gray-800"
        } else {
            "inline-flex cursor-pointer items-center gap-2 border-b-2 border-transparent px-3 py-3 text-sm font-medium text-gray-600 hover:border-gray-300 hover:bg-gray-50 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-400 dark:hover:border-gray-600 dark:hover:bg-gray-800 dark:hover:text-white"
        }
    };
    view! { <A href=href.get_value() exact=!descendants attr:class=class attr:aria-label=label attr:aria-current=move || active.get().then_some("page")>
        <Icon name=icon size=icon_size::NAV class="text-gray-400 dark:text-gray-500" />
        <span>{label}</span>
    </A> }
}

/// Links the pages of one application. Its activity is the platform list, narrowed.
#[component]
pub fn ApplicationNav(paths: StoredValue<ApplicationPaths>) -> impl IntoView {
    let paths = paths.get_value();
    view! { <nav aria-label="Application" class="flex flex-wrap gap-2 border-b border-gray-200 dark:border-gray-700">
        <NavigationLink href=paths.console() label="Overview" icon=IconName::Overview />
        <NavigationLink href=paths.people() label="Who can sign in" icon=IconName::Users />
        <NavigationLink href=paths.clients() label="Clients" icon=IconName::Clients descendants=true />
        <NavigationLink href=paths.machines() label="Machines" icon=IconName::Machine descendants=true />
        <NavigationLink href=paths.scopes() label="Scopes" icon=IconName::Scopes />
        <NavigationLink href=paths.activity() label="Activity" icon=IconName::Health />
    </nav> }
}
