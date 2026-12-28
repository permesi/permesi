//! Operators choose which accounts people can sign in with.
//!
//! Flow Overview: the page lists every provider the server supports, with what it is and whether it
//! is on. Opening one shows how to register this server there and the form for the registration.
//! Everything about a provider, including its icon and the steps, comes from the server, so a new
//! one needs no change here. The server checks the operator again for every request.

mod form;

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Icon, IconName, Spinner, StatusBadge, StatusTone, icon_size,
        ui::ProviderIcon,
    },
    features::providers::{self, Settings},
    routes::oauth::common::LINK,
};
use leptos::prelude::*;

const GUIDE: &str = "https://github.com/permesi/permesi/blob/main/docs/sign-in-providers.md";
const ROW: &str = "flex min-h-[72px] w-full min-w-0 cursor-pointer items-start gap-4 rounded-xl px-3 py-4 text-left transition-colors hover:bg-gray-100 focus-visible:outline-2 focus-visible:outline-blue-600 dark:hover:bg-gray-800 dark:focus-visible:outline-blue-400";

#[component]
pub(crate) fn SignInProvidersPage() -> impl IntoView {
    let list = LocalResource::new(|| async { providers::settings().await });
    // One at a time: a second open form would hide what belongs to what.
    let open = RwSignal::new(None::<String>);
    view! {
        <div class="min-w-0 max-w-2xl space-y-6 text-gray-900 dark:text-white">
            <header class="px-3">
                <h1 class="text-2xl font-semibold">"Sign-in providers"</h1>
                <p class="mt-1 text-gray-600 dark:text-gray-300">
                    "Let people sign in with an account they already have. They connect it to their account here first, under Security. "
                    <a href=GUIDE target="_blank" rel="noopener noreferrer" class=LINK>"Read the guide"</a>
                </p>
            </header>
            {move || match list.get() {
                Some(Ok(list)) => view! {
                    <ul class="space-y-1">
                        {list.into_iter().map(|settings| view! { <ProviderRow settings open /> }).collect_view()}
                    </ul>
                }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=explain(&err) /> }.into_any(),
                None => view! { <Spinner /> }.into_any(),
            }}
        </div>
    }
}

fn explain(error: &AppError) -> String {
    error.friendly_message("The settings are not available right now. Try again in a moment.")
}

/// One provider. The form is created when the row opens, so closing it forgets a typed secret.
#[component]
fn ProviderRow(settings: Settings, open: RwSignal<Option<String>>) -> impl IntoView {
    let provider = settings.provider.clone();
    let summary = settings.summary.clone();
    let id = StoredValue::new(provider.id.clone());
    let panel = format!("provider-{}", provider.id);
    let saved = RwSignal::new(settings);
    let is_open = Memo::new(move |_| open.get().as_deref() == Some(id.get_value().as_str()));
    let chevron = move || {
        let turned = if is_open.get() { "rotate-90" } else { "" };
        format!(
            "mt-3 shrink-0 text-gray-400 transition-transform motion-reduce:transition-none {turned}"
        )
    };
    view! {
        <li class="min-w-0">
            <button type="button" class=ROW aria-expanded=move || is_open.get().to_string() aria-controls=panel.clone()
                on:click=move |_| {
                    let next = (!is_open.get_untracked()).then(|| id.get_value());
                    open.set(next);
                }>
                <ProviderIcon icon=provider.icon() size="size-12 p-3" />
                <span class="min-w-0 flex-1">
                    <span class="flex flex-wrap items-center gap-2">
                        <span class="break-words text-lg font-semibold">{provider.name.clone()}</span>
                        {move || saved.with(state)}
                    </span>
                    <span class="block break-words text-gray-600 dark:text-gray-300">{summary}</span>
                </span>
                <span class=chevron aria-hidden="true"><Icon name=IconName::ChevronRight size=icon_size::CARD /></span>
            </button>
            <div id=panel>
                {move || is_open.get().then(|| view! { <form::ProviderForm saved /> })}
            </div>
        </li>
    }
}

/// A provider nobody set up is the normal case and needs no badge.
fn state(settings: &Settings) -> Option<AnyView> {
    let badge = match (settings.enabled, settings.has_secret) {
        (true, _) => view! { <StatusBadge tone=StatusTone::Positive label="On" /> }.into_any(),
        (false, true) => view! { <StatusBadge tone=StatusTone::Neutral label="Off" /> }.into_any(),
        (false, false) => return None,
    };
    Some(badge)
}
