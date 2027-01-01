//! Operators choose which accounts people can sign in with.
//!
//! Flow Overview: the page lists every provider the server supports, with what it is and whether it
//! is on. Opening one shows how to register this server there and the form for the registration.
//! Everything about a provider, including its icon and the steps, comes from the server, so a new
//! one needs no change here. Servers that operators added come first and have pages of their own.
//! The server checks the operator again for every request.

mod form;
mod servers;

pub(crate) use servers::{AddServerPage, EditServerPage};

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Icon, IconName, Spinner, StatusBadge, StatusTone, icon_size,
        ui::ProviderIcon,
    },
    features::providers::{
        self, NewPeople, Settings,
        servers::{Custom, MAXIMUM},
    },
    routes::{
        applications::PRIMARY_LINK,
        oauth::common::{EmptyState, LINK},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

const ROW: &str = "flex min-h-[72px] w-full min-w-0 cursor-pointer items-start gap-4 rounded-xl px-3 py-4 text-left transition-colors hover:bg-gray-100 focus-visible:outline-2 focus-visible:outline-blue-600 dark:hover:bg-gray-800 dark:focus-visible:outline-blue-400";

#[component]
pub(crate) fn SignInProvidersPage() -> impl IntoView {
    let hostname = window().location().hostname().unwrap_or_default();
    let guide = provider_guide_url(&hostname);
    let list = LocalResource::new(|| async { providers::settings().await });
    // One at a time: a second open form would hide what belongs to what.
    let open = RwSignal::new(None::<String>);
    view! {
        <div class="min-w-0 max-w-2xl space-y-6 text-gray-900 dark:text-white">
            <header class="px-3">
                <h1 class="text-2xl font-semibold">"Sign-in providers"</h1>
                <p class="mt-1 text-gray-600 dark:text-gray-300">
                    "Let people sign in with an account they already have. They connect it to their account here, or come in without one where you allow it. "
                    <a href=guide target="_blank" rel="noopener noreferrer" class=LINK>"Read the guide"</a>
                </p>
            </header>
            {move || match list.get() {
                Some(Ok(list)) => {
                    let (added, built_in): (Vec<_>, Vec<_>) = list.into_iter().partition(|one| one.custom.is_some());
                    view! {
                        <AddedServers added />
                        <section class="space-y-2" aria-labelledby="built-in-heading">
                            <h2 id="built-in-heading" class="px-3 text-lg font-medium">"Built-in providers"</h2>
                            <ul class="space-y-1">
                                {built_in.into_iter().map(|settings| view! { <ProviderRow settings open /> }).collect_view()}
                            </ul>
                        </section>
                    }.into_any()
                }
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=explain(&err) /> }.into_any(),
                None => view! { <Spinner /> }.into_any(),
            }}
        </div>
    }
}

fn provider_guide_url(hostname: &str) -> &'static str {
    match hostname {
        "permesi.dev" => "https://www.permesi.dev/docs/sign-in-providers/",
        _ => "https://www.permesi.com/docs/sign-in-providers/",
    }
}

const FULL: &str = "Maximum of 16 custom servers reached. To add another, open an unused server that is turned off and remove it first.";

/// The servers of this instance, each with a page of its own.
#[component]
fn AddedServers(added: Vec<Settings>) -> impl IntoView {
    let used = added.len();
    let full = used >= MAXIMUM;
    view! {
        <section id="added-servers" class="space-y-3" aria-labelledby="added-heading">
            <div class="flex flex-wrap items-center justify-between gap-3 px-3">
                <div class="min-w-0">
                    <h2 id="added-heading" class="text-lg font-medium">"Custom servers"</h2>
                    <p class="text-sm text-gray-500 dark:text-gray-400">{format!("{used} of {MAXIMUM} used")}</p>
                </div>
                {(!full).then(|| view! { <A href=paths::SIGN_IN_PROVIDER_NEW attr:class=PRIMARY_LINK>"Add a server"</A> })}
            </div>
            {full.then(|| view! { <div class="px-3"><Alert kind=AlertKind::Info message=FULL.to_owned() quiet=true /></div> })}
            {if added.is_empty() {
                view! {
                    <div class="px-3"><EmptyState title="No custom servers yet" icon=IconName::KeyRound
                        message="Add a company's own OpenID Connect server, such as Keycloak or a single Microsoft Entra ID tenant, by its address." /></div>
                }.into_any()
            } else {
                view! { <ul aria-label="Custom servers" class="space-y-1">{added.into_iter().map(|settings| view! { <AddedRow settings /> }).collect_view()}</ul> }.into_any()
            }}
        </section>
    }
}

#[component]
fn AddedRow(settings: Settings) -> impl IntoView {
    let summary = settings
        .custom
        .as_ref()
        .map(|custom| access_summary(custom, settings.entry.map(|entry| entry.new_people)));
    let badge = state(&settings);
    let provider = settings.provider;
    view! {
        <li class="min-w-0">
            <A href=paths::sign_in_provider(&provider.id) attr:class=ROW>
                <ProviderIcon icon=provider.icon() size="size-12 p-3" />
                <span class="min-w-0 flex-1 [overflow-wrap:anywhere]">
                    <span class="flex flex-wrap items-center gap-2">
                        <span class="min-w-0 text-lg font-semibold">{provider.name.clone()}</span>
                        {badge}
                    </span>
                    <span class="block text-sm text-gray-600 dark:text-gray-300">{settings.address}</span>
                    <span class="block text-sm text-gray-500 dark:text-gray-400">{summary}</span>
                </span>
                <span class="mt-3 shrink-0 text-gray-400" aria-hidden="true"><Icon name=IconName::ChevronRight size=icon_size::CARD /></span>
            </A>
        </li>
    }
}

/// The first domains and who may come in with them, in one line.
fn access_summary(custom: &Custom, people: Option<NewPeople>) -> String {
    const SHOWN: usize = 3;
    if custom.domains.is_empty() {
        return "No email domains · Existing accounts only".to_owned();
    }
    let names: Vec<_> = custom.domains.iter().map(|one| one.name.as_str()).collect();
    let first = names
        .iter()
        .take(SHOWN)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    let more = match names.len().saturating_sub(SHOWN) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let people = match people {
        Some(NewPeople::Listed) => "Listed addresses and companies",
        Some(NewPeople::Anyone) => "Anyone in these domains",
        Some(NewPeople::Nobody) | None => "Existing accounts only",
    };
    format!("Confirms {first}{more} · {people}")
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
