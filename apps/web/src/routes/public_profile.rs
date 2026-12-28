//! Public identity card view for `/:profile`, a public ID or its username alias.
//!
//! Fetches explicitly published public identity attributes from the unauthenticated
//! `profile.json` endpoint and renders a clean, lightweight, shareable identity card.
//! Nonexistent and private profiles render the exact same not-found view.

use crate::{
    app_lib::AppError,
    components::{BRAND_PAGE_TITLE, BRAND_TAGLINE, BrandMark, Icon, IconName, Spinner, icon_size},
    features::{
        me::{client, types::PublicProfileResponse},
        navigation::{is_profile_handle, is_public_id},
    },
    routes::{NotFoundContent, oauth::common::LINK, paths},
};
use leptos::prelude::*;
use leptos_router::hooks::use_params_map;

/// Public identity page reached via `/:profile`, a public ID or the username that points to it
/// now. A segment that can be neither is an unknown page, so it renders the ordinary 404
/// without asking the backend.
#[component]
pub fn PublicProfilePage() -> impl IntoView {
    let params = use_params_map();
    let address = Memo::new(move |_| params.with(|p| p.get("profile").unwrap_or_default()));
    move || {
        let segment = address.get();
        if is_public_id(&segment) || is_profile_handle(&segment) {
            view! { <PublicProfileByAddress address=address /> }.into_any()
        } else {
            view! { <NotFoundContent /> }.into_any()
        }
    }
}

#[component]
fn PublicProfileByAddress(address: Memo<String>) -> impl IntoView {
    let profile: LocalResource<Result<PublicProfileResponse, AppError>> =
        LocalResource::new(move || {
            let address = address.get();
            async move { client::fetch_public_profile(&address).await }
        });
    view! { <PublicProfileView profile=profile /> }
}

#[component]
fn PublicProfileView(
    profile: LocalResource<Result<PublicProfileResponse, AppError>>,
) -> impl IntoView {
    on_cleanup(|| {
        if let Some(document) = web_sys::window().and_then(|w| w.document()) {
            document.set_title(BRAND_PAGE_TITLE);
        }
    });

    view! {
        <div class="mx-auto max-w-xl py-10 px-4">
            <Suspense fallback=move || view! { <div class="flex justify-center py-12"><Spinner /></div> }>
                {move || match profile.get() {
                    Some(Ok(data)) => view! { <PublicIdentityCard data=data /> }.into_any(),
                    Some(Err(AppError::Http { status: 404, .. })) => {
                        view! { <ProfileUnavailableCard transient=false /> }.into_any()
                    }
                    Some(Err(_)) => {
                        view! { <ProfileUnavailableCard transient=true /> }.into_any()
                    }
                    None => view! { <div class="flex justify-center py-12"><Spinner /></div> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}

#[component]
fn PublicIdentityCard(data: PublicProfileResponse) -> impl IntoView {
    let title_name = data
        .display_name
        .clone()
        .or_else(|| data.username.clone())
        .unwrap_or_else(|| "Permesi profile".to_owned());
    let initial = data.username.as_ref().unwrap_or(&title_name);
    let initial = initial
        .chars()
        .next()
        .map_or('P', |c| c.to_ascii_uppercase())
        .to_string();

    // Keep browser tab title aligned with published public identity.
    if let Some(document) = web_sys::window().and_then(|w| w.document()) {
        let alias = data
            .username
            .as_ref()
            .map_or_else(String::new, |name| format!(" (@{name})"));
        document.set_title(&format!("{title_name}{alias} · Permesi"));
    }

    view! {
        <article class="rounded-2xl border border-gray-200 bg-white p-6 sm:p-8 shadow-sm dark:border-gray-700 dark:bg-gray-800 space-y-6">
            <header class="flex flex-wrap items-center gap-5">
                {match data.avatar_url {
                    Some(url) => view! {
                        <img
                            src=url
                            alt=title_name.clone()
                            width="88"
                            height="88"
                            class="size-22 rounded-full border border-gray-200 object-cover dark:border-gray-700"
                        />
                    }.into_any(),
                    None => view! {
                        <div class="flex size-22 shrink-0 items-center justify-center rounded-full bg-slate-900 text-2xl font-semibold text-white dark:bg-slate-700">
                            {initial}
                        </div>
                    }.into_any(),
                }}
                <div class="min-w-0 flex-1 space-y-1">
                    <h1 class="break-words text-2xl font-semibold text-gray-900 dark:text-white">
                        {title_name}
                    </h1>
                    {data.username.map(|name| view! {
                        <p class="text-sm text-gray-500 dark:text-gray-400">
                            {format!("@{name}")}
                        </p>
                    })}
                </div>
            </header>

            {data.headline.map(|h| view! {
                <p class="break-words text-base font-medium text-gray-800 dark:text-gray-200">{h}</p>
            })}

            {data.bio.map(|b| view! {
                <p class="break-words whitespace-pre-line text-sm leading-relaxed text-gray-600 dark:text-gray-300">{b}</p>
            })}

            {(data.location.is_some() || data.website.is_some()).then(|| view! {
                <div class="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm text-gray-600 dark:text-gray-300">
                    {data.location.map(|loc| view! {
                        <span class="inline-flex items-center gap-1.5">
                            <Icon name=IconName::Globe size=icon_size::INLINE class="text-gray-400" />
                            {loc}
                        </span>
                    })}
                    {data.website.map(|site| {
                        let site_href = site.clone();
                        view! {
                            <a
                                href=site_href
                                rel="noopener noreferrer"
                                class=format!("break-all {LINK}")
                            >
                                {site}
                            </a>
                        }
                    })}
                </div>
            })}

            {(!data.links.is_empty()).then(|| view! {
                <ul class="flex flex-wrap gap-2">
                    {data.links.into_iter().map(|link| view! {
                        <li>
                            <a
                                href=link.url
                                rel="noopener noreferrer"
                                class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-800 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-700"
                            >
                                {link.label}
                            </a>
                        </li>
                    }).collect_view()}
                </ul>
            })}

            <footer class="flex flex-wrap items-center justify-between gap-3 border-t border-gray-200 pt-4 text-xs text-gray-500 dark:border-gray-700 dark:text-gray-400">
                <a href=paths::LANDING class="inline-flex cursor-pointer items-center gap-1.5 font-medium hover:text-gray-900 dark:hover:text-white">
                    <BrandMark size=16 />
                    <span>"Permesi"</span>
                    <span aria-hidden="true">"·"</span>
                    <span>{BRAND_TAGLINE}</span>
                </a>
                <ProfileDocuments public_id=Some(data.public_id) />
            </footer>
        </article>
    }
}

/// The profile for programs and address books, on the public page and in its preview. Without a
/// public ID to link to, only the names appear.
#[component]
pub(super) fn ProfileDocuments(public_id: Option<String>) -> impl IntoView {
    let documents = match public_id {
        Some(id) => [("JSON", "profile.json"), ("vCard", "vcard")].map(|(label, document)| {
            (
                label,
                Some(client::public_profile_document_url(&id, document)),
            )
        }),
        None => [("JSON", None), ("vCard", None)],
    };
    view! {
        <div class="flex items-center gap-3">
            {documents.map(|(label, address)| match address {
                Some(address) => view! {
                    <a href=address target="_blank" rel="noopener noreferrer" class=LINK>{label}</a>
                }.into_any(),
                None => view! { <span>{label}</span> }.into_any(),
            }).collect_view()}
        </div>
    }
}

#[component]
fn ProfileUnavailableCard(transient: bool) -> impl IntoView {
    let heading = if transient {
        "Public profile temporarily unavailable"
    } else {
        "Public profile not found"
    };
    let description = if transient {
        "Permesi could not load this profile right now. Try refreshing in a moment."
    } else {
        "This Permesi identity either does not exist or is kept private by its owner."
    };
    let icon = if transient {
        IconName::Error
    } else {
        IconName::Person
    };
    view! {
        <div class="rounded-2xl border border-gray-200 bg-white p-8 text-center dark:border-gray-700 dark:bg-gray-800 space-y-4">
            <div class="mx-auto flex size-12 items-center justify-center rounded-full bg-gray-100 text-gray-600 dark:bg-gray-700 dark:text-gray-300">
                <Icon name=icon size=icon_size::CARD />
            </div>
            <h1 class="text-xl font-semibold text-gray-900 dark:text-white">
                {heading}
            </h1>
            <p class="mx-auto max-w-sm text-sm text-gray-600 dark:text-gray-300">
                {description}
            </p>
            <div class="pt-2">
                <a
                    href=paths::SIGNUP
                    class="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-gray-100 px-4 py-2.5 text-sm font-semibold text-gray-900 shadow-sm transition-colors hover:bg-gray-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:bg-gray-700 dark:text-white dark:hover:bg-gray-600 dark:focus-visible:outline-blue-400"
                >
                    <Icon name=IconName::SignUp size=icon_size::CONTROL />
                    <span>"Create account"</span>
                </a>
            </div>
        </div>
    }
}
