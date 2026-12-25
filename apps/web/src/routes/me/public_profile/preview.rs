//! Live public identity card preview and shareable URL / embed copy panel for `/account/public`.

use crate::{
    components::{
        BrandMark, CopyValue, DateTime, Icon, IconName, MetaItem, StatusBadge, StatusTone,
        icon_size,
    },
    features::me::{
        client,
        types::{
            MePublicProfileResponse, PublicProfileLink, PublicProfileVisibility, UserImagesState,
        },
    },
    routes::oauth::common::LINK,
};
use leptos::prelude::*;

/// Live preview of the user's public identity card and one-click shareable URLs.
#[component]
pub(super) fn PublicProfilePreview(
    saved: MePublicProfileResponse,
    has_avatar: RwSignal<bool>,
    avatar_version: RwSignal<Option<String>>,
    username: RwSignal<String>,
    profile_public: RwSignal<bool>,
    avatar_public: RwSignal<bool>,
    headline: RwSignal<String>,
    bio: RwSignal<String>,
    location: RwSignal<String>,
    website_url: RwSignal<String>,
    links: RwSignal<Vec<PublicProfileLink>>,
    visibility: RwSignal<PublicProfileVisibility>,
) -> impl IntoView {
    let display_name = StoredValue::new(saved.display_name.clone());
    let images_on = saved.user_images == UserImagesState::On;
    let avatar_src = Signal::derive(move || {
        (images_on && has_avatar.get()).then(|| {
            let ver = avatar_version.get();
            client::owner_avatar_preview_url(ver.as_deref())
        })
    });

    view! {
        <div class="space-y-6">
            <LiveCardPreview
                display_name
                has_avatar
                avatar_src
                username
                profile_public
                avatar_public
                headline
                bio
                location
                website_url
                links
                visibility
            />
            <ShareableUrlsCard saved=saved />
        </div>
    }
}

#[component]
fn LiveCardPreview(
    display_name: StoredValue<Option<String>>,
    has_avatar: RwSignal<bool>,
    avatar_src: Signal<Option<String>>,
    username: RwSignal<String>,
    profile_public: RwSignal<bool>,
    avatar_public: RwSignal<bool>,
    headline: RwSignal<String>,
    bio: RwSignal<String>,
    location: RwSignal<String>,
    website_url: RwSignal<String>,
    links: RwSignal<Vec<PublicProfileLink>>,
    visibility: RwSignal<PublicProfileVisibility>,
) -> impl IntoView {
    view! {
        <section
            aria-labelledby="public-preview-heading"
            class="min-w-0 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-4"
        >
            <div class="flex flex-wrap items-center justify-between gap-2">
                <h2 id="public-preview-heading" class="text-base font-semibold text-gray-900 dark:text-white">
                    "Live public preview"
                </h2>
                {move || if profile_public.get() {
                    view! { <StatusBadge tone=StatusTone::Positive label="Public" /> }.into_any()
                } else {
                    view! { <StatusBadge tone=StatusTone::Neutral label="Private" /> }.into_any()
                }}
            </div>

            {move || {
                let vis = visibility.get();
                let handle = username.get().trim().to_ascii_lowercase();
                let shown_handle = if handle.is_empty() { "your-username".to_owned() } else { handle };
                let shown_name = if vis.display_name.is_public() {
                    display_name
                        .get_value()
                        .filter(|v| !v.trim().is_empty())
                        .unwrap_or_else(|| shown_handle.clone())
                } else {
                    shown_handle.clone()
                };
                let show_img = vis.avatar.is_public() && avatar_public.get() && has_avatar.get() && avatar_src.get().is_some();
                let h = headline.get().trim().to_owned();
                let b = bio.get().trim().to_owned();
                let loc = location.get().trim().to_owned();
                let site = website_url.get().trim().to_owned();
                let visible_links = if vis.links.is_public() { links.get() } else { Vec::new() };

                view! {
                    <div class="rounded-xl border border-gray-200 bg-slate-50/70 p-5 dark:border-gray-700 dark:bg-gray-900/50 space-y-3">
                        <div class="flex items-center gap-4">
                            {if show_img {
                                avatar_src.get().map_or_else(|| ().into_any(), |src| view! {
                                    <img
                                        src=src
                                        alt="Avatar preview"
                                        width="64"
                                        height="64"
                                        class="size-16 rounded-full border border-gray-200 object-cover dark:border-gray-700"
                                    />
                                }.into_any())
                            } else {
                                view! {
                                    <div class="flex size-16 shrink-0 items-center justify-center rounded-full bg-slate-900 text-lg font-semibold text-white dark:bg-slate-700">
                                        {shown_handle.chars().next().map_or('P', |c| c.to_ascii_uppercase()).to_string()}
                                    </div>
                                }.into_any()
                            }}
                            <div class="min-w-0">
                                <p class="truncate text-base font-semibold text-gray-900 dark:text-white">
                                    {shown_name}
                                </p>
                                <p class="truncate text-sm text-gray-500 dark:text-gray-400">
                                    {format!("@{shown_handle}")}
                                </p>
                            </div>
                        </div>

                        {(vis.headline.is_public() && !h.is_empty()).then(|| view! {
                            <p class="break-words text-sm font-medium text-gray-800 dark:text-gray-200">{h}</p>
                        })}
                        {(vis.bio.is_public() && !b.is_empty()).then(|| view! {
                            <p class="break-words whitespace-pre-line text-sm text-gray-600 dark:text-gray-300">{b}</p>
                        })}
                        {(vis.location.is_public() && !loc.is_empty()).then(|| view! {
                            <p class="text-xs text-gray-500 dark:text-gray-400">{loc}</p>
                        })}
                        {(vis.website.is_public() && !site.is_empty()).then(|| view! {
                            <p class="break-all text-xs text-blue-600 dark:text-blue-400">{site}</p>
                        })}
                        {(!visible_links.is_empty()).then(|| view! {
                            <div class="flex flex-wrap gap-2 pt-1">
                                {visible_links.into_iter().map(|link| view! {
                                    <span class="rounded-md border border-gray-300 bg-white px-2.5 py-1 text-xs font-medium text-gray-700 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-200">
                                        {link.label}
                                    </span>
                                }).collect_view()}
                            </div>
                        })}

                        <div class="flex items-center justify-between border-t border-gray-200 pt-3 text-xs text-gray-500 dark:border-gray-700 dark:text-gray-400">
                            <span class="inline-flex items-center gap-1.5 font-medium">
                                <BrandMark size=14 />
                                "Permesi"
                            </span>
                            <span>
                                {if profile_public.get() { "Visible to anyone with link" } else { "Hidden (preview only)" }}
                            </span>
                        </div>
                    </div>
                }
            }}
        </section>
    }
}

#[component]
fn ShareableUrlsCard(saved: MePublicProfileResponse) -> impl IntoView {
    let profile_href = saved
        .username
        .as_deref()
        .map_or_default(crate::routes::paths::public_profile);
    let profile_is_public = saved.profile_public;
    let embed_alt = escape_html_attr(
        saved
            .display_name
            .as_deref()
            .or(saved.username.as_deref())
            .unwrap_or("Permesi avatar"),
    );

    view! {
        <section
            aria-labelledby="share-urls-heading"
            class="min-w-0 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-4"
        >
            <div class="space-y-1">
                <h2 id="share-urls-heading" class="text-base font-semibold text-gray-900 dark:text-white">
                    "Shareable URLs & embed"
                </h2>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                    "Use your stable avatar URL for integrations that should survive username changes. Your internal account ID is never exposed."
                </p>
            </div>

            {match (saved.public_id, saved.urls) {
                (Some(public_id), Some(urls)) => {
                    let embed_src = urls
                        .username_avatar
                        .as_deref()
                        .unwrap_or(&urls.stable_avatar);
                    let html_embed = format!(
                        r#"<img src="{embed_src}" alt="{embed_alt}" width="128" height="128" />"#
                    );
                    view! {
                        <dl class="min-w-0">
                            <MetaItem icon=IconName::Identifier label="Public ID">
                                <CopyValue value=public_id label="public ID" compact=true />
                            </MetaItem>
                            {urls.profile.map(|url| view! {
                                <MetaItem icon=IconName::Globe label="Public profile">
                                    <div class="space-y-1">
                                        <CopyValue value=url label="public profile URL" compact=true />
                                        {profile_is_public.then(|| view! {
                                            <a href=profile_href.clone() class=format!("block text-xs {LINK}")>
                                                "Open public profile →"
                                            </a>
                                        })}
                                    </div>
                                </MetaItem>
                            })}
                            {urls.username_avatar.map(|url| view! {
                                <MetaItem icon=IconName::Account label="Avatar URL">
                                    <CopyValue value=url label="username avatar URL" compact=true />
                                </MetaItem>
                            })}
                            <MetaItem icon=IconName::Account label="Stable avatar URL">
                                <CopyValue value=urls.stable_avatar label="stable avatar URL" compact=true />
                            </MetaItem>
                            {urls.profile_json.map(|url| view! {
                                <MetaItem icon=IconName::Overview label="Profile JSON">
                                    <CopyValue value=url label="profile JSON URL" compact=true />
                                </MetaItem>
                            })}
                            {urls.vcard.map(|url| view! {
                                <MetaItem icon=IconName::Identity label="vCard">
                                    <CopyValue value=url label="vCard URL" compact=true />
                                </MetaItem>
                            })}
                            {saved.username_changed_at.map(|changed| view! {
                                <MetaItem icon=IconName::Calendar label="Handle changed">
                                    <DateTime value=changed with_time=true />
                                </MetaItem>
                            })}
                            <MetaItem icon=IconName::Clock label="Last Updated">
                                <DateTime value=saved.updated_at with_time=true />
                            </MetaItem>
                        </dl>

                        <div class="space-y-1.5 border-t border-gray-100 pt-3 dark:border-gray-700">
                            <p class="text-xs font-medium text-gray-700 dark:text-gray-300">
                                "HTML avatar snippet"
                            </p>
                            <CopyValue value=html_embed label="HTML avatar snippet" compact=true />
                        </div>
                    }.into_any()
                }
                _ => view! {
                    <p class="rounded-lg border border-dashed border-gray-300 bg-gray-50 p-4 text-xs text-gray-600 dark:border-gray-600 dark:bg-gray-900/40 dark:text-gray-300">
                        "Save your public settings to assign your opaque Public ID and generate shareable profile, JSON, vCard, and universal avatar URLs."
                    </p>
                }.into_any(),
            }}

            <div class="flex items-start gap-2 rounded-lg border border-gray-200 bg-gray-50 p-3 text-xs text-gray-600 dark:border-gray-700 dark:bg-gray-900/50 dark:text-gray-300">
                <Icon name=IconName::Shield size=icon_size::INLINE class="mt-0.5 shrink-0 text-gray-500 dark:text-gray-400" />
                <span>
                    "Anything you publish can be cached or copied by third parties. Turning visibility off stops Permesi from serving it, though external caches may take a few minutes to expire."
                </span>
            </div>
        </section>
    }
}

fn escape_html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
