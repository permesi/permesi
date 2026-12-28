//! How others see the profile, and its addresses, for `/account/public`.

use crate::{
    components::{BrandMark, CopyValue, DateTime, Icon, IconName, MetaItem, icon_size, ui::Dialog},
    features::me::{
        client,
        types::{MePublicProfileResponse, UserImagesState, profile_fields::Field},
    },
    routes::{oauth::common::LINK, public_profile::ProfileDocuments},
};
use leptos::prelude::*;

/// The page as others would see it if it were on now.
#[component]
pub(super) fn PreviewDialog(
    open: RwSignal<bool>,
    saved: RwSignal<MePublicProfileResponse>,
) -> impl IntoView {
    view! {
        <Dialog id="profile-preview" title="How others see it" icon=IconName::Globe open busy=false>
            <div class="space-y-4">
                {move || (!saved.with(|saved| saved.profile_public)).then(|| view! {
                    <p class="text-sm text-gray-600 dark:text-gray-300">"Nobody else can see it yet. You choose what to show when you turn it on."</p>
                })}
                {move || view! { <Card saved=saved.get() /> }}
            </div>
        </Dialog>
    }
}

#[component]
fn Card(saved: MePublicProfileResponse) -> impl IntoView {
    // The same rules as the server's public answer.
    let shown = |field: Field| field.text(&saved).filter(|_| field.is_public(&saved));
    let photo = (saved.has_avatar
        && saved.avatar_public
        && saved.visibility.avatar.is_public()
        && saved.user_images == UserImagesState::On)
        .then(|| client::owner_avatar_preview_url(saved.avatar_version.as_deref()));
    let handle = saved.username.clone();
    let name = shown(Field::Name)
        .or_else(|| handle.clone())
        .unwrap_or_else(|| "Permesi profile".to_owned());
    let initial = handle
        .as_ref()
        .unwrap_or(&name)
        .chars()
        .next()
        .map_or('P', |first| first.to_ascii_uppercase())
        .to_string();
    let links = if saved.visibility.links.is_public() {
        saved.links.clone()
    } else {
        Vec::new()
    };
    view! {
        <div id="profile-card" class="space-y-3 rounded-xl border border-gray-200 bg-slate-50 p-5 dark:border-gray-700 dark:bg-gray-900/50">
            <div class="flex items-center gap-4">
                {photo.map_or_else(
                    || view! {
                        <div class="flex size-16 shrink-0 items-center justify-center rounded-full bg-slate-900 text-lg font-semibold text-white dark:bg-slate-700">{initial}</div>
                    }.into_any(),
                    |src| view! { <img src=src alt="" width="64" height="64" class="size-16 rounded-full object-cover" /> }.into_any(),
                )}
                <div class="min-w-0">
                    <p class="break-words font-semibold text-gray-900 dark:text-white">{name}</p>
                    {handle.map(|handle| view! { <p class="break-all text-sm text-gray-500 dark:text-gray-400">{format!("@{handle}")}</p> })}
                </div>
            </div>
            {shown(Field::Headline).map(|text| view! { <p class="break-words text-sm font-medium text-gray-800 dark:text-gray-200">{text}</p> })}
            {shown(Field::About).map(|text| view! { <p class="whitespace-pre-line break-words text-sm text-gray-600 dark:text-gray-300">{text}</p> })}
            {shown(Field::Location).map(|text| view! { <p class="break-words text-xs text-gray-500 dark:text-gray-400">{text}</p> })}
            {shown(Field::Website).map(|text| view! { <p class="break-all text-xs text-blue-600 dark:text-blue-400">{text}</p> })}
            <div class="flex flex-wrap gap-2">
                {links.into_iter().map(|link| view! {
                    <span class="rounded-md border border-gray-300 bg-white px-2.5 py-1 text-xs font-medium text-gray-700 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-200">{link.label}</span>
                }).collect_view()}
            </div>
            <div class="flex flex-wrap items-center justify-between gap-3 border-t border-gray-200 pt-3 text-xs text-gray-500 dark:border-gray-700 dark:text-gray-400">
                <p class="flex items-center gap-1.5 font-medium"><BrandMark size=14 />"Permesi"</p>
                // The addresses answer only while the profile is on.
                <ProfileDocuments public_id=saved.public_id.filter(|_| saved.profile_public) />
            </div>
        </div>
    }
}

/// The addresses of an existing profile, closed because only few people need them.
#[component]
pub(super) fn AddressesSection(saved: RwSignal<MePublicProfileResponse>) -> impl IntoView {
    view! {
        <Show when=move || saved.with(|saved| saved.public_id.is_some())>
            <details id="profile-addresses" class="border-t border-gray-200 pt-4 dark:border-gray-700">
                <summary class="cursor-pointer rounded-lg py-2 font-medium text-gray-900 hover:text-blue-700 dark:text-white dark:hover:text-blue-400">
                    "Addresses for websites, scripts and apps"
                </summary>
                <div class="pt-3">{move || view! { <Addresses saved=saved.get() /> }}</div>
            </details>
        </Show>
    }
}

#[component]
fn Addresses(saved: MePublicProfileResponse) -> impl IntoView {
    let profile_href = saved
        .public_id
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
        <div class="min-w-0 space-y-4">
            <p class="text-xs text-gray-500 dark:text-gray-400">
                "Your public ID never changes. A username is an easy-to-remember alias for it, so websites and apps should store the addresses with the ID. Your internal account ID is never exposed."
            </p>

            {match (saved.public_id, saved.urls) {
                (Some(public_id), Some(urls)) => {
                    let html_embed = format!(
                        r#"<img src="{}" alt="{embed_alt}" width="128" height="128" />"#,
                        urls.stable_avatar
                    );
                    view! {
                        <dl class="min-w-0">
                            <MetaItem icon=IconName::Identifier label="Public ID">
                                <CopyValue value=public_id label="public ID" compact=true />
                            </MetaItem>
                            <MetaItem icon=IconName::Globe label="Public profile">
                                <div class="space-y-1">
                                    <CopyValue value=urls.stable_profile label="public profile URL" compact=true />
                                    {profile_is_public.then(|| view! {
                                        <a href=profile_href class=format!("block text-xs {LINK}")>
                                            "Open public profile →"
                                        </a>
                                    })}
                                </div>
                            </MetaItem>
                            {urls.profile.map(|url| view! {
                                <MetaItem icon=IconName::Globe label="Username link">
                                    <CopyValue value=url label="username profile URL" compact=true />
                                </MetaItem>
                            })}
                            <MetaItem icon=IconName::Account label="Avatar URL">
                                <CopyValue value=urls.stable_avatar label="avatar URL" compact=true />
                            </MetaItem>
                            <MetaItem icon=IconName::Overview label="Profile JSON">
                                <CopyValue value=urls.stable_profile_json label="profile JSON URL" compact=true />
                            </MetaItem>
                            <MetaItem icon=IconName::Identity label="vCard">
                                <CopyValue value=urls.stable_vcard label="vCard URL" compact=true />
                            </MetaItem>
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
                _ => ().into_any(),
            }}

            <div class="flex items-start gap-2 rounded-lg border border-gray-200 bg-gray-50 p-3 text-xs text-gray-600 dark:border-gray-700 dark:bg-gray-900/50 dark:text-gray-300">
                <Icon name=IconName::Shield size=icon_size::INLINE class="mt-0.5 shrink-0 text-gray-500 dark:text-gray-400" />
                <span>
                    "Anything you publish can be cached or copied by third parties. Turning visibility off stops Permesi from serving it, though external caches may take a few minutes to expire."
                </span>
            </div>
        </div>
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
