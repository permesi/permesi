//! Optional public identity management at `/account/public`.
//!
//! Lets individuals claim a public username, upload and crop a universal avatar,
//! choose per-attribute public visibility, preview their public identity card live,
//! copy shareable URLs, and independently toggle public profile and avatar visibility.

mod avatar_editor;
mod preview;
mod public_keys;

use self::{
    avatar_editor::{AvatarEditorSection, AvatarUpdate},
    preview::PublicProfilePreview,
    public_keys::PublicKeysSection,
};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, DateTime, Icon, IconName, Spinner, UnsavedChangesBanner,
        icon_size, use_unsaved_changes_guard,
    },
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{
                AvatarUploadsState, FieldVisibility, MePublicProfileResponse,
                MePublicProfileUpdateRequest, PublicProfileLink, PublicProfileVisibility,
                UserImagesState,
            },
        },
    },
    routes::{
        oauth::common::{INPUT, LABEL, SECONDARY},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Renders the Personal Account → Public profile configuration screen (`/account/public`).
#[component]
pub fn PublicProfileSettingsPage() -> impl IntoView {
    let auth = use_auth();
    let notice = RwSignal::new(String::new());
    let setup_started = RwSignal::new(false);
    let profile: LocalResource<Result<MePublicProfileResponse, AppError>> =
        LocalResource::new(move || async move {
            let result = client::fetch_public_profile_settings().await;
            auth.reconcile_if_unauthorized(&result);
            result
        });

    view! {
        <div class="space-y-6">
            <header class="space-y-1">
                <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                    "Public profile"
                </h1>
                <p class="text-sm text-gray-600 dark:text-gray-300">
                    "Create an optional public identity card and universal avatar you can share across the web. Everything starts private until you turn it on."
                </p>
            </header>

            <div aria-live="polite">
                {move || {
                    let msg = notice.get();
                    (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=msg /> })
                }}
            </div>

            <Suspense fallback=move || view! { <Spinner /> }>
                {move || match profile.get() {
                    Some(Ok(saved)) => {
                        if !saved.state.is_initialized() && !setup_started.get() {
                            view! {
                                <PublicProfileEmptyState
                                    on_start=Callback::new(move |()| setup_started.set(true))
                                />
                            }.into_any()
                        } else {
                            view! {
                                <PublicProfileWorkspace
                                    saved=saved
                                    on_notice=Callback::new(move |msg: String| notice.set(msg))
                                    on_saved=Callback::new(move |msg: String| {
                                        notice.set(msg);
                                        profile.refetch();
                                    })
                                />
                            }.into_any()
                        }
                    }
                    Some(Err(err)) => {
                        let message = err.friendly_message(
                            "We couldn't load your public profile settings right now. Please try again in a moment.",
                        );
                        view! {
                            <section
                                role="alert"
                                class="rounded-lg border border-red-200 bg-white p-6 dark:border-red-900/50 dark:bg-gray-800 space-y-4"
                            >
                                <Alert kind=AlertKind::Error message=message />
                                <div class="flex flex-wrap items-center gap-3">
                                    <button
                                        type="button"
                                        class=SECONDARY
                                        on:click=move |_| profile.refetch()
                                    >
                                        "Try again"
                                    </button>
                                    <A href=paths::ACCOUNT attr:class="text-sm text-blue-600 hover:underline dark:text-blue-400">
                                        "Back to account overview"
                                    </A>
                                </div>
                            </section>
                        }.into_any()
                    }
                    None => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}

/// Welcoming empty state shown for accounts that have never initialized a public profile.
#[component]
fn PublicProfileEmptyState(on_start: Callback<()>) -> impl IntoView {
    view! {
        <section class="max-w-2xl rounded-xl border border-gray-200 bg-white p-6 sm:p-8 dark:border-gray-700 dark:bg-gray-800 space-y-5">
            <div class="flex items-start gap-4">
                <div class="flex size-12 shrink-0 items-center justify-center rounded-xl bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-100">
                    <Icon name=IconName::Globe size=icon_size::CARD />
                </div>
                <div class="min-w-0 space-y-1.5">
                    <h2 class="text-lg font-semibold text-gray-900 dark:text-white">
                        "Set up your optional public profile"
                    </h2>
                    <p class="text-sm text-gray-600 dark:text-gray-300">
                        "Your Permesi account is completely private right now. Creating a public profile lets you claim a shareable handle (/your-name), choose which details appear publicly, and optionally publish a universal avatar."
                    </p>
                </div>
            </div>

            <ul class="space-y-2 rounded-lg border border-gray-200 bg-gray-50 p-4 text-xs text-gray-600 dark:border-gray-700 dark:bg-gray-900/40 dark:text-gray-300">
                <li>"• Privacy by default: nothing is visible on the internet until you turn it on."</li>
                <li>"• No avatar required: you can create a public identity card with or without a photo."</li>
                <li>"• Private details stay private: your email address, sign-in methods, and connected apps are never published."</li>
            </ul>

            <div class="flex flex-wrap items-center gap-4">
                <Button on_click=Callback::new(move |_| on_start.run(()))>
                    "Create public profile"
                </Button>
                <span class="text-xs text-gray-500 dark:text-gray-400">
                    "Optional—you can keep using Permesi for sign-in without creating one."
                </span>
            </div>
        </section>
    }
}

/// Hosts the editable public profile controls alongside the live preview and avatar manager.
#[component]
fn PublicProfileWorkspace(
    saved: MePublicProfileResponse,
    on_notice: Callback<String>,
    on_saved: Callback<String>,
) -> impl IntoView {
    let auth = use_auth();
    let is_initialized = saved.state.is_initialized();
    let initial_request = request_from_saved(&saved);
    let baseline = RwSignal::new(initial_request.clone());
    let profile_version = RwSignal::new(saved.profile_version);
    let has_avatar = RwSignal::new(saved.has_avatar);
    let avatar_version = RwSignal::new(saved.avatar_version.clone());
    let saved_avatar_public = RwSignal::new(saved.avatar_public);
    let quarantine_days = saved.username_quarantine_days;

    let username = RwSignal::new(initial_request.username.unwrap_or_default());
    let profile_public = RwSignal::new(initial_request.profile_public);
    let avatar_public = RwSignal::new(initial_request.avatar_public);
    let headline = RwSignal::new(initial_request.headline.unwrap_or_default());
    let bio = RwSignal::new(initial_request.bio.unwrap_or_default());
    let location = RwSignal::new(initial_request.location.unwrap_or_default());
    let website_url = RwSignal::new(initial_request.website_url.unwrap_or_default());
    let links = RwSignal::new(initial_request.links);
    let visibility = RwSignal::new(initial_request.visibility);

    let new_link_label = RwSignal::new(String::new());
    let new_link_url = RwSignal::new(String::new());
    let availability_msg = RwSignal::new(Option::<(bool, String)>::None);
    let error = RwSignal::new(String::new());

    let current_request = Signal::derive(move || MePublicProfileUpdateRequest {
        username: opt_trimmed(&username.get()),
        profile_public: profile_public.get(),
        avatar_public: avatar_public.get(),
        headline: opt_trimmed(&headline.get()),
        bio: opt_trimmed(&bio.get()),
        location: opt_trimmed(&location.get()),
        website_url: opt_trimmed(&website_url.get()),
        links: links.get(),
        visibility: visibility.get(),
        expected_version: None,
    });

    let dirty = Signal::derive(move || current_request.get() != baseline.get());
    use_unsaved_changes_guard(dirty);

    let check_handle = Action::new_local(move |candidate: &String| {
        let candidate = candidate.clone();
        async move { client::check_username_available(&candidate).await }
    });
    Effect::new(move |_| {
        if let Some(result) = check_handle.value().get() {
            match result {
                Ok(resp) if resp.available => {
                    let handle = resp.normalized.unwrap_or_default();
                    availability_msg.set(Some((true, format!("@{handle} is available."))));
                }
                Ok(resp) => {
                    availability_msg.set(Some((
                        false,
                        resp.reason
                            .unwrap_or_else(|| "Username is unavailable.".to_owned()),
                    )));
                }
                Err(AppError::Http { status: 401, .. }) => auth.reconcile_session_after_refusal(),
                Err(err) => availability_msg.set(Some((
                    false,
                    err.friendly_message(
                        "Could not check username availability right now. Please try again.",
                    ),
                ))),
            }
        }
    });

    let save = Action::new_local(move |request: &MePublicProfileUpdateRequest| {
        let request = request.clone();
        async move { client::update_public_profile_settings(&request).await }
    });
    Effect::new(move |_| {
        if let Some(result) = save.value().get() {
            match result {
                Ok(_) => {
                    error.set(String::new());
                    on_saved.run("Public profile settings saved.".to_owned());
                }
                Err(AppError::Http { status: 401, .. }) => auth.reconcile_session_after_refusal(),
                Err(err) => error.set(err.friendly_message(
                    "We couldn't save your public profile right now. Please try again in a moment.",
                )),
            }
        }
    });

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if save.pending().get_untracked() {
            return;
        }
        error.set(String::new());
        let mut req = current_request.get_untracked();
        req.expected_version = Some(profile_version.get_untracked());
        save.dispatch(req);
    };

    let on_avatar_updated = Callback::new(move |update: AvatarUpdate| {
        has_avatar.set(update.has_avatar);
        avatar_version.set(update.avatar_version);
        if !update.has_avatar {
            saved_avatar_public.set(false);
            avatar_public.set(false);
            baseline.update(|b| b.avatar_public = false);
        }
        if let Some(committed_version) = update.profile_version {
            profile_version.set(committed_version);
        } else {
            profile_version.update(|v| {
                if *v > 0 {
                    *v += 1;
                }
            });
        }
        on_notice.run(update.message);
    });

    let saved_for_preview = saved.clone();
    let saved_display_name = saved.display_name.clone();

    view! {
        <div class="grid grid-cols-1 gap-6 xl:grid-cols-12">
            <div class="space-y-6 xl:col-span-7">
                <AvatarEditorSection
                    has_avatar=has_avatar
                    avatar_version=avatar_version
                    saved_avatar_public=saved_avatar_public
                    images_on=saved.user_images == UserImagesState::On
                    uploads_blocked=saved.avatar_uploads == AvatarUploadsState::Blocked
                    photo_removed_at=saved.avatar_removed_at.clone()
                    on_avatar_updated=on_avatar_updated
                />

                <form
                    on:submit=on_submit
                    class="min-w-0 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-6"
                >
                    <VisibilityControls
                        profile_public=profile_public
                        avatar_public=avatar_public
                        has_avatar=has_avatar
                    />

                    <UsernameField
                        username=username
                        withdrawn=saved.username_withdrawn.clone().zip(saved.username_withdrawn_at.clone())
                        quarantine_days=quarantine_days
                        availability_msg=availability_msg
                        checking=check_handle.pending()
                        on_check=Callback::new(move |()| {
                            let candidate = username.get_untracked();
                            if !candidate.trim().is_empty() {
                                check_handle.dispatch(candidate);
                            }
                        })
                    />

                    <ProfileAttributesEditor
                        display_name=saved_display_name
                        headline=headline
                        bio=bio
                        location=location
                        website_url=website_url
                        links=links
                        new_link_label=new_link_label
                        new_link_url=new_link_url
                        visibility=visibility
                        error=error
                    />

                    <UnsavedChangesBanner
                        visible=dirty
                        summary=Signal::derive(|| "public profile settings modified".to_owned())
                        busy=save.pending()
                        on_discard=Callback::new(move |()| {
                            let initial = baseline.get_untracked();
                            username.set(initial.username.unwrap_or_default());
                            profile_public.set(initial.profile_public);
                            avatar_public.set(initial.avatar_public);
                            headline.set(initial.headline.unwrap_or_default());
                            bio.set(initial.bio.unwrap_or_default());
                            location.set(initial.location.unwrap_or_default());
                            website_url.set(initial.website_url.unwrap_or_default());
                            links.set(initial.links);
                            visibility.set(initial.visibility);
                            availability_msg.set(None);
                            error.set(String::new());
                        })
                    />

                    <div aria-live="polite">
                        {move || {
                            let msg = error.get();
                            (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=msg /> })
                        }}
                    </div>

                    <div class="flex flex-wrap items-center gap-3">
                        <Button
                            button_type="submit"
                            disabled=Signal::derive(move || save.pending().get() || (is_initialized && !dirty.get()))
                        >
                            {move || if save.pending().get() { "Saving…" } else { "Save public settings" }}
                        </Button>
                    </div>
                </form>

                {is_initialized.then(|| view! { <PublicKeysSection /> })}
            </div>

            <div class="xl:col-span-5">
                <PublicProfilePreview
                    saved=saved_for_preview
                    has_avatar=has_avatar
                    avatar_version=avatar_version
                    username=username
                    profile_public=profile_public
                    avatar_public=avatar_public
                    headline=headline
                    bio=bio
                    location=location
                    website_url=website_url
                    links=links
                    visibility=visibility
                />
            </div>
        </div>
    }
}

/// Independent publication toggles for the public profile page and universal avatar endpoint.
#[component]
fn VisibilityControls(
    profile_public: RwSignal<bool>,
    avatar_public: RwSignal<bool>,
    has_avatar: RwSignal<bool>,
) -> impl IntoView {
    view! {
        <div class="space-y-4 border-b border-gray-100 pb-5 dark:border-gray-700">
            <h2 class="text-lg font-semibold text-gray-900 dark:text-white">
                "Publication controls"
            </h2>
            <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3.5 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-900/40">
                <input
                    id="toggle-profile-public"
                    type="checkbox"
                    class="mt-1 size-4 cursor-pointer rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    prop:checked=move || profile_public.get()
                    on:change=move |ev| profile_public.set(event_target_checked(&ev))
                />
                <span class="min-w-0 space-y-0.5">
                    <span class="block text-sm font-medium text-gray-900 dark:text-white">
                        "Enable public profile page"
                    </span>
                    <span class="block text-xs text-gray-500 dark:text-gray-400">
                        "Makes your chosen profile fields reachable at your public ID, profile.json, and vCard, and at your username if you claim one."
                    </span>
                </span>
            </label>

            <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3.5 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-900/40">
                <input
                    id="toggle-avatar-public"
                    type="checkbox"
                    class="mt-1 size-4 cursor-pointer rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    prop:checked=move || avatar_public.get()
                    on:change=move |ev| avatar_public.set(event_target_checked(&ev))
                />
                <span class="min-w-0 space-y-0.5">
                    <span class="block text-sm font-medium text-gray-900 dark:text-white">
                        "Publish universal avatar"
                    </span>
                    <span class="block text-xs text-gray-500 dark:text-gray-400">
                        {move || if has_avatar.get() {
                            "Allows websites and apps to load your uploaded avatar without signing in—independently of whether your public profile page is enabled."
                        } else {
                            "Upload a photo above to serve it publicly via your universal avatar URLs."
                        }}
                    </span>
                </span>
            </label>
        </div>
    }
}

/// Public username input with on-demand availability check and anti-impersonation guidance.
#[component]
fn UsernameField(
    username: RwSignal<String>,
    /// The name an operator took back and when, while the account has no other.
    withdrawn: Option<(String, String)>,
    quarantine_days: i64,
    availability_msg: RwSignal<Option<(bool, String)>>,
    checking: Memo<bool>,
    on_check: Callback<()>,
) -> impl IntoView {
    let quarantine_help = if quarantine_days > 0 {
        format!(
            "5–32 lowercase ASCII letters, numbers, and hyphens. Changing your username reserves the previous handle for {quarantine_days} days to prevent impersonation."
        )
    } else {
        "5–32 lowercase ASCII letters, numbers, and hyphens. Username changes release the previous handle immediately on this deployment.".to_owned()
    };
    view! {
        <div class="space-y-2 border-b border-gray-100 pb-5 dark:border-gray-700">
            <label for="public-username" class=LABEL>"Public username"</label>
            {withdrawn.map(|(name, at)| view! {
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "The people who run this server withdrew your username "
                    <strong class="break-all">{name}</strong>
                    " on "
                    <DateTime value=at with_time=false />
                    ". Your profile stays reachable by its ID. Contact them if you think this is a mistake."
                </p>
            })}
            <div class="flex flex-wrap items-center gap-2">
                <input
                    id="public-username"
                    type="text"
                    maxlength="32"
                    placeholder="alice"
                    spellcheck="false"
                    class=format!("flex-1 min-w-[12rem] {INPUT}")
                    prop:value=move || username.get()
                    on:input=move |ev| {
                        username.set(event_target_value(&ev));
                        availability_msg.set(None);
                    }
                />
                <button
                    type="button"
                    class=SECONDARY
                    disabled=move || checking.get() || username.get().trim().is_empty()
                    on:click=move |_| on_check.run(())
                >
                    {move || if checking.get() { "Checking…" } else { "Check availability" }}
                </button>
            </div>
            <p class="text-xs text-gray-500 dark:text-gray-400">
                {quarantine_help}
            </p>
            <div aria-live="polite">
                {move || availability_msg.get().map(|(ok, msg)| {
                    let cls = if ok {
                        "text-xs font-medium text-green-700 dark:text-green-400"
                    } else {
                        "text-xs font-medium text-red-700 dark:text-red-400"
                    };
                    view! { <p class=cls>{msg}</p> }
                })}
            </div>
        </div>
    }
}

/// Editable public profile fields and explicit per-attribute visibility checkboxes.
#[component]
fn ProfileAttributesEditor(
    display_name: Option<String>,
    headline: RwSignal<String>,
    bio: RwSignal<String>,
    location: RwSignal<String>,
    website_url: RwSignal<String>,
    links: RwSignal<Vec<PublicProfileLink>>,
    new_link_label: RwSignal<String>,
    new_link_url: RwSignal<String>,
    visibility: RwSignal<PublicProfileVisibility>,
    error: RwSignal<String>,
) -> impl IntoView {
    let display_label = display_name
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "Not set yet".to_owned());

    view! {
        <div class="space-y-5">
            <h2 class="text-lg font-semibold text-gray-900 dark:text-white">
                "Public attributes"
            </h2>

            <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-gray-200 px-3.5 py-2.5 dark:border-gray-700">
                <div class="min-w-0">
                    <p class="text-xs font-medium text-gray-500 dark:text-gray-400">"Display name (from Personal info)"</p>
                    <p class="truncate text-sm text-gray-900 dark:text-white">{display_label}</p>
                    <A href=paths::ACCOUNT_PROFILE attr:class="text-xs text-blue-600 hover:underline dark:text-blue-400">
                        "Edit display name in Personal info →"
                    </A>
                </div>
                <VisibilityCheckbox
                    id="vis-display-name"
                    aria_label="Show display name publicly"
                    checked=Signal::derive(move || visibility.get().display_name.is_public())
                    on_toggle=Callback::new(move |v| {
                        visibility.update(|vis| vis.display_name = FieldVisibility::from_bool(v));
                    })
                />
            </div>

            <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-gray-200 px-3.5 py-2.5 dark:border-gray-700">
                <span class="text-sm text-gray-800 dark:text-gray-200">
                    "Show avatar on public profile page"
                </span>
                <VisibilityCheckbox
                    id="vis-avatar"
                    aria_label="Show avatar on public profile page"
                    checked=Signal::derive(move || visibility.get().avatar.is_public())
                    on_toggle=Callback::new(move |v| {
                        visibility.update(|vis| vis.avatar = FieldVisibility::from_bool(v));
                    })
                />
            </div>

            <div class="space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                    <label for="public-headline" class=LABEL>"Headline"</label>
                    <VisibilityCheckbox
                        id="vis-headline"
                        aria_label="Show headline publicly"
                        checked=Signal::derive(move || visibility.get().headline.is_public())
                        on_toggle=Callback::new(move |v| {
                            visibility.update(|vis| vis.headline = FieldVisibility::from_bool(v));
                        })
                    />
                </div>
                <input
                    id="public-headline"
                    type="text"
                    maxlength="120"
                    placeholder="Open-source security engineer"
                    class=INPUT
                    prop:value=move || headline.get()
                    on:input=move |ev| headline.set(event_target_value(&ev))
                />
            </div>

            <div class="space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                    <label for="public-bio" class=LABEL>"Biography"</label>
                    <VisibilityCheckbox
                        id="vis-bio"
                        aria_label="Show biography publicly"
                        checked=Signal::derive(move || visibility.get().bio.is_public())
                        on_toggle=Callback::new(move |v| {
                            visibility.update(|vis| vis.bio = FieldVisibility::from_bool(v));
                        })
                    />
                </div>
                <textarea
                    id="public-bio"
                    rows="3"
                    maxlength="500"
                    placeholder="Short introduction shown on your public identity card."
                    class=INPUT
                    prop:value=move || bio.get()
                    on:input=move |ev| bio.set(event_target_value(&ev))
                />
            </div>

            <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div class="space-y-1.5">
                    <div class="flex items-center justify-between gap-2">
                        <label for="public-location" class=LABEL>"Location"</label>
                        <VisibilityCheckbox
                            id="vis-location"
                            aria_label="Show location publicly"
                            checked=Signal::derive(move || visibility.get().location.is_public())
                            on_toggle=Callback::new(move |v| {
                                visibility.update(|vis| vis.location = FieldVisibility::from_bool(v));
                            })
                        />
                    </div>
                    <input
                        id="public-location"
                        type="text"
                        maxlength="100"
                        placeholder="Remote"
                        class=INPUT
                        prop:value=move || location.get()
                        on:input=move |ev| location.set(event_target_value(&ev))
                    />
                </div>
                <div class="space-y-1.5">
                    <div class="flex items-center justify-between gap-2">
                        <label for="public-website" class=LABEL>"Personal website"</label>
                        <VisibilityCheckbox
                            id="vis-website"
                            aria_label="Show personal website publicly"
                            checked=Signal::derive(move || visibility.get().website.is_public())
                            on_toggle=Callback::new(move |v| {
                                visibility.update(|vis| vis.website = FieldVisibility::from_bool(v));
                            })
                        />
                    </div>
                    <input
                        id="public-website"
                        type="url"
                        maxlength="255"
                        placeholder="https://example.com"
                        class=INPUT
                        prop:value=move || website_url.get()
                        on:input=move |ev| website_url.set(event_target_value(&ev))
                    />
                </div>
            </div>

            <ExternalLinksEditor
                links=links
                new_label=new_link_label
                new_url=new_link_url
                visibility=visibility
                error=error
            />
        </div>
    }
}

/// Manages up to 8 external links (`https://` or `http://`) and their public visibility.
#[component]
fn ExternalLinksEditor(
    links: RwSignal<Vec<PublicProfileLink>>,
    new_label: RwSignal<String>,
    new_url: RwSignal<String>,
    visibility: RwSignal<PublicProfileVisibility>,
    error: RwSignal<String>,
) -> impl IntoView {
    let add_link = move |_| {
        error.set(String::new());
        let label = new_label.get_untracked().trim().to_owned();
        let url = new_url.get_untracked().trim().to_owned();
        if label.is_empty() || url.is_empty() {
            error.set("Enter both a label and an https:// URL for the external link.".to_owned());
            return;
        }
        if links.get_untracked().len() >= 8 {
            error.set("At most 8 external links can be added.".to_owned());
            return;
        }
        links.update(|items| items.push(PublicProfileLink { label, url }));
        new_label.set(String::new());
        new_url.set(String::new());
    };

    view! {
        <div class="space-y-3 border-t border-gray-100 pt-4 dark:border-gray-700">
            <div class="flex items-center justify-between gap-2">
                <span class=LABEL>"External links"</span>
                <VisibilityCheckbox
                    id="vis-links"
                    aria_label="Show external links publicly"
                    checked=Signal::derive(move || visibility.get().links.is_public())
                    on_toggle=Callback::new(move |v| {
                        visibility.update(|vis| vis.links = FieldVisibility::from_bool(v));
                    })
                />
            </div>

            {move || {
                let items = links.get();
                (!items.is_empty()).then(|| view! {
                    <ul class="space-y-2">
                        {items.into_iter().enumerate().map(|(index, link)| {
                            let remove_label = format!("Remove link {}", link.label);
                            view! {
                                <li class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-gray-200 px-3 py-2 text-xs dark:border-gray-700">
                                    <span class="min-w-0 truncate">
                                        <strong class="text-gray-900 dark:text-white">{link.label}</strong>
                                        <span class="mx-1.5 text-gray-400">"·"</span>
                                        <span class="text-gray-600 dark:text-gray-300">{link.url}</span>
                                    </span>
                                    <button
                                        type="button"
                                        aria-label=remove_label
                                        class="cursor-pointer rounded px-2 py-1 text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-900/20"
                                        on:click=move |_| {
                                            links.update(|list| {
                                                if index < list.len() {
                                                    list.remove(index);
                                                }
                                            });
                                        }
                                    >
                                        "Remove"
                                    </button>
                                </li>
                            }
                        }).collect_view()}
                    </ul>
                })
            }}

            <div class="grid grid-cols-1 gap-2 sm:grid-cols-12">
                <input
                    id="new-link-label"
                    type="text"
                    maxlength="40"
                    placeholder="GitHub"
                    aria-label="External link label"
                    class=format!("sm:col-span-4 {INPUT}")
                    prop:value=move || new_label.get()
                    on:input=move |ev| new_label.set(event_target_value(&ev))
                />
                <input
                    id="new-link-url"
                    type="url"
                    maxlength="255"
                    placeholder="https://github.com/your-username"
                    aria-label="External link URL"
                    class=format!("sm:col-span-6 {INPUT}")
                    prop:value=move || new_url.get()
                    on:input=move |ev| new_url.set(event_target_value(&ev))
                />
                <button
                    type="button"
                    class=format!("sm:col-span-2 justify-center {SECONDARY}")
                    on:click=add_link
                >
                    "+ Add"
                </button>
            </div>
        </div>
    }
}

/// Reusable inline "Show publicly" checkbox aligned beside each profile attribute.
#[component]
fn VisibilityCheckbox(
    id: &'static str,
    aria_label: &'static str,
    checked: Signal<bool>,
    on_toggle: Callback<bool>,
) -> impl IntoView {
    view! {
        <label for=id class="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-gray-600 dark:text-gray-300">
            <input
                id=id
                type="checkbox"
                aria-label=aria_label
                class="size-3.5 cursor-pointer rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                prop:checked=move || checked.get()
                on:change=move |ev| on_toggle.run(event_target_checked(&ev))
            />
            "Show publicly"
        </label>
    }
}

fn opt_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn request_from_saved(saved: &MePublicProfileResponse) -> MePublicProfileUpdateRequest {
    MePublicProfileUpdateRequest {
        username: saved.username.clone(),
        profile_public: saved.profile_public,
        avatar_public: saved.avatar_public,
        headline: saved.headline.clone(),
        bio: saved.bio.clone(),
        location: saved.location.clone(),
        website_url: saved.website_url.clone(),
        links: saved.links.clone(),
        visibility: saved.visibility.clone(),
        expected_version: None,
    }
}
