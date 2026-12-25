//! Personal information management for the authenticated Permesi account.
//!
//! Displays the user's private identity details (display name, email, language/locale,
//! account identifier, and timestamps) and supports editing display name and locale
//! via `PATCH /v1/me` with dirty-state and unload protection.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, CopyValue, DateTime, EmptyValue, Icon, IconName, MetaItem,
        Spinner, StatusBadge, StatusTone, UnsavedChangesBanner, icon_size,
        use_unsaved_changes_guard,
    },
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{MeProfile, MeUpdateRequest},
        },
    },
    routes::{
        oauth::common::{INPUT, LABEL, SECONDARY},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Renders personal identity details and inline profile editing (`/account/profile` and `/console/me`).
#[component]
pub fn MePage() -> impl IntoView {
    let auth = use_auth();
    let profile = LocalResource::new(move || async move {
        let result = client::fetch_me().await;
        auth.reconcile_if_unauthorized(&result);
        result
    });
    let editing = RwSignal::new(false);
    let save_notice = RwSignal::new(String::new());

    view! {
        <div class="space-y-6">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div class="min-w-0 space-y-1">
                    <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                        "Personal info"
                    </h1>
                    <p class="text-sm text-gray-600 dark:text-gray-300">
                        "Basic information for your Permesi identity. Your details are never public, and are only shared with apps you approve or authorized Permesi administrators."
                    </p>
                </div>
                <button
                    type="button"
                    disabled=move || editing.get()
                    title=move || editing.get().then_some("Finish or cancel editing before refreshing")
                    on:click=move |_| {
                        if !editing.get_untracked() {
                            save_notice.set(String::new());
                            profile.refetch();
                        }
                    }
                    class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-700"
                >
                    <Icon name=IconName::Refresh size=icon_size::INLINE />"Refresh"
                </button>
            </div>

            <div aria-live="polite">
                {move || {
                    let msg = save_notice.get();
                    (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=msg /> })
                }}
            </div>

            <Suspense fallback=move || view! { <Spinner /> }>
                {move || match profile.get() {
                    Some(Ok(me)) => view! {
                        <ProfileSections
                            me=me
                            editing=editing
                            save_notice=save_notice
                            on_updated=Callback::new(move |()| profile.refetch())
                        />
                    }.into_any(),
                    Some(Err(err)) => {
                        let msg = err.friendly_message(
                            "We couldn't load your personal information right now. Please try again in a moment.",
                        );
                        view! {
                            <ProfileLoadError
                                message=msg
                                on_retry=Callback::new(move |()| profile.refetch())
                            />
                        }.into_any()
                    }
                    None => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>

            <nav aria-label="Account sections" class="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <A href=paths::ACCOUNT_SECURITY attr:class="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-gray-200 bg-white p-4 hover:border-gray-400 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500 dark:hover:bg-gray-700/50">
                    <span class="flex min-w-0 items-center gap-3">
                        <Icon name=IconName::Security size=icon_size::CARD class="text-gray-400 dark:text-gray-500" />
                        <span class="min-w-0">
                            <span class="block text-sm font-medium text-gray-900 dark:text-white">"Security"</span>
                            <span class="block text-xs text-gray-500 dark:text-gray-400">"Sign-in methods & sessions"</span>
                        </span>
                    </span>
                    <Icon name=IconName::ChevronRight size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                </A>
                <A href=paths::ACCOUNT_APPS attr:class="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-gray-200 bg-white p-4 hover:border-gray-400 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500 dark:hover:bg-gray-700/50">
                    <span class="flex min-w-0 items-center gap-3">
                        <Icon name=IconName::ConnectedApps size=icon_size::CARD class="text-gray-400 dark:text-gray-500" />
                        <span class="min-w-0">
                            <span class="block text-sm font-medium text-gray-900 dark:text-white">"Connected apps"</span>
                            <span class="block text-xs text-gray-500 dark:text-gray-400">"Apps using your identity"</span>
                        </span>
                    </span>
                    <Icon name=IconName::ChevronRight size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                </A>
                <A href=paths::ACCOUNT_PRIVACY attr:class="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-gray-200 bg-white p-4 hover:border-gray-400 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-700 dark:bg-gray-800 dark:hover:border-gray-500 dark:hover:bg-gray-700/50">
                    <span class="flex min-w-0 items-center gap-3">
                        <Icon name=IconName::Shield size=icon_size::CARD class="text-gray-400 dark:text-gray-500" />
                        <span class="min-w-0">
                            <span class="block text-sm font-medium text-gray-900 dark:text-white">"Data & privacy"</span>
                            <span class="block text-xs text-gray-500 dark:text-gray-400">"Visibility & sharing defaults"</span>
                        </span>
                    </span>
                    <Icon name=IconName::ChevronRight size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                </A>
            </nav>
        </div>
    }
}

#[component]
fn ProfileLoadError(message: String, on_retry: Callback<()>) -> impl IntoView {
    view! {
        <div role="alert" class="rounded-lg border border-red-200 bg-white p-5 dark:border-red-900/50 dark:bg-gray-800 space-y-3">
            <Alert kind=AlertKind::Error message=message />
            <button
                type="button"
                class="cursor-pointer rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-700"
                on:click=move |_| on_retry.run(())
            >
                "Try again"
            </button>
        </div>
    }
}

/// Renders basic personal info (with inline editor) and private account metadata.
#[component]
fn ProfileSections(
    me: MeProfile,
    editing: RwSignal<bool>,
    save_notice: RwSignal<String>,
    on_updated: Callback<()>,
) -> impl IntoView {
    let initial_name = me.display_name.clone().unwrap_or_default();
    let initial_locale = me.locale.clone().unwrap_or_default();
    let display_name = me.display_name.clone();
    let locale = me.locale.clone();
    let edit_button_ref: NodeRef<leptos::html::Button> = NodeRef::new();
    let restore_edit_focus = RwSignal::new(false);
    Effect::new(move |_| {
        if !editing.get()
            && restore_edit_focus.get_untracked()
            && let Some(button) = edit_button_ref.get()
        {
            restore_edit_focus.set(false);
            let _ = button.focus();
        }
    });
    view! {
        <div class="space-y-6">
            <section aria-labelledby="basic-info-heading" class="min-w-0 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-5">
                <div class="flex flex-wrap items-center justify-between gap-3">
                    <div class="flex flex-wrap items-center gap-2.5">
                        <h2 id="basic-info-heading" class="text-lg font-semibold text-gray-900 dark:text-white">
                            "Basic info"
                        </h2>
                        <StatusBadge tone=StatusTone::Neutral label="Private" />
                    </div>
                    <Show when=move || !editing.get()>
                        <button
                            node_ref=edit_button_ref
                            type="button"
                            class=SECONDARY
                            on:click=move |_| {
                                save_notice.set(String::new());
                                restore_edit_focus.set(true);
                                editing.set(true);
                            }
                        >
                            <Icon name=IconName::Edit size=icon_size::INLINE />
                            "Edit"
                        </button>
                    </Show>
                </div>

                <Show
                    when=move || editing.get()
                    fallback=move || {
                        let display_name = display_name.clone();
                        let locale = locale.clone();
                        let email = me.email.clone();
                        view! {
                            <dl class="min-w-0">
                                <MetaItem icon=IconName::Person label="Display name">
                                    {display_name.filter(|v| !v.trim().is_empty()).map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}
                                </MetaItem>
                                <MetaItem icon=IconName::Mail label="Email">{email}</MetaItem>
                                <MetaItem icon=IconName::Globe label="Locale">
                                    {locale.filter(|v| !v.trim().is_empty()).map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}
                                </MetaItem>
                            </dl>
                        }
                    }
                >
                    <ProfileEditForm
                        initial_name=initial_name.clone()
                        initial_locale=initial_locale.clone()
                        editing=editing
                        save_notice=save_notice
                        on_updated=on_updated
                    />
                </Show>
            </section>

            <section aria-labelledby="account-details-heading" class="min-w-0 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-4">
                <div class="space-y-1">
                    <h2 id="account-details-heading" class="text-lg font-semibold text-gray-900 dark:text-white">
                        "Account details"
                    </h2>
                    <p class="text-xs text-gray-500 dark:text-gray-400">
                        "Read-only account record metadata. Your User ID is shared as your account identifier (sub) with apps you approve."
                    </p>
                </div>
                <dl class="min-w-0">
                    <MetaItem icon=IconName::Identifier label="User ID">
                        <CopyValue value=me.id.clone() label="user ID" compact=true />
                    </MetaItem>
                    <MetaItem icon=IconName::Calendar label="Joined">
                        <DateTime value=me.created_at.clone() with_time=true />
                    </MetaItem>
                    <MetaItem icon=IconName::Clock label="Last Updated">
                        <DateTime value=me.updated_at.clone() with_time=true />
                    </MetaItem>
                </dl>
            </section>
        </div>
    }
}

/// Inline editor for `PATCH /v1/me` with dirty-state banner and browser unload protection.
#[component]
fn ProfileEditForm(
    initial_name: String,
    initial_locale: String,
    editing: RwSignal<bool>,
    save_notice: RwSignal<String>,
    on_updated: Callback<()>,
) -> impl IntoView {
    let auth = use_auth();
    let name_input_ref: NodeRef<leptos::html::Input> = NodeRef::new();
    Effect::new(move |_| {
        if let Some(input) = name_input_ref.get() {
            let _ = input.focus();
        }
    });
    let saved_name = StoredValue::new(initial_name.clone());
    let saved_locale = StoredValue::new(initial_locale.clone());
    let name = RwSignal::new(initial_name);
    let locale = RwSignal::new(initial_locale);
    let error = RwSignal::new(String::new());

    let dirty = Signal::derive(move || {
        name.get().trim() != saved_name.get_value().trim()
            || locale.get().trim() != saved_locale.get_value().trim()
    });
    use_unsaved_changes_guard(dirty);

    let save = Action::new_local(move |request: &MeUpdateRequest| {
        let request = request.clone();
        async move {
            let result = client::update_me(&request).await;
            (request, result)
        }
    });

    Effect::new(move |_| {
        if let Some((request, result)) = save.value().get() {
            match result {
                Ok(updated) => {
                    let display_name_not_cleared = request.display_name.as_deref() == Some("")
                        && updated
                            .display_name
                            .as_deref()
                            .is_some_and(|value| !value.trim().is_empty());
                    let locale_not_cleared = request.locale.as_deref() == Some("")
                        && updated
                            .locale
                            .as_deref()
                            .is_some_and(|value| !value.trim().is_empty());
                    if display_name_not_cleared || locale_not_cleared {
                        error.set(
                            "The server kept a field you tried to clear. Other saved changes may have applied; cancel and refresh to review your current profile."
                                .to_owned(),
                        );
                    } else {
                        error.set(String::new());
                        editing.set(false);
                        save_notice.set("Personal information saved.".to_owned());
                        on_updated.run(());
                    }
                }
                Err(AppError::Http { status: 401, .. }) => {
                    auth.reconcile_session_after_refusal();
                }
                Err(err) => error.set(err.friendly_message(
                    "We couldn't save your personal information right now. Please try again in a moment.",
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
        let next_name = name.get_untracked().trim().to_owned();
        let next_locale = locale.get_untracked().trim().to_owned();
        let prev_name = saved_name.get_value();
        let prev_locale = saved_locale.get_value();

        let name_changed = next_name != prev_name.trim();
        let locale_changed = next_locale != prev_locale.trim();

        let payload = MeUpdateRequest {
            display_name: name_changed.then_some(next_name),
            locale: locale_changed.then_some(next_locale),
        };
        if payload.display_name.is_none() && payload.locale.is_none() {
            return;
        }
        save.dispatch(payload);
    };

    view! {
        <form class="space-y-4 max-w-lg" on:submit=on_submit>
            <fieldset disabled=move || save.pending().get() class="space-y-4">
                <legend class="sr-only">"Edit personal information"</legend>
                <div>
                    <label for="profile-display-name" class=LABEL>"Display name"</label>
                    <input
                        node_ref=name_input_ref
                        id="profile-display-name"
                        type="text"
                        maxlength="120"
                        placeholder="Alice Example"
                        class=INPUT
                        prop:value=move || name.get()
                        on:input=move |ev| {
                            name.set(event_target_value(&ev));
                            error.set(String::new());
                        }
                    />
                    <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
                        "Shown in your Permesi Account and shared with apps granted profile access. Leave blank to clear."
                    </p>
                </div>
                <div>
                    <label for="profile-locale" class=LABEL>"Language / Locale"</label>
                    <input
                        id="profile-locale"
                        type="text"
                        list="common-locales"
                        maxlength="32"
                        placeholder="en-US"
                        spellcheck="false"
                        class=INPUT
                        prop:value=move || locale.get()
                        on:input=move |ev| {
                            locale.set(event_target_value(&ev));
                            error.set(String::new());
                        }
                    />
                    <datalist id="common-locales">
                        <option value="en-US">"English (United States)"</option>
                        <option value="en-GB">"English (United Kingdom)"</option>
                        <option value="es-ES">"Spanish (Spain)"</option>
                        <option value="es-MX">"Spanish (Mexico)"</option>
                        <option value="fr-FR">"French (France)"</option>
                        <option value="de-DE">"German (Germany)"</option>
                        <option value="pt-BR">"Portuguese (Brazil)"</option>
                        <option value="ja-JP">"Japanese (Japan)"</option>
                        <option value="ko-KR">"Korean (South Korea)"</option>
                        <option value="zh-CN">"Chinese (Simplified)"</option>
                        <option value="zh-TW">"Chinese (Traditional)"</option>
                    </datalist>
                    <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
                        "BCP 47 language tag (for example en-US or es-ES). Stored in your account preferences and not shared with connected apps. Leave blank to clear."
                    </p>
                </div>
            </fieldset>

            <UnsavedChangesBanner
                visible=dirty
                summary=Signal::derive(|| "profile fields modified".to_owned())
                busy=save.pending()
                on_discard=Callback::new(move |()| {
                    name.set(saved_name.get_value());
                    locale.set(saved_locale.get_value());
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
                <Button button_type="submit" disabled=Signal::derive(move || save.pending().get() || !dirty.get())>
                    {move || if save.pending().get() { "Saving…" } else { "Save changes" }}
                </Button>
                <button
                    type="button"
                    class=SECONDARY
                    disabled=move || save.pending().get()
                    on:click=move |_| editing.set(false)
                >
                    "Cancel"
                </button>
            </div>
        </form>
    }
}
