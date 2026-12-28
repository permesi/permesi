//! Optional public profile at `/account/public`.
//!
//! Flow Overview: every field is one line that shows its value from the first visit on. A click opens
//! the line in place with its own Save and Cancel; switches apply at once. Each change sends the
//! last known profile with that one field replaced and the version it is based on, so the server
//! refuses it when the profile changed elsewhere, and lines that are open at the same time keep
//! their drafts. Everything stays private until the person turns the page on and chooses what
//! others see; see [`publish`].

mod avatar_editor;
mod editor;
mod lines;
mod preview;
mod public_keys;
mod publish;

use self::{
    avatar_editor::PhotoLine,
    editor::Editor,
    lines::{LinksLine, NameLine, TextLine, UsernameLine},
    preview::{AddressesSection, PreviewDialog},
    public_keys::PublicKeysSection,
    publish::ProfileStatus,
};
use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Icon, IconName, Spinner, use_unsaved_changes_guard},
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{MePublicProfileResponse, profile_fields::Field},
        },
    },
    routes::oauth::common::SECONDARY,
};
use leptos::prelude::*;

/// Renders the Account → Public profile screen (`/account/public`).
#[component]
pub fn PublicProfileSettingsPage() -> impl IntoView {
    let auth = use_auth();
    let profile: LocalResource<Result<MePublicProfileResponse, AppError>> =
        LocalResource::new(move || async move {
            let result = client::fetch_public_profile_settings().await;
            auth.reconcile_if_unauthorized(&result);
            result
        });

    view! {
        <div class="mx-auto w-full max-w-2xl space-y-6">
            <Suspense fallback=move || view! { <Spinner /> }>
                {move || profile.get().map(|result| match result {
                    Ok(saved) => view! { <ProfileEditor saved /> }.into_any(),
                    Err(err) => view! {
                        <PageTitle />
                        <Alert kind=AlertKind::Error message=err.friendly_message(
                            "We couldn't load your public profile settings right now. Please try again in a moment.",
                        ) />
                        <button type="button" class=SECONDARY on:click=move |_| profile.refetch()>"Try again"</button>
                    }.into_any(),
                })}
            </Suspense>
        </div>
    }
}

#[component]
fn PageTitle() -> impl IntoView {
    view! { <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">"Public profile"</h1> }
}

/// The whole page once the profile is known.
#[component]
fn ProfileEditor(saved: MePublicProfileResponse) -> impl IntoView {
    let editor = Editor::new(use_auth(), saved);
    let preview_open = RwSignal::new(false);
    use_unsaved_changes_guard(editor.dirty());

    view! {
        <header class="flex flex-wrap items-center justify-between gap-3">
            <PageTitle />
            <button type="button" class=SECONDARY on:click=move |_| preview_open.set(true)>
                <Icon name=IconName::Person />"See how others see it"
            </button>
        </header>
        <ProfileStatus editor />
        <div class="divide-y divide-gray-200 border-y border-gray-200 dark:divide-gray-700 dark:border-gray-700">
            <PhotoLine editor />
            <NameLine editor />
            <UsernameLine editor />
            <TextLine editor field=Field::Headline maxlength=120 placeholder="Open-source security engineer" />
            <TextLine editor field=Field::About maxlength=500 placeholder="A few words about you" />
            <TextLine editor field=Field::Location maxlength=100 placeholder="Remote" />
            <TextLine editor field=Field::Website maxlength=255 placeholder="https://example.com" />
            <LinksLine editor />
        </div>
        <PublicKeysSection editor />
        <AddressesSection saved=editor.saved />
        <PreviewDialog open=preview_open saved=editor.saved />
    }
}
