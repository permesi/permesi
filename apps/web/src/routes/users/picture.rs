//! Operator card for one account's picture: remove it, and lift what the removal blocked.
//! The server decides who may do this; the card only shows and requests a state.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, DateTime, EmptyValue, IconName, MetaItem, Spinner, StatusBadge,
        StatusTone, ui::Dialog,
    },
    features::{
        auth::{state::use_auth, types::AdminElevateResponse},
        users::{
            client,
            types::{AvatarModeration, AvatarModerationRequest, BlockedImage, RemovalReason},
        },
    },
    routes::oauth::common::{DESTRUCTIVE, SECONDARY},
};
use leptos::prelude::*;

const REASONS: [(RemovalReason, &str, &str); 6] = [
    (RemovalReason::Illegal, "illegal", "Illegal content"),
    (RemovalReason::Sexual, "sexual", "Sexual content"),
    (
        RemovalReason::ViolentOrHateful,
        "violent_or_hateful",
        "Violent or hateful content",
    ),
    (
        RemovalReason::Impersonation,
        "impersonation",
        "Impersonation",
    ),
    (RemovalReason::Copyright, "copyright", "Copyright"),
    (RemovalReason::Other, "other", "Other"),
];

fn reason_label(value: &str) -> String {
    REASONS
        .iter()
        .find(|(_, key, _)| *key == value)
        .map_or(value, |(_, _, label)| label)
        .to_owned()
}

/// Shows the state of an account's picture and lets an elevated operator change it.
/// Removing asks first and names the version shown here, so the server refuses it when the
/// picture has changed since.
#[component]
pub(super) fn PictureCard(user_id: String) -> impl IntoView {
    let auth = use_auth();
    // Each request owns the ID: a refusal replaces the page while requests are still running.
    let read_id = user_id.clone();
    let own_account = auth
        .session
        .get_untracked()
        .is_some_and(|session| session.user_id == user_id);
    let remove_open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    // Drops the elevation the refused request was sent with, never a newer one. The page
    // then asks for a new step-up in place of its content, which `true` reports.
    let refused = move |err: &AppError, used: Option<&AdminElevateResponse>| {
        if let AppError::Http {
            status: status @ (401 | 403),
            ..
        } = err
        {
            let replaced = auth.forget_rejected_elevation(used);
            if *status == 401 {
                auth.reconcile_session_after_refusal();
            }
            return replaced;
        }
        false
    };
    let state = LocalResource::new(move || {
        let used = auth.admin_elevation.get();
        let id = read_id.clone();
        async move {
            let answer = client::avatar_moderation(&id).await;
            if let Err(err) = &answer {
                refused(err, used.as_ref());
            }
            answer
        }
    });
    let change = Action::new_local(move |request: &AvatarModerationRequest| {
        let request = request.clone();
        let used = auth.admin_elevation.get_untracked();
        let id = user_id.clone();
        async move {
            let answer = client::moderate_avatar(&id, &request).await;
            (answer.map(|_| ()), used)
        }
    });
    Effect::new(move |_| {
        if let Some((result, used)) = change.value().get() {
            // A refusal replaces the whole page, so nothing here may be touched after it.
            if let Err(err) = &result
                && refused(err, used.as_ref())
            {
                return;
            }
            remove_open.set(false);
            if let Err(err) = result {
                error.set(match err {
                    AppError::Http { status: 409, .. } => {
                        "Nothing was changed: the picture or its block is no longer the one that was shown.".to_owned()
                    }
                    err => err.friendly_message(
                        "The change could not be confirmed. Check the state shown here.",
                    ),
                });
            }
            state.refetch();
        }
    });
    let request = Callback::new(move |request: AvatarModerationRequest| {
        if !change.pending().get_untracked() {
            error.set(String::new());
            change.dispatch(request);
        }
    });

    view! {
        <section id="user-picture" aria-labelledby="user-picture-heading"
            class="min-w-0 rounded-lg border border-gray-200 bg-white shadow-sm dark:border-gray-700 dark:bg-gray-800">
            <h2 id="user-picture-heading" class="border-b border-gray-100 bg-gray-50/50 px-6 py-4 text-sm font-semibold text-gray-900 dark:border-gray-700 dark:bg-gray-900/20 dark:text-white">
                "Picture"
            </h2>
            <div class="space-y-4 p-6">
                <div aria-live="polite">
                    {move || {
                        let message = error.get();
                        (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                    }}
                </div>
                {move || match state.get() {
                    None => view! { <Spinner /> }.into_any(),
                    Some(Err(err)) => view! {
                        <Alert kind=AlertKind::Error message=err.friendly_message("The picture's state could not be read.") />
                    }.into_any(),
                    Some(Ok(value)) => view! {
                        <PictureState value=value.clone() own_account busy=change.pending() remove_open request />
                        {(!own_account).then(|| view! {
                            <RemoveDialog value open=remove_open busy=change.pending() request />
                        })}
                    }.into_any(),
                }}
            </div>
        </section>
    }
}

/// Facts about the picture and the actions that apply to them.
#[component]
fn PictureState(
    value: AvatarModeration,
    /// The server refuses every change to the operator's own account.
    own_account: bool,
    #[prop(into)] busy: Signal<bool>,
    remove_open: RwSignal<bool>,
    request: Callback<AvatarModerationRequest>,
) -> impl IntoView {
    let has_picture = value.avatar_version.is_some();
    let uploads_blocked = value.uploads_blocked;
    let (tone, label) = match (&value.public_url, has_picture) {
        (Some(_), _) => (StatusTone::Positive, "Public"),
        (None, true) => (StatusTone::Neutral, "Not public"),
        (None, false) => (StatusTone::Neutral, "None"),
    };
    let last = value.last_removed_at.map(|at| {
        let reason = value.last_reason.as_deref().map(reason_label);
        view! {
            <MetaItem icon=IconName::Calendar label="Last removal or block">
                <DateTime value=at with_time=true />
            </MetaItem>
            <MetaItem icon=IconName::Warning label="Reason">
                {reason.map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}
            </MetaItem>
        }
    });
    view! {
        <dl>
            <MetaItem icon=IconName::Account label="Picture">
                <span class="inline-flex flex-wrap items-center gap-2">
                    <StatusBadge tone label />
                    // A link, not the image: an operator chooses when to look at it.
                    {value.public_url.map(|url| view! {
                        <a href=url target="_blank" rel="noopener noreferrer"
                            class="cursor-pointer rounded text-sm font-medium text-blue-700 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400">
                            "View picture"
                        </a>
                    })}
                </span>
            </MetaItem>
            <MetaItem icon=IconName::Shield label="Uploads">
                {if uploads_blocked {
                    view! { <StatusBadge tone=StatusTone::Danger label="Blocked" /> }
                } else {
                    view! { <StatusBadge tone=StatusTone::Positive label="Allowed" /> }
                }}
            </MetaItem>
            {last}
        </dl>
        <BlockedImages blocks=value.blocked_images busy own_account request />
        {own_account.then(|| view! {
            <p class="text-sm text-gray-600 dark:text-gray-300">
                "This is your own account. Another operator has to change this."
            </p>
        })}
        <div class="flex flex-wrap gap-3">
            {(!own_account && (has_picture || !uploads_blocked)).then(|| view! {
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get()
                    on:click=move |_| remove_open.set(true)>
                    {if has_picture { "Remove picture" } else { "Block uploads" }}
                </button>
            })}
            {value.upload_block_id.filter(|_| !own_account).map(|block_id| view! {
                <button type="button" class=SECONDARY disabled=move || busy.get()
                    on:click=move |_| request.run(AvatarModerationRequest::AllowUploads { block_id })>
                    "Allow uploads again"
                </button>
            })}
        </div>
    }
}

/// Pictures from this account that are blocked for everyone, each lifted on its own.
#[component]
fn BlockedImages(
    blocks: Vec<BlockedImage>,
    busy: Signal<bool>,
    own_account: bool,
    request: Callback<AvatarModerationRequest>,
) -> impl IntoView {
    (!blocks.is_empty()).then(|| view! {
        <div class="space-y-2">
            <h3 class="text-sm font-medium text-gray-900 dark:text-white">"Blocked for everyone"</h3>
            <ul class="space-y-2">
                {blocks.into_iter().map(|block| view! {
                    <li class="flex flex-wrap items-center justify-between gap-3 text-sm text-gray-600 dark:text-gray-300">
                        <span>
                            {format!("Picture removed for: {}, ", reason_label(&block.reason))}
                            <DateTime value=block.blocked_at with_time=true />
                        </span>
                        {(!own_account).then(|| view! {
                            <button type="button" class=SECONDARY disabled=move || busy.get()
                                on:click=move |_| request.run(AvatarModerationRequest::UnblockImage { block_id: block.id })>
                                "Unblock this picture"
                            </button>
                        })}
                    </li>
                }).collect_view()}
            </ul>
        </div>
    })
}

/// Asks for the reason and whether the exact picture is blocked for everyone.
#[component]
fn RemoveDialog(
    value: AvatarModeration,
    open: RwSignal<bool>,
    #[prop(into)] busy: Signal<bool>,
    request: Callback<AvatarModerationRequest>,
) -> impl IntoView {
    let reason = RwSignal::new(None::<RemovalReason>);
    let block_image = RwSignal::new(false);
    Effect::new(move |_| {
        if open.get() {
            reason.set(None);
            block_image.set(false);
        }
    });
    let version = StoredValue::new(value.avatar_version.clone());
    let has_picture = value.avatar_version.is_some();
    let (title, confirm, effect) = if has_picture {
        (
            "Remove picture",
            "Remove picture",
            "The picture disappears now and this person can't upload another one until you allow it. They can still sign in, and nothing else changes. Copies already cached can stay visible for up to 6 minutes, or longer outside Permesi.",
        )
    } else {
        (
            "Block uploads",
            "Block uploads",
            "This person can't upload a picture until you allow it. They can still sign in, and nothing else changes.",
        )
    };
    view! {
        <Dialog id="remove-picture-dialog" title open busy>
            // Built for each opening, so a cancelled choice is never still there next time.
            {move || open.get().then(|| view! {
            <div class="space-y-4 text-sm text-gray-700 dark:text-gray-200">
                <p>{effect}</p>
                <div class="space-y-2">
                    <label for="remove-picture-reason" class="block font-medium text-gray-900 dark:text-white">"Reason"</label>
                    <select id="remove-picture-reason"
                        class="block w-full cursor-pointer rounded-lg border border-gray-300 bg-gray-50 p-2.5 text-sm text-gray-900 focus:border-blue-500 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-700 dark:text-white"
                        on:change=move |ev| {
                            let chosen = event_target_value(&ev);
                            reason.set(REASONS.iter().find(|(_, key, _)| *key == chosen).map(|(reason, _, _)| *reason));
                        }>
                        <option value="">"Select a reason..."</option>
                        {REASONS.iter().map(|(_, key, label)| view! { <option value=*key>{*label}</option> }).collect_view()}
                    </select>
                </div>
                {has_picture.then(|| view! {
                    <label class="flex cursor-pointer items-start gap-2">
                        <input id="remove-picture-everyone" type="checkbox" class="mt-0.5 cursor-pointer"
                            on:change=move |ev| block_image.set(event_target_checked(&ev)) />
                        <span>"Also block this exact picture for everyone. Copies on other accounts are removed; edited versions are not recognized."</span>
                    </label>
                })}
            </div>
            })}
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get()
                    on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get() || reason.get().is_none()
                    on:click=move |_| if let Some(reason) = reason.get_untracked() {
                        request.run(AvatarModerationRequest::Remove {
                            avatar_version: version.get_value(),
                            reason,
                            block_image: block_image.get_untracked(),
                        });
                    }>
                    {move || if busy.get() { "Saving…" } else { confirm }}
                </button>
            </div>
        </Dialog>
    }
}
