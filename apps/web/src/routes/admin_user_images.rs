//! Operator card for the platform-wide switch that stops serving and accepting user images.
//! The server decides who may use it; this card only shows and requests a state.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Icon, IconName, StatusBadge, StatusTone, icon_size, ui::Dialog,
    },
    features::auth::{
        client,
        state::use_auth,
        types::{AdminElevateResponse, UserImagesSwitch},
    },
    routes::oauth::common::{DESTRUCTIVE, SECONDARY},
};
use leptos::prelude::*;

/// Shows whether user images are on and lets an elevated operator change it. Turning them
/// off asks first; an unreadable state is reported and never shown as on. The state is
/// read again whenever `refresh` changes.
#[component]
pub(super) fn UserImagesCard(refresh: RwSignal<u32>) -> impl IntoView {
    let auth = use_auth();
    let confirm_open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    // Drops the elevation the refused request was sent with, never a newer one.
    let refused = move |err: &AppError, used: Option<&AdminElevateResponse>| {
        if let AppError::Http {
            status: status @ (401 | 403),
            ..
        } = err
        {
            auth.forget_rejected_elevation(used);
            if *status == 401 {
                auth.reconcile_session_after_refusal();
            }
        }
    };
    let state = LocalResource::new(move || {
        refresh.track();
        let used = auth.admin_elevation.get();
        async move {
            let answer = client::admin_user_images().await;
            if let Err(err) = &answer {
                refused(err, used.as_ref());
            }
            answer
        }
    });
    let change = Action::new_local(move |enabled: &bool| {
        let request = UserImagesSwitch { enabled: *enabled };
        let used = auth.admin_elevation.get_untracked();
        async move { (client::admin_set_user_images(&request).await, used) }
    });
    Effect::new(move |_| {
        if let Some((result, used)) = change.value().get() {
            confirm_open.set(false);
            if let Err(err) = result {
                refused(&err, used.as_ref());
                error.set(err.friendly_message(
                    "The change could not be confirmed. Check the state shown here.",
                ));
            }
            state.refetch();
        }
    });
    let request = move |enabled: bool| {
        if !change.pending().get_untracked() {
            error.set(String::new());
            change.dispatch(enabled);
        }
    };

    view! {
        <section id="user-images" aria-labelledby="user-images-heading"
            class="min-w-0 space-y-4 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex flex-wrap items-center justify-between gap-3">
                <h2 id="user-images-heading" class="flex items-center gap-2 text-lg font-medium text-gray-900 dark:text-white">
                    <Icon name=IconName::Account size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                    "User images"
                </h2>
                {move || match state.get() {
                    Some(Ok(UserImagesSwitch { enabled: true })) => view! { <StatusBadge tone=StatusTone::Positive label="On" /> }.into_any(),
                    Some(Ok(_)) => view! { <StatusBadge tone=StatusTone::Danger label="Off" /> }.into_any(),
                    Some(Err(_)) => view! { <StatusBadge tone=StatusTone::Neutral label="Unavailable" /> }.into_any(),
                    None => ().into_any(),
                }}
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">
                "Turning this off stops serving every uploaded image and refuses new uploads. Nothing is deleted. Copies already cached can stay visible for up to 6 minutes, or longer outside Permesi."
            </p>
            <div aria-live="polite">
                {move || {
                    let message = error.get();
                    (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                }}
            </div>
            {move || match state.get() {
                Some(Ok(UserImagesSwitch { enabled: true })) => view! {
                    <button type="button" class=SECONDARY disabled=move || change.pending().get()
                        on:click=move |_| confirm_open.set(true)>"Turn off user images"</button>
                }.into_any(),
                Some(Ok(_)) => view! {
                    <button type="button" class=SECONDARY disabled=move || change.pending().get()
                        on:click=move |_| request(true)>"Turn on user images"</button>
                }.into_any(),
                _ => ().into_any(),
            }}
            <Dialog id="user-images-off-dialog" title="Turn off user images" open=confirm_open busy=change.pending()>
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "Every profile will show a default picture and nobody can upload until you turn this on again."
                </p>
                <div class="mt-4 flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || change.pending().get()
                        on:click=move |_| confirm_open.set(false)>"Cancel"</button>
                    <button type="button" class=DESTRUCTIVE disabled=move || change.pending().get()
                        on:click=move |_| request(false)>
                        {move || if change.pending().get() { "Turning off…" } else { "Turn off for everyone" }}
                    </button>
                </div>
            </Dialog>
        </section>
    }
}
