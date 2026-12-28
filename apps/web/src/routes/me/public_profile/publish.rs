//! Turning the public page on and off.
//!
//! Turning it on asks once and lists every field that has a value, so nobody publishes something
//! without having seen it named. Turning it off needs no question and also stops the address of
//! the photo, because the page then promises that only its owner sees it.

use super::{
    editor::{Editor, Place},
    lines::{Outcome, Toggle},
};
use crate::{
    components::{Button, Icon, IconName, icon_size, ui::Dialog},
    features::me::types::profile_fields::Field,
    routes::{
        oauth::common::{LINK, SECONDARY},
        paths,
    },
};
use leptos::{prelude::*, task::spawn_local};

/// Says who can see the profile and changes it.
#[component]
pub(super) fn ProfileStatus(editor: Editor) -> impl IntoView {
    let asking = RwSignal::new(false);
    let public = Signal::derive(move || editor.saved.with(|saved| saved.profile_public));
    let toggle = Callback::new(move |()| {
        if public.get_untracked() {
            spawn_local(async move {
                editor
                    .change(Place::Status, |request| {
                        request.profile_public = false;
                        request.avatar_public = false;
                    })
                    .await;
            });
        } else {
            asking.set(true);
        }
    });
    view! {
        <section aria-label="Who can see your profile" class="space-y-2 rounded-xl border border-gray-200 bg-gray-50 p-5 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex items-center justify-between gap-4">
                <p id="profile-status" class="flex min-w-0 items-center gap-2 font-semibold text-gray-900 dark:text-white">
                    {move || view! { <Icon name={if public.get() { IconName::Globe } else { IconName::LockedKey }} size=icon_size::CONTROL /> }}
                    {move || if public.get() { "Everyone can see this" } else { "Only you can see this" }}
                </p>
                <Toggle id="toggle-profile-public" label="Show my profile to everyone" on=public busy=editor.busy on_toggle=toggle />
            </div>
            {move || editor.saved.with(|saved| {
                (saved.profile_public).then(|| saved.public_id.clone()).flatten()
            }).map(|id| view! {
                <p class="text-sm"><a href=paths::public_profile(&id) class=LINK>"Open your page"</a></p>
            })}
            {move || editor.saved.with(|saved| !saved.profile_public && saved.avatar_public && saved.has_avatar).then(|| view! {
                <p class="text-sm text-gray-600 dark:text-gray-300">"Other websites and apps can still show your photo."</p>
            })}
            <Outcome editor place=Place::Status />
        </section>
        <PublishDialog editor open=asking />
    }
}

/// Asks what others should see before the page goes on.
#[component]
fn PublishDialog(editor: Editor, open: RwSignal<bool>) -> impl IntoView {
    let choices = RwSignal::new(Vec::<(Field, bool)>::new());
    Effect::new(move |_| {
        if open.get() {
            choices.set(editor.saved.with_untracked(|saved| {
                Field::ALL
                    .into_iter()
                    .filter(|field| field.is_filled(saved))
                    .map(|field| (field, field.suggested(saved)))
                    .collect()
            }));
        }
    });
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if editor.busy.get_untracked() {
            return;
        }
        let choices = choices.get_untracked();
        spawn_local(async move {
            editor
                .change(Place::Status, |request| {
                    request.profile_public = true;
                    for (field, public) in choices {
                        field.set_public(request, public);
                    }
                })
                .await;
            open.try_set(false);
        });
    };
    view! {
        <Dialog id="publish-profile-dialog" title="Show your profile to everyone?" icon=IconName::Globe open busy=editor.busy>
            <form class="space-y-4" on:submit=submit>
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "Everyone on the internet can then see your page. Your e-mail address is never on it."
                </p>
                {move || (!choices.with(Vec::is_empty)).then(|| view! {
                    <fieldset class="space-y-1">
                        <legend class="mb-1 text-sm font-medium">"What should others see?"</legend>
                        {choices.get().into_iter().map(|(field, public)| view! {
                            <label class="flex min-h-11 cursor-pointer items-center gap-3 rounded-lg px-2 hover:bg-gray-100 dark:hover:bg-gray-700">
                                <input type="checkbox" id=format!("publish-{}", field.id()) class="size-4 cursor-pointer" prop:checked=public
                                    on:change=move |event| {
                                        let public = event_target_checked(&event);
                                        choices.update_untracked(|choices| {
                                            for choice in choices.iter_mut().filter(|choice| choice.0 == field) {
                                                choice.1 = public;
                                            }
                                        });
                                    } />
                                <span class="min-w-0 text-sm">
                                    <span class="font-medium">{field.label()}</span>
                                    <span class="ml-2 break-words text-gray-600 dark:text-gray-300">
                                        {editor.saved.with_untracked(|saved| if field == Field::Photo {
                                            Some("Other websites and apps can show it too".to_owned())
                                        } else {
                                            field.text(saved)
                                        })}
                                    </span>
                                </span>
                            </label>
                        }).collect_view()}
                    </fieldset>
                })}
                {move || editor.saved.with(|saved| saved.username.clone()).map(|name| view! {
                    <p class="text-sm text-gray-600 dark:text-gray-300">"Your username " <strong class="break-all">{name}</strong> " is always on it."</p>
                })}
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || editor.busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <Button button_type="submit" disabled=editor.busy>
                        {move || if editor.busy.get() { "Turning on…" } else { "Turn on" }}
                    </Button>
                </div>
            </form>
        </Dialog>
    }
}
