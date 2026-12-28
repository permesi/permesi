//! The lines of the public profile: one value each, edited in place.

use super::editor::{Editor, Place};
use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, DateTime, Icon, IconName, icon_size},
    features::me::{
        client,
        types::profile_fields::{Field, take_typed_link},
    },
    routes::{
        oauth::common::{INPUT, LINK, SECONDARY},
        paths,
    },
};
use gloo_timers::future::TimeoutFuture;
use leptos::{html::ElementType, prelude::*, task::spawn_local};
use leptos_router::components::A;
use wasm_bindgen::JsCast;

pub(super) const LINE: &str = "grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 py-3 sm:grid-cols-[8rem_minmax(0,1fr)_auto]";
/// The value of a line: below its label on a phone, beside it otherwise.
pub(super) const LINE_VALUE: &str =
    "col-span-2 col-start-1 row-start-2 min-w-0 sm:col-span-1 sm:col-start-2 sm:row-start-1";
/// What is said below the value.
pub(super) const LINE_NOTES: &str = "col-span-2 min-w-0 sm:col-start-2";
pub(super) const LINE_LABEL: &str = "text-sm text-gray-600 dark:text-gray-300";
const VALUE: &str = "inline-flex min-h-11 w-full cursor-pointer items-center justify-between gap-3 rounded-lg px-3 text-left hover:bg-gray-100 focus-visible:outline-2 focus-visible:outline-blue-600 dark:hover:bg-gray-800 dark:focus-visible:outline-blue-400";
const HINT: &str = "text-xs text-gray-500 dark:text-gray-400";
/// How long a username must stay unchanged before the server is asked about it.
const TYPING_PAUSE_MS: u32 = 500;

/// A switch that applies at once and shows what the server has.
#[component]
pub(super) fn Toggle(
    id: &'static str,
    label: &'static str,
    #[prop(into)] on: Signal<bool>,
    #[prop(into)] busy: Signal<bool>,
    on_toggle: Callback<()>,
) -> impl IntoView {
    view! {
        <button type="button" id=id role="switch" aria-label=label aria-checked=move || on.get().to_string()
            class="group inline-flex h-11 w-12 shrink-0 cursor-pointer items-center focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-60"
            disabled=move || busy.get() on:click=move |_| on_toggle.run(())>
            <span class="flex h-7 w-12 items-center rounded-full p-0.5 transition-colors group-focus-visible:outline-2 group-focus-visible:outline-offset-2 group-focus-visible:outline-blue-600"
                class:bg-blue-700=move || on.get() class:group-hover:bg-blue-800=move || on.get()
                class:bg-gray-400=move || !on.get() class:group-hover:bg-gray-500=move || !on.get()>
                <span class="size-6 rounded-full bg-white shadow transition-transform" class:translate-x-5=move || on.get()></span>
            </span>
        </button>
    }
}

/// "Saved" or the reason why not, beside the line it belongs to.
#[component]
pub(super) fn Outcome(editor: Editor, place: Place) -> impl IntoView {
    view! {
        <div aria-live="polite">
            {move || (editor.confirmed.get() == Some(place)).then(|| view! {
                <p class="inline-flex items-center gap-1 text-sm font-medium text-green-700 dark:text-green-400">
                    <Icon name=IconName::Check size=icon_size::INLINE />"Saved"
                </p>
            })}
            {move || editor.refusal(place).map(|message| view! { <Alert kind=AlertKind::Error message=message /> })}
        </div>
    }
}

/// Who can see a filled field. Shown only while the page is on: otherwise nobody else can, and
/// turning it on asks for each field.
#[component]
pub(super) fn Audience(editor: Editor, field: Field) -> impl IntoView {
    let shown = move || {
        editor
            .saved
            .with(|saved| saved.profile_public && field.is_filled(saved))
    };
    let public = Memo::new(move |_| editor.saved.with(|saved| field.is_public(saved)));
    let toggle = move |_| {
        let next = !public.get_untracked();
        spawn_local(async move {
            editor
                .change(Place::Field(field), |request| {
                    field.set_public(request, next);
                })
                .await;
        });
    };
    view! {
        <Show when=shown>
            <button type="button" id=format!("audience-{}", field.id()) on:click=toggle disabled=move || editor.busy.get()
                class="col-start-2 row-start-1 sm:col-start-3 inline-flex min-h-11 w-32 cursor-pointer items-center justify-center gap-2 rounded-full border border-gray-300 px-3 text-sm hover:bg-gray-100 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-60 dark:border-gray-600 dark:hover:bg-gray-700">
                <span class="sr-only">{format!("Who can see it, {}:", field.label())}</span>
                {move || view! { <Icon name={if public.get() { IconName::Globe } else { IconName::LockedKey }} /> }}
                {move || if public.get() { "Everyone" } else { "Only me" }}
            </button>
        </Show>
    }
}

/// The closed state of a line: its value as a button that opens the editor.
#[component]
fn ValueButton(
    id: String,
    label: &'static str,
    #[prop(into)] value: Signal<Option<String>>,
    on_open: Callback<()>,
) -> impl IntoView {
    view! {
        <button type="button" id=id class=VALUE on:click=move |_| on_open.run(())>
            <span class="sr-only">{format!("Edit {}:", label.to_lowercase())}</span>
            {move || value.get().map_or_else(
                || view! { <span class="text-gray-500 dark:text-gray-400">{format!("Add {}", label.to_lowercase())}</span> }.into_any(),
                |text| view! { <span class="min-w-0 whitespace-pre-line break-words text-gray-900 dark:text-white">{text}</span> }.into_any(),
            )}
            <Icon name=IconName::Edit class="text-gray-400" />
        </button>
    }
}

/// Save and Cancel of an open line.
#[component]
fn LineActions(editor: Editor, on_cancel: Callback<()>) -> impl IntoView {
    view! {
        <div class="flex flex-wrap gap-3">
            <Button button_type="submit" disabled=editor.busy>{move || if editor.busy.get() { "Saving…" } else { "Save" }}</Button>
            <button type="button" class=SECONDARY disabled=move || editor.busy.get() on:click=move |_| on_cancel.run(())>"Cancel"</button>
        </div>
    }
}

/// Puts the cursor into an editor as soon as it is on the page.
fn focus_when_mounted<E>(node: NodeRef<E>)
where
    E: ElementType + 'static,
    E::Output: JsCast + Clone + 'static,
{
    Effect::new(move |_| {
        if let Some(element) = node.get()
            && let Some(element) = element.dyn_ref::<web_sys::HtmlElement>()
        {
            let _ = element.focus();
        }
    });
}

/// Closes a line and returns the keyboard focus to its value.
fn close_line(open: RwSignal<bool>, value_id: String) {
    open.try_set(false);
    spawn_local(async move {
        TimeoutFuture::new(0).await;
        if let Some(element) = document()
            .get_element_by_id(&value_id)
            .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = element.focus();
        }
    });
}

/// The name comes from Personal info and is only published here.
#[component]
pub(super) fn NameLine(editor: Editor) -> impl IntoView {
    view! {
        <div id="line-name" class=LINE>
            <p class=LINE_LABEL>"Name"</p>
            <p class=format!("break-words px-3 {LINE_VALUE}")>
                {move || editor.saved.with(|saved| Field::Name.text(saved)).map(|name| view! { <span class="mr-3 text-gray-900 dark:text-white">{name}</span> })}
                <A href=paths::ACCOUNT_PROFILE attr:class=format!("text-sm {LINK}")>
                    {move || if editor.saved.with(|saved| Field::Name.is_filled(saved)) { "Change it in Personal info" } else { "Add it in Personal info" }}
                </A>
            </p>
            <Audience editor field=Field::Name />
            <div class=LINE_NOTES><Outcome editor place=Place::Field(Field::Name) /></div>
        </div>
    }
}

/// A field with one text.
#[component]
pub(super) fn TextLine(
    editor: Editor,
    field: Field,
    maxlength: u32,
    placeholder: &'static str,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let value_id = StoredValue::new(format!("edit-{}", field.id()));
    view! {
        <div id=format!("line-{}", field.id()) class=LINE>
            <p class=LINE_LABEL>{field.label()}</p>
            <div class=LINE_VALUE><Show when=move || open.get() fallback=move || view! {
                <ValueButton id=value_id.get_value() label=field.label()
                    value=Signal::derive(move || editor.saved.with(|saved| field.text(saved)))
                    on_open=Callback::new(move |()| open.set(true)) />
            }>
                <TextEditor editor field maxlength placeholder
                    on_close=Callback::new(move |()| close_line(open, value_id.get_value())) />
            </Show></div>
            <Audience editor field />
            <div class=LINE_NOTES><Outcome editor place=Place::Field(field) /></div>
        </div>
    }
}

#[component]
fn TextEditor(
    editor: Editor,
    field: Field,
    maxlength: u32,
    placeholder: &'static str,
    on_close: Callback<()>,
) -> impl IntoView {
    let place = Place::Field(field);
    let stored = move || {
        editor
            .saved
            .with(|saved| field.text(saved))
            .unwrap_or_default()
    };
    let text = RwSignal::new(untrack(stored));
    editor.track_draft(
        place,
        Signal::derive(move || text.with(|text| text.trim() != stored())),
    );
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if editor.busy.get_untracked() {
            return;
        }
        let text = text.get_untracked();
        spawn_local(async move {
            if editor
                .change(place, |request| field.set_text(request, &text))
                .await
            {
                on_close.run(());
            }
        });
    };
    let id = format!("public-{}", field.id());
    let control = if field == Field::About {
        let node = NodeRef::<leptos::html::Textarea>::new();
        focus_when_mounted(node);
        view! {
            <textarea node_ref=node id=id rows="4" maxlength=maxlength placeholder=placeholder aria-label=field.label() class=INPUT
                prop:value=text on:input=move |event| text.set(event_target_value(&event)) />
        }
        .into_any()
    } else {
        let node = NodeRef::<leptos::html::Input>::new();
        focus_when_mounted(node);
        view! {
            <input node_ref=node id=id type={if field == Field::Website { "url" } else { "text" }} maxlength=maxlength placeholder=placeholder
                aria-label=field.label() class=INPUT prop:value=text on:input=move |event| text.set(event_target_value(&event)) />
        }
        .into_any()
    };
    view! {
        <form class="min-w-0 space-y-3" on:submit=submit>
            {control}
            <LineActions editor on_cancel=Callback::new(move |()| { editor.forget_refusal(place); on_close.run(()); }) />
        </form>
    }
}

/// The username is always on the page while it is on, so it has no audience of its own.
#[component]
pub(super) fn UsernameLine(editor: Editor) -> impl IntoView {
    let open = RwSignal::new(false);
    view! {
        <div id="line-username" class=LINE>
            <p class=LINE_LABEL>"Username"</p>
            <div class=LINE_VALUE><Show when=move || open.get() fallback=move || view! {
                <ValueButton id="edit-username".to_owned() label="Username"
                    value=Signal::derive(move || editor.saved.with(|saved| saved.username.clone()))
                    on_open=Callback::new(move |()| open.set(true)) />
            }>
                <UsernameEditor editor on_close=Callback::new(move |()| close_line(open, "edit-username".to_owned())) />
            </Show></div>
            <div class=format!("space-y-1 {LINE_NOTES}")>
                {move || editor.saved.with(|saved| saved.username_withdrawn.clone().zip(saved.username_withdrawn_at.clone())).map(|(name, at)| view! {
                    <p class="px-3 text-sm text-gray-700 dark:text-gray-200">
                        "The people who run this server withdrew your username " <strong class="break-all">{name}</strong> " on "
                        <DateTime value=at with_time=false />
                        ". Your profile stays reachable by its ID. Contact them if you think this is a mistake."
                    </p>
                })}
                <Outcome editor place=Place::Username />
            </div>
        </div>
    }
}

/// Asks the server about a name once the person pauses typing, and shows only the latest answer.
fn watch_availability(
    editor: Editor,
    text: RwSignal<String>,
    changed: Signal<bool>,
) -> RwSignal<Option<(bool, String)>> {
    let answer = RwSignal::new(None);
    let latest = StoredValue::new(0_u64);
    Effect::new(move |_| {
        let candidate = text.with(|text| text.trim().to_owned());
        let wanted = changed.get() && !candidate.is_empty();
        latest.update_value(|latest| *latest += 1);
        let turn = latest.get_value();
        answer.set(None);
        if !wanted {
            return;
        }
        spawn_local(async move {
            TimeoutFuture::new(TYPING_PAUSE_MS).await;
            if latest.try_get_value() != Some(turn) {
                return;
            }
            let result = client::check_username_available(&candidate).await;
            if latest.try_get_value() != Some(turn) {
                return;
            }
            let shown = match result {
                Ok(found) if found.available => {
                    let name = found.normalized.unwrap_or(candidate);
                    Some((true, format!("{name} is available.")))
                }
                Ok(found) => Some((
                    false,
                    found
                        .reason
                        .unwrap_or_else(|| "This username is not available.".to_owned()),
                )),
                Err(AppError::Http { status: 401, .. }) => {
                    editor.auth.reconcile_session_after_refusal();
                    None
                }
                // Saving asks the server again and explains what is wrong.
                Err(_) => None,
            };
            answer.try_set(shown);
        });
    });
    answer
}

#[component]
fn UsernameEditor(editor: Editor, on_close: Callback<()>) -> impl IntoView {
    let place = Place::Username;
    let stored = move || {
        editor
            .saved
            .with(|saved| saved.username.clone())
            .unwrap_or_default()
    };
    let text = RwSignal::new(untrack(stored));
    let changed = Signal::derive(move || text.with(|text| text.trim() != stored()));
    editor.track_draft(place, changed);
    let availability = watch_availability(editor, text, changed);
    let node = NodeRef::<leptos::html::Input>::new();
    focus_when_mounted(node);
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if editor.busy.get_untracked() {
            return;
        }
        let name = Some(text.get_untracked().trim().to_owned()).filter(|name| !name.is_empty());
        spawn_local(async move {
            if editor
                .change(place, |request| request.username = name)
                .await
            {
                on_close.run(());
            }
        });
    };
    let days = editor
        .saved
        .with_untracked(|saved| saved.username_quarantine_days);
    let hint = if days > 0 {
        format!(
            "5–32 lowercase letters, numbers and hyphens. When you change it, nobody else can take the old one for {days} days."
        )
    } else {
        "5–32 lowercase letters, numbers and hyphens. When you change it, somebody else can take the old one at once.".to_owned()
    };
    view! {
        <form class="min-w-0 space-y-3" on:submit=submit>
            <input node_ref=node id="public-username" type="text" maxlength="32" placeholder="alice" spellcheck="false" autocapitalize="none" autocomplete="off"
                aria-label="Username" aria-describedby="username-hint username-availability" class=INPUT
                prop:value=text on:input=move |event| text.set(event_target_value(&event)) />
            <p id="username-availability" aria-live="polite" class="text-sm font-medium">
                {move || availability.get().map(|(free, message)| view! {
                    <span class={if free { "text-green-700 dark:text-green-400" } else { "text-red-700 dark:text-red-400" }}>{message}</span>
                })}
            </p>
            <p id="username-hint" class=HINT>{hint}</p>
            <LineActions editor on_cancel=Callback::new(move |()| { editor.forget_refusal(place); on_close.run(()); }) />
        </form>
    }
}

/// Up to eight links with a label.
#[component]
pub(super) fn LinksLine(editor: Editor) -> impl IntoView {
    let open = RwSignal::new(false);
    view! {
        <div id="line-links" class=LINE>
            <p class=LINE_LABEL>"Links"</p>
            <div class=LINE_VALUE><Show when=move || open.get() fallback=move || view! {
                <ValueButton id="edit-links".to_owned() label="Links"
                    value=Signal::derive(move || editor.saved.with(|saved| Field::Links.text(saved)))
                    on_open=Callback::new(move |()| open.set(true)) />
            }>
                <LinksEditor editor on_close=Callback::new(move |()| close_line(open, "edit-links".to_owned())) />
            </Show></div>
            <Audience editor field=Field::Links />
            <div class=LINE_NOTES><Outcome editor place=Place::Field(Field::Links) /></div>
        </div>
    }
}

#[component]
fn LinksEditor(editor: Editor, on_close: Callback<()>) -> impl IntoView {
    let place = Place::Field(Field::Links);
    let stored = move || editor.saved.with(|saved| saved.links.clone());
    let links = RwSignal::new(untrack(stored));
    let label = RwSignal::new(String::new());
    let url = RwSignal::new(String::new());
    editor.track_draft(
        place,
        Signal::derive(move || {
            links.get() != stored()
                || label.with(|label| !label.trim().is_empty())
                || url.with(|url| !url.trim().is_empty())
        }),
    );
    // Also used by Save, so a link that was typed but not added is not lost.
    let add = move || {
        let mut next = links.get_untracked();
        match take_typed_link(&mut next, &label.get_untracked(), &url.get_untracked()) {
            Ok(()) => {
                editor.forget_refusal(place);
                links.set(next);
                label.set(String::new());
                url.set(String::new());
                true
            }
            Err(message) => {
                editor.refuse(place, message);
                false
            }
        }
    };
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if editor.busy.get_untracked() || !add() {
            return;
        }
        let links = links.get_untracked();
        spawn_local(async move {
            if editor.change(place, |request| request.links = links).await {
                on_close.run(());
            }
        });
    };
    view! {
        <form class="min-w-0 space-y-3" on:submit=submit>
            <ul class="space-y-1">
                {move || links.get().into_iter().enumerate().map(|(index, link)| view! {
                    <li class="flex items-center justify-between gap-3">
                        <span class="min-w-0 text-sm">
                            <span class="font-medium">{link.label.clone()}</span>
                            <span class="ml-2 break-all text-gray-600 dark:text-gray-300">{link.url}</span>
                        </span>
                        <button type="button" aria-label=format!("Remove link {}", link.label)
                            class="inline-flex size-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-gray-500 hover:bg-gray-100 hover:text-red-700 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-400 dark:hover:bg-gray-700 dark:hover:text-red-300"
                            on:click=move |_| links.update(|links| { if index < links.len() { links.remove(index); } })>
                            <Icon name=IconName::Delete />
                        </button>
                    </li>
                }).collect_view()}
            </ul>
            <div class="grid gap-2 sm:grid-cols-[8rem_minmax(0,1fr)_auto]">
                <input id="new-link-label" type="text" maxlength="40" placeholder="GitHub" aria-label="Name of the link" class=INPUT
                    prop:value=label on:input=move |event| label.set(event_target_value(&event)) />
                <input id="new-link-url" type="url" maxlength="255" placeholder="https://github.com/alice" aria-label="Address of the link" class=INPUT
                    prop:value=url on:input=move |event| url.set(event_target_value(&event)) />
                <button type="button" class=SECONDARY on:click=move |_| { add(); }>"Add another"</button>
            </div>
            <LineActions editor on_cancel=Callback::new(move |()| { editor.forget_refusal(place); on_close.run(()); }) />
        </form>
    }
}
