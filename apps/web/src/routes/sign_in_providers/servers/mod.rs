//! Pages for the `OpenID` Connect servers that operators add themselves.
//!
//! Flow Overview: adding a server first checks its address, shows every address the server names
//! and asks to confirm hosts that differ. Only then the registration is entered. Editing starts
//! from the stored server; its addresses change only after another check that the operator saves.
//! Each server has a page of its own, so that a click elsewhere in the list loses no typed secret.
//!
//! What was typed lives in signals of the page, not of the fields. So a repeated check, a refusal
//! or the question for the password loses nothing. The secret goes when it is stored or
//! when the page closes. Names, addresses and hosts come from other servers and are only
//! ever shown as text.

mod access;
mod add;
mod addresses;
mod domains;
mod edit;
mod removal;

pub(crate) use {add::AddServerPage, edit::EditServerPage};

use crate::{
    app_lib::AppError,
    components::ErrorNotice,
    features::providers::servers::explain,
    routes::oauth::common::{INPUT, LABEL},
};
use leptos::prelude::*;

const HELP: &str = "mt-1 text-xs text-gray-500 [overflow-wrap:anywhere] dark:text-gray-400";
const CHOICE: &str = "min-w-0 rounded-lg border border-gray-200 p-3 has-[:checked]:border-blue-500 has-[:checked]:bg-blue-50/50 dark:border-gray-700 dark:has-[:checked]:border-blue-500 dark:has-[:checked]:bg-blue-950/30";
const CHOICE_LABEL: &str = "flex min-w-0 cursor-pointer items-start gap-3 rounded hover:underline has-[:disabled]:cursor-not-allowed has-[:disabled]:no-underline has-[:disabled]:opacity-60";

/// A stable place for the refusal of a request. A limit counts down until it ends.
#[component]
fn Refusal(id: &'static str, error: RwSignal<Option<AppError>>) -> impl IntoView {
    view! {
        <div id=id aria-live="polite">
            {move || error.get().map(|value| {
                let message = explain(&value);
                view! { <ErrorNotice error=value message on_end=move |()| error.set(None) /> }
            })}
        </div>
    }
}

/// A labelled text field. `help` stays below it, and refusals are linked to it.
#[component]
fn TextField(
    id: &'static str,
    label: &'static str,
    value: RwSignal<String>,
    #[prop(into)] disabled: Signal<bool>,
    #[prop(into)] help: Signal<String>,
    #[prop(default = 255)] max: u16,
    #[prop(default = "text")] kind: &'static str,
    /// Runs after the person typed, not when the page changes the value.
    #[prop(optional)]
    on_type: Option<Callback<()>>,
) -> impl IntoView {
    let help_id = format!("{id}-help");
    view! {
        <div class="min-w-0">
            <label for=id class=LABEL>{label}</label>
            <input id=id type=kind class=INPUT required maxlength=max.to_string() spellcheck="false" autocapitalize="none" autocomplete="off"
                aria-describedby=help_id.clone() prop:value=move || value.get() disabled=move || disabled.get()
                on:input=move |ev| {
                    value.set(event_target_value(&ev));
                    if let Some(on_type) = on_type { on_type.run(()); }
                } />
            <p id=help_id class=HELP>{move || help.get()}</p>
        </div>
    }
}

/// The client secret. `needed` is false while a stored one still fits.
#[component]
fn SecretField(
    value: RwSignal<String>,
    #[prop(into)] disabled: Signal<bool>,
    #[prop(into)] needed: Signal<bool>,
    #[prop(into)] label: Signal<&'static str>,
) -> impl IntoView {
    view! {
        <div class="min-w-0">
            <label for="server-client-secret" class=LABEL>{move || label.get()}</label>
            <input id="server-client-secret" type="password" class=INPUT maxlength="255" autocomplete="new-password" aria-describedby="server-client-secret-help"
                required=move || needed.get() prop:value=move || value.get() disabled=move || disabled.get()
                on:input=move |ev| value.set(event_target_value(&ev)) />
            <p id="server-client-secret-help" class=HELP>{move || if needed.get() {
                "It is stored encrypted, is only sent to the token address of this server, and is never shown again."
            } else {
                "A secret is stored. Leave this empty to keep it, or enter a new one to replace it."
            }}</p>
        </div>
    }
}

/// Whether people can sign in with the server.
#[component]
fn EnabledField(value: RwSignal<bool>, #[prop(into)] disabled: Signal<bool>) -> impl IntoView {
    view! {
        <div class=CHOICE>
            <label class=CHOICE_LABEL>
                <input id="server-enabled" type="checkbox" class="mt-1" prop:checked=move || value.get() disabled=move || disabled.get()
                    on:change=move |ev| value.set(event_target_checked(&ev)) />
                <span class="min-w-0">
                    <span class="block text-sm font-medium">"People can use it"</span>
                    <span class="block text-sm text-gray-500 dark:text-gray-400">"Turning it off keeps their connections. Nobody can sign in with it until it is on again."</span>
                </span>
            </label>
        </div>
    }
}
