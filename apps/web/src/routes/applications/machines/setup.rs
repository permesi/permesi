//! Ready text for the program and the gateway, with the real values of this machine.
//!
//! The texts name a file for the secret and never have it.

use crate::{
    app_lib::guide_url,
    components::CopyValue,
    features::{
        applications::types::ApplicationResponse,
        machines::types::{MachineDetail, Setup},
    },
    routes::oauth::common::{CARD, LINK},
};
use leptos::prelude::*;

const GUIDE: &str = "docs/machine-identities.md";

#[component]
pub(super) fn MachineSetup(
    application: ApplicationResponse,
    detail: RwSignal<MachineDetail>,
) -> impl IntoView {
    let issuer = application.issuer().map(str::to_owned)?;
    let application = StoredValue::new((issuer, application.audience));
    let setup = Memo::new(move |_| {
        let (issuer, audience) = application.get_value();
        detail.with(|detail| Setup {
            issuer,
            audience,
            machine: detail.machine.id.clone(),
            scopes: detail.machine.scopes.clone(),
        })
    });
    Some(
        view! { <section class=format!("space-y-3 {CARD}") aria-labelledby="machine-setup-heading">
            <h3 id="machine-setup-heading" class="text-lg font-medium">"Set it up"</h3>
            <Show when=move || !setup.with(|setup| setup.scopes.is_empty()) fallback=|| view! {
                <p class="text-sm text-gray-600 dark:text-gray-300">"Save a permission first. Ready text for the settings then appears here."</p>
            }>
                <p class="text-sm text-gray-600 dark:text-gray-300">"Save the secret in a file that only the program can read. These texts have all other values of this machine. "<a href=guide_url(GUIDE) target="_blank" rel="noopener noreferrer" class=LINK>"Read the guide"</a></p>
                {move || setup.with(|setup| view! {
                    <Ready title="vmagent" label="settings for vmagent" value=setup.vmagent() note="The address of the first line is an example." />
                    <Ready title="Envoy Gateway" label="policy for Envoy Gateway" value=setup.envoy() note="The policy asks for all permissions of this machine, so it refuses machines that have fewer. Also remove x-identity from every incoming request, or a caller can write any identity into it. The guide shows how." />
                    <Ready title="Test with curl" label="curl command" value=setup.curl() note="Run it where the file with the secret is." />
                })}
            </Show>
        </section> },
    )
}

/// One text to copy, or what to do when this machine has no text that works.
#[component]
fn Ready(
    title: &'static str,
    label: &'static str,
    value: Result<String, &'static str>,
    note: &'static str,
) -> impl IntoView {
    view! { <details class="min-w-0 rounded-lg border border-gray-200 dark:border-gray-700">
        <summary class="cursor-pointer rounded-lg px-4 py-3 text-sm font-medium hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:hover:bg-gray-700">{title}</summary>
        <div class="min-w-0 space-y-3 border-t border-gray-200 p-4 dark:border-gray-700">{match value {
            Ok(value) => view! { <p class="text-sm text-gray-600 dark:text-gray-300">{note}</p><CopyValue value label block=true /> }.into_any(),
            Err(advice) => view! { <p class="text-sm text-gray-600 dark:text-gray-300">{advice}</p> }.into_any(),
        }}</div>
    </details> }
}
