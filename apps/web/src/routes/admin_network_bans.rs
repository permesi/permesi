//! Banned networks on the operator page: the list and the form for a new ban. The server decides
//! which bans it accepts, for example none that would lock out the operator who asks.

use super::admin_network_limits::{CARD, Controls, DETAIL, EMPTY, ROW, SectionTitle, SectionTone};
use crate::{
    components::{Alert, AlertKind, DateTime, Icon, IconName, StatusBadge, StatusTone, ui::Dialog},
    features::auth::types::{NetworkBan, NetworkLimitChange},
    routes::oauth::common::{DESTRUCTIVE, INPUT, LABEL, SECONDARY},
};
use leptos::prelude::*;

#[component]
pub(super) fn BannedNetworks(banned: Vec<NetworkBan>, controls: Controls) -> impl IntoView {
    view! {
        <section id="banned-networks" class=CARD aria-labelledby="banned-networks-heading">
            <SectionTitle id="banned-networks-heading" icon=IconName::Ban tone=SectionTone::Banned
                title="Banned networks"
                description="Every request from these networks is refused, not only sign-ins." />
            {if banned.is_empty() {
                view! { <p class=EMPTY>"No network is banned."</p> }.into_any()
            } else {
                view! {
                    <ul class="divide-y divide-gray-200 dark:divide-gray-700">
                        {banned.into_iter().map(|ban| view! { <BanRow ban controls /> }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </section>
    }
}

#[component]
fn BanRow(ban: NetworkBan, controls: Controls) -> impl IntoView {
    let target = StoredValue::new(ban.target.clone());
    view! {
        <li class=ROW>
            <div class="min-w-0 space-y-1">
                <p class="flex flex-wrap items-center gap-2">
                    <span class="break-all font-mono text-sm font-medium">{ban.target}</span>
                    <StatusBadge tone=StatusTone::Danger label="Banned" />
                </p>
                <p class="break-words text-sm">{ban.reason}</p>
                <p class=DETAIL>"By " {ban.created_by.unwrap_or_else(|| "a former operator".to_owned())} ", until " <DateTime value=ban.expires_at /></p>
            </div>
            <button type="button" class=SECONDARY disabled=controls.busy
                on:click=move |_| controls.change.run(NetworkLimitChange::LiftBan { target: target.get_value() })><Icon name=IconName::Check />"Lift ban"</button>
        </li>
    }
}

/// Asks whom to ban, until when and why.
#[component]
pub(super) fn BanDialog(
    open: RwSignal<bool>,
    target: RwSignal<String>,
    error: RwSignal<String>,
    controls: Controls,
) -> impl IntoView {
    let days = RwSignal::new("7".to_owned());
    let reason = RwSignal::new(String::new());
    Effect::new(move |_| {
        if !open.get() {
            reason.set(String::new());
        }
    });
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let Ok(days) = days.get_untracked().parse() else {
            return;
        };
        controls.change.run(NetworkLimitChange::Ban {
            target: target.get_untracked().trim().to_owned(),
            days,
            reason: reason.get_untracked().trim().to_owned(),
        });
    };
    view! {
        <Dialog id="ban-dialog" title="Ban a network" open busy=controls.busy>
            <form on:submit=submit class="space-y-4">
                <p class=DETAIL>
                    "Nobody there can use this service until the ban ends, including people who are signed in. A provider or a mobile network can be thousands of people."
                </p>
                <div>
                    <label for="ban-target" class=LABEL>"Network or provider"</label>
                    <input id="ban-target" class=INPUT required maxlength="64" autocomplete="off"
                        placeholder="192.0.2.0/24 or AS64500"
                        prop:value=target on:input=move |ev| target.set(event_target_value(&ev)) />
                </div>
                <div>
                    <label for="ban-days" class=LABEL>"For"</label>
                    <select id="ban-days" class=INPUT prop:value=days
                        on:change=move |ev| days.set(event_target_value(&ev))>
                        <option value="1">"1 day"</option>
                        <option value="7" selected>"7 days"</option>
                        <option value="30">"30 days"</option>
                        <option value="365">"1 year"</option>
                    </select>
                </div>
                <div>
                    <label for="ban-reason" class=LABEL>"Reason"</label>
                    <input id="ban-reason" class=INPUT required maxlength="200"
                        prop:value=reason on:input=move |ev| reason.set(event_target_value(&ev)) />
                </div>
                <div aria-live="polite">
                    {move || {
                        let message = error.get();
                        (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                    }}
                </div>
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=controls.busy
                        on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="submit" class=DESTRUCTIVE disabled=controls.busy>
                        <Icon name=IconName::Ban />
                        {move || if controls.busy.get() { "Banning…" } else { "Ban network" }}
                    </button>
                </div>
            </form>
        </Dialog>
    }
}
