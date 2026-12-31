//! The addresses a server names, for reading them once or for comparing old with new ones.
//!
//! Security: the token address gets the client secret, and any of them may be on a host the
//! operator does not know. Differences are therefore written out and never shown by color alone.

use super::{CHOICE, CHOICE_LABEL};
use crate::{
    components::{Alert, AlertKind, StatusBadge, StatusTone},
    features::providers::servers::{Checked, Custom, NAMING, Server, Subjects, differences, host},
};
use leptos::prelude::*;

const TERM: &str =
    "flex min-w-0 flex-wrap items-center gap-2 text-sm font-medium [overflow-wrap:anywhere]";
const VALUE: &str = "mt-1 min-w-0 break-all font-mono text-sm text-gray-700 dark:text-gray-300";

/// Every address with where it leads, and whether the server names itself.
pub(super) fn address_list(server: &Server) -> AnyView {
    let home = host(&server.issuer).to_owned();
    let rows = server
        .addresses()
        .into_iter()
        .enumerate()
        .filter_map(|(index, (label, address))| {
            let address = address?.to_owned();
            let badge = (index > 0).then(|| {
                let there = host(&address);
                if there == home {
                    view! { <StatusBadge tone=StatusTone::Neutral label="Same host" /> }.into_any()
                } else {
                    view! { <StatusBadge tone=StatusTone::Warning label=format!("Other host: {there}") /> }.into_any()
                }
            });
            Some(view! {
                <div class="min-w-0">
                    <dt class=TERM><span>{label}</span>{badge}</dt>
                    <dd class=VALUE>{address}</dd>
                </div>
            })
        })
        .collect_view();
    view! {
        <dl class="space-y-4">
            {rows}
            <div class="min-w-0">
                <dt class=TERM>{NAMING}</dt>
                <dd class="mt-1 min-w-0 text-sm text-gray-700 dark:text-gray-300">{server.naming()}</dd>
            </div>
        </dl>
    }
    .into_any()
}

/// Everything that a save would change, and what stays, with both values where they differ.
pub(super) fn comparison(stored: &Custom, found: &Checked) -> AnyView {
    let rows = differences(stored, found)
        .into_iter()
        .map(|(label, now, new)| {
            let changed = now != new;
            let badge = if changed {
                view! { <StatusBadge tone=StatusTone::Warning label="Changed" /> }
            } else {
                view! { <StatusBadge tone=StatusTone::Neutral label="Unchanged" /> }
            };
            view! {
                <div class="min-w-0">
                    <dt class=TERM><span>{label}</span>{badge}</dt>
                    {if changed {
                        view! {
                            <dd class="mt-2 grid min-w-0 gap-3 sm:grid-cols-2">
                                <div class="min-w-0 rounded-lg border border-gray-200 p-3 dark:border-gray-700">
                                    <p class="text-xs font-medium text-gray-500 dark:text-gray-400">"Current (used now)"</p>
                                    <p class=VALUE>{now}</p>
                                </div>
                                <div class="min-w-0 rounded-lg border border-amber-300 p-3 dark:border-amber-700">
                                    <p class="text-xs font-medium text-gray-500 dark:text-gray-400">"New (from the server)"</p>
                                    <p class=VALUE>{new}</p>
                                </div>
                            </dd>
                        }.into_any()
                    } else {
                        view! { <dd class=VALUE>{now}</dd> }.into_any()
                    }}
                </div>
            }
        })
        .collect_view();
    view! { <dl id="server-differences" class="space-y-4">{rows}</dl> }.into_any()
}

/// Names other hosts and asks to confirm them. Nothing is asked without any.
pub(super) fn host_check(server: &Server, confirmed: RwSignal<bool>) -> Option<AnyView> {
    let others = server.other_hosts.clone();
    (!others.is_empty()).then(|| {
        let warning = format!(
            "Some addresses are not on {}, but on {}. Check that they belong to this provider. If your firewall limits outgoing connections, allow HTTPS to all of them.",
            host(&server.issuer),
            others.join(", ")
        );
        let secret = format!(
            "The client secret is sent only to {}.",
            host(&server.token_endpoint)
        );
        view! {
            <Alert kind=AlertKind::Warning message=warning />
            <div class=CHOICE>
                <label class=CHOICE_LABEL>
                    <input id="server-hosts-confirmed" type="checkbox" class="mt-1" prop:checked=move || confirmed.get()
                        on:change=move |ev| confirmed.set(event_target_checked(&ev)) />
                    <span class="min-w-0 [overflow-wrap:anywhere]">
                        <span class="block text-sm font-medium">"I checked the other hosts, and Permesi may connect to them"</span>
                        <span class="block text-sm text-gray-500 dark:text-gray-400">{secret}</span>
                    </span>
                </label>
            </div>
        }
        .into_any()
    })
}

/// What identifiers of its own mean for later changes.
#[component]
pub(super) fn SubjectsNotice(subjects: Subjects) -> impl IntoView {
    let message = match subjects {
        Subjects::Public => return ().into_any(),
        Subjects::Pairwise => {
            "This server gives each client ID other identifiers for the same people (pairwise). Keep the same registration later: with another client ID nobody would be recognized any more."
        }
        Subjects::Both => {
            "This server can give each client ID other identifiers for the same people (pairwise). If your registration there does, keep its client ID: with another one nobody would be recognized any more. A new client secret is always fine."
        }
    };
    view! { <Alert kind=AlertKind::Info message=message.to_owned() quiet=true /> }.into_any()
}
