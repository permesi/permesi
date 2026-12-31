//! Connecting and disconnecting outside providers such as Google.
//!
//! Flow Overview: connecting leaves this site for the provider and comes back here with a result
//! in the address. Both changes need a recent password or passkey, which the server checks; if it
//! refuses, the confirmation opens and the person tries again. Signing in with a provider is
//! not such a proof. A company account has exactly the provider it came with.

use crate::{
    app_lib::AppError,
    app_lib::theme::Theme,
    components::{
        Alert, AlertKind, DateTime, IconName, StatusBadge, StatusTone,
        ui::{Dialog, ProviderIcon},
    },
    features::{
        auth::{state::use_auth, types::AccountKind},
        providers::{self, Connection, Outcome, Provider},
    },
    routes::{
        login::FIRST,
        oauth::{
            common::{DESTRUCTIVE, FormError, SECONDARY},
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::{
    NavigateOptions,
    hooks::{use_navigate, use_query_map},
};

const FALLBACK: &str = "That didn't work. Please try again in a moment.";

/// The connected providers and the first of the others, and what is left. The order stays.
fn split(list: Vec<Connection>) -> (Vec<Connection>, Vec<Connection>) {
    let mut free = FIRST.saturating_sub(list.iter().filter(|one| one.connected).count());
    list.into_iter().partition(|one| {
        let first = one.connected || free > 0;
        if !one.connected {
            free = free.saturating_sub(1);
        }
        first
    })
}

/// One row for each provider that is enabled or still connected.
#[component]
pub(super) fn ProvidersSection() -> impl IntoView {
    let auth = use_auth();
    let query = use_query_map().get_untracked();
    let outcome = Outcome::from_lookup(|name| query.get(name));
    let notice = RwSignal::new(match outcome {
        Some(Outcome::Done) => Some((AlertKind::Success, "Connected.")),
        Some(Outcome::Failed(failure)) => Some((AlertKind::Error, failure.message())),
        None => None,
    });
    let reauth = RwSignal::new(false);
    if outcome.is_some() {
        // A reload or a bookmark must not repeat an old result.
        let navigate = use_navigate();
        Effect::new(move |_| {
            let options = NavigateOptions {
                replace: true,
                ..Default::default()
            };
            navigate(paths::ACCOUNT_SECURITY, options);
        });
    }
    let list = LocalResource::new(move || async move {
        let result = providers::mine().await;
        auth.reconcile_if_unauthorized(&result);
        result
    });
    // It stays open when the list is loaded again after a change.
    let all = RwSignal::new(false);
    let changed = Callback::new(move |message| {
        notice.set(Some((AlertKind::Success, message)));
        list.refetch();
    });
    view! {
        <div id="sign-in-providers" class="divide-y divide-gray-200 dark:divide-gray-700">
            <div aria-live="polite">
                {move || notice.get().map(|(kind, message)| view! {
                    <div class="px-6 py-4"><Alert kind message=message.to_owned() /></div>
                })}
            </div>
            <Suspense>
            {move || list.get().map(|result| match result {
                Ok(list) => view! { <Rows list all reauth changed /> }.into_any(),
                Err(_) => view! {
                    <p class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400">"Other ways to sign in can't be shown right now."</p>
                }.into_any(),
            })}
            </Suspense>
            <ReauthenticateDialog id="provider-reauth" error_id="provider-reauth-error" open=reauth verified=move |()| {
                notice.set(Some((AlertKind::Success, "Confirmed. Try again now.")));
            } />
        </div>
    }
}

/// Every connected provider, a few others, and the rest on demand.
#[component]
fn Rows(
    list: Vec<Connection>,
    all: RwSignal<bool>,
    reauth: RwSignal<bool>,
    changed: Callback<&'static str>,
) -> impl IntoView {
    let count = list.len();
    let (first, rest) = split(list);
    let more = !rest.is_empty();
    let rest = StoredValue::new(rest);
    let row = move |connection| view! { <ProviderRow connection reauth changed /> };
    view! {
        {first.into_iter().map(row).collect_view()}
        <div id="more-sign-in-providers" class="divide-y divide-gray-200 empty:hidden dark:divide-gray-700">
            {move || all.get().then(|| rest.get_value().into_iter().map(row).collect_view())}
        </div>
        {more.then(|| view! {
            <div class="px-6 py-4">
                <button type="button" class=SECONDARY aria-controls="more-sign-in-providers" aria-expanded=move || all.get().to_string()
                    on:click=move |_| all.update(|all| *all = !*all)>
                    {move || if all.get() { "Show fewer".to_owned() } else { format!("Show all {count} providers") }}
                </button>
            </div>
        })}
    }
}

#[component]
fn ProviderRow(
    connection: Connection,
    reauth: RwSignal<bool>,
    changed: Callback<&'static str>,
) -> impl IntoView {
    // The provider of a company account is its only way in, and no other may join it.
    let company = use_auth().account.get_untracked() == AccountKind::Company;
    let label = StoredValue::new(connection.provider.name.clone());
    let icon = connection.provider.icon();
    let provider = StoredValue::new(connection.provider);
    let (connected, enabled) = (connection.connected, connection.enabled);
    let open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let connect = Action::new_local(move |provider: &Provider| {
        let provider = provider.clone();
        async move {
            let result = match providers::connect(&provider).await {
                Ok(url) => providers::leave(&url),
                Err(err) => Err(err),
            };
            match result {
                Ok(()) => {}
                Err(err) if needs_reauthentication(&err) => {
                    reauth.try_set(true);
                }
                Err(err) => {
                    error.try_set(err.friendly_message(FALLBACK));
                }
            }
        }
    });
    let disconnect = Action::new_local(move |provider: &Provider| {
        let provider = provider.clone();
        async move { providers::disconnect(&provider).await }
    });
    Effect::new(move |_| match disconnect.value().get() {
        Some(Ok(())) => {
            open.set(false);
            changed.run("Disconnected.");
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(AppError::Http { status: 409, .. })) => {
            error.set("It is your only way to sign in. Create a passkey first.".to_owned());
        }
        Some(Err(err)) => error.set(err.friendly_message(FALLBACK)),
        None => {}
    });
    let busy = disconnect.pending();
    let summary = match (connected, enabled) {
        (true, true) if company => "Your company's account. Only it signs you in.",
        (true, true) => "You can use it to sign in.",
        (true, false) => "Turned off by the operators, so you can't sign in with it.",
        (false, _) => "Not connected.",
    };
    view! {
        <div class=Theme::ROW>
            <div class="flex flex-wrap items-center justify-between gap-3">
                <div class="flex min-w-0 items-center space-x-3">
                    <ProviderIcon icon />
                    <div class="min-w-0">
                        <p class="flex flex-wrap items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                            <span class="min-w-0 [overflow-wrap:anywhere]">{label.get_value()}</span>
                            {connected.then(|| view! { <StatusBadge tone=StatusTone::Positive label="Connected" /> })}
                        </p>
                        <p class="text-xs text-gray-500 dark:text-gray-400">{summary}</p>
                        {connection.connected_at.map(|at| view! {
                            <p class="text-xs text-gray-500 dark:text-gray-400">
                                "Connected " <DateTime value=at />
                                {connection.last_used_at.map(|at| view! { ", last used " <DateTime value=at with_time=true /> })}
                            </p>
                        })}
                    </div>
                </div>
                {if company {
                    ().into_any()
                } else if connected {
                    view! {
                        <button type="button" class=DESTRUCTIVE aria-label=format!("Disconnect {}", label.get_value())
                            on:click=move |_| { error.set(String::new()); open.set(true); }>"Disconnect"</button>
                    }.into_any()
                } else {
                    view! {
                        <button type="button" class=SECONDARY aria-label=format!("Connect {}", label.get_value())
                            disabled=move || connect.pending().get()
                            on:click=move |_| { error.set(String::new()); connect.dispatch(provider.get_value()); }>"Connect"</button>
                    }.into_any()
                }}
            </div>
            <Show when=move || !open.get()><FormError id="provider-error" error /></Show>
            <Dialog id="disconnect-provider" title="Disconnect this way to sign in" icon=IconName::Unlink open busy>
                <form class="space-y-4" on:submit=move |ev| {
                    ev.prevent_default();
                    if !busy.get_untracked() { error.set(String::new()); disconnect.dispatch(provider.get_value()); }
                }>
                    <p class="text-sm">{format!("You won't be able to sign in with {} anymore. Your other ways to sign in stay, and you remain signed in.", label.get_value())}</p>
                    <FormError id="disconnect-provider-error" error />
                    <div class="flex flex-wrap justify-end gap-3">
                        <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                        <button type="submit" class=DESTRUCTIVE disabled=move || busy.get()>{move || if busy.get() { "Disconnecting…" } else { "Disconnect" }}</button>
                    </div>
                </form>
            </Dialog>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_hides_no_connected_provider() -> Result<(), serde_json::Error> {
        let list = (0..10)
            .map(|index| {
                serde_json::from_value(serde_json::json!({
                    "provider": index.to_string(), "name": "X", "icon": "", "enabled": true,
                    "connected": index >= 8, "connected_at": null, "last_used_at": null,
                }))
            })
            .collect::<Result<Vec<Connection>, _>>()?;
        let (first, rest) = split(list);
        let ids: Vec<_> = first.iter().map(|one| one.provider.id.as_str()).collect();
        assert_eq!(ids, ["0", "1", "2", "3", "8", "9"]);
        assert_eq!(rest.len(), 4);
        Ok(())
    }
}
