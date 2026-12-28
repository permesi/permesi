//! Operator page for networks that went over a limit: who is blocked, who asked for more,
//! which limits are raised, and which networks are banned. The server decides who may use it and what a change may do; this page
//! shows the state it returns and requests one change at a time.

use super::admin_network_bans::{BanDialog, BannedNetworks};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, DateTime, Icon, IconName, Spinner, StatusBadge, StatusTone, icon_size,
        ui::Dialog,
    },
    features::auth::{
        RequireAdmin, client,
        state::use_auth,
        types::{
            AdminElevateResponse, BlockedNetwork, LimitRequest, NetworkLimitChange, NetworkLimits,
            RaisedLimit,
        },
    },
    routes::oauth::common::{DESTRUCTIVE, INPUT, LABEL, SECONDARY},
};
use leptos::prelude::*;

pub(super) const CARD: &str = "min-w-0 space-y-4 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800";
pub(super) const ROW: &str = "flex flex-wrap items-center justify-between gap-3 py-3";
pub(super) const EMPTY: &str = "text-sm text-gray-500 dark:text-gray-400";
pub(super) const DETAIL: &str = "text-sm text-gray-600 dark:text-gray-300";

/// Colour of the icon beside a section title.
#[derive(Clone, Copy)]
pub(super) enum SectionTone {
    Request,
    Blocked,
    Banned,
    Raised,
}

impl SectionTone {
    const fn classes(self) -> &'static str {
        match self {
            Self::Request => "bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300",
            Self::Blocked => "bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300",
            Self::Banned => "bg-red-50 text-red-700 dark:bg-red-950/60 dark:text-red-300",
            Self::Raised => {
                "bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300"
            }
        }
    }
}

/// Title of one list with its icon and a line that explains it. `id` names the section.
#[component]
pub(super) fn SectionTitle(
    id: &'static str,
    icon: IconName,
    tone: SectionTone,
    title: &'static str,
    description: &'static str,
) -> impl IntoView {
    view! {
        <div class="flex items-center gap-3.5">
            <span class=format!("flex size-10 shrink-0 items-center justify-center rounded-lg {}", tone.classes())>
                <Icon name=icon size=icon_size::CARD />
            </span>
            <div class="min-w-0">
                <h2 id=id class="text-lg font-medium">{title}</h2>
                <p class=EMPTY>{description}</p>
            </div>
        </div>
    }
}

/// Blocked networks, requests and raised limits, for elevated operators.
#[component]
pub(crate) fn AdminNetworkLimitsPage() -> impl IntoView {
    view! { <RequireAdmin children=move || view! { <NetworkLimitsPage /> } /> }
}

/// What every row needs to ask for a change.
#[derive(Clone, Copy)]
pub(super) struct Controls {
    pub(super) busy: Signal<bool>,
    pub(super) change: Callback<NetworkLimitChange>,
    /// Opens the form to raise a limit, filled in for this target.
    raise: Callback<String>,
    /// The same for the form to ban a network.
    ban: Callback<String>,
}

#[component]
fn NetworkLimitsPage() -> impl IntoView {
    let auth = use_auth();
    let error = RwSignal::new(String::new());
    let raise_open = RwSignal::new(false);
    let ban_open = RwSignal::new(false);
    let target = RwSignal::new(String::new());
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
        let used = auth.admin_elevation.get();
        async move {
            let answer = client::admin_network_limits().await;
            if let Err(err) = &answer {
                refused(err, used.as_ref());
            }
            answer
        }
    });
    let change = Action::new_local(move |change: &NetworkLimitChange| {
        let change = change.clone();
        let used = auth.admin_elevation.get_untracked();
        async move { (client::admin_change_network_limits(&change).await, used) }
    });
    Effect::new(move |_| {
        if let Some((result, used)) = change.value().get() {
            match result {
                Ok(_) => {
                    raise_open.set(false);
                    ban_open.set(false);
                }
                Err(err) => {
                    refused(&err, used.as_ref());
                    error.set(change_failed(&err));
                }
            }
            state.refetch();
        }
    });
    let controls = Controls {
        busy: change.pending().into(),
        change: Callback::new(move |request| {
            if !change.pending().get_untracked() {
                error.set(String::new());
                change.dispatch(request);
            }
        }),
        raise: Callback::new(move |network| {
            error.set(String::new());
            target.set(network);
            raise_open.set(true);
        }),
        ban: Callback::new(move |network| {
            error.set(String::new());
            target.set(network);
            ban_open.set(true);
        }),
    };

    view! {
        <section class="space-y-6 text-gray-900 dark:text-white" aria-label="Network limits">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div class="min-w-0 space-y-1">
                    <h1 class="text-2xl font-semibold">"Network limits"</h1>
                    <p class="text-sm text-gray-500 dark:text-gray-400">
                        "Networks that made too many attempts, and limits raised for the ones that need more."
                    </p>
                </div>
                <div class="flex flex-wrap gap-3">
                    <button type="button" class=SECONDARY on:click=move |_| { state.refetch(); }>
                        <Icon name=IconName::Refresh />"Refresh"
                    </button>
                    <button type="button" class=SECONDARY on:click=move |_| controls.raise.run(String::new())>
                        <Icon name=IconName::Raise />"Raise a limit"
                    </button>
                    <button type="button" class=DESTRUCTIVE on:click=move |_| controls.ban.run(String::new())>
                        <Icon name=IconName::Ban />"Ban a network"
                    </button>
                </div>
            </div>
            <div aria-live="polite">
                {move || {
                    let message = error.get();
                    (!message.is_empty() && !raise_open.get() && !ban_open.get())
                        .then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                }}
            </div>
            {move || match state.get() {
                Some(Ok(limits)) => view! { <Lists limits controls /> }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=err.to_string() /> }.into_any(),
                None => view! { <Spinner /> }.into_any(),
            }}
            <RaiseDialog open=raise_open target error controls />
            <BanDialog open=ban_open target error controls />
        </section>
    }
}

fn change_failed(error: &AppError) -> String {
    match error {
        AppError::Http { status: 404, .. } => {
            "This changed in the meantime. The lists show the current state.".to_owned()
        }
        AppError::Http { status: 409, .. } => {
            "Not banned: this covers your own network or the proxy in front of this service, or there are already 1000 bans.".to_owned()
        }
        AppError::Http { status: 422, .. } => {
            "Not accepted. Use an address, a range no wider than /16 (IPv6: /32), or a provider such as AS64500, and give a reason.".to_owned()
        }
        other => other.friendly_message(
            "The change could not be confirmed. Check the state shown here.",
        ),
    }
}

#[component]
fn Lists(limits: NetworkLimits, controls: Controls) -> impl IntoView {
    let NetworkLimits {
        blocked,
        requests,
        raised,
        banned,
    } = limits;
    view! {
        <section id="limit-requests" class=CARD aria-labelledby="limit-requests-heading">
            <SectionTitle id="limit-requests-heading" icon=IconName::Requests tone=SectionTone::Request
                title="Requests"
                description="People who were blocked and asked for a higher limit." />
            {if requests.is_empty() {
                view! { <p class=EMPTY>"Nobody is asking for a higher limit."</p> }.into_any()
            } else {
                view! {
                    <ul class="divide-y divide-gray-200 dark:divide-gray-700">
                        {requests.into_iter().map(|request| view! { <RequestRow request controls /> }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </section>
        <section id="blocked-networks" class=CARD aria-labelledby="blocked-networks-heading">
            <SectionTitle id="blocked-networks-heading" icon=IconName::Blocked tone=SectionTone::Blocked
                title="Blocked networks"
                description="Each further block of the same network lasts longer. Entries disappear after 30 days." />
            {if blocked.is_empty() {
                view! { <p class=EMPTY>"No network went over a limit."</p> }.into_any()
            } else {
                view! {
                    <ul class="divide-y divide-gray-200 dark:divide-gray-700">
                        {blocked.into_iter().map(|network| view! { <BlockedRow network controls /> }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </section>
        <BannedNetworks banned controls />
        <section id="raised-limits" class=CARD aria-labelledby="raised-limits-heading">
            <SectionTitle id="raised-limits-heading" icon=IconName::Raise tone=SectionTone::Raised
                title="Raised limits"
                description="Networks that may make more attempts for a while." />
            {if raised.is_empty() {
                view! { <p class=EMPTY>"Every network has the normal limit."</p> }.into_any()
            } else {
                view! {
                    <ul class="divide-y divide-gray-200 dark:divide-gray-700">
                        {raised.into_iter().map(|limit| view! { <RaisedRow limit controls /> }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </section>
    }
}

/// Country and provider, as far as the proxy reported them.
fn origin(country: Option<String>, asn: Option<i64>) -> Option<String> {
    match (country, asn) {
        (Some(country), Some(asn)) => Some(format!("{country}, AS{asn}")),
        (Some(country), None) => Some(country),
        (None, Some(asn)) => Some(format!("AS{asn}")),
        (None, None) => None,
    }
}

#[component]
fn RequestRow(request: LimitRequest, controls: Controls) -> impl IntoView {
    let network = StoredValue::new(request.network.clone());
    view! {
        <li class=ROW>
            <div class="min-w-0 space-y-1">
                <p class="flex flex-wrap items-center gap-2">
                    <span class="break-all font-mono text-sm font-medium">{request.network}</span>
                    <span class=DETAIL>{origin(request.country, request.asn)}</span>
                </p>
                {request.note.map(|note| view! { <p class="break-words text-sm">"“" {note} "”"</p> })}
                <p class=DETAIL>"Asked " <DateTime value=request.created_at /></p>
            </div>
            <div class="flex flex-wrap gap-2">
                <button type="button" class=SECONDARY disabled=controls.busy
                    on:click=move |_| controls.raise.run(network.get_value())><Icon name=IconName::Raise />"Raise limit"</button>
                <button type="button" class=SECONDARY disabled=controls.busy
                    on:click=move |_| controls.change.run(NetworkLimitChange::Dismiss { network: network.get_value() })><Icon name=IconName::Cancel />"Dismiss"</button>
            </div>
        </li>
    }
}

#[component]
fn BlockedRow(network: BlockedNetwork, controls: Controls) -> impl IntoView {
    let name = StoredValue::new(network.network.clone());
    let action = StoredValue::new(network.action.clone());
    let times = if network.times == 1 {
        "Blocked once".to_owned()
    } else if network.times < 5 {
        format!("Blocked {} times in a row", network.times)
    } else {
        "Blocked 5 times in a row or more".to_owned()
    };
    view! {
        <li class=ROW>
            <div class="min-w-0 space-y-1">
                <p class="flex flex-wrap items-center gap-2">
                    <span class="break-all font-mono text-sm font-medium">{network.network}</span>
                    <span class=DETAIL>{origin(network.country, network.asn)}</span>
                    {if network.blocked {
                        view! { <StatusBadge tone=StatusTone::Danger label="Blocked" /> }.into_any()
                    } else {
                        view! { <StatusBadge tone=StatusTone::Neutral label="Ended" /> }.into_any()
                    }}
                </p>
                <p class=DETAIL>
                    {action_name(&network.action)} ". " {times} ", until "
                    <DateTime value=network.blocked_until />
                </p>
            </div>
            <div class="flex flex-wrap gap-2">
                {network.blocked.then(|| view! {
                    <button type="button" class=SECONDARY disabled=controls.busy
                        on:click=move |_| controls.change.run(NetworkLimitChange::Unblock {
                            network: name.get_value(),
                            action: action.get_value(),
                        })><Icon name=IconName::Check />"Unblock"</button>
                })}
                <button type="button" class=SECONDARY disabled=controls.busy
                    on:click=move |_| controls.raise.run(name.get_value())><Icon name=IconName::Raise />"Raise limit"</button>
                <button type="button" class=DESTRUCTIVE disabled=controls.busy
                    on:click=move |_| controls.ban.run(name.get_value())><Icon name=IconName::Ban />"Ban"</button>
            </div>
        </li>
    }
}

#[component]
fn RaisedRow(limit: RaisedLimit, controls: Controls) -> impl IntoView {
    let target = StoredValue::new(limit.target.clone());
    view! {
        <li class=ROW>
            <div class="min-w-0 space-y-1">
                <p class="flex flex-wrap items-center gap-2">
                    <span class="break-all font-mono text-sm font-medium">{limit.target}</span>
                    <StatusBadge tone=StatusTone::Positive label=format!("{} times the limit", limit.factor) />
                </p>
                <p class="break-words text-sm">{limit.reason}</p>
                <p class=DETAIL>
                    "By " {limit.created_by.unwrap_or_else(|| "a former operator".to_owned())} ", until " <DateTime value=limit.expires_at />
                </p>
            </div>
            <button type="button" class=SECONDARY disabled=controls.busy
                on:click=move |_| controls.change.run(NetworkLimitChange::Remove { target: target.get_value() })><Icon name=IconName::Cancel />"End now"</button>
        </li>
    }
}

fn action_name(action: &str) -> String {
    match action {
        "signup" => "Sign-up",
        "login" => "Password sign-in",
        "passkey_login" => "Passkey sign-in",
        "provider_login" => "Sign-in with a provider",
        "resend_verification" => "Verification mail",
        "password_reset_request" => "Password reset",
        other => other,
    }
    .to_owned()
}

/// Asks whom to raise the limit for, by how much, until when and why.
#[component]
fn RaiseDialog(
    open: RwSignal<bool>,
    target: RwSignal<String>,
    error: RwSignal<String>,
    controls: Controls,
) -> impl IntoView {
    let factor = RwSignal::new("5".to_owned());
    let days = RwSignal::new("30".to_owned());
    let reason = RwSignal::new(String::new());
    Effect::new(move |_| {
        if !open.get() {
            reason.set(String::new());
        }
    });
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let (Ok(factor), Ok(days)) = (factor.get_untracked().parse(), days.get_untracked().parse())
        else {
            return;
        };
        controls.change.run(NetworkLimitChange::Raise {
            target: target.get_untracked().trim().to_owned(),
            factor,
            days,
            reason: reason.get_untracked().trim().to_owned(),
        });
    };
    view! {
        <Dialog id="raise-limit-dialog" title="Raise a limit" open busy=controls.busy>
            <form on:submit=submit class="space-y-4">
                <p class=DETAIL>
                    "This also unblocks the network now. Password guesses per account and mails per day keep their limits."
                </p>
                <div>
                    <label for="raise-target" class=LABEL>"Network or provider"</label>
                    <input id="raise-target" class=INPUT required maxlength="64" autocomplete="off"
                        placeholder="192.0.2.0/24 or AS64500"
                        prop:value=target on:input=move |ev| target.set(event_target_value(&ev)) />
                </div>
                <div class="grid gap-4 sm:grid-cols-2">
                    <div>
                        <label for="raise-factor" class=LABEL>"New limit"</label>
                        <select id="raise-factor" class=INPUT prop:value=factor
                            on:change=move |ev| factor.set(event_target_value(&ev))>
                            <option value="2">"2 times"</option>
                            <option value="5" selected>"5 times"</option>
                            <option value="10">"10 times"</option>
                        </select>
                    </div>
                    <div>
                        <label for="raise-days" class=LABEL>"For"</label>
                        <select id="raise-days" class=INPUT prop:value=days
                            on:change=move |ev| days.set(event_target_value(&ev))>
                            <option value="1">"1 day"</option>
                            <option value="7">"7 days"</option>
                            <option value="30" selected>"30 days"</option>
                            <option value="365">"1 year"</option>
                        </select>
                    </div>
                </div>
                <div>
                    <label for="raise-reason" class=LABEL>"Reason"</label>
                    <input id="raise-reason" class=INPUT required maxlength="200"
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
                    <button type="submit" class=SECONDARY disabled=controls.busy>
                        <Icon name=IconName::Raise />
                        {move || if controls.busy.get() { "Raising…" } else { "Raise limit" }}
                    </button>
                </div>
            </form>
        </Dialog>
    }
}
