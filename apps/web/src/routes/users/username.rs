//! Operator card for one account's username: show it and withdraw it. The server decides who
//! may do this; the card only shows and requests a state.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, DateTime, EmptyValue, IconName, MetaItem, Spinner, ui::Dialog},
    features::{
        auth::state::use_auth,
        users::{
            client,
            types::{HeldFor, UsernameModeration, WithdrawUsernameRequest, WithdrawalReason},
        },
    },
    routes::oauth::common::{DESTRUCTIVE, INPUT, SECONDARY},
};
use leptos::prelude::*;

const REASONS: [(WithdrawalReason, &str, &str); 5] = [
    (
        WithdrawalReason::Impersonation,
        "impersonation",
        "Impersonation",
    ),
    (WithdrawalReason::Trademark, "trademark", "Trademark"),
    (WithdrawalReason::Offensive, "offensive", "Offensive name"),
    (
        WithdrawalReason::Policy,
        "policy",
        "Not allowed on this server",
    ),
    (WithdrawalReason::Other, "other", "Other"),
];
const DEFAULT_HOLD_DAYS: &str = "90";

fn reason_label(value: &str) -> String {
    REASONS
        .iter()
        .find(|(_, key, _)| *key == value)
        .map_or(value, |(_, _, label)| label)
        .to_owned()
}

/// Whole days the server accepts for a hold.
fn parse_hold_days(value: &str) -> Option<u16> {
    value.trim().parse().ok().filter(|days| *days <= 365)
}

/// Shows an account's username and lets an elevated operator withdraw it. The request names
/// the username and profile version shown here, so the server refuses it when either has
/// changed since.
#[component]
pub(super) fn UsernameCard(user_id: String) -> impl IntoView {
    let auth = use_auth();
    // Each request owns the ID: a refusal replaces the page while requests are still running.
    let read_id = user_id.clone();
    let own_account = auth
        .session
        .get_untracked()
        .is_some_and(|session| session.user_id == user_id);
    let open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let state = LocalResource::new(move || {
        let used = auth.admin_elevation.get();
        let id = read_id.clone();
        async move {
            let answer = client::username_moderation(&id).await;
            if let Err(err) = &answer {
                super::elevation_refused(auth, err, used.as_ref());
            }
            answer
        }
    });
    let change = Action::new_local(move |request: &WithdrawUsernameRequest| {
        let request = request.clone();
        let used = auth.admin_elevation.get_untracked();
        let id = user_id.clone();
        async move {
            let answer = client::withdraw_username(&id, &request).await;
            (answer.map(|_| ()), used)
        }
    });
    Effect::new(move |_| {
        if let Some((result, used)) = change.value().get() {
            // A refusal replaces the whole page, so nothing here may be touched after it.
            if let Err(err) = &result
                && super::elevation_refused(auth, err, used.as_ref())
            {
                return;
            }
            open.set(false);
            if let Err(err) = result {
                error.set(match err {
                    AppError::Http { status: 409, .. } => {
                        "Nothing was changed: the username or the profile is no longer the one that was shown.".to_owned()
                    }
                    err => err.friendly_message(
                        "The change could not be confirmed. Check the state shown here.",
                    ),
                });
            }
            state.refetch();
        }
    });
    let request = Callback::new(move |request: WithdrawUsernameRequest| {
        if !change.pending().get_untracked() {
            error.set(String::new());
            change.dispatch(request);
        }
    });

    view! {
        <section id="user-username" aria-labelledby="user-username-heading"
            class="min-w-0 rounded-lg border border-gray-200 bg-white shadow-sm dark:border-gray-700 dark:bg-gray-800">
            <h2 id="user-username-heading" class="border-b border-gray-100 bg-gray-50/50 px-6 py-4 text-sm font-semibold text-gray-900 dark:border-gray-700 dark:bg-gray-900/20 dark:text-white">
                "Username"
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
                        <Alert kind=AlertKind::Error message=err.friendly_message("The username's state could not be read.") />
                    }.into_any(),
                    Some(Ok(value)) => view! {
                        <UsernameFacts value=value.clone() />
                        <WithdrawControls value own_account open busy=change.pending() request />
                    }.into_any(),
                }}
            </div>
        </section>
    }
}

/// The current username and the newest withdrawal.
#[component]
fn UsernameFacts(value: UsernameModeration) -> impl IntoView {
    let last = value.last_withdrawal.map(|last| {
        let claimable = match last.held_for {
            Some(HeldFor::PreviousHolder) => " (this account may claim it again)",
            Some(HeldFor::Nobody) => " (nobody may claim it)",
            None => "",
        };
        view! {
            <MetaItem icon=IconName::Calendar label="Last withdrawn">
                <span class="break-all">{last.username}</span>", "
                <DateTime value=last.withdrawn_at with_time=true />
            </MetaItem>
            <MetaItem icon=IconName::Warning label="Reason">{reason_label(&last.reason)}</MetaItem>
            {last.held_until.map(|until| view! {
                <MetaItem icon=IconName::Shield label="Held until">
                    <DateTime value=until with_time=true />{claimable}
                </MetaItem>
            })}
        }
    });
    view! {
        <dl>
            <MetaItem icon=IconName::Account label="Username">
                {value.username.map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}
            </MetaItem>
            {last}
        </dl>
    }
}

/// The withdraw button and its dialog, only where there is a username to withdraw.
#[component]
fn WithdrawControls(
    value: UsernameModeration,
    /// The server refuses every change to the operator's own account.
    own_account: bool,
    open: RwSignal<bool>,
    #[prop(into)] busy: Signal<bool>,
    request: Callback<WithdrawUsernameRequest>,
) -> impl IntoView {
    value
        .username
        .zip(value.profile_version)
        .map(|(username, profile_version)| {
            if own_account {
                return view! {
                    <p class="text-sm text-gray-600 dark:text-gray-300">
                        "This is your own account. Another operator has to change this."
                    </p>
                }
                .into_any();
            }
            view! {
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get()
                    on:click=move |_| open.set(true)>
                    "Withdraw username"
                </button>
                <WithdrawDialog username profile_version open busy request />
            }
            .into_any()
        })
}

/// Asks for the reason, the length of the hold and whether the account may claim it again.
#[component]
fn WithdrawDialog(
    username: String,
    profile_version: i64,
    open: RwSignal<bool>,
    busy: Signal<bool>,
    request: Callback<WithdrawUsernameRequest>,
) -> impl IntoView {
    let reason = RwSignal::new(None::<WithdrawalReason>);
    let hold_days = RwSignal::new(DEFAULT_HOLD_DAYS.to_owned());
    let may_reclaim = RwSignal::new(false);
    Effect::new(move |_| {
        if open.get() {
            reason.set(None);
            hold_days.set(DEFAULT_HOLD_DAYS.to_owned());
            may_reclaim.set(false);
        }
    });
    let shown = username.clone();
    let username = StoredValue::new(username);
    let chosen = move || {
        Some(WithdrawUsernameRequest {
            username: username.get_value(),
            profile_version,
            reason: reason.get()?,
            hold_days: parse_hold_days(&hold_days.get())?,
            held_for: if may_reclaim.get() {
                HeldFor::PreviousHolder
            } else {
                HeldFor::Nobody
            },
        })
    };
    view! {
        <Dialog id="withdraw-username-dialog" title="Withdraw username" open busy>
            // Built for each opening, so a cancelled choice is never still there next time.
            {move || open.get().then(|| view! {
            <div class="space-y-4 text-sm text-gray-700 dark:text-gray-200">
                <p>
                    "The account loses the username "
                    <strong class="break-all">{shown.clone()}</strong>
                    " now. Its profile stays reachable by its public ID, the person can still sign in, and nothing else changes. Cached pages can show the old name for up to a minute."
                </p>
                <div class="space-y-2">
                    <label for="withdraw-username-reason" class="block font-medium text-gray-900 dark:text-white">"Reason"</label>
                    <select id="withdraw-username-reason" class=format!("cursor-pointer {INPUT}")
                        on:change=move |ev| {
                            let chosen = event_target_value(&ev);
                            reason.set(REASONS.iter().find(|(_, key, _)| *key == chosen).map(|(reason, _, _)| *reason));
                        }>
                        <option value="">"Select a reason..."</option>
                        {REASONS.iter().map(|(_, key, label)| view! { <option value=*key>{*label}</option> }).collect_view()}
                    </select>
                </div>
                <div class="space-y-2">
                    <label for="withdraw-username-days" class="block font-medium text-gray-900 dark:text-white">"Days to hold the name"</label>
                    <input id="withdraw-username-days" type="number" min="0" max="365" step="1" class=INPUT
                        aria-describedby="withdraw-username-days-help"
                        prop:value=move || hold_days.get()
                        on:input=move |ev| hold_days.set(event_target_value(&ev)) />
                    <p id="withdraw-username-days-help" class="text-xs text-gray-500 dark:text-gray-400">
                        "From 0 to 365. Afterwards, or at once with 0, anyone can claim the name, this account included."
                    </p>
                </div>
                <label class="flex cursor-pointer items-start gap-2">
                    <input id="withdraw-username-reclaim" type="checkbox" class="mt-0.5 cursor-pointer"
                        on:change=move |ev| may_reclaim.set(event_target_checked(&ev)) />
                    <span>"Let this account claim the name again during the hold."</span>
                </label>
            </div>
            })}
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get()
                    on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get() || chosen().is_none()
                    on:click=move |_| if let Some(body) = untrack(chosen) { request.run(body); }>
                    {move || if busy.get() { "Saving…" } else { "Withdraw username" }}
                </button>
            </div>
        </Dialog>
    }
}

#[cfg(test)]
mod tests {
    use super::parse_hold_days;

    #[test]
    fn hold_days_accept_only_what_the_server_accepts() {
        for (value, expected) in [
            ("0", Some(0)),
            (" 90 ", Some(90)),
            ("365", Some(365)),
            ("366", None),
            ("-1", None),
            ("1.5", None),
            ("", None),
        ] {
            assert_eq!(parse_hold_days(value), expected, "{value:?}");
        }
    }
}
