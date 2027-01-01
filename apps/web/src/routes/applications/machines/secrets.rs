//! The secrets of a machine and the networks that used them.
//!
//! Flow Overview: a new secret takes the place of the current one, which goes on working for the
//! chosen time so that the program can be changed without a gap. The request names the secret that
//! this page showed; if another operator was faster, the server refuses. The new text lives only
//! in the open dialog. It is never part of an action result; closing and leaving for another site drop it.

use super::{
    LAST_TOKEN, LastUsed, machine_error,
    reading::{LostAnswer, Place, Reading, UnknownStatus},
    reveal::{Guard, SecretHeading, SecretNotes, SecretValue},
    unanswered,
};
use crate::{
    app_lib::AppError,
    components::{
        Button, CopyValue, DateTime, IconName, MetaItem, StatusBadge, StatusTone, ui::Dialog,
    },
    features::{
        machines::{
            client,
            types::{
                CreateMachineSecretRequest, IssuedMachineSecret, MachineDetail, MachineSecret,
                SecretState, SeenFrom,
            },
        },
        oauth::paths::ApplicationPaths,
    },
    routes::oauth::{
        common::{CARD, DESTRUCTIVE, FormError, INPUT, LABEL, SECONDARY, forget},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use js_sys::Date;
use leptos::prelude::*;
use wasm_bindgen::JsValue;

/// A day is enough to change most programs and short enough for a secret that may be known.
const KEEP_DEFAULT: u32 = 24 * 60 * 60;
/// How long the old secret can go on working, within what the server allows.
const KEEP_OLD: [(u32, &str); 4] = [
    (15 * 60, "15 minutes"),
    (60 * 60, "1 hour"),
    (KEEP_DEFAULT, "24 hours"),
    (7 * 24 * 60 * 60, "7 days"),
];

/// Uses the clock of this computer. The server decides what still works.
fn state(secret: &MachineSecret) -> SecretState {
    secret.state(|end| Date::new(&JsValue::from_str(end)).get_time() <= Date::now())
}

/// Enough of an ID to tell secrets apart in a list.
fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

#[component]
pub(super) fn MachineSecrets(
    paths: StoredValue<ApplicationPaths>,
    reading: Reading,
    stopped: Memo<bool>,
) -> impl IntoView {
    let (detail, reload) = (reading.detail, reading.reload);
    let new_open = RwSignal::new(false);
    let ending = RwSignal::new(None::<String>);
    let end_open = RwSignal::new(false);
    let end = Callback::new(move |id: String| {
        ending.set(Some(id));
        end_open.set(true);
    });
    // Only the server knows whether the time of a secret is over, so one that nobody ended can always
    // be ended here. That also ends what it got before its time was over.
    let split = Memo::new(move |_| {
        detail.with(|detail| {
            detail
                .secrets
                .iter()
                .cloned()
                .partition::<Vec<_>, _>(|secret| secret.revoked_at.is_none())
        })
    });
    let working =
        move || split.with(|(open, _)| open.iter().filter(|secret| state(secret).works()).count());
    let heading = NodeRef::<leptos::html::H3>::new();
    view! { <section class=format!("space-y-4 {CARD}") aria-labelledby="machine-secrets-heading">
        <h3 id="machine-secrets-heading" node_ref=heading tabindex="-1" class="text-lg outline-none font-medium">"Secrets"</h3>
        <p class="text-sm text-gray-500 dark:text-gray-400">"The machine signs in with its ID and a secret. A secret is shown once. It works until you end it, or until its time is over after you create a new one."</p>
        <Show when=move || working() == 0>
            <p class="text-sm">{move || if stopped.get() {
                "No secret works, because the machine is stopped."
            } else {
                "No secret works. Create one, or the machine gets no tokens."
            }}</p>
        </Show>
        {move || split.with(|(open, _)| !open.is_empty()).then(|| view! {
            <ul aria-label="Secrets" class="divide-y divide-gray-200 dark:divide-gray-700">
                {split.with(|(open, _)| open.clone()).into_iter().map(|secret| view! { <SecretRow secret end=Some(end) reading /> }).collect_view()}
            </ul>
        })}
        <LostAnswer id="machine-secrets-error" reading place=Place::Secrets />
        <Button disabled=stopped on_click=move |_| { reading.begin(); new_open.set(true); }>"Create a new secret"</Button>
        <Show when=move || stopped.get()><p class="text-sm text-gray-600 dark:text-gray-300">"Start the machine before you create a secret."</p></Show>
        <Show when=move || { working() > 1 }>
            <p class="text-sm text-gray-600 dark:text-gray-300">"Two secrets can work at the same time. To tell them apart, look at when each was created and last used. End the old one when the machine uses the new one, or wait until its time is over. If nobody saved the new one, end the new one and create another."</p>
        </Show>
        {move || {
            let over = split.with(|(_, over)| over.clone());
            (!over.is_empty()).then(|| view! {
                <details class="rounded-lg border border-gray-200 dark:border-gray-700">
                    <summary class="cursor-pointer rounded-lg px-4 py-3 text-sm font-medium hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:hover:bg-gray-700">{format!("Ended secrets ({})", over.len())}</summary>
                    <ul aria-label="Ended secrets" class="divide-y divide-gray-200 border-t border-gray-200 px-4 dark:divide-gray-700 dark:border-gray-700">
                        {over.into_iter().map(|secret| view! { <SecretRow secret end=None reading /> }).collect_view()}
                    </ul>
                </details>
            })
        }}
        <NewSecretDialog paths detail open=new_open reload />
        <EndSecretDialog paths reading open=end_open ending heading />
    </section> }
}

/// One secret, with a button for one that nobody ended.
#[component]
fn SecretRow(
    secret: MachineSecret,
    end: Option<Callback<String>>,
    reading: Reading,
) -> impl IntoView {
    let state = state(&secret);
    let tone = match state {
        SecretState::Current => StatusTone::Positive,
        SecretState::Old => StatusTone::Warning,
        SecretState::Expired | SecretState::Ended => StatusTone::Neutral,
    };
    let id = StoredValue::new(secret.id.clone());
    let over = secret.revoked_at.or(secret.expires_at);
    let (icon, label) = match state {
        SecretState::Current | SecretState::Old => (IconName::Clock, "Works until"),
        SecretState::Expired => (IconName::Clock, "Time was over"),
        SecretState::Ended => (IconName::Ban, "Ended"),
    };
    view! { <li class="min-w-0 space-y-3 py-4">
        {move || if reading.uncertain() && state != SecretState::Ended {
            view! { <UnknownStatus /> }.into_any()
        } else {
            view! { <StatusBadge tone label=state.label() /> }.into_any()
        }}
        <dl>
            <MetaItem icon=IconName::Identifier label="Secret ID"><CopyValue value=secret.id label="secret ID" compact=true /></MetaItem>
            <MetaItem icon=IconName::Calendar label="Created"><DateTime value=secret.created_at /></MetaItem>
            <MetaItem icon=IconName::Health label="Last used"><LastUsed at=secret.last_used_at /></MetaItem>
            {over.map(|at| view! { <MetaItem icon label><DateTime value=at /></MetaItem> })}
        </dl>
        {end.map(|end| view! {
            <button type="button" class=DESTRUCTIVE aria-label=format!("End secret {}", short(&id.get_value())) on:click=move |_| end.run(id.get_value())>"End secret"</button>
        })}
    </li> }
}

/// What the answer to a request changes in the dialog.
#[derive(Clone, Copy)]
struct State {
    issued: RwSignal<Option<IssuedMachineSecret>>,
    open: RwSignal<bool>,
    reauth: RwSignal<bool>,
    error: RwSignal<String>,
    reload: Callback<()>,
}

/// Sends one request and never repeats it, because each one makes another secret.
async fn issue_once(
    paths: &ApplicationPaths,
    id: &str,
    request: &CreateMachineSecretRequest,
    state: State,
) {
    match client::create_secret(paths, id, request).await {
        Ok(secret) => {
            state.issued.try_set(Some(secret));
        }
        Err(err) if needs_reauthentication(&err) => {
            state.open.try_set(false);
            state.reauth.try_set(true);
            return;
        }
        Err(err) if unanswered(&err) => {
            state.error.try_set("No answer arrived. Close this window and look at the secrets: if there is a new one that you did not see, end it and create another.".to_owned());
        }
        Err(err) => {
            state.error.try_set(machine_error(&err));
        }
    }
    state.reload.try_run(());
}

#[component]
fn NewSecretDialog(
    paths: StoredValue<ApplicationPaths>,
    detail: RwSignal<MachineDetail>,
    open: RwSignal<bool>,
    reload: Callback<()>,
) -> impl IntoView {
    let issued = RwSignal::new(None::<IssuedMachineSecret>);
    let reauth = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let keep = RwSignal::new(KEEP_DEFAULT);
    // The secret that the operator saw when the dialog opened.
    let expected = RwSignal::new(None::<String>);
    let state = State {
        issued,
        open,
        reauth,
        error,
        reload,
    };
    Effect::new(move |_| {
        if open.get() {
            expected.set(detail.with_untracked(MachineDetail::current_secret));
        } else {
            issued.set(None);
            error.set(String::new());
        }
    });
    on_cleanup(move || {
        forget(&issued);
    });
    let create = Action::new_local(move |request: &CreateMachineSecretRequest| {
        let request = request.clone();
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        async move { issue_once(&paths, &id, &request, state).await }
    });
    let guard = Guard::new(issued, open);
    let busy = create.pending();
    // After an error the page may have been out of date, so the dialog has to be opened again.
    let blocked = Signal::derive(move || busy.get() || !error.with(String::is_empty));
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if blocked.get_untracked() {
            return;
        }
        create.dispatch(CreateMachineSecretRequest {
            expected_current: expected.get_untracked(),
            keep_old_seconds: keep.get_untracked(),
        });
    };
    view! {
        <Dialog id="new-machine-secret" title="Create a new secret" icon=IconName::Credentials open busy leave=guard.leave(issued)>
            <Show when=move || issued.with(Option::is_some) fallback=move || view! {
                <form class="space-y-4" on:submit=submit>
                    <Show when=move || expected.with(Option::is_some) fallback=|| view! {
                        <p class="text-sm">"The machine can get tokens with it at once."</p>
                    }>
                        <p class="text-sm">"The current secret becomes the old one and still works for some time. Put the new one into the settings of the program before that time is over."</p>
                        <div>
                            <label for="keep-old-secret" class=LABEL>"The old secret still works for"</label>
                            <select id="keep-old-secret" class=format!("cursor-pointer {INPUT}") disabled=move || busy.get() aria-describedby="keep-old-secret-help"
                                on:change=move |ev| keep.set(event_target_value(&ev).parse().unwrap_or(KEEP_DEFAULT))>
                                {KEEP_OLD.into_iter().map(|(seconds, label)| view! { <option value=seconds.to_string() selected=move || keep.get() == seconds>{label}</option> }).collect_view()}
                            </select>
                            <p id="keep-old-secret-help" class="mt-1 text-xs text-gray-500 dark:text-gray-400">"If somebody else may know it, end it right after this."</p>
                        </div>
                    </Show>
                    <FormError id="new-machine-secret-error" error />
                    <div class="flex flex-wrap justify-end gap-3">
                        <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                        <Button button_type="submit" disabled=blocked>{move || if busy.get() { "Creating…" } else { "Create secret" }}</Button>
                    </div>
                </form>
            }>
                {move || issued.get().map(|value| view! { <NewSecret value guard /> })}
                <div class="mt-4 flex justify-end"><Button on_click=move |_| open.set(false)>"I saved the secret"</Button></div>
            </Show>
        </Dialog>
        <ReauthenticateDialog id="new-machine-secret-reauth" error_id="new-machine-secret-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}

/// The only view of a new secret.
#[component]
fn NewSecret(value: IssuedMachineSecret, guard: Guard) -> impl IntoView {
    let until = value.previous.and_then(|previous| previous.expires_at);
    view! { <div class="space-y-4">
        <SecretHeading text="The new secret" />
        <SecretValue value=value.client_secret guard />
        {until.map(|until| view! { <p class="text-sm">"The old secret works until "<strong><DateTime value=until /></strong>"."</p> })}
        <SecretNotes guard />
    </div> }
}

#[component]
fn EndSecretDialog(
    paths: StoredValue<ApplicationPaths>,
    reading: Reading,
    open: RwSignal<bool>,
    ending: RwSignal<Option<String>>,
    heading: NodeRef<leptos::html::H3>,
) -> impl IntoView {
    let detail = reading.detail;
    let error = RwSignal::new(String::new());
    Effect::new(move |_| {
        if open.get() {
            error.set(String::new());
            reading.begin();
        }
    });
    let end = Action::new_local(move |secret: &String| {
        let paths = paths.get_value();
        let id = detail.with_untracked(|detail| detail.machine.id.clone());
        let secret = secret.clone();
        async move { client::end_secret(&paths, &id, &secret).await }
    });
    // The button that opened the dialog goes away with the secret, so the focus moves to the heading.
    let close = move || {
        open.set(false);
        request_animation_frame(move || {
            if let Some(heading) = heading.get_untracked() {
                let _ = heading.focus();
            }
        });
    };
    Effect::new(move |_| {
        if let Some(result) = end.value().get() {
            match result {
                Ok(()) => close(),
                Err(err) if unanswered(&err) => {
                    close();
                    reading.lose(Place::Secrets);
                    return;
                }
                // Somebody else ended or deleted it: the page shows what is left.
                Err(AppError::Http { status: 404, .. }) => {
                    error.set("This secret or machine does not exist any more.".to_owned());
                }
                Err(err) => error.set(machine_error(&err)),
            }
            reading.reload.run(());
        }
    });
    let busy = end.pending();
    let current = move || {
        ending.get().is_some() && ending.get() == detail.with(MachineDetail::current_secret)
    };
    view! {
        <Dialog id="end-machine-secret" title="End secret" icon=IconName::Ban open busy>
            <p class="mb-3 text-sm">{move || if current() {
                "This is the current secret. The machine gets no tokens with it any more and needs a new one."
            } else {
                "The machine gets no tokens with this secret any more."
            }}" "{LAST_TOKEN}" This can't be undone."</p>
            {move || ending.get().map(|id| view! { <code class="block break-all text-sm">{id}</code> })}
            <div class="mt-3"><FormError id="end-machine-secret-error" error /></div>
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get() on:click=move |_| {
                    if busy.get_untracked() { return; }
                    if let Some(id) = ending.get_untracked() { error.set(String::new()); end.dispatch(id); }
                }>{move || if busy.get() { "Ending…" } else { "End secret" }}</button>
            </div>
        </Dialog>
    }
}

/// Where the secrets were used, so that an unknown place stands out.
#[component]
pub(super) fn MachineNetworks(detail: RwSignal<MachineDetail>) -> impl IntoView {
    let networks = Memo::new(move |_| detail.with(|detail| detail.seen_from.clone()));
    let label = move |id: &str| {
        let state = detail.with(|detail| {
            detail
                .secrets
                .iter()
                .find(|secret| secret.id == id)
                .map(|secret| state(secret).label())
        });
        format!(
            "{} secret {}",
            state.unwrap_or(SecretState::Ended.label()),
            short(id)
        )
    };
    view! { <section class=format!("space-y-3 {CARD}") aria-labelledby="machine-networks-heading">
        <h3 id="machine-networks-heading" class="text-lg font-medium">"Used from"</h3>
        <p class="text-sm text-gray-500 dark:text-gray-400">"Networks that got a token with a secret of this machine in the last 30 days. If you don't know one, stop the machine."</p>
        {move || {
            let networks = networks.get();
            if networks.is_empty() {
                view! { <p class="text-sm">"No network got a token in the last 30 days."</p> }.into_any()
            } else {
                view! { <ul aria-label="Networks" class="divide-y divide-gray-200 dark:divide-gray-700">
                    {networks.into_iter().map(|seen| { let secret = label(&seen.secret_id); view! { <NetworkRow seen secret /> } }).collect_view()}
                </ul> }.into_any()
            }
        }}
    </section> }
}

#[component]
fn NetworkRow(seen: SeenFrom, secret: String) -> impl IntoView {
    let tokens = if seen.times == 1 {
        "1 token".to_owned()
    } else {
        format!("{} tokens", seen.times)
    };
    view! { <li class="flex min-w-0 flex-wrap items-start justify-between gap-x-6 gap-y-1 py-3 text-sm">
        <div class="min-w-0">
            <p class="break-all font-mono">{seen.network.unwrap_or_else(|| "Unknown network".to_owned())}</p>
            <p class="text-xs text-gray-500 dark:text-gray-400">{format!("{secret}, {tokens}")}</p>
        </div>
        <p class="text-xs text-gray-500 dark:text-gray-400"><span class="block">"Last: "<DateTime value=seen.last_seen /></span><span class="block">"First: "<DateTime value=seen.first_seen /></span></p>
    </li> }
}
