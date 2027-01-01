//! Confidential credential management with ephemeral one-time disclosure.
//!
//! Flow Overview: load server metadata, confirm an explicit creation/rotation/revocation,
//! then refresh metadata. Plaintext lives only in the mounted reveal dialog; action
//! results contain no secret. Dismissal/navigation clears disclosure, also before the browser
//! keeps the page for its Back button. Failed issuance
//! refreshes metadata and offers recovery without an automatic mutation retry.

use super::{
    common::{CARD, DESTRUCTIVE, FormError, SECONDARY, error_message, forget, on_page_hidden},
    reauth::{ReauthenticateDialog, needs_reauthentication},
};
use crate::{
    app_lib::AppError,
    components::{Button, CopyValue, DateTime, Icon, IconName, MetaItem, icon_size, ui::Dialog},
    features::oauth::{
        client,
        paths::ApplicationPaths,
        types::{ClientResponse, IssuedSecret},
    },
};
use leptos::prelude::*;

/// Renders secret metadata and explicit mutations; the server checks each one.
#[component]
pub(super) fn CredentialSection(
    paths: ApplicationPaths,
    registration: RwSignal<ClientResponse>,
) -> impl IntoView {
    let paths = StoredValue::new(paths);
    let client_id = StoredValue::new(registration.get_untracked().client_id);
    let refresh = RwSignal::new(0u64);
    let metadata = LocalResource::new(move || {
        refresh.get();
        let _ = registration.get();
        let paths = paths.get_value();
        let id = client_id.get_value();
        async move { client::list_secrets(&paths, &id).await }
    });
    let open = RwSignal::new(false);
    let secret = RwSignal::new(None::<IssuedSecret>);
    let error = RwSignal::new(String::new());
    let reauth = RwSignal::new(false);
    // None creates; Some(current ID) rotates. Plaintext never enters an Action result.
    let expected = RwSignal::new(None::<String>);
    let state = IssueState {
        open,
        secret,
        error,
        reauth,
        refresh,
    };
    let issue = Action::new_local(move |current: &Option<String>| {
        let paths = paths.get_value();
        let id = client_id.get_value();
        let current = current.clone();
        async move { issue_once(&paths, &id, current, state).await }
    });
    let revoke_open = RwSignal::new(false);
    let revoke_id = RwSignal::new(String::new());
    let revoke_error = RwSignal::new(String::new());
    let revoke = Action::new_local(move |id: &String| {
        let paths = paths.get_value();
        let client = client_id.get_value();
        let id = id.clone();
        async move { client::revoke_secret(&paths, &client, &id).await }
    });
    watch_revocation(revoke, revoke_open, revoke_error, refresh);
    Effect::new(move |_| {
        if !open.get() {
            secret.set(None);
            issue.value().set(None);
        }
    });
    on_cleanup(move || {
        forget(&secret);
        forget(&issue.value());
    });
    on_page_hidden(move || state.drop_secret());
    let busy = Signal::derive(move || issue.pending().get() || revoke.pending().get());
    view! { <section class=CARD aria-labelledby="credential-heading">
        <h3 id="credential-heading" class="mb-3 text-lg font-medium">"Client secrets"</h3>
        <p class="mb-4 text-sm text-gray-500 dark:text-gray-400">"Secrets are shown once. Rotation temporarily keeps the previous secret valid until its displayed deadline. Revocation takes effect when the request succeeds."</p>
        <Suspense fallback=|| view! { <p>"Loading credential metadata…"</p> }>
        {move || match metadata.get() {
            Some(Ok(rows)) => {
                let current = rows.iter().find(|value| value.expires_at.is_none()).map(|value| value.id.clone());
                let rotating = rows.iter().any(|value| value.expires_at.is_some());
                let current = StoredValue::new(current);
                let empty = rows.is_empty();
                view! { <div class="space-y-3">
                    <Show when=move || empty><p>"No usable client secrets."</p></Show>
                    <ul class="space-y-3">{rows.into_iter().map(|value| {
                        let id = StoredValue::new(value.id.clone());
                        let is_retiring = value.expires_at.is_some();
                        let status_class = if is_retiring {
                            "inline-flex items-center rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-900 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200"
                        } else {
                            "inline-flex items-center rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
                        };
                        view! { <li class="min-w-0 space-y-2 border-b border-gray-200 py-3 last:border-0 dark:border-gray-700">
                            <p class=status_class>{if is_retiring { "Retiring" } else { "Current" }}</p>
                            <dl>
                                <MetaItem icon=IconName::Identifier label="Credential ID"><CopyValue value=value.id.clone() label="credential ID" compact=true /></MetaItem>
                                <MetaItem icon=IconName::Calendar label="Created"><DateTime value=value.created_at.clone() /></MetaItem>
                                {value.expires_at.clone().map(|deadline| view! { <MetaItem icon=IconName::Clock label="Valid until"><DateTime value=deadline /></MetaItem> })}
                            </dl>
                            <button class=DESTRUCTIVE type="button" disabled=busy on:click=move |_| { revoke_id.set(id.get_value()); revoke_error.set(String::new()); revoke_open.set(true); }>"Revoke Secret"</button>
                        </li> }
                    }).collect_view()}</ul>
                    <Button disabled=Signal::derive(move || busy.get() || registration.get().disabled_at.is_some() || (current.get_value().is_some() && rotating)) on_click=move |_| {
                        expected.set(current.get_value()); error.set(String::new()); secret.set(None); issue.value().set(None); open.set(true);
                    }>{if current.get_value().is_some() { "Rotate Secret" } else { "Create Secret" }}</Button>
                    <Show when=move || rotating><p class="text-sm">"Another rotation is unavailable until the retiring secret expires or is revoked."</p></Show>
                </div> }.into_any()
            },
            Some(Err(err)) => view! { <p class="text-sm text-red-600">{error_message(&err)}</p> }.into_any(),
            None => view! { <p>"Loading credential metadata…"</p> }.into_any(),
        }}</Suspense>
        <div class="mt-4">
            <button type="button" class=SECONDARY disabled=busy on:click=move |_| refresh.update(|version| *version += 1)><Icon name=IconName::Refresh size=icon_size::INLINE class="text-gray-400 dark:text-gray-500" />"Refresh Secret Metadata"</button>
        </div>
        <IssueSecretDialog open=open secret=secret error=error expected=expected issue=issue />
        <ReauthenticateDialog id="credential-reauth" error_id="credential-reauth-error" open=reauth verified=move |()| open.set(true) />
        <RevokeSecretDialog open=revoke_open revoke_id=revoke_id error=revoke_error revoke=revoke />
    </section> }
}

/// Confirms secret creation/rotation and owns the ephemeral one-time plaintext reveal.
#[component]
fn IssueSecretDialog(
    open: RwSignal<bool>,
    secret: RwSignal<Option<IssuedSecret>>,
    error: RwSignal<String>,
    expected: RwSignal<Option<String>>,
    issue: Action<Option<String>, ()>,
) -> impl IntoView {
    view! {
        <Dialog id="client-secret-issue" title="Issue client secret" open=open busy=issue.pending()>
            <Show when=move || secret.get().is_some() fallback=move || view! {
                <p class="mb-4 text-sm">"Create a new secret? Save it securely when shown. A replacement retires the current secret using the configured overlap."</p>
                <FormError id="credential-error" error=error />
                <div class="mt-4 flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || issue.pending().get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <Button disabled=Signal::derive(move || issue.pending().get() || !error.get().is_empty()) on_click=move |_| { if !issue.pending().get_untracked() { issue.dispatch(expected.get_untracked()); } }>{move || if issue.pending().get() { "Issuing…" } else { "Confirm Issuance" }}</Button>
                </div>
            }>
                {move || secret.get().map(|value| view! { <SecretReveal value=value.client_secret /> })}
                <p class="my-4 text-sm">"This secret cannot be retrieved again. Store it securely before closing."</p>
                <Button on_click=move |_| open.set(false)>"I saved the secret"</Button>
            </Show>
        </Dialog>
    }
}

/// Confirms permanent revocation of one specific credential identifier.
#[component]
fn RevokeSecretDialog(
    open: RwSignal<bool>,
    revoke_id: RwSignal<String>,
    error: RwSignal<String>,
    revoke: Action<String, Result<(), AppError>>,
) -> impl IntoView {
    view! {
        <Dialog id="client-secret-revoke" title="Revoke client secret" open=open busy=revoke.pending()>
            <p class="mb-4 text-sm">"Revoke this secret? Applications using it will need another valid secret."</p>
            {move || view! { <CopyValue value=revoke_id.get() label="credential ID" compact=true /> }}
            <FormError id="credential-revoke-error" error=error />
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || revoke.pending().get() on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=DESTRUCTIVE disabled=move || revoke.pending().get() on:click=move |_| { if !revoke.pending().get_untracked() { revoke.dispatch(revoke_id.get_untracked()); } }>{move || if revoke.pending().get() { "Revoking…" } else { "Confirm Revocation" }}</button>
            </div>
        </Dialog>
    }
}

/// Refreshes secret metadata after a revoke attempt and reports failures in the dialog.
fn watch_revocation(
    revoke: Action<String, Result<(), AppError>>,
    revoke_open: RwSignal<bool>,
    revoke_error: RwSignal<String>,
    refresh: RwSignal<u64>,
) {
    Effect::new(move |_| {
        if let Some(result) = revoke.value().get() {
            match result {
                Ok(()) => revoke_open.set(false),
                Err(err) => revoke_error.set(error_message(&err)),
            }
            refresh.update(|version| *version += 1);
        }
    });
}

/// Mounted only during disclosure; closing destroys the plaintext text and clipboard closure.
#[component]
fn SecretReveal(value: String) -> impl IntoView {
    view! { <CopyValue value=value label="Secret" code_id="one-time-client-secret" button_text="Copy Secret" /> }
}

/// What the outcome of an issuance changes on the page.
#[derive(Clone, Copy)]
struct IssueState {
    open: RwSignal<bool>,
    secret: RwSignal<Option<IssuedSecret>>,
    error: RwSignal<String>,
    reauth: RwSignal<bool>,
    refresh: RwSignal<u64>,
}

impl IssueState {
    /// Closes the dialog only if it shows a secret. One that still waits for its secret stays open,
    /// or nobody would see what arrives.
    fn drop_secret(self) {
        if self.secret.with_untracked(Option::is_some) {
            self.secret.set(None);
            self.open.set(false);
        }
    }
}

/// Handles one explicitly confirmed issuance; errors refresh metadata but never retry.
/// A sign-in that is too old was refused before anything was issued, so it asks for the password.
/// Disposed signal writes fail harmlessly, dropping plaintext after navigation.
async fn issue_once(
    paths: &ApplicationPaths,
    id: &str,
    current: Option<String>,
    state: IssueState,
) {
    let result = match current {
        Some(current) => client::rotate_secret(paths, id, current).await,
        None => client::create_secret(paths, id).await,
    };
    match result {
        Ok(value) => {
            state.secret.try_set(Some(value));
        }
        Err(err) if needs_reauthentication(&err) => {
            state.open.try_set(false);
            state.reauth.try_set(true);
            return;
        }
        Err(err) => {
            state.error.try_set(format!("{} Refresh metadata before retrying. If a new current secret was created but not received, revoke it and create another; the retiring secret keeps its original deadline.", error_message(&err)));
        }
    }
    state.refresh.try_update(|version| *version += 1);
}
