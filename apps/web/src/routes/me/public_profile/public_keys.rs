//! SSH and PGP public keys of the signed-in account, part of `/account/public`.
//!
//! Flow Overview: the section lists the keys, adds one at a time and publishes each kind by its
//! own switch. Changes save at once. The server requires a recent
//! sign-in to add or publish; the dialog then asks for the password and the person repeats the
//! change. A pasted private key is refused here and never sent.

use super::editor::Editor;
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, CopyValue, DateTime, EmptyValue, Icon, IconName, Spinner,
        icon_size,
    },
    features::{
        auth::state::{AuthContext, use_auth},
        me::{
            client,
            types::{
                AddPublicKeyRequest, FieldVisibility, MePublicKeysResponse, PublicKeyFile,
                PublicKeyItem, PublicKeyKind, PublishKeysRequest,
            },
        },
    },
    routes::oauth::{
        common::{DESTRUCTIVE, INPUT, LABEL},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

/// Signals shared by the parts of the section.
#[derive(Clone, Copy)]
struct Changes {
    auth: AuthContext,
    /// What the server has; every answer replaces it.
    saved: RwSignal<Option<MePublicKeysResponse>>,
    error: RwSignal<String>,
    reauth: RwSignal<bool>,
    /// The password was just verified, and the refused change was not sent again.
    verified: RwSignal<bool>,
}

impl Changes {
    /// Shows the outcome of one change; tells whether it was saved.
    fn finish(self, result: Result<MePublicKeysResponse, AppError>) -> bool {
        self.verified.set(false);
        match result {
            Ok(keys) => {
                self.error.set(String::new());
                self.saved.set(Some(keys));
                return true;
            }
            Err(err) if needs_reauthentication(&err) => {
                self.error.set(String::new());
                self.reauth.set(true);
            }
            Err(AppError::Http { status: 401, .. }) => {
                self.auth.reconcile_session_after_refusal();
            }
            Err(err) => self
                .error
                .set(err.friendly_message("Your public keys could not be changed. Try again.")),
        }
        // Puts a refused switch back to what the server has.
        self.saved.notify();
        false
    }
}

/// Lists, adds, removes and publishes the account's SSH and PGP keys.
#[component]
pub(super) fn PublicKeysSection(editor: Editor) -> impl IntoView {
    let changes = Changes {
        auth: use_auth(),
        saved: RwSignal::new(None),
        error: RwSignal::new(String::new()),
        reauth: RwSignal::new(false),
        verified: RwSignal::new(false),
    };
    // The addresses of the keys follow the username, and the page being on decides who sees them.
    // The public ID appears with the profile, which `AddKey` can create: its answer is newer than
    // a list that would be fetched for it.
    let depends_on = Memo::new(move |_| {
        editor
            .saved
            .with(|saved| (saved.username.clone(), saved.profile_public))
    });
    let loaded = LocalResource::new(move || {
        depends_on.track();
        async { client::list_public_keys().await }
    });
    Effect::new(move |_| {
        if let Some(result) = loaded.get() {
            changes.finish(result);
        }
    });
    view! {
        <section id="public-keys" class="min-w-0 space-y-5 pt-2">
            <div class="space-y-1">
                <h2 class="text-lg font-semibold text-gray-900 dark:text-white">"Public keys"</h2>
                <p class="text-sm text-gray-600 dark:text-gray-300">
                    "Let others fetch your SSH and PGP public keys from your profile. They are not used to sign in to Permesi. Changes here are saved at once."
                </p>
            </div>
            {move || changes.saved.get().map_or_else(
                || changes.error.with(String::is_empty).then(|| view! { <Spinner /> }).into_any(),
                |keys| view! { <KeyFiles keys=keys changes=changes /> }.into_any(),
            )}
            <AddKey changes=changes editor=editor />
            <div aria-live="polite">
                {move || Some(changes.error.get()).filter(|message| !message.is_empty()).map(|message| view! {
                    <Alert kind=AlertKind::Error message=message />
                })}
            </div>
            <ReauthenticateDialog id="public-keys-reauth" error_id="public-keys-reauth-error" open=changes.reauth verified=move |()| changes.verified.set(true) />
            <div aria-live="polite">
                {move || changes.verified.get().then(|| view! {
                    <Alert kind=AlertKind::Info message="Password verified. Please make your change again.".to_owned() />
                })}
            </div>
        </section>
    }
}

/// Both switches with their addresses, and the list of keys.
#[component]
fn KeyFiles(keys: MePublicKeysResponse, changes: Changes) -> impl IntoView {
    let shown = |file: &Option<PublicKeyFile>| {
        file.as_ref()
            .map_or(FieldVisibility::Private, |file| file.visibility)
    };
    let current = PublishKeysRequest {
        ssh: shown(&keys.ssh),
        gpg: shown(&keys.gpg),
    };
    let publish = Action::new_local(move |wanted: &PublishKeysRequest| {
        let wanted = *wanted;
        async move {
            changes.finish(client::publish_public_keys(&wanted).await);
        }
    });
    let remove = Action::new_local(move |id: &String| {
        let id = id.clone();
        async move {
            let result = match client::remove_public_key(&id).await {
                Ok(()) => client::list_public_keys().await,
                Err(err) => Err(err),
            };
            changes.finish(result);
        }
    });
    let busy = Signal::derive(move || publish.pending().get() || remove.pending().get());
    let page_hidden = !keys.profile_public;
    let any_shown = current.ssh.is_public() || current.gpg.is_public();
    view! {
        <div class="space-y-4">
            {keys.ssh.map(|file| view! {
                <KeySwitch id="publish-ssh-keys" label="Publish SSH keys" copy_label="SSH keys address" file=file busy=busy
                    help="Anyone can read the SSH keys listed below."
                    on_change=Callback::new(move |ssh| { publish.dispatch(PublishKeysRequest { ssh, ..current }); }) />
            })}
            {keys.gpg.map(|file| view! {
                <KeySwitch id="publish-gpg-keys" label="Publish PGP keys" copy_label="PGP keys address" file=file busy=busy
                    help="Also publishes the names and e-mail addresses inside these keys."
                    on_change=Callback::new(move |gpg| { publish.dispatch(PublishKeysRequest { gpg, ..current }); }) />
            })}
            {(page_hidden && any_shown).then(|| view! {
                <Alert kind=AlertKind::Info message="Your keys stay hidden until everyone can see your profile.".to_owned() />
            })}
        </div>
        {if keys.keys.is_empty() {
            view! { <EmptyValue text="No keys yet" /> }.into_any()
        } else {
            view! {
                <ul class="divide-y divide-gray-100 dark:divide-gray-700">
                    {keys.keys.into_iter().map(|key| view! {
                        <KeyRow key=key busy=busy on_remove=Callback::new(move |id| { remove.dispatch(id); }) />
                    }).collect_view()}
                </ul>
            }.into_any()
        }}
    }
}

/// One kind of key: its switch and, while it is on, the addresses to share.
#[component]
fn KeySwitch(
    id: &'static str,
    label: &'static str,
    copy_label: &'static str,
    help: &'static str,
    file: PublicKeyFile,
    #[prop(into)] busy: Signal<bool>,
    on_change: Callback<FieldVisibility>,
) -> impl IntoView {
    let on = file.visibility.is_public();
    view! {
        <div class="rounded-lg border border-gray-200 p-3.5 dark:border-gray-700">
            <label class="flex cursor-pointer items-start gap-3">
                <input
                    id=id
                    type="checkbox"
                    class="mt-1 size-4 cursor-pointer rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                    prop:checked=on
                    disabled=move || busy.get()
                    on:change=move |ev| on_change.run(FieldVisibility::from_bool(event_target_checked(&ev)))
                />
                <span class="min-w-0 space-y-0.5">
                    <span class="block text-sm font-medium text-gray-900 dark:text-white">{label}</span>
                    <span class="block text-xs text-gray-500 dark:text-gray-400">{help}</span>
                </span>
            </label>
            {on.then(|| view! {
                <div class="mt-3 space-y-1 pl-7 text-xs text-gray-600 dark:text-gray-300">
                    <CopyValue value=file.url label=copy_label />
                    <p>"Give this address to servers and scripts. It is always yours."</p>
                    {file.username_url.map(|url| view! {
                        <p class="break-words">
                            "People can also use " <span class="break-all font-mono">{url}</span>
                            ", but a username can later belong to someone else."
                        </p>
                    })}
                </div>
            })}
        </div>
    }
}

#[component]
fn KeyRow(
    key: PublicKeyItem,
    #[prop(into)] busy: Signal<bool>,
    on_remove: Callback<String>,
) -> impl IntoView {
    let id = key.id;
    let kind = match key.kind {
        PublicKeyKind::Ssh => "SSH",
        PublicKeyKind::Gpg => "PGP",
    };
    let remove_label = format!("Remove {kind} key {}", key.fingerprint);
    view! {
        <li class="flex flex-wrap items-start justify-between gap-3 py-3">
            <div class="flex min-w-0 flex-1 items-start gap-3">
                <Icon name=IconName::KeyRound size=icon_size::CONTROL class="mt-0.5 shrink-0 text-gray-500" />
                <div class="min-w-0 text-sm">
                    <p class="font-medium text-gray-900 dark:text-white">{kind}" · "{key.algorithm}</p>
                    <p class="break-all font-mono text-xs text-gray-600 dark:text-gray-300">{key.fingerprint}</p>
                    {key.identities.into_iter().map(|name| view! {
                        <p class="break-words text-xs text-gray-600 dark:text-gray-300">{name}</p>
                    }).collect_view()}
                    <p class="text-xs text-gray-500 dark:text-gray-400">"Added "<DateTime value=key.created_at with_time=false /></p>
                </div>
            </div>
            <button type="button" class=DESTRUCTIVE aria-label=remove_label disabled=move || busy.get()
                on:click=move |_| on_remove.run(id.clone())>
                "Remove"
            </button>
        </li>
    }
}

/// One text field for either kind; the server recognizes the format.
#[component]
fn AddKey(changes: Changes, editor: Editor) -> impl IntoView {
    const PRIVATE: &str =
        "That is a private key. It was not sent. Never share it; paste the public key instead.";
    let text = RwSignal::new(String::new());
    let add = Action::new_local(move |key: &String| {
        let request = AddPublicKeyRequest { key: key.clone() };
        async move {
            // The server keeps keys with the profile, which the first change creates.
            if !editor.ensure_exists().await {
                changes
                    .error
                    .try_set("Your public keys could not be changed. Try again.".to_owned());
                return;
            }
            if changes.finish(client::add_public_key(&request).await) {
                text.set(String::new());
            }
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let key = text.get_untracked();
        if add.pending().get_untracked() || key.trim().is_empty() {
            return;
        }
        if key.contains("PRIVATE KEY") {
            text.set(String::new());
            changes.error.set(PRIVATE.to_owned());
            return;
        }
        add.dispatch(key);
    };
    view! {
        <form class="space-y-2 border-t border-gray-100 pt-5 dark:border-gray-700" on:submit=submit>
            <label for="new-public-key" class=LABEL>"Add a public key"</label>
            <textarea
                id="new-public-key"
                rows="4"
                maxlength="32768"
                spellcheck="false"
                autocomplete="off"
                placeholder="ssh-ed25519 AAAA…  or  -----BEGIN PGP PUBLIC KEY BLOCK-----"
                class=format!("{INPUT} font-mono text-xs")
                prop:value=move || text.get()
                on:input=move |ev| text.set(event_target_value(&ev))
            />
            <p class="text-xs text-gray-500 dark:text-gray-400">
                "Paste one key, for example the content of ~/.ssh/id_ed25519.pub. The comment at its end is not published."
            </p>
            <Button button_type="submit" disabled=Signal::derive(move || add.pending().get() || text.with(|text| text.trim().is_empty()))>
                {move || if add.pending().get() { "Adding…" } else { "Add key" }}
            </Button>
        </form>
    }
}
