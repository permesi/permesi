//! Signing one person out everywhere, for an operator.
//!
//! It ends their sessions and what applications may do for them; they can sign in again. Somebody
//! who must stay out is suspended instead, or blocked in one application. The server asks for a
//! recent password or passkey; the operator then repeats the change.

use crate::{
    components::{Alert, AlertKind, Icon, IconName, icon_size, ui::Dialog},
    features::{auth::state::use_auth, users::client},
    routes::oauth::{
        common::{DESTRUCTIVE, FormError, SECONDARY, error_message},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

/// Own sessions end under Security, so the operator's own page has no such button.
#[component]
pub(super) fn SignOutPerson(user_id: String, email: String) -> impl IntoView {
    let auth = use_auth();
    let own = auth
        .session
        .with_untracked(|session| session.as_ref().is_some_and(|own| own.user_id == user_id));
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let done = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let end = Action::new_local(move |(): &()| {
        let id = user_id.clone();
        async move { client::sign_out_person(&id).await }
    });
    Effect::new(move |_| match end.value().get() {
        Some(Ok(())) => {
            open.set(false);
            done.set(true);
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(err)) => error.set(error_message(&err)),
        None => {}
    });
    let busy = end.pending();
    (!own).then(|| view! {
        <div class="space-y-3 px-6 pb-6">
            <button type="button" class=DESTRUCTIVE on:click=move |_| { error.set(String::new()); done.set(false); open.set(true); }>
                <Icon name=IconName::SignOut size=icon_size::INLINE />"Sign out everywhere"
            </button>
            <div aria-live="polite">{move || done.get().then(|| view! { <Alert kind=AlertKind::Success message="Signed out everywhere.".to_owned() /> })}</div>
        </div>
        <Dialog id="sign-out-person" title="Sign out everywhere" icon=IconName::SignOut open busy>
            <p class="break-words text-sm">{format!("This ends every session of {email}, and what applications can do for them. They can sign in again. An app that checks only the signature of a token accepts it for a few more minutes.")}</p>
            <FormError id="sign-out-person-error" error />
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get() on:click=move |_| {
                    if !busy.get_untracked() { error.set(String::new()); end.dispatch(()); }
                }>{move || if busy.get() { "Signing out…" } else { "Sign out this person" }}</button>
            </div>
        </Dialog>
        <ReauthenticateDialog id="sign-out-person-reauth" error_id="sign-out-person-reauth-error" open=reauth verified=move |()| open.set(true) />
    })
}
