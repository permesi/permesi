//! The page behind the one-time link that names the first operator of an instance.
//!
//! Flow Overview: the code moves from the address into memory before anything else happens, and
//! opening the page changes nothing. Somebody who is not signed in, or has no passkey yet, reads
//! what to do and opens the link again afterwards: the code is never stored. The signed-in person
//! then confirms with a passkey, and the server checks the code, the address and the passkey.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, ErrorNotice, Spinner},
    features::{
        auth::{
            client,
            link_token::{FragmentNotCleared, take_link_token},
            state::use_auth,
            types::{AdminStatusResponse, SessionKind},
        },
        operator_passkey,
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::{NavigateOptions, components::A, hooks::use_navigate};

const LINK_CLASS: &str = "font-medium text-blue-600 underline underline-offset-4 hover:text-blue-800 cursor-pointer dark:text-blue-400 dark:hover:text-blue-300";

#[component]
pub fn OperatorLinkPage() -> impl IntoView {
    let auth = use_auth();
    let code = take_link_token(paths::OPERATOR_LINK);
    let body = match code {
        Err(FragmentNotCleared) => view! {
            <Alert kind=AlertKind::Error message="Your browser did not let this page remove the link from the address bar. Open it in another browser.".to_owned() />
        }
        .into_any(),
        Ok(None) => view! {
            <Alert kind=AlertKind::Info message="Open the whole link that you received. It works once.".to_owned() />
        }
        .into_any(),
        Ok(Some(code)) => {
            let signed_in = Signal::derive(move || {
                auth.session
                    .get()
                    .is_some_and(|session| session.session_kind == SessionKind::Full)
            });
            let code = StoredValue::new(code);
            view! {
                <Show when=move || !auth.is_loading.get() fallback=|| view! { <Spinner /> }>
                    <Show when=move || signed_in.get() fallback=SignInFirst>
                        <Confirm code />
                    </Show>
                </Show>
            }
            .into_any()
        }
    };
    view! {
        <div class="mx-auto max-w-xl space-y-6 px-4 py-12">
            <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">"Run this instance"</h1>
            <p class="text-sm text-gray-600 dark:text-gray-300">
                "This link makes you the first operator: you manage the people, the applications and the settings here."
            </p>
            {body}
        </div>
    }
}

#[component]
fn SignInFirst() -> impl IntoView {
    view! {
        <ol class="list-decimal space-y-2 pl-5 text-sm text-gray-700 dark:text-gray-200">
            <li>
                <A href={paths::LOGIN} {..} class=LINK_CLASS>"Sign in"</A>
                " or "
                <A href={paths::SIGNUP} {..} class=LINK_CLASS>"create your account"</A>
                " with the address this link was made for."
            </li>
            <li>"Add a passkey under Security, if you have none."</li>
            <li>"Open the link again."</li>
        </ol>
    }
}

/// Asks the server what this account may do here before it offers the passkey.
#[component]
fn Confirm(code: StoredValue<String>) -> impl IntoView {
    let status = LocalResource::new(client::admin_status);
    view! {
        {move || match status.get() {
            None => view! { <Spinner /> }.into_any(),
            Some(Err(error)) => view! { <Alert kind=AlertKind::Error message=error.to_string() /> }.into_any(),
            Some(Ok(AdminStatusResponse { operator: true, .. })) => view! {
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "You already run this instance. "
                    <A href={paths::ADMIN} {..} class=LINK_CLASS>"Go to the admin pages"</A>
                </p>
            }
            .into_any(),
            Some(Ok(AdminStatusResponse { bootstrap_open: false, .. })) => view! {
                <Alert kind=AlertKind::Error message="This instance already had an operator, so the link no longer works.".to_owned() />
            }
            .into_any(),
            Some(Ok(AdminStatusResponse { usable_passkeys: 0, .. })) => view! {
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "You need a passkey. "
                    <A href={paths::ACCOUNT_SECURITY} {..} class=LINK_CLASS>"Add one under Security"</A>
                    ", then open the link again."
                </p>
            }
            .into_any(),
            Some(Ok(_)) => view! { <ConfirmButton code /> }.into_any(),
        }}
    }
}

#[component]
fn ConfirmButton(code: StoredValue<String>) -> impl IntoView {
    let auth = use_auth();
    let navigate = use_navigate();
    let (error, set_error) = signal::<Option<AppError>>(None);
    let confirm = Action::new_local(move |(): &()| operator_passkey::prove(Some(code.get_value())));
    Effect::new(move |_| {
        match confirm.value().get() {
        Some(Ok(elevation)) => {
            auth.set_admin_elevation(elevation);
            auth.refresh_session();
            navigate(paths::ADMIN, NavigateOptions::default());
        }
        Some(Err(err)) => set_error.set(Some(match err {
            AppError::Http { status: 403, .. } => AppError::Config(
                "This link does not work for your account. It may have ended, or it was made for another address.".to_owned(),
            ),
            other => other,
        })),
        None => {}
    }
    });
    view! {
        <p class="text-sm text-gray-600 dark:text-gray-300">
            "Confirm with the passkey you want to use for the admin pages. Only this one will open them, so choose one you will not lose."
        </p>
        <Button on_click=move |_| { set_error.set(None); confirm.dispatch(()); } disabled=confirm.pending()>
            "Confirm with passkey"
        </Button>
        {move || confirm.pending().get().then(|| view! { <Spinner /> })}
        {move || error.get().map(|error| view! { <ErrorNotice error on_end=move |()| set_error.set(None) /> })}
    }
}
