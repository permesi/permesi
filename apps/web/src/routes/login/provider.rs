//! Buttons to sign in with an outside provider, and the way back from it.
//!
//! Flow Overview: a button gets the provider's address from the server and leaves this site. The
//! browser comes back to this page with a result in its address. The result is only a hint for
//! the message: whether somebody is signed in, and how far, comes from the server. A pending
//! sign-in to an application waits in this tab and continues as after any other sign-in.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, ErrorNotice, ui::ProviderIcon},
    features::{
        auth::{client, state::use_auth, token},
        providers::{self, Failure, Outcome, Provider},
    },
    routes::paths,
};
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{
    NavigateOptions,
    hooks::{use_navigate, use_query_map},
};

/// Offers the providers the operators enabled. Without any, or when the list can't be read,
/// nothing is shown: the other ways to sign in work without it.
#[component]
pub(super) fn ProviderSignIn() -> impl IntoView {
    let error = RwSignal::new(None::<AppError>);
    let list = LocalResource::new(|| async { providers::available().await.unwrap_or_default() });
    let start = Action::new_local(move |provider: &Provider| {
        let provider = provider.clone();
        async move {
            let result = async {
                let zero_token = token::fetch_zero_token().await?;
                providers::leave(&providers::start_login(&provider, &zero_token).await?)
            };
            if let Err(err) = result.await {
                error.try_set(Some(err));
            }
        }
    });
    let blocked =
        move || start.pending().get() || error.get().is_some_and(|error| error.wait().is_some());
    view! {
        {move || list.get().filter(|list| !list.is_empty()).map(|list| view! {
            <div class="space-y-3 border-t border-slate-100 pt-4">
                {list.into_iter().map(|provider| {
                    let label = format!("Continue with {}", provider.name);
                    let icon = provider.icon();
                    view! {
                        <button type="button"
                            class="flex w-full cursor-pointer items-center justify-center gap-3 rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-70"
                            disabled=blocked
                            on:click=move |_| { error.set(None); start.dispatch(provider.clone()); }>
                            <ProviderIcon icon size="size-5 border-0" />
                            <span>{label}</span>
                        </button>
                    }
                }).collect_view()}
            </div>
        })}
        {move || error.get().map(|value| view! { <ErrorNotice error=value on_end=move |()| error.set(None) /> })}
    }
}

/// Finishes a sign-in that comes back from a provider, or says why it did not work. It stays
/// outside of the form, which disappears as soon as somebody is signed in.
#[component]
pub(super) fn ProviderReturn() -> impl IntoView {
    let auth = use_auth();
    let navigate = use_navigate();
    let query = use_query_map().get_untracked();
    let outcome = Outcome::from_lookup(|name| query.get(name));
    let failure = RwSignal::new(match outcome {
        Some(Outcome::Failed(failure)) => Some(failure),
        _ => None,
    });
    if outcome.is_some() {
        // A reload or a bookmark must not repeat an old result.
        let clean = navigate.clone();
        Effect::new(move |_| {
            let options = NavigateOptions {
                replace: true,
                ..Default::default()
            };
            clean(paths::LOGIN, options);
        });
    }
    if outcome == Some(Outcome::Done) {
        spawn_local(async move {
            match client::fetch_session().await {
                Ok(Some(session)) => super::accept_login(auth, navigate, &session),
                Ok(None) => {
                    failure.try_set(Some(Failure::Other));
                }
                Err(_) => {
                    failure.try_set(Some(Failure::Unavailable));
                }
            }
        });
    }
    view! {
        {move || failure.get().map(|failure| view! {
            <div class="mx-auto w-full max-w-md px-6 pt-6">
                <Alert kind=AlertKind::Info message=failure.message().to_owned() />
            </div>
        })}
    }
}
