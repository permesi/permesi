//! Buttons to sign in with an outside provider, and the way back from it.
//!
//! Flow Overview: a button gets the provider's address from the server and leaves this site. The
//! browser comes back to this page with a result in its address. The result is only a hint for
//! the message: whether somebody is signed in, and how far, comes from the server. A pending
//! sign-in to an application waits in this tab and continues as after any other sign-in.
//!
//! Only at the end does the server know whether somebody is new. If a new account needs the human
//! check, they come back here first, pass it and go to the provider once more. Everybody else never
//! sees it.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, ErrorNotice, HumanCheck, Spinner, ui::ProviderIcon},
    features::{
        auth::{client, state::use_auth, token},
        providers::{self, Failure, Login, Outcome, Provider},
    },
    routes::paths,
};
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{
    NavigateOptions,
    hooks::{use_navigate, use_query_map},
};

/// Whether the server sent somebody back who needs the human check for a new account. Anybody can
/// write that into an address; then the server asks for nothing it would not ask for anyway.
#[derive(Clone, Copy)]
pub(super) struct Newcomer(bool);

/// Whether the browser solves a puzzle and then leaves for a provider by itself. The other ways to
/// sign in on the page wait meanwhile.
#[derive(Clone, Copy, Default)]
pub(super) struct Solving {
    puzzle: RwSignal<bool>,
    leaving: RwSignal<bool>,
}

impl Solving {
    pub(super) fn is_busy(self) -> bool {
        self.puzzle.get() || self.leaving.get()
    }
}

impl Newcomer {
    pub(super) fn from_address() -> Self {
        let query = use_query_map().get_untracked();
        let outcome = Outcome::from_lookup(|name| query.get(name));
        Self(outcome == Some(Outcome::Failed(Failure::CheckNeeded)))
    }
}

#[component]
fn ContinueWith(
    provider: Provider,
    disabled: Signal<bool>,
    #[prop(into)] on_choose: Callback<Provider>,
    /// Takes the focus when it appears.
    focus: bool,
) -> impl IntoView {
    let button = NodeRef::<leptos::html::Button>::new();
    Effect::new(move |_| {
        if let Some(button) = button.get().filter(|_| focus) {
            let _ = button.focus();
        }
    });
    let label = format!("Continue with {}", provider.name);
    let icon = provider.icon();
    view! {
        <button
            node_ref=button
            type="button"
            class="flex min-w-0 w-full cursor-pointer items-center justify-center gap-2.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm font-semibold text-slate-800 shadow-xs transition hover:border-slate-400 hover:bg-slate-50 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-70 sm:px-4 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100 dark:hover:border-slate-500 dark:hover:bg-slate-700"
            disabled=disabled
            on:click=move |_| on_choose.run(provider.clone())
        >
            {icon.map(|src| view! {
                <ProviderIcon icon=Some(src) size="size-6 p-1 border-0" />
            })}
            <span class="min-w-0 [overflow-wrap:anywhere]">{label}</span>
        </button>
    }
}

/// How many providers a page shows at first. More would push everything else off a phone.
pub(crate) const FIRST: usize = 6;

/// The buttons of all providers. Those after the first ones wait behind a button that says how many
/// there are; the first new one then gets the focus, where the button was.
#[component]
fn Buttons(
    list: Vec<Provider>,
    #[prop(into)] disabled: Signal<bool>,
    #[prop(into)] on_choose: Callback<Provider>,
) -> impl IntoView {
    let all = list.len();
    let mut first = list;
    let rest = StoredValue::new(first.split_off(all.min(FIRST)));
    let open = RwSignal::new(false);
    view! {
        {first.into_iter().map(|provider| view! { <ContinueWith provider disabled on_choose focus=false /> }).collect_view()}
        <Show when=move || open.get()>
            {rest.get_value().into_iter().enumerate().map(|(index, provider)| view! {
                <ContinueWith provider disabled on_choose focus={index == 0} />
            }).collect_view()}
        </Show>
        <Show when=move || rest.with_value(|rest| !rest.is_empty()) && !open.get()>
            <button type="button" class="w-full cursor-pointer rounded-xl px-3.5 py-2.5 text-sm font-semibold text-slate-700 underline decoration-slate-300 underline-offset-4 transition hover:bg-slate-100 hover:text-slate-900 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none dark:text-slate-200 dark:decoration-slate-600 dark:hover:bg-slate-800 dark:hover:text-white"
                on:click=move |_| open.set(true)>{format!("Show all {all} providers")}</button>
        </Show>
    }
}

/// Offers the providers the operators enabled. Without any, only `when_none` is shown, and a list
/// that can't be read is said and can be asked for again. The sign-in page passes no `when_none`
/// and shows nothing in both cases: the other ways to sign in work without providers.
/// With `new_people` it leaves out the providers that let in nobody without an account.
#[component]
pub(crate) fn ProviderSignIn(
    #[prop(optional)] when_none: &'static str,
    #[prop(optional)] new_people: bool,
) -> impl IntoView {
    let error = RwSignal::new(None::<AppError>);
    let list = LocalResource::new(move || async move {
        let mut list = providers::available().await.map_err(|_| ())?;
        list.retain(|provider| !new_people || provider.accepts_new_people);
        Ok::<_, ()>(list)
    });
    let trying_again = RwSignal::new(false);
    Effect::new(move |_| {
        list.track();
        trying_again.set(false);
    });
    let list_again = move |_| {
        trying_again.set(true);
        list.refetch();
    };
    let new_account = use_context::<Newcomer>().is_some_and(|newcomer| newcomer.0);
    let chosen = RwSignal::new(None::<Provider>);
    let solving = use_context::<Solving>().unwrap_or_default();
    let start = Action::new_local(move |(provider, token): &(Provider, Option<String>)| {
        let provider = provider.clone();
        let login = Login {
            new_account,
            challenge_token: token.clone(),
            wish: None,
        };
        async move {
            let result = async {
                let zero_token = token::fetch_zero_token(token::Purpose::Login).await?;
                providers::leave(&providers::start_login(&provider.id, &login, &zero_token).await?)
            };
            let result = result.await;
            solving.leaving.try_set(false);
            if let Err(err) = result {
                error.try_set(Some(err));
            }
        }
    });
    let go = move |provider: Provider, token: Option<String>| {
        error.set(None);
        chosen.set(Some(provider.clone()));
        solving.leaving.set(token.is_some());
        start.dispatch((provider, token));
    };
    let blocked = move || {
        start.pending().get()
            || solving.puzzle.get()
            || error.get().is_some_and(|error| error.wait().is_some())
    };
    view! {
        {move || (!when_none.is_empty() && list.get().is_none()).then(|| view! {
            <div class="flex justify-center border-t border-slate-100 pt-4 dark:border-slate-700/80">
                <Spinner />
            </div>
        })}
        {move || list.get().and_then(Result::ok).filter(|list| !list.is_empty()).map(|list| view! {
            <div class="space-y-3 border-t border-slate-100 pt-4 dark:border-slate-700/80">
                {new_people.then(|| view! {
                    <p class="text-sm text-slate-600 dark:text-slate-300">
                        "If you are new and may join, continuing also creates your account. Whoever runs this service decides who may join."
                    </p>
                })}
                <Buttons list disabled=Signal::derive(blocked) on_choose=move |provider| go(provider, None) />
            </div>
        })}
        {move || (!when_none.is_empty()).then(|| list.get().map(|list| match list {
            Ok(list) => list.is_empty()
                .then(|| view! { <Alert kind=AlertKind::Info message=when_none.to_owned() /> })
                .into_any(),
            Err(()) => view! {
                <div class="space-y-3">
                    <Alert
                        kind=AlertKind::Info
                        message="The sign-in providers could not be loaded.".to_owned()
                    />
                    <Button disabled=trying_again on_click=list_again>"Load providers again"</Button>
                </div>
            }.into_any(),
        }))}
        {move || error.get().map(|value| match value.challenge().cloned() {
            Some(challenge) => view! {
                <HumanCheck action="provider" challenge working=solving.puzzle on_token=move |token| {
                    if let Some(provider) = chosen.get_untracked() {
                        go(provider, Some(token));
                    }
                } />
            }.into_any(),
            None => view! { <ErrorNotice message=value.friendly_message("The sign-in could not be started. Please try again in a moment.") error=value on_end=move |()| error.set(None) /> }.into_any(),
        })}
    }
}

/// Whether the address says that somebody came back from a provider and is signed in.
pub(super) fn signed_in() -> bool {
    let query = use_query_map().get_untracked();
    Outcome::from_lookup(|name| query.get(name)) == Some(Outcome::Done)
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
            <div class="mx-auto w-full max-w-md px-1 pt-6 sm:px-6">
                <Alert kind=AlertKind::Info message=failure.message().to_owned() />
            </div>
        })}
    }
}
