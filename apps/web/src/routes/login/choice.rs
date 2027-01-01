//! The provider an application asked for, before the sign-in form.
//!
//! Flow Overview: the server marks the address of this page when an application wants a certain
//! provider. The page then asks what is left to choose. If nobody is signed in, it opens the
//! provider by itself, once. If somebody is, that person decides: go on with this account, use the
//! provider, or sign in another way. Everything else, and every failure, leads to the usual form.
//!
//! Security boundary: the server keeps the wish, the account it belongs to and whether it was
//! used. It accepts each decision only with the proof it gave to this browser for this session.
//! Nothing from the address is shown, and an account is never taken without a click.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, ErrorNotice, Icon, IconName, Spinner, icon_size, ui::ProviderIcon,
    },
    features::{
        auth::{
            authorization,
            state::{AuthContext, use_auth},
            token,
        },
        providers::{self, Choice, Login, Outcome, Provider, Wish},
    },
};
use leptos::{html::H1, prelude::*, task::spawn_local};
use leptos_router::hooks::use_query_map;
use std::time::Duration;

pub(super) const CARD: &str = "min-w-0 w-full max-w-md space-y-5 rounded-2xl border border-slate-200 bg-white/95 p-5 shadow-[0_20px_60px_-40px_rgba(15,23,42,0.35)] backdrop-blur sm:p-8 dark:border-slate-700 dark:bg-slate-900 dark:shadow-none";
pub(super) const HEADING: &str =
    "rounded text-2xl font-semibold text-slate-900 focus:outline-none dark:text-white";
pub(super) const TEXT: &str = "text-sm text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300";
pub(super) const PRIMARY: &str = "flex min-w-0 w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white shadow-xs transition hover:bg-blue-800 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-70 dark:bg-blue-600 dark:hover:bg-blue-700";
pub(super) const SECONDARY: &str = "flex min-w-0 w-full cursor-pointer items-center justify-center gap-2.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm font-semibold text-slate-800 shadow-xs transition hover:border-slate-400 hover:bg-slate-50 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-70 sm:px-4 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100 dark:hover:border-slate-500 dark:hover:bg-slate-700";
pub(super) const QUIET: &str = "inline-flex cursor-pointer items-center gap-1.5 rounded py-1 text-sm font-medium text-slate-600 underline decoration-slate-300 underline-offset-4 transition hover:text-slate-900 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-70 dark:text-slate-300 dark:decoration-slate-600 dark:hover:text-white";
/// After this long, the page says that it takes longer than usual.
const SLOW: Duration = Duration::from_secs(4);
/// Answers that the session or the choice changed meanwhile are read again this often.
const MAX_READS: u8 = 3;

/// What the page shows.
#[derive(Clone, Debug, PartialEq)]
enum View {
    Reading,
    Unreadable,
    Starting,
    Choosing {
        account: String,
    },
    /// The usual page. `sign_in` shows the form although somebody is signed in.
    Usual {
        sign_in: bool,
    },
}

/// The buttons, to show which one is working.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Stay,
    Provider,
    Other,
}

/// The wish of the application, shared by the page and its form.
#[derive(Clone, Copy)]
pub(super) struct ProviderWish {
    auth: AuthContext,
    view: RwSignal<View>,
    /// The wanted provider and the proof for the next decision.
    current: RwSignal<Option<(String, Wish)>>,
    offered: RwSignal<Vec<Provider>>,
    working: RwSignal<Option<Step>>,
    error: RwSignal<Option<AppError>>,
    /// Shown above the usual form.
    notice: RwSignal<Option<String>>,
    /// Late answers of a step that was given up are ignored.
    run: StoredValue<u32>,
    reads: StoredValue<u8>,
    /// The page opens a provider by itself only once.
    opened: StoredValue<bool>,
}

impl ProviderWish {
    /// Asks the server if the address or this tab says that a provider is wanted.
    pub(super) fn from_page() -> Self {
        let query = use_query_map().get_untracked();
        let outcome = Outcome::from_lookup(|name| query.get(name));
        let waits = outcome != Some(Outcome::Done) && authorization::choice_waits();
        let wish = Self {
            auth: use_auth(),
            view: RwSignal::new(if waits {
                View::Reading
            } else {
                View::Usual { sign_in: false }
            }),
            current: RwSignal::new(None),
            offered: RwSignal::new(Vec::new()),
            working: RwSignal::new(None),
            error: RwSignal::new(None),
            notice: RwSignal::new(None),
            run: StoredValue::new(0),
            reads: StoredValue::new(0),
            // Whoever comes back from a provider without signing in decides what is next.
            opened: StoredValue::new(outcome.is_some()),
        };
        if waits {
            spawn_local(async move {
                if let Ok(list) = providers::available().await {
                    wish.offered.try_set(list);
                }
            });
            wish.read();
            // The browser can show this page again as it was when it left for the provider.
            let request = StoredValue::new(authorization::pending_request());
            let shown = window_event_listener(leptos::ev::pageshow, move |event| {
                if !event.persisted() || !wish.is_open() {
                    return;
                }
                // If another application asked in this tab since then, nothing here fits any more.
                if request.get_value() == authorization::pending_request() {
                    wish.reads.set_value(0);
                    wish.read();
                } else {
                    let _ = window().location().reload();
                }
            });
            on_cleanup(move || shown.remove());
        }
        wish
    }

    /// Whether the choice takes the place of the usual page.
    pub(super) fn is_open(self) -> bool {
        self.view.with(|view| !matches!(view, View::Usual { .. }))
    }

    /// Whether the form is needed although somebody is signed in.
    pub(super) fn wants_sign_in(self) -> bool {
        self.view
            .with(|view| *view == View::Usual { sign_in: true })
    }

    /// The provider's name, or words that fit without one.
    fn name(self) -> String {
        self.provider()
            .map_or_else(|| "the provider".to_owned(), |provider| provider.name)
    }

    fn provider(self) -> Option<Provider> {
        let wanted = self.current.get()?.0;
        self.offered
            .with(|list| list.iter().find(|provider| provider.id == wanted).cloned())
    }

    /// Starts a step and makes the answers of earlier ones worthless.
    fn begin(self) -> u32 {
        self.run
            .try_update_value(|run| {
                *run = run.wrapping_add(1);
                *run
            })
            .unwrap_or_default()
    }

    /// Whether the page still waits for this step.
    fn is_current(self, run: u32) -> bool {
        self.run.try_get_value() == Some(run)
    }

    fn read(self) {
        let run = self.begin();
        self.error.set(None);
        self.working.set(None);
        self.view.set(View::Reading);
        self.reads
            .update_value(|reads| *reads = reads.saturating_add(1));
        let Some(request) = authorization::pending_request() else {
            self.usual();
            return;
        };
        spawn_local(async move {
            let answer = providers::choice(&request).await;
            if self.is_current(run) {
                self.apply(request, answer);
            }
        });
    }

    fn apply(self, request: String, answer: Result<Choice, AppError>) {
        let wish = |csrf| Wish {
            oauth_request: request,
            oauth_csrf: csrf,
        };
        match answer {
            Ok(Choice::Normal) => self.usual(),
            Ok(Choice::SignIn) => self.view.set(View::Usual { sign_in: true }),
            Ok(Choice::Start { provider, csrf }) => {
                self.current.set(Some((provider, wish(csrf))));
                if self.opened.get_value() {
                    self.give_up();
                } else {
                    self.opened.set_value(true);
                    self.view.set(View::Starting);
                    self.open_provider();
                }
            }
            Ok(Choice::Choose {
                provider,
                account,
                csrf,
            }) => {
                self.current.set(Some((provider, wish(csrf))));
                self.view.set(View::Choosing { account });
            }
            Err(AppError::Http { status: 409, .. }) if self.reads.get_value() < MAX_READS => {
                self.read();
            }
            // The authorization is over. A signed-in person hears it from the server's own page.
            Err(AppError::Http { status: 400, .. }) => {
                self.notice.set(Some(
                    "The authorization request expired. Start sign-in again from the application."
                        .to_owned(),
                ));
                self.usual();
            }
            Err(error) => {
                self.error.set(Some(error));
                self.view.set(View::Unreadable);
            }
        }
    }

    /// Hands over to the usual page. Whoever is signed in goes on to the application, unless the page
    /// asks about a demanded sign-in next.
    fn usual(self) {
        authorization::release_provider();
        self.view.set(View::Usual { sign_in: false });
        if self.auth.is_full_session.get_untracked() && !authorization::sign_in_waits() {
            self.auth.resume_authorization();
        }
    }

    /// Goes on to the application with the account that is signed in.
    fn stay(self) {
        let Some((_, wish)) = self.current.get_untracked() else {
            return;
        };
        let run = self.begin();
        self.error.set(None);
        self.working.set(Some(Step::Stay));
        spawn_local(async move {
            let answer = providers::decide(&wish, true).await;
            if !self.is_current(run) {
                return;
            }
            match answer {
                Ok(()) => {
                    authorization::release_choice();
                    if !self.auth.resume_authorization() {
                        self.view.set(View::Usual { sign_in: false });
                    }
                }
                Err(error) => self.failed(error),
            }
        });
    }

    /// Leaves for the provider. The server uses the wish up with it.
    fn open_provider(self) {
        let Some((provider, wish)) = self.current.get_untracked() else {
            return;
        };
        let run = self.begin();
        self.error.set(None);
        self.working.set(Some(Step::Provider));
        spawn_local(async move {
            let address = async {
                let zero_token = token::fetch_zero_token(token::Purpose::Login).await?;
                // A start that was given up must not take the place of one by hand.
                if !self.is_current(run) {
                    return Ok(None);
                }
                let login = Login {
                    wish: Some(wish),
                    ..Login::default()
                };
                providers::start_login(&provider, &login, &zero_token)
                    .await
                    .map(Some)
            }
            .await;
            if !self.is_current(run) {
                return;
            }
            match address {
                Ok(None) => {}
                Ok(Some(address)) => {
                    if let Err(error) = providers::leave(&address) {
                        self.failed(error);
                    }
                }
                Err(error) => self.failed(error),
            }
        });
    }

    /// Shows the form instead, whoever is signed in. The server only has to stop waiting for the
    /// provider; if it can't be told, the person is asked again after signing in.
    fn use_form(self) {
        self.begin();
        self.working.set(Some(Step::Other));
        self.give_up();
    }

    fn give_up(self) {
        if let Some((_, wish)) = self.current.get_untracked() {
            spawn_local(async move {
                let _ = providers::decide(&wish, false).await;
            });
        }
        self.view.set(View::Usual { sign_in: true });
    }

    fn failed(self, error: AppError) {
        self.working.set(None);
        let choosing = self
            .view
            .with_untracked(|view| matches!(view, View::Choosing { .. }));
        match error {
            AppError::Http { status: 409, .. } if self.reads.get_value() < MAX_READS => self.read(),
            // Switched off meanwhile: the server has forgotten the wish already.
            AppError::Http { status: 404, .. } => self.fall_back(),
            error if choosing => self.error.set(Some(error)),
            _ => self.fall_back(),
        }
    }

    /// The provider can't be opened by itself, so the form takes over and says why.
    fn fall_back(self) {
        let name = untrack(move || self.name());
        self.notice.set(Some(format!(
            "We couldn't open {name}. Sign in below, or try it again there."
        )));
        self.give_up();
    }
}

/// The choice itself, or a notice above the usual form.
#[component]
pub(super) fn ProviderChoice(wish: ProviderWish) -> impl IntoView {
    view! {
        {move || wish.notice.get().map(|notice| view! {
            <div class="mx-auto w-full max-w-md px-1 pt-6 sm:px-6">
                <Alert kind=AlertKind::Info message=notice />
            </div>
        })}
        <Show when=move || wish.is_open()>
            <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
                {move || match wish.view.get() {
                    View::Usual { .. } => ().into_any(),
                    View::Reading => view! {
                        <section class=CARD aria-label="Sign in">
                            <div class="flex justify-center py-3"><Spinner /></div>
                        </section>
                    }.into_any(),
                    View::Unreadable => view! { <Unreadable wish /> }.into_any(),
                    View::Starting => view! { <Starting wish /> }.into_any(),
                    View::Choosing { account } => view! { <Choosing wish account /> }.into_any(),
                }}
            </div>
        </Show>
    }
}

/// The server did not say what is left to choose.
#[component]
fn Unreadable(wish: ProviderWish) -> impl IntoView {
    let blocked = move || {
        wish.error
            .with(|error| error.as_ref().is_some_and(|error| error.wait().is_some()))
    };
    view! {
        <section id="login-provider-unreadable" class=CARD aria-labelledby="provider-choice-heading">
            <h1 id="provider-choice-heading" class=HEADING>"Sign in"</h1>
            {move || wish.error.get().map(|error| view! {
                <ErrorNotice
                    message="We couldn't check how to continue. Try again, or sign in below."
                    error
                    on_end=move |()| wish.error.set(None)
                />
            })}
            <div class="space-y-3">
                <button type="button" class=PRIMARY disabled=blocked on:click=move |_| wish.read()>
                    "Try again"
                </button>
                <button type="button" class=SECONDARY on:click=move |_| wish.use_form()>
                    "Sign in another way"
                </button>
            </div>
        </section>
    }
}

/// Nobody is signed in: the provider opens by itself, and there is a way out from the start.
#[component]
fn Starting(wish: ProviderWish) -> impl IntoView {
    let slow = RwSignal::new(false);
    let timer = set_timeout_with_handle(
        move || {
            slow.try_set(true);
        },
        SLOW,
    );
    on_cleanup(move || {
        if let Ok(timer) = timer {
            timer.clear();
        }
    });
    view! {
        <section id="login-provider-starting" class=CARD aria-labelledby="provider-choice-heading">
            <div class="space-y-1.5">
                <h1 id="provider-choice-heading" class=HEADING>"Sign in"</h1>
                <p class=TEXT role="status">
                    {move || format!("Opening {}…", wish.name())}
                    {move || slow.get().then_some(" This takes longer than usual. You can wait or sign in another way.")}
                </p>
            </div>
            <div class="flex justify-center py-3"><Spinner /></div>
            <button type="button" class=SECONDARY on:click=move |_| wish.use_form()>
                <Icon name=IconName::Back size=icon_size::INLINE />
                "Sign in another way"
            </button>
        </section>
    }
}

/// Somebody is signed in and says how to go on. The address has its own box, so that a long one
/// changes no button.
#[component]
fn Choosing(wish: ProviderWish, account: String) -> impl IntoView {
    let heading = NodeRef::<H1>::new();
    Effect::new(move |_| {
        if let Some(heading) = heading.get() {
            let _ = heading.focus();
        }
    });
    let blocked = Signal::derive(move || {
        wish.working.get().is_some()
            || wish
                .error
                .with(|error| error.as_ref().is_some_and(|error| error.wait().is_some()))
    });
    let working = move |step| wish.working.get() == Some(step);
    view! {
        <section id="login-provider-choice" class=CARD aria-labelledby="provider-choice-heading">
            <div class="space-y-1.5">
                <h1 id="provider-choice-heading" node_ref=heading tabindex="-1" class=HEADING>
                    "Choose how to continue"
                </h1>
                <p class=TEXT>
                    {move || {
                        let name = wish.name();
                        format!("The application asked for {name}, but you are already signed in here.")
                    }}
                </p>
            </div>
            <div id="signed-in-account" class="flex min-w-0 items-start gap-3 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-3 text-xs text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
                <Icon name=IconName::Account size=icon_size::CONTROL class="shrink-0" />
                <p class="min-w-0">
                    "Signed in as "
                    <span class="block min-w-0 text-sm font-semibold text-slate-900 [overflow-wrap:anywhere] dark:text-white">
                        {account}
                    </span>
                </p>
            </div>
            <div class="space-y-3 pt-1">
                <button
                    type="button"
                    class=PRIMARY
                    aria-describedby="signed-in-account"
                    aria-busy=move || working(Step::Stay).to_string()
                    disabled=blocked
                    on:click=move |_| wish.stay()
                >
                    {move || if working(Step::Stay) { "Continuing…" } else { "Continue with this account" }}
                </button>
                <button
                    type="button"
                    class=SECONDARY
                    aria-busy=move || working(Step::Provider).to_string()
                    disabled=blocked
                    on:click=move |_| wish.open_provider()
                >
                    {move || wish.provider().and_then(|provider| provider.icon()).map(|icon| view! {
                        <ProviderIcon icon=Some(icon) size="size-6 p-1 border-0" />
                    })}
                    <span class="min-w-0 [overflow-wrap:anywhere]">
                        {move || if working(Step::Provider) {
                            format!("Opening {}…", wish.name())
                        } else {
                            format!("Use {}", wish.name())
                        }}
                    </span>
                </button>
                <div class="flex justify-center">
                    <button type="button" class=QUIET disabled=blocked on:click=move |_| wish.use_form()>
                        "Sign in another way"
                    </button>
                </div>
            </div>
            {move || wish.error.get().map(|error| view! {
                <ErrorNotice
                    message="That didn't work. Try again, or choose another way."
                    error
                    on_end=move |()| wish.error.set(None)
                />
            })}
        </section>
    }
}
