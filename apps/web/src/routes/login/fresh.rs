//! A new sign-in that an application asks for, and the way back without one.
//!
//! Flow Overview: the server marks the address of this page when a session that is still open isn't
//! enough. The page then asks the server what to say and shows the usual form with it, or what the
//! account lacks. Nothing goes on by itself until somebody signs in or the server says that the
//! present session is enough. If it can't answer, signing in is still the right step.
//!
//! A wanted provider comes first; this page takes over when that choice is made.

use crate::{
    app_lib::AppError,
    components::{ErrorNotice, Icon, IconName, Spinner, icon_size},
    features::auth::{
        authorization,
        demand::{self, Demand, Pending},
        state::{AuthContext, use_auth},
    },
    routes::paths,
};
use leptos::{html::H1, prelude::*, task::spawn_local};

use super::choice::{CARD, HEADING, PRIMARY, ProviderWish, QUIET, SECONDARY, TEXT};

/// What the page shows.
#[derive(Clone, Debug, PartialEq)]
enum View {
    /// Nobody demands anything: the usual page.
    Usual,
    Reading,
    /// The form, with the server's answer if there was one.
    Form(Option<Pending>),
    /// A page of its own, because no form would help this account.
    Lacking(Pending),
}

/// The demand of the application, shared by the page and its form.
#[derive(Clone, Copy)]
pub(super) struct FreshSignIn {
    auth: AuthContext,
    view: RwSignal<View>,
    request: StoredValue<Option<String>>,
    expired: RwSignal<bool>,
    leaving: RwSignal<bool>,
    error: RwSignal<Option<AppError>>,
}

impl FreshSignIn {
    /// Asks the server if the address or this tab says that a new sign-in is demanded, as soon as no
    /// choice of a provider is open.
    pub(super) fn from_page(wish: ProviderWish, returned: bool) -> Self {
        let waits = !returned && authorization::sign_in_waits();
        let fresh = Self {
            auth: use_auth(),
            view: RwSignal::new(if waits { View::Reading } else { View::Usual }),
            request: StoredValue::new(authorization::pending_request()),
            expired: RwSignal::new(false),
            leaving: RwSignal::new(false),
            error: RwSignal::new(None),
        };
        if waits {
            let asked = StoredValue::new(false);
            Effect::new(move |_| {
                if !wish.is_open() && !asked.get_value() {
                    asked.set_value(true);
                    fresh.read();
                }
            });
            // The browser can show this page again as it was. Its request may be answered by now.
            let shown = window_event_listener(leptos::ev::pageshow, move |event| {
                if event.persisted() {
                    let _ = window().location().reload();
                }
            });
            on_cleanup(move || shown.remove());
        }
        fresh
    }

    /// Whether a page of its own takes the place of the form.
    pub(super) fn is_open(self) -> bool {
        self.view
            .with(|view| matches!(view, View::Reading | View::Lacking(_)))
    }

    /// Whether the form is needed although somebody is signed in.
    pub(super) fn wants_sign_in(self) -> bool {
        self.view.with(|view| matches!(view, View::Form(_)))
    }

    /// Whether the authorization was over when the page asked.
    pub(super) fn is_expired(self) -> bool {
        self.expired.get()
    }

    fn read(self) {
        let Some(request) = self.request.get_value() else {
            self.view.set(View::Usual);
            return;
        };
        spawn_local(async move {
            let answer = demand::pending(&request).await;
            if self.view.try_get_untracked() != Some(View::Reading) {
                return;
            }
            match answer {
                Ok(Pending::Normal) => self.go_on(),
                Ok(answer @ Pending::SignIn { .. }) => self.view.set(View::Form(Some(answer))),
                Ok(answer) => self.view.set(View::Lacking(answer)),
                Err(AppError::Http { status: 400, .. }) => {
                    self.expired.set(true);
                    authorization::forget_request();
                    self.view.set(View::Usual);
                }
                Err(_) => self.view.set(View::Form(None)),
            }
        });
    }

    /// The present session is enough, so whoever is signed in goes on to the application.
    fn go_on(self) {
        authorization::release_choice();
        self.view.set(View::Usual);
        if self.auth.is_full_session.get_untracked() {
            self.auth.resume_authorization();
        }
    }

    /// Goes back to the application, which learns that nobody signed in.
    fn leave(self, proof: String) {
        let Some(request) = self.request.get_value() else {
            return;
        };
        self.error.set(None);
        self.leaving.set(true);
        spawn_local(async move {
            let error = match demand::decline(&request, &proof).await {
                Ok(url) => {
                    authorization::forget_request();
                    if window().location().assign(&url).is_ok() {
                        return;
                    }
                    AppError::Config("The application could not be opened.".to_owned())
                }
                Err(error) => error,
            };
            self.leaving.try_set(false);
            self.error.try_set(Some(error));
        });
    }
}

/// The form for somebody else than the person who is signed in. The application still waits, and the
/// way back to it stays.
fn another_account(application: &str, proof: &str) -> Pending {
    Pending::SignIn {
        application: application.to_owned(),
        demand: Demand::Login,
        signed_in: false,
        provider_only: false,
        provider: None,
        proof: proof.to_owned(),
    }
}

/// Heading and first sentence of the form.
fn words(answer: Option<&Pending>) -> (&'static str, String) {
    const AGAIN: &str = "Sign in again";
    match answer {
        Some(Pending::SignIn {
            application,
            signed_in: false,
            ..
        }) => (
            "Sign in",
            format!("{application} asks you to sign in before you go on."),
        ),
        Some(Pending::SignIn {
            application,
            provider_only: true,
            provider,
            ..
        }) => (AGAIN, only_provider(application, provider.as_deref())),
        Some(Pending::SignIn {
            application,
            demand: Demand::MaxAge,
            ..
        }) => (
            AGAIN,
            format!("Your last sign-in is too long ago for what {application} wants to do."),
        ),
        Some(Pending::SignIn { application, .. }) => (
            AGAIN,
            format!(
                "{application} asks you to sign in again before you go on. You stay signed in on your other devices."
            ),
        ),
        _ => (
            AGAIN,
            "The application asks you to sign in again before you go on.".to_owned(),
        ),
    }
}

fn only_provider(application: &str, provider: Option<&str>) -> String {
    let provider = provider.unwrap_or("The provider");
    format!(
        "{provider} confirmed who you are. It doesn't tell us if you signed in just now, and {application} asks for that."
    )
}

/// The heading of the sign-in form.
#[component]
pub(super) fn FormHeading(fresh: FreshSignIn) -> impl IntoView {
    move || {
        let (heading, text) = match fresh.view.get() {
            View::Form(answer) => words(answer.as_ref()),
            _ => (
                "Sign in",
                "Use a passkey for a faster, passwordless sign-in.".to_owned(),
            ),
        };
        view! {
            <div class="space-y-1.5">
                <h1 class="text-2xl font-semibold text-slate-900 dark:text-white">{heading}</h1>
                <p class="text-sm text-slate-500 [overflow-wrap:anywhere] dark:text-slate-300">{text}</p>
            </div>
        }
    }
}

/// The way back beneath the form, if the server said where it leads.
#[component]
pub(super) fn FormBack(fresh: FreshSignIn) -> impl IntoView {
    move || {
        let View::Form(Some(Pending::SignIn {
            application, proof, ..
        })) = fresh.view.get()
        else {
            return ().into_any();
        };
        view! {
            <div class="mt-6 border-t border-slate-100 pt-4 dark:border-slate-700/80">
                <Back fresh application proof class=QUIET />
            </div>
        }
        .into_any()
    }
}

#[component]
fn Back(
    fresh: FreshSignIn,
    application: String,
    proof: String,
    class: &'static str,
) -> impl IntoView {
    let blocked = move || {
        fresh.leaving.get()
            || fresh
                .error
                .with(|error| error.as_ref().is_some_and(|error| error.wait().is_some()))
    };
    view! {
        <button type="button" class=class disabled=blocked on:click=move |_| fresh.leave(proof.clone())>
            <Icon name=IconName::Back size=icon_size::INLINE class="shrink-0" />
            <span class="min-w-0 text-left [overflow-wrap:anywhere]">{format!("Back to {application}")}</span>
        </button>
        {move || fresh.error.get().map(|error| view! {
            <ErrorNotice
                message="We couldn't take you back. Try again, or open the application yourself."
                error
                on_end=move |()| fresh.error.set(None)
            />
        })}
    }
}

/// What stands in place of the form.
#[component]
pub(super) fn FreshSignInPage(fresh: FreshSignIn) -> impl IntoView {
    view! {
        <div class="flex min-h-[70vh] items-center justify-center px-1 py-8 sm:px-6 sm:py-10">
            {move || match fresh.view.get() {
                View::Lacking(Pending::CreatePasskey { application, provider, proof }) => view! {
                    <Lacking
                        fresh
                        text=only_provider(&application, provider.as_deref())
                        create=true
                        application
                        proof
                    />
                }.into_any(),
                View::Lacking(Pending::Company { application, proof }) => view! {
                    <Lacking
                        fresh
                        text="Your company's sign-in can't confirm this yet. Ask your administrator.".to_owned()
                        create=false
                        application
                        proof
                    />
                }.into_any(),
                _ => view! {
                    <section class=CARD aria-label="Sign in again">
                        <div class="flex justify-center py-3"><Spinner /></div>
                    </section>
                }.into_any(),
            }}
        </div>
    }
}

/// Says what the account lacks. Somebody else can still sign in here.
#[component]
fn Lacking(
    fresh: FreshSignIn,
    text: String,
    create: bool,
    application: String,
    proof: String,
) -> impl IntoView {
    let heading = NodeRef::<H1>::new();
    Effect::new(move |_| {
        if let Some(heading) = heading.get() {
            let _ = heading.focus();
        }
    });
    let another = StoredValue::new(another_account(&application, &proof));
    let next = create.then(|| {
        format!("Create a passkey first. Then start again from {application} and sign in with it.")
    });
    view! {
        <section id="login-demand" class=CARD aria-labelledby="login-demand-heading">
            <div class="space-y-1.5">
                <h1 id="login-demand-heading" node_ref=heading tabindex="-1" class=HEADING>
                    "Sign in again"
                </h1>
                <p class=TEXT>{text}</p>
                {next.map(|next| view! { <p class=TEXT>{next}</p> })}
            </div>
            <div class="space-y-3 pt-1">
                // A full page load: going back then asks the server again.
                {create.then(|| view! {
                    <a href=paths::ACCOUNT_SECURITY rel="external" class=PRIMARY>"Create a passkey"</a>
                })}
                <Back fresh application proof class=SECONDARY />
                <div class="flex justify-center">
                    <button type="button" class=QUIET on:click=move |_| fresh.view.set(View::Form(Some(another.get_value())))>
                        "Use another account"
                    </button>
                </div>
            </div>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_never_say_again_to_somebody_who_is_not_signed_in() {
        let answer = |signed_in, provider_only, demand| Pending::SignIn {
            application: "Notes".to_owned(),
            demand,
            signed_in,
            provider_only,
            provider: None,
            proof: String::new(),
        };
        for demand in [Demand::Login, Demand::MaxAge] {
            let (heading, text) = words(Some(&answer(false, false, demand)));
            assert_eq!(heading, "Sign in");
            assert!(!text.contains("again") && text.contains("Notes"));
            let (heading, text) = words(Some(&answer(true, true, demand)));
            assert_eq!(heading, "Sign in again");
            assert!(text.starts_with("The provider confirmed who you are."));
        }
        let (_, old) = words(Some(&answer(true, false, Demand::MaxAge)));
        assert!(old.contains("too long ago"));
        let (_, login) = words(Some(&answer(true, false, Demand::Login)));
        assert!(login.contains("other devices"));
        assert!(words(None).1.contains("The application"));
    }
}
