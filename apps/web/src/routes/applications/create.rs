//! Creating an application together with its first client.
//!
//! Flow Overview: the operator names the application, says what kind of program it is and where
//! people return to, and has to answer who may sign in; there is no preselected answer. The
//! server creates application, client and secret in one step. The page then shows the values to
//! configure. The secret exists only in this mounted page: it is never part of an action result
//! or of browser storage, and leaving the page drops it.

use super::list::PRIMARY_LINK;
use crate::{
    app_lib::AppError,
    components::{BrandMark, Breadcrumb, BreadcrumbItem, Button, CopyValue},
    features::{
        applications::{
            client,
            types::{Access, CreateApplicationRequest, CreatedApplication, FirstClientRequest},
        },
        oauth::{paths::ApplicationPaths, types::ClientType},
    },
    routes::{
        oauth::{
            common::{
                CARD, FormError, INPUT, LABEL, SECONDARY, error_message, forget, on_page_hidden,
            },
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

const CHOICE: &str = "flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3 hover:bg-gray-50 has-[:checked]:border-blue-500 has-[:checked]:bg-blue-50/50 dark:border-gray-700 dark:hover:bg-gray-700 dark:has-[:checked]:border-blue-500 dark:has-[:checked]:bg-blue-950/25";

/// What kind of program signs people in. Only a server can keep a secret.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Program {
    Server,
    Browser,
    Native,
}

impl Program {
    const ALL: [Self; 3] = [Self::Server, Self::Browser, Self::Native];

    const fn value(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Browser => "browser",
            Self::Native => "native",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Server => "Website with a server",
            Self::Browser => "Browser app",
            Self::Native => "Phone, desktop or command-line app",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Server => "Signs people in on your server and keeps a client secret there.",
            Self::Browser => "Runs only in the browser, so it gets no secret.",
            Self::Native => "Runs on the device of a person, so it gets no secret.",
        }
    }

    const fn client_type(self) -> ClientType {
        match self {
            Self::Server => ClientType::Confidential,
            Self::Browser | Self::Native => ClientType::Public,
        }
    }
}

/// The form, and after a successful creation the values to configure.
#[component]
pub(crate) fn CreateApplicationPage() -> impl IntoView {
    let created = RwSignal::new(None::<CreatedApplication>);
    on_cleanup(move || {
        forget(&created);
    });
    // The browser can show this page again as it was. The other values may stay.
    on_page_hidden(move || {
        if created.with_untracked(|value| {
            value
                .as_ref()
                .is_some_and(|value| value.credential.is_some())
        }) {
            created.update(|value| {
                if let Some(value) = value {
                    value.credential = None;
                }
            });
        }
    });
    view! {
        <div class="min-w-0 space-y-6 text-gray-900 dark:text-white">
            <Breadcrumb items=vec![
                BreadcrumbItem::link("Applications", paths::APPLICATIONS),
                BreadcrumbItem::current("Create"),
            ] />
            {move || created.get().map_or_else(
                || view! { <CreateForm created /> }.into_any(),
                |value| view! { <Created value /> }.into_any(),
            )}
        </div>
    }
}

#[component]
fn CreateForm(created: RwSignal<Option<CreatedApplication>>) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let program = RwSignal::new(Program::Server);
    let redirect = RwSignal::new(String::new());
    let access = RwSignal::new(None::<Access>);
    let profile = RwSignal::new(false);
    let email = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let notice = RwSignal::new(String::new());
    let reauth = RwSignal::new(false);
    let create = Action::new_local(move |request: &CreateApplicationRequest| {
        let request = request.clone();
        async move {
            match client::create(&request).await {
                Ok(value) => {
                    created.try_set(Some(value));
                }
                Err(err) if needs_reauthentication(&err) => {
                    reauth.try_set(true);
                }
                // It may exist by now, and trying again would only report that the name is taken.
                Err(AppError::Timeout(_) | AppError::Network(_)) => {
                    error.try_set("No answer arrived. Look at the list of applications before you try again: it may have been created. If its client needs a secret, create a new one there.".to_owned());
                }
                Err(err) => {
                    error.try_set(error_message(&err));
                }
            }
        }
    });
    let busy = create.pending();
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        notice.set(String::new());
        let Some(access) = access.get_untracked() else {
            error.set("Choose who can sign in.".to_owned());
            return;
        };
        error.set(String::new());
        create.dispatch(CreateApplicationRequest {
            name: name.get_untracked().trim().to_owned(),
            access,
            client: FirstClientRequest {
                client_type: program.get_untracked().client_type(),
                redirect_uris: vec![redirect.get_untracked().trim().to_owned()],
                scopes: [
                    ("openid", true),
                    ("profile", profile.get_untracked()),
                    ("email", email.get_untracked()),
                ]
                .into_iter()
                .filter(|(_, chosen)| *chosen)
                .map(|(scope, _)| scope.to_owned())
                .collect(),
            },
        });
    };
    view! {
        <header>
            <h1 class="text-2xl font-semibold">"Create application"</h1>
            <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"Connect one website or app. You can add more clients to it later."</p>
        </header>
        <div class="grid items-start gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
            <form id="create-application" class=format!("space-y-6 {CARD}") on:submit=submit>
                <div>
                    <label for="application-name" class=LABEL>"Name"</label>
                    <input id="application-name" class=INPUT required maxlength="255" autofocus autocomplete="off" placeholder="Example shop" aria-describedby="application-name-help create-application-error"
                        prop:value=move || name.get() disabled=move || busy.get() on:input=move |ev| name.set(event_target_value(&ev)) />
                    <p id="application-name-help" class="mt-1 text-xs text-gray-500 dark:text-gray-400">"People see this name when they sign in."</p>
                </div>
                <fieldset disabled=move || busy.get() class="space-y-3">
                    <legend class=LABEL>"What is it?"</legend>
                    {Program::ALL.into_iter().map(|option| view! {
                        <label class=CHOICE>
                            <input type="radio" name="program" value=option.value() class="mt-1" prop:checked=move || program.get() == option on:change=move |_| program.set(option) />
                            <span class="min-w-0"><span class="block text-sm font-medium">{option.label()}</span><span class="block text-sm text-gray-500 dark:text-gray-400">{option.description()}</span></span>
                        </label>
                    }).collect_view()}
                </fieldset>
                <div>
                    <label for="application-redirect" class=LABEL>"Return address"</label>
                    <input id="application-redirect" class=INPUT required maxlength="2048" spellcheck="false" autocomplete="off" aria-describedby="application-redirect-help create-application-error"
                        placeholder=move || if program.get() == Program::Native { "http://127.0.0.1/callback" } else { "https://shop.example/callback" }
                        prop:value=move || redirect.get() disabled=move || busy.get() on:input=move |ev| redirect.set(event_target_value(&ev)) />
                    <p id="application-redirect-help" class="mt-1 text-xs text-gray-500 dark:text-gray-400">"Permesi sends people back to exactly this address after they sign in. The documentation of your software calls it redirect URI or callback URL."</p>
                </div>
                <fieldset disabled=move || busy.get() class="space-y-3">
                    <legend class=LABEL>"Who can sign in?"</legend>
                    {Access::ALL.into_iter().map(|option| view! {
                        <label class=CHOICE>
                            <input type="radio" name="access" required class="mt-1" value=match option { Access::Everyone => "everyone", Access::Assigned => "assigned" }
                                prop:checked=move || access.get() == Some(option) on:change=move |_| access.set(Some(option)) />
                            <span class="min-w-0"><span class="block text-sm font-medium">{option.label()}</span><span class="block text-sm text-gray-500 dark:text-gray-400">{option.description()}</span></span>
                        </label>
                    }).collect_view()}
                </fieldset>
                <fieldset disabled=move || busy.get() class="space-y-3">
                    <legend class=LABEL>"What may it ask people for?"</legend>
                    <p class="text-sm text-gray-500 dark:text-gray-400">"It always learns which account signed in. Everything else is optional, and people see it before they agree. You can change this later."</p>
                    {[
                        ("profile", "Profile", "Name, public profile, picture and website.", profile),
                        ("email", "E-mail address", "The address and whether it is confirmed.", email),
                    ].into_iter().map(|(scope, label, description, chosen)| view! {
                        <label class=CHOICE>
                            <input type="checkbox" name="scope" value=scope class="mt-1" prop:checked=move || chosen.get() on:change=move |ev| chosen.set(event_target_checked(&ev)) />
                            <span class="min-w-0"><span class="block text-sm font-medium">{label}</span><span class="block text-sm text-gray-500 dark:text-gray-400">{description}</span></span>
                        </label>
                    }).collect_view()}
                </fieldset>
                <p class="text-sm text-emerald-700 dark:text-emerald-300" role="status">{move || notice.get()}</p>
                <FormError id="create-application-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <A href=paths::APPLICATIONS attr:class=SECONDARY>"Cancel"</A>
                    <Button button_type="submit" disabled=busy>{move || if busy.get() { "Creating…" } else { "Create application" }}</Button>
                </div>
            </form>
            <SignInPreview name access />
        </div>
        <ReauthenticateDialog id="create-application-reauth" error_id="create-application-reauth-error" open=reauth verified=move |()| {
            notice.set("Confirmed. Create the application again.".to_owned());
        } />
    }
}

/// Shows roughly what people will see. Nothing in it can be used, so it is hidden from
/// assistive technology and the keyboard.
#[component]
fn SignInPreview(name: RwSignal<String>, access: RwSignal<Option<Access>>) -> impl IntoView {
    let shown = move || {
        let name = name.get();
        let name = name.trim();
        if name.is_empty() {
            "Your application".to_owned()
        } else {
            name.to_owned()
        }
    };
    view! {
        <aside id="sign-in-preview" aria-hidden="true" class="min-w-0 select-none rounded-xl border border-dashed border-gray-300 bg-gray-50 p-5 dark:border-gray-700 dark:bg-gray-900/50">
            <p class="mb-4 text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-gray-400">"Preview"</p>
            <div class="mx-auto max-w-xs space-y-4 rounded-xl border border-gray-200 bg-white p-5 shadow-sm dark:border-gray-700 dark:bg-gray-800">
                <div class="space-y-1 text-center">
                    <p class="break-words text-lg font-semibold">{shown}</p>
                    <p class="text-sm text-gray-500 dark:text-gray-400">"Sign in with your Permesi account to continue."</p>
                </div>
                <div class="rounded-lg border border-gray-300 bg-gray-50 px-3 py-2 text-sm text-gray-400 dark:border-gray-600 dark:bg-gray-700">"alice@example.com"</div>
                <div class="rounded-lg bg-blue-700 px-3 py-2 text-center text-sm font-medium text-white dark:bg-blue-600">"Continue"</div>
                <p class="text-center text-xs text-gray-500 dark:text-gray-400">{move || match access.get() {
                    Some(Access::Everyone) => "Anyone with an account gets in.",
                    Some(Access::Assigned) => "Only people you add get in.",
                    None => "Choose who gets in.",
                }}</p>
                <div class="flex items-center justify-center gap-1.5 border-t border-gray-100 pt-3 text-xs text-gray-500 dark:border-gray-700 dark:text-gray-400">
                    <BrandMark size=14 class="size-3.5" />"Secured by Permesi"
                </div>
            </div>
        </aside>
    }
}

/// The values to configure. This is the only time the secret is shown.
#[component]
fn Created(value: CreatedApplication) -> impl IntoView {
    let CreatedApplication {
        application,
        client,
        credential,
    } = value;
    let paths = ApplicationPaths::new(&application.id);
    let next = if application.access == Access::Assigned {
        (paths.people(), "Add people")
    } else {
        (paths.console(), "Open application")
    };
    let has_secret = credential.is_some();
    let issuer = application.issuer().map(str::to_owned);
    view! {
        <section aria-labelledby="created-heading" class="mx-auto max-w-2xl space-y-6">
            <header>
                <h1 id="created-heading" class="break-words text-2xl font-semibold">{format!("{} is ready", application.name)}</h1>
                <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"Enter these values in the settings of your website or app."</p>
            </header>
            <dl class=format!("space-y-5 {CARD}")>
                {issuer.map(|issuer| view! { <Value title="Issuer" help="Where your software finds the sign-in service."><CopyValue value=issuer label="issuer" code_id="created-issuer" /></Value> })}
                <Value title="Client ID" help="Public. It names this client."><CopyValue value=client.client_id label="client ID" code_id="created-client-id" /></Value>
                <Value title="Audience" help="Your API must accept only access tokens with this audience."><CopyValue value=application.audience label="audience" code_id="created-audience" /></Value>
                {credential.map(|issued| view! {
                    <Value title="Client secret" help="Only for your server. Never put it into a browser or phone app."><CopyValue value=issued.client_secret label="secret" code_id="one-time-client-secret" button_text="Copy Secret" /></Value>
                })}
            </dl>
            <Show when=move || has_secret>
                <p role="note" class="rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/40 dark:text-amber-200">
                    "The secret is shown only now. Save it before you leave this page; if it gets lost, create a new one."
                </p>
            </Show>
            <div class="flex justify-end"><A href=next.0 attr:class=PRIMARY_LINK>{if has_secret { format!("I saved the secret – {}", next.1) } else { next.1.to_owned() }}</A></div>
        </section>
    }
}

#[component]
fn Value(title: &'static str, help: &'static str, children: Children) -> impl IntoView {
    view! {
        <div class="min-w-0">
            <dt class="text-sm font-medium">{title}</dt>
            <dd class="mt-1 min-w-0">{children()}<p class="text-xs text-gray-500 dark:text-gray-400">{help}</p></dd>
        </div>
    }
}
