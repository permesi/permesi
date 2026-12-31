//! One added server: its addresses, its settings, who may come in, and removing it.
//!
//! Flow Overview: **Check again** reads the server's addresses and only compares them. They count
//! after the form below is saved with the digest of that check; until then every sign-in uses the
//! stored ones. A stored domain is removed at once after a confirmation, separately from the
//! form, so nothing half typed is stored with it.
//!
//! Every change names the state it is based on. If somebody else changed the server meanwhile, it
//! is refused, and the page offers to load the server again. Until then everything typed stays.
//!
//! The client secret belongs to one client ID and one token address. The server refuses to send it
//! anywhere else, so the page asks for it again as soon as one of them differs.

use super::{
    EnabledField, HELP, Refusal, SecretField, TextField,
    access::{AccessDraft, AccessFields},
    add::slow,
    addresses::{SubjectsNotice, address_list, comparison, host_check},
    domains::{DomainsField, NewDomains},
    removal::RemoveServer,
};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Breadcrumb, BreadcrumbItem, Button, CopyValue, DateTime, Icon, IconName,
        Spinner, icon_size,
        ui::{Dialog, ProviderIcon},
        use_unsaved_changes_guard,
    },
    features::providers::{
        self, Change, NewPeople, RuleOwner, Settings, Signup,
        servers::{self, Checked, Custom, Domain, ServerChange, count, host},
    },
    routes::{
        entry_rules::{Confirmer, EntryRules},
        oauth::{
            common::{CARD, DESTRUCTIVE, LABEL, SECONDARY, forget},
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
        sign_in_providers::{explain, state},
    },
};
use leptos::prelude::*;
use leptos_router::{
    components::A,
    hooks::{use_params_map, use_query_map},
};

/// Finds the server of the address in the list, which has everything about it.
#[component]
pub(crate) fn EditServerPage() -> impl IntoView {
    let params = use_params_map();
    let id = Memo::new(move |_| params.read().get("provider").unwrap_or_default());
    let found = LocalResource::new(move || {
        let id = id.get();
        async move { find(&id).await }
    });
    view! {
        <div class="min-w-0 max-w-2xl space-y-6 text-gray-900 dark:text-white">
            <Breadcrumb items=vec![
                BreadcrumbItem::link("Sign-in providers", paths::SIGN_IN_PROVIDERS),
                BreadcrumbItem::current("Edit server"),
            ] />
            {move || match found.get() {
                Some(Ok(Some((settings, custom)))) => view! { <EditServer settings custom /> }.into_any(),
                Some(Ok(None)) => view! {
                    <Alert kind=AlertKind::Error message="This server does not exist here. It may have been removed.".to_owned() />
                    <A href=paths::SIGN_IN_PROVIDERS attr:class=SECONDARY>"Back to Sign-in providers"</A>
                }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=explain(&err) /> }.into_any(),
                None => view! { <Spinner /> }.into_any(),
            }}
        </div>
    }
}

/// An added server with its own part. A built-in provider has none and no page either.
async fn find(id: &str) -> Result<Option<(Settings, Custom)>, AppError> {
    let list = providers::settings().await?;
    Ok(list
        .into_iter()
        .find(|one| one.provider.id == id)
        .and_then(own_part))
}

fn own_part(settings: Settings) -> Option<(Settings, Custom)> {
    let custom = settings.custom.clone()?;
    Some((settings, custom))
}

/// What waits for the password or passkey. The operator repeats it afterwards.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Waiting {
    Check,
    Save,
    Domain,
    Removal,
}

/// The stored server, as the last answer described it, and everything typed on the page.
#[derive(Clone, Copy)]
pub(super) struct Page {
    pub settings: RwSignal<Settings>,
    pub custom: RwSignal<Custom>,
    pub waiting: RwSignal<Waiting>,
    pub reauth: RwSignal<bool>,
    name: RwSignal<String>,
    client: RwSignal<String>,
    secret: RwSignal<String>,
    enabled: RwSignal<bool>,
    access: AccessDraft,
    domains: NewDomains,
    /// The result of the last check, until it is saved or given up.
    found: RwSignal<Option<Checked>>,
    hosts: RwSignal<bool>,
    /// Somebody else changed the server, so nothing here can be saved until it is loaded again.
    outdated: RwSignal<bool>,
}

impl Page {
    fn new(settings: Settings, custom: Custom) -> Self {
        Self {
            name: RwSignal::new(settings.provider.name.clone()),
            client: RwSignal::new(settings.client_id.clone().unwrap_or_default()),
            secret: RwSignal::new(String::new()),
            enabled: RwSignal::new(settings.enabled),
            access: AccessDraft::of(settings.entry),
            domains: NewDomains::new(),
            found: RwSignal::new(None),
            hosts: RwSignal::new(false),
            outdated: RwSignal::new(false),
            waiting: RwSignal::new(Waiting::Save),
            reauth: RwSignal::new(false),
            settings: RwSignal::new(settings),
            custom: RwSignal::new(custom),
        }
    }

    /// Takes over what the server stored, without touching what is typed.
    fn stored(self, settings: Settings) {
        if let Some((settings, custom)) = own_part(settings) {
            self.settings.try_set(settings);
            self.custom.try_set(custom);
        }
    }

    /// The server as it is stored now.
    async fn current(self) -> Option<Settings> {
        let id = self
            .settings
            .try_with_untracked(|it| it.provider.id.clone())?;
        let (settings, _) = find(&id).await.ok().flatten()?;
        Some(settings)
    }

    /// Reads the numbers again. Settings of somebody else are not taken over silently: a later save
    /// would undo them.
    pub async fn refresh(self) {
        let Some(now) = self.current().await else {
            return;
        };
        let theirs = now.custom.as_ref().map(|custom| custom.revision.clone());
        let same = theirs == self.custom.try_with_untracked(|it| it.revision.clone());
        if same {
            self.stored(now);
        } else {
            self.outdated.try_set(true);
        }
    }

    /// Explains a refused change. The other server moving on and another operator are different
    /// conflicts: only the second one makes everything on this page old.
    fn refused(self, error: AppError, show: RwSignal<Option<AppError>>) {
        match servers::code(&error) {
            Some("provider_changed" | "provider_revision_required") => {
                self.outdated.try_set(true);
                return;
            }
            Some("provider_document_changed") => {
                self.found.try_set(None);
            }
            _ => {}
        }
        show.try_set(Some(error));
    }

    /// Replaces everything on the page with what is stored now.
    async fn load_again(self) {
        let Some(now) = self.current().await else {
            return;
        };
        self.name.try_set(now.provider.name.clone());
        self.client
            .try_set(now.client_id.clone().unwrap_or_default());
        self.secret.try_set(String::new());
        self.enabled.try_set(now.enabled);
        self.access.reset(now.entry);
        self.domains.clear();
        self.found.try_set(None);
        self.stored(now);
        self.outdated.try_set(false);
    }

    pub fn ask_again(self, what: Waiting) {
        self.waiting.try_set(what);
        self.reauth.try_set(true);
    }

    /// A check that found something else than what is stored.
    fn news(self) -> Option<Checked> {
        self.found
            .get()
            .filter(|found| self.custom.with(|custom| !found.matches(custom)))
    }

    fn has_domains(self) -> bool {
        self.custom.with(|custom| !custom.domains.is_empty())
            || self.domains.list.with(|list| !list.is_empty())
    }

    /// Whether another client ID would lock everybody out.
    fn client_is_fixed(self) -> bool {
        self.custom
            .with(|custom| custom.pairwise && custom.connected > 0)
    }

    fn token_moved(self) -> bool {
        let now = self
            .custom
            .with(|custom| custom.server.token_endpoint.clone());
        self.news()
            .is_some_and(|found| found.server.token_endpoint != now)
    }

    fn needs_secret(self) -> bool {
        let same = self
            .settings
            .with(|stored| stored.client_id.as_deref() == Some(self.client.get().trim()));
        !same || self.token_moved()
    }

    fn is_dirty(self) -> bool {
        let typed = self.settings.with(|stored| {
            stored.provider.name != self.name.get()
                || stored.client_id.as_deref() != Some(self.client.get().as_str())
                || stored.enabled != self.enabled.get()
                || stored.entry.is_some_and(|entry| {
                    entry.new_people != self.access.people.get()
                        || entry.company_hours.to_string() != self.access.hours.get()
                })
        });
        typed || self.secret.with(|it| !it.is_empty()) || self.domains.is_dirty()
    }

    fn change(self) -> ServerChange {
        let secret = self.secret.get_untracked().trim().to_owned();
        let stored: Vec<_> = self
            .custom
            .with_untracked(|custom| custom.domains.iter().map(|one| one.name.clone()).collect());
        let new = self.domains.list.get_untracked();
        let entry = self.access.entry(!stored.is_empty() || !new.is_empty());
        ServerChange {
            settings: Change {
                enabled: self.enabled.get_untracked(),
                client_id: self.client.get_untracked().trim().to_owned(),
                address: None,
                client_secret: (!secret.is_empty()).then_some(secret),
                entry,
            },
            name: Some(self.name.get_untracked().trim().to_owned()),
            domains: (!new.is_empty()).then(|| [stored, new].concat()),
            digest: untrack(move || self.news()).map(|found| found.digest),
            revision: self.custom.with_untracked(|it| it.revision.clone()),
        }
    }

    /// The stored settings without one domain. Nothing typed goes with it. Without any domain
    /// left, nobody new can come in.
    fn without(self, domain: &str) -> ServerChange {
        let left: Vec<_> = self.custom.with_untracked(|custom| {
            let all = custom.domains.iter().map(|one| one.name.clone());
            all.filter(|one| one != domain).collect()
        });
        self.settings.with_untracked(|stored| ServerChange {
            settings: Change {
                enabled: stored.enabled,
                client_id: stored.client_id.clone().unwrap_or_default(),
                address: None,
                client_secret: None,
                entry: stored.entry.map(|mut entry| {
                    if left.is_empty() {
                        entry.new_people = NewPeople::Nobody;
                    }
                    entry
                }),
            },
            name: None,
            domains: Some(left),
            digest: None,
            revision: self.custom.with_untracked(|it| it.revision.clone()),
        })
    }
}

#[component]
fn EditServer(settings: Settings, custom: Custom) -> impl IntoView {
    let added = use_query_map().with_untracked(|query| query.get("added").is_some());
    let page = Page::new(settings, custom);
    let notice = RwSignal::new("");
    let check_notice = RwSignal::new("");
    let removing = RwSignal::new(None::<Domain>);
    let asking = RwSignal::new(false);
    let deleting = RwSignal::new(false);
    use_unsaved_changes_guard(Signal::derive(move || page.is_dirty()));
    on_cleanup(move || {
        forget(&page.secret);
    });
    let ask = Callback::new(move |domain| {
        removing.set(Some(domain));
        asking.set(true);
    });
    view! {
        <Header page />
        {added.then(|| view! {
            <Alert kind=AlertKind::Success message="The server was added. Connect your own account to it under Security, then sign out and try it.".to_owned() />
        })}
        <Show when=move || page.settings.with(|it| !it.enabled)>
            <Alert kind=AlertKind::Info quiet=true message="This server is turned off. It is not on the sign-in and sign-up pages, and nobody can sign in with it. Connections stay stored, and people can still disconnect it under Security.".to_owned() />
        </Show>
        <Outdated page />
        <Addresses page notice=check_notice />
        <SettingsForm page notice on_remove=ask />
        <Rules page />
        <RemoveServer page open=deleting />
        <DomainDialog page removing open=asking />
        <ReauthenticateDialog id="server-reauth" error_id="server-reauth-error" open=page.reauth verified=move |()| match page.waiting.get_untracked() {
            Waiting::Check => check_notice.set("Confirmed. Check again now."),
            Waiting::Save => notice.set("Confirmed. Save again."),
            Waiting::Domain => asking.set(true),
            Waiting::Removal => deleting.set(true),
        } />
    }
}

/// Somebody else changed the server. Loading it again is up to the operator, because it replaces what
/// was typed.
#[component]
fn Outdated(page: Page) -> impl IntoView {
    let load = Action::new_local(move |(): &()| page.load_again());
    let busy = load.pending();
    view! {
        <Show when=move || page.outdated.get()>
            <div id="server-outdated" class="space-y-3">
                <Alert kind=AlertKind::Warning message="Somebody else, or your own last save, changed this server. What you typed is still here. Loading the server again replaces it.".to_owned() />
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| { load.dispatch(()); }>
                    <Icon name=IconName::Refresh size=icon_size::INLINE />
                    {move || if busy.get() { "Loading…" } else { "Load it again" }}
                </button>
            </div>
        </Show>
    }
}

#[component]
fn Header(page: Page) -> impl IntoView {
    let numbers = move || {
        page.custom.with(|custom| {
            format!(
                "{} came from it · {} connected it · {}",
                count(custom.accounts, "account"),
                if custom.connected == 1 {
                    "1 person".to_owned()
                } else {
                    format!("{} people", custom.connected)
                },
                count(custom.rules + custom.application_rules, "rule")
            )
        })
    };
    view! {
        <header class="flex min-w-0 items-start gap-4">
            <ProviderIcon icon=page.settings.with_untracked(|it| it.provider.icon()) size="size-12 p-3" />
            <div class="min-w-0">
                <h1 class="flex flex-wrap items-center gap-2 text-2xl font-semibold">
                    <span class="min-w-0 [overflow-wrap:anywhere]">{move || page.settings.with(|it| it.provider.name.clone())}</span>
                    {move || page.settings.with(state)}
                </h1>
                <p id="server-numbers" class="mt-1 text-sm text-gray-500 dark:text-gray-400">{numbers}</p>
            </div>
        </header>
    }
}

/// The stored addresses, or a comparison after a check that found others.
#[component]
fn Addresses(page: Page, notice: RwSignal<&'static str>) -> impl IntoView {
    let error = RwSignal::new(None::<AppError>);
    let check = Action::new_local(move |(): &()| {
        let (id, address) = (
            page.settings.with_untracked(|it| it.provider.id.clone()),
            page.custom.with_untracked(|it| it.server.issuer.clone()),
        );
        async move {
            match servers::check(&address, Some(&id)).await {
                Ok(found) => {
                    page.hosts.try_set(false);
                    page.found.try_set(Some(found));
                }
                Err(err) if needs_reauthentication(&err) => page.ask_again(Waiting::Check),
                Err(err) => {
                    error.try_set(Some(slow(err)));
                }
            }
        }
    });
    let busy = check.pending();
    let blocked = move || {
        busy.get() || error.with(|error| error.as_ref().is_some_and(|error| error.wait().is_some()))
    };
    let same = move || page.found.with(Option::is_some) && page.news().is_none();
    view! {
        <section id="server-addresses" class=format!("space-y-5 {CARD}") aria-labelledby="server-addresses-heading">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div class="min-w-0 flex-1 basis-60">
                    <h2 id="server-addresses-heading" class="text-lg font-medium">"Addresses of the server"</h2>
                    <p class="mt-1 text-sm text-gray-600 dark:text-gray-300">
                        "Last checked "{move || view! { <DateTime value=page.custom.with(|it| it.checked_at.clone()) /> }}
                        ". They change only when you check again and save. Signing keys are refreshed by themselves."
                    </p>
                </div>
                <button type="button" class=SECONDARY disabled=blocked on:click=move |_| {
                    error.set(None);
                    notice.set("");
                    page.found.set(None);
                    check.dispatch(());
                }>
                    <Icon name=IconName::Refresh size=icon_size::INLINE />
                    {move || if busy.get() { "Checking…" } else { "Check again" }}
                </button>
            </div>
            <p id="server-check-notice" role="status" class="text-sm font-medium text-emerald-700 empty:hidden dark:text-emerald-300">
                {move || if same() { "Everything matches what is stored." } else { notice.get() }}
            </p>
            <Show when=move || error.with(Option::is_some)>
                <p class="text-sm font-medium">"The check failed. Nothing was changed, and sign-in still uses the addresses below."</p>
            </Show>
            <Refusal id="server-check-error" error />
            {move || match page.news() {
                Some(found) => view! { <News page found /> }.into_any(),
                None => page.custom.with(|it| address_list(&it.server)),
            }}
        </section>
    }
}

/// What the check found and what it means for the form below.
#[component]
fn News(page: Page, found: Checked) -> impl IntoView {
    let stored = page.custom.get_untracked();
    let token = (found.server.token_endpoint != stored.server.token_endpoint).then(|| format!(
        "The token address changed, now on {}. The stored client secret belongs to the old one and is not sent anywhere else. Enter the client secret again below, or create a new one at the server first.",
        host(&found.server.token_endpoint)
    ));
    let differences = comparison(&stored, &found);
    let hosts = host_check(&found.server, page.hosts);
    let subjects = found.subjects;
    view! {
        <Alert kind=AlertKind::Warning message="The server describes itself differently now. Nothing changed yet: sign-in uses the current values until you save.".to_owned() />
        {differences}
        {token.map(|message| view! { <Alert kind=AlertKind::Warning message quiet=true /> })}
        <SubjectsNotice subjects />
        {hosts}
        <div class="flex flex-wrap justify-end gap-3">
            <button type="button" class=SECONDARY on:click=move |_| page.found.set(None)>"Keep current values"</button>
            <Button button_type="button" on_click=move |_| submit_settings()>"Save new values"</Button>
        </div>
    }
}

const FORM: &str = "server-settings";

/// The addresses are part of the same change as the fields, so that button submits the form too and
/// the browser points out a missing secret.
fn submit_settings() {
    use wasm_bindgen::JsCast;
    let form = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id(FORM))
        .and_then(|element| element.dyn_into::<web_sys::HtmlFormElement>().ok());
    if let Some(form) = form {
        let _ = form.request_submit();
    }
}

#[component]
fn SettingsForm(
    page: Page,
    notice: RwSignal<&'static str>,
    on_remove: Callback<Domain>,
) -> impl IntoView {
    let error = RwSignal::new(None::<AppError>);
    let unconfirmed = RwSignal::new(false);
    let save = Action::new_local(move |change: &ServerChange| {
        let change = change.clone();
        let provider = page.settings.with_untracked(|it| it.provider.clone());
        async move {
            match servers::change(&provider, &change).await {
                Ok(stored) => {
                    page.secret.try_set(String::new());
                    page.domains.clear();
                    page.found.try_set(None);
                    page.name.try_set(stored.provider.name.clone());
                    page.access.reset(stored.entry);
                    page.client
                        .try_set(stored.client_id.clone().unwrap_or_default());
                    page.stored(stored);
                    notice.try_set("Saved.");
                }
                Err(err) if needs_reauthentication(&err) => page.ask_again(Waiting::Save),
                Err(err) => page.refused(err, error),
            }
        }
    });
    let busy = save.pending();
    let disabled = Signal::from(busy);
    let settings = page.settings.get_untracked();
    let signup = settings.signup.as_ref().map(Signup::note);
    let locked = Signal::derive(move || busy.get() || page.client_is_fixed());
    let id_help = Signal::derive(move || {
        if page.client_is_fixed() {
            page.custom.with(|custom| format!(
                "It can't change while people are connected ({} now). This server gives each client ID other identifiers for the same people, so nobody would be recognized any more. A new client secret is fine.",
                custom.connected
            ))
        } else {
            "The name of this registration at the server.".to_owned()
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        error.set(None);
        notice.set("");
        let stored: Vec<_> = page
            .custom
            .with_untracked(|custom| custom.domains.iter().map(|one| one.name.clone()).collect());
        if !page.domains.take_typed(&stored) {
            return;
        }
        let asks =
            untrack(move || page.news()).is_some_and(|found| !found.server.other_hosts.is_empty());
        unconfirmed.set(asks && !page.hosts.get_untracked());
        if !unconfirmed.get_untracked() {
            save.dispatch(page.change());
        }
    };
    view! {
        <form id=FORM class=format!("space-y-6 {CARD}") autocomplete="off" on:submit=submit>
            <h2 class="text-lg font-medium">"Settings"</h2>
            <TextField id="server-name" label="Name" value=page.name disabled max=40 help="People see it on the sign-in and security pages. Up to 40 characters." />
            <Fixed settings />
            <TextField id="server-client-id" label="Client ID" value=page.client disabled=locked help=id_help />
            <SecretField value=page.secret disabled needed=Signal::derive(move || page.needs_secret())
                label=Signal::derive(move || if page.token_moved() { "Client secret (needed, because the token address changed)" } else { "Client secret" }) />
            <DomainsField name=Signal::derive(move || page.settings.with(|it| it.provider.name.clone()))
                stored=Signal::derive(move || page.custom.with(|it| it.domains.clone())) new=page.domains disabled on_remove />
            <EnabledField value=page.enabled disabled />
            <AccessFields draft=page.access has_domains=Signal::derive(move || page.has_domains()) disabled signup />
            <p id="server-notice" class="text-sm font-medium text-emerald-700 empty:hidden dark:text-emerald-300" role="status">{move || notice.get()}</p>
            <Show when=move || unconfirmed.get() && !page.hosts.get()>
                <Alert kind=AlertKind::Error message="Confirm the other hosts above first, or keep the current values.".to_owned() />
            </Show>
            <Refusal id="server-save-error" error />
            <Show when=move || page.outdated.get()>
                <Alert kind=AlertKind::Error message="Not saved, because somebody else, or your own last save, changed this server. Load it again at the top of this page.".to_owned() />
            </Show>
            <div class="flex justify-end">
                <Button button_type="submit" disabled=Signal::derive(move || busy.get() || page.outdated.get())>{move || if busy.get() { "Saving…" } else { "Save" }}</Button>
            </div>
        </form>
    }
}

/// What never changes after a server was added.
#[component]
fn Fixed(settings: Settings) -> impl IntoView {
    let id = settings.provider.id;
    let help = format!("Never changes. An application can ask for this server with provider={id}.");
    view! {
        <div class="min-w-0">
            <p class=LABEL>"Identifier"</p>
            <CopyValue value=id label="identifier" code_id="server-identifier" />
            <p class=HELP>{help}</p>
        </div>
        <div class="min-w-0">
            <p class=LABEL>"Address of the server"</p>
            <p class="break-all font-mono text-sm">{settings.address}</p>
            <p class=HELP>"It can't change, because another server could give the same identifier to somebody else. For another address, add a new server."</p>
        </div>
        <div class="min-w-0">
            <p class=LABEL>"Return address"</p>
            <CopyValue value=settings.redirect_uri label="return address" code_id="provider-redirect" />
            <p class=HELP>"Exactly this address has to be registered at the server."</p>
        </div>
    }
}

/// The list of people. It stays reachable while it has entries, because they keep a server from being
/// removed.
#[component]
fn Rules(page: Page) -> impl IntoView {
    let shown = Memo::new(move |_| {
        let listed = page.settings.with(|it| {
            it.entry
                .is_some_and(|entry| entry.new_people == NewPeople::Listed)
        });
        page.custom.with(|custom| {
            (!custom.domains.is_empty() && (listed || custom.rules > 0)).then(|| {
                let names = custom.domains.iter().map(|one| one.name.clone());
                (listed, names.collect::<Vec<_>>())
            })
        })
    });
    view! {
        {move || shown.get().map(|(listed, domains)| {
            let provider = page.settings.with_untracked(|it| it.provider.clone());
            view! {
                <div class="space-y-3">
                    {(!listed).then(|| view! { <Alert kind=AlertKind::Info quiet=true message="This list does not count at the moment, because of the choice above.".to_owned() /> })}
                    <EntryRules
                        owner=RuleOwner::Provider(provider.id.clone())
                        providers=vec![Confirmer { provider, domains: Some(domains) }]
                        on_change=Callback::new(move |()| leptos::task::spawn_local(page.refresh()))
                    />
                </div>
            }
        })}
    }
}

/// Says who loses access with a domain, then removes it at once.
#[component]
fn DomainDialog(
    page: Page,
    removing: RwSignal<Option<Domain>>,
    open: RwSignal<bool>,
) -> impl IntoView {
    let error = RwSignal::new(None::<AppError>);
    let remove = Action::new_local(move |change: &ServerChange| {
        let change = change.clone();
        let provider = page.settings.with_untracked(|it| it.provider.clone());
        async move {
            match servers::change(&provider, &change).await {
                Ok(stored) => {
                    page.stored(stored);
                    open.try_set(false);
                }
                Err(err) if needs_reauthentication(&err) => {
                    open.try_set(false);
                    page.ask_again(Waiting::Domain);
                }
                Err(err) => {
                    page.refused(err, error);
                    if page.outdated.try_get_untracked() == Some(true) {
                        open.try_set(false);
                    }
                }
            }
        }
    });
    Effect::new(move |_| {
        if open.get() {
            error.set(None);
        }
    });
    let busy = remove.pending();
    let effect = move || {
        let domain = removing.get()?;
        let name = page.settings.with(|it| it.provider.name.clone());
        let last = page.custom.with(|it| it.domains.len() == 1);
        let Domain {
            name: domain,
            accounts,
            rules,
        } = domain;
        Some(view! {
            <p class="text-sm [overflow-wrap:anywhere]">{format!("{name} can no longer confirm addresses at @{domain}. This happens right away:")}</p>
            <ul class="list-disc space-y-2 pl-5 text-sm [overflow-wrap:anywhere]">
                <li>{format!("{} at @{domain} came from this server. Whoever has no other way in is signed out now, also from applications. An access token issued before stays valid until it expires.", count(accounts, "account"))}</li>
                <li>{format!("{} for this domain, here and in applications: they are deleted.", count(rules, "rule"))}</li>
                <li>{format!("New people at @{domain} can't come in with {name} any more.")}</li>
                {last.then(|| view! { <li>"It is the last domain. Without one, only people with an account here can use this server."</li> })}
                <li>"Personal accounts with a passkey or password of their own stay, and connections under Security stay."</li>
            </ul>
        })
    };
    view! {
        <Dialog id="server-domain-removal" title="Remove this domain" icon=IconName::Delete open busy>
            <div class="space-y-4">
                {effect}
                <Refusal id="server-domain-removal-error" error />
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                    <button type="button" class=DESTRUCTIVE disabled=move || busy.get() on:click=move |_| {
                        if busy.get_untracked() { return; }
                        error.set(None);
                        if let Some(domain) = removing.get_untracked() { remove.dispatch(page.without(&domain.name)); }
                    }>{move || if busy.get() { "Removing…" } else { "Remove domain and sign them out" }}</button>
                </div>
            </div>
        </Dialog>
    }
}
