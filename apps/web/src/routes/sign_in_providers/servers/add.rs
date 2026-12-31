//! Adding a server: first its address, then the registration.
//!
//! Flow Overview:
//! 1) The operator enters name, identifier and address, and the server checks the address.
//! 2) The page shows what was found. Hosts that differ from the entered one need a tick.
//! 3) The page shows the return address to register there and takes client ID and secret.
//! 4) Saving sends the digest of the check. If the server says something else by then, step 2 comes
//!    again, with everything that was typed still in place.

use super::{
    EnabledField, HELP, Refusal, SecretField, TextField,
    access::{AccessDraft, AccessFields, Companies},
    addresses::{SubjectsNotice, address_list, host_check},
    domains::{DomainsField, NewDomains},
};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Breadcrumb, BreadcrumbItem, Button, CopyValue, Spinner, StatusBadge,
        StatusTone, use_unsaved_changes_guard,
    },
    features::providers::{
        self, NewPeople, Settings, Signup,
        servers::{self, Checked, NewServer, host},
    },
    routes::{
        oauth::{
            common::{CARD, INPUT, LABEL, LINK, SECONDARY, forget},
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
        sign_in_providers::explain,
    },
};
use leptos::{prelude::*, task::spawn_local};
use leptos_router::{NavigateOptions, components::A, hooks::use_navigate};

/// Loads the present providers first: they tell which names and identifiers are taken.
#[component]
pub(crate) fn AddServerPage() -> impl IntoView {
    let list = LocalResource::new(|| async { providers::settings().await });
    view! {
        <div class="min-w-0 max-w-2xl space-y-6 text-gray-900 dark:text-white">
            <Breadcrumb items=vec![
                BreadcrumbItem::link("Sign-in providers", paths::SIGN_IN_PROVIDERS),
                BreadcrumbItem::current("Add a server"),
            ] />
            <header>
                <h1 class="text-2xl font-semibold">"Add an OpenID Connect server"</h1>
                <p class="mt-1 text-sm text-gray-600 dark:text-gray-300">"Let people sign in with their company’s own server, such as Keycloak or a single Microsoft Entra ID tenant. First check its address, then enter the registration."</p>
            </header>
            {move || match list.get() {
                Some(Ok(list)) if list.iter().filter(|one| one.custom.is_some()).count() >= servers::MAXIMUM => view! {
                    <Alert kind=AlertKind::Info message=super::super::FULL.to_owned() />
                    <A href=paths::SIGN_IN_PROVIDERS attr:class=SECONDARY>"Back to Sign-in providers"</A>
                }.into_any(),
                Some(Ok(list)) => view! { <AddServer known=list /> }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=explain(&err) /> }.into_any(),
                None => view! { <Spinner /> }.into_any(),
            }}
        </div>
    }
}

/// What the page asks for at the moment.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Address,
    Review,
    Details,
}

/// Everything the operator typed or looked at. It belongs to the page, so no step loses it.
#[derive(Clone, Copy)]
struct Draft {
    step: RwSignal<Step>,
    name: RwSignal<String>,
    slug: RwSignal<String>,
    /// Whether the identifier was typed. Until then it follows the name.
    own_slug: RwSignal<bool>,
    address: RwSignal<String>,
    checked: RwSignal<Option<Checked>>,
    hosts: RwSignal<bool>,
    client: RwSignal<String>,
    secret: RwSignal<String>,
    domains: NewDomains,
    enabled: RwSignal<bool>,
    access: AccessDraft,
    companies: RwSignal<Vec<String>>,
}

impl Draft {
    fn new() -> Self {
        Self {
            step: RwSignal::new(Step::Address),
            name: RwSignal::new(String::new()),
            slug: RwSignal::new(String::new()),
            own_slug: RwSignal::new(false),
            address: RwSignal::new(String::new()),
            checked: RwSignal::new(None),
            hosts: RwSignal::new(false),
            client: RwSignal::new(String::new()),
            secret: RwSignal::new(String::new()),
            domains: NewDomains::new(),
            enabled: RwSignal::new(true),
            access: AccessDraft::of(None),
            companies: RwSignal::new(Vec::new()),
        }
    }

    fn id(self) -> String {
        format!("{}{}", servers::PREFIX, self.slug.get())
    }

    /// The name, or words that fit in a sentence while there is none.
    fn shown_name(self) -> String {
        let name = self.name.get();
        let name = name.trim();
        if name.is_empty() {
            "this server".to_owned()
        } else {
            name.to_owned()
        }
    }

    fn is_dirty(self) -> bool {
        [self.name, self.slug, self.address, self.client, self.secret]
            .iter()
            .any(|field| field.with(|value| !value.is_empty()))
            || self.domains.is_dirty()
    }

    fn request(self, checked: &Checked) -> NewServer {
        let domains = self.domains.list.get_untracked();
        let entry = self.access.entry(!domains.is_empty());
        let listed = entry.is_some_and(|entry| entry.new_people == NewPeople::Listed);
        let companies = self.companies.get_untracked();
        NewServer {
            provider: untrack(move || self.id()),
            name: self.name.get_untracked().trim().to_owned(),
            address: checked.server.issuer.clone(),
            digest: checked.digest.clone(),
            client_id: self.client.get_untracked().trim().to_owned(),
            client_secret: self.secret.get_untracked().trim().to_owned(),
            enabled: self.enabled.get_untracked(),
            initial_rules: domains
                .iter()
                .filter(|domain| listed && companies.contains(domain))
                .map(|domain| format!("@{domain}"))
                .collect(),
            domains,
            entry,
        }
    }
}

/// Says why a name or an identifier can't be used, before anything is sent.
fn conflict(known: &[Settings], id: &str, name: &str) -> Option<&'static str> {
    if known.iter().any(|one| one.provider.id == id) {
        Some("provider_id_taken")
    } else if known
        .iter()
        .any(|one| servers::same_name(&one.provider.name, name))
    {
        Some("provider_name_taken")
    } else {
        None
    }
}

/// A refusal that this page finds out by itself, with the text of the server's.
pub(super) fn refused(code: &str) -> AppError {
    AppError::Http {
        status: 400,
        code: Some(code.to_owned()),
        message: String::new(),
    }
}

/// An answer that did not arrive in time tells operators the same as a server that is too slow.
pub(super) fn slow(error: AppError) -> AppError {
    match error {
        AppError::Timeout(_) => refused("unreachable"),
        other => other,
    }
}

/// The base of every return address, from one the server wrote. The new one differs in its ID only.
fn return_address(known: &[Settings], id: &str) -> Option<String> {
    let one = known.first()?;
    let end = format!("/{}/callback", one.provider.id);
    let base = one.redirect_uri.strip_suffix(&end)?;
    Some(format!("{base}/{id}/callback"))
}

#[component]
fn AddServer(known: Vec<Settings>) -> impl IntoView {
    let known = StoredValue::new(known);
    let draft = Draft::new();
    let error = RwSignal::new(None::<AppError>);
    let notice = RwSignal::new("");
    let reauth = RwSignal::new(false);
    let saved = RwSignal::new(false);
    use_unsaved_changes_guard(Signal::derive(move || !saved.get() && draft.is_dirty()));
    on_cleanup(move || {
        forget(&draft.secret);
    });
    let check = Action::new_local(move |(): &()| {
        let address = draft.address.get_untracked();
        async move {
            match servers::check(&address, None).await {
                Ok(found) => {
                    draft.hosts.try_set(false);
                    draft.checked.try_set(Some(found));
                    draft.step.try_set(Step::Review);
                }
                Err(err) if needs_reauthentication(&err) => {
                    reauth.try_set(true);
                }
                Err(err) => {
                    // A repeated check that fails has to say so next to the address.
                    draft.step.try_set(Step::Address);
                    error.try_set(Some(slow(err)));
                }
            }
        }
    });
    let navigate = StoredValue::new_local(use_navigate());
    let save = Action::new_local(move |server: &NewServer| {
        let server = server.clone();
        async move {
            match servers::create(&server).await {
                Ok(stored) => {
                    draft.secret.try_set(String::new());
                    saved.try_set(true);
                    let page = format!("{}?added=1", paths::sign_in_provider(&stored.provider.id));
                    let options = NavigateOptions {
                        replace: true,
                        ..Default::default()
                    };
                    navigate.try_with_value(|navigate| navigate(&page, options));
                }
                Err(err) if needs_reauthentication(&err) => {
                    reauth.try_set(true);
                }
                // It may be stored by now, and trying again would only say that its name is taken.
                Err(AppError::Timeout(_) | AppError::Network(_)) => {
                    error.try_set(Some(refused("no_answer")));
                }
                Err(err) => {
                    let mut err = err;
                    match servers::code(&err) {
                        Some("provider_document_changed") => {
                            notice.try_set("The server's addresses changed since you checked them. Look at them again. Everything you typed was kept.");
                            spawn_local(async move {
                                check.dispatch(());
                            });
                            return;
                        }
                        // The browser may send a request again by itself when its answer is lost.
                        Some("provider_id_taken") => {
                            err = refused("provider_id_taken_on_save");
                            draft.step.try_set(Step::Address);
                        }
                        Some(
                            "invalid_provider_id"
                            | "provider_name_taken"
                            | "invalid_provider_name"
                            | "issuer_taken",
                        ) => {
                            draft.step.try_set(Step::Address);
                        }
                        _ => {}
                    }
                    error.try_set(Some(err));
                }
            }
        }
    });
    let start_check = move || {
        error.set(None);
        notice.set("");
        if let Some(short) = draft
            .address
            .with_untracked(|it| servers::without_document(it).map(str::to_owned))
        {
            draft.address.set(short);
        }
        draft
            .address
            .update(|address| *address = address.trim().to_owned());
        let slug = draft.slug.get_untracked();
        let id = untrack(move || draft.id());
        let name = draft.name.get_untracked();
        let wrong = if !servers::is_slug(&slug) {
            Some("invalid_provider_id")
        } else if !servers::is_plain_name(&name) {
            Some("invalid_provider_name")
        } else if !draft
            .address
            .with_untracked(|address| servers::is_address(address))
        {
            Some("invalid_provider_address")
        } else {
            known.with_value(|known| conflict(known, &id, &name))
        };
        match wrong {
            Some(code) => error.set(Some(refused(code))),
            None => {
                check.dispatch(());
            }
        }
    };
    let start_save = move || {
        error.set(None);
        notice.set("");
        if !draft.domains.take_typed(&[]) {
            return;
        }
        if let Some(checked) = draft.checked.get_untracked() {
            save.dispatch(draft.request(&checked));
        }
    };
    let checking = check.pending();
    let saving = save.pending();
    view! {
        <p id="server-notice" class="text-sm font-medium text-emerald-700 empty:hidden dark:text-emerald-300" role="status">{move || notice.get()}</p>
        {move || match draft.step.get() {
            Step::Address => view! {
                <AddressForm draft busy=checking error on_submit=start_check />
            }.into_any(),
            Step::Review => view! { <Review draft /> }.into_any(),
            Step::Details => view! {
                <Summary draft disabled=saving />
                <Details known draft busy=saving error on_submit=start_save />
            }.into_any(),
        }}
        <ReauthenticateDialog id="server-reauth" error_id="server-reauth-error" open=reauth verified=move |()| {
            notice.set(if draft.step.get_untracked() == Step::Address {
                "Confirmed. Check the server again."
            } else {
                "Confirmed. Save the server again."
            });
        } />
    }
}

#[component]
fn AddressForm(
    draft: Draft,
    #[prop(into)] busy: Signal<bool>,
    error: RwSignal<Option<AppError>>,
    #[prop(into)] on_submit: Callback<()>,
) -> impl IntoView {
    let follow = Callback::new(move |()| {
        if !draft.own_slug.get_untracked() {
            draft
                .slug
                .set(draft.name.with_untracked(|name| servers::slug(name)));
        }
    });
    let blocked = Signal::derive(move || {
        busy.get() || error.with(|error| error.as_ref().is_some_and(|error| error.wait().is_some()))
    });
    let too_long = move || {
        draft
            .address
            .with(|address| servers::without_document(address).is_some())
    };
    view! {
        <form id="server-address-form" class=format!("space-y-5 {CARD}") autocomplete="off" on:submit=move |ev| {
            ev.prevent_default();
            if !blocked.get_untracked() { on_submit.run(()); }
        }>
            <TextField id="server-name" label="Name" value=draft.name disabled=busy max=40 on_type=follow
                help="People see “Continue with” and this name on the sign-in page. Up to 40 characters." />
            <div class="min-w-0">
                <label for="server-id" class=LABEL>"Identifier"</label>
                <div class="flex min-w-0 items-stretch">
                    <span id="server-id-prefix" class="inline-flex shrink-0 items-center rounded-l-lg border border-r-0 border-gray-300 bg-gray-100 px-3 font-mono text-sm text-gray-600 dark:border-gray-600 dark:bg-gray-600 dark:text-gray-200">{servers::PREFIX}</span>
                    <input id="server-id" class=format!("{INPUT} min-w-0 rounded-l-none font-mono") required minlength="2" maxlength="27" spellcheck="false" autocapitalize="none" autocomplete="off" aria-describedby="server-id-prefix server-id-help"
                        prop:value=move || draft.slug.get() disabled=move || busy.get()
                        on:input=move |ev| { draft.own_slug.set(true); draft.slug.set(event_target_value(&ev)); } />
                </div>
                <p id="server-id-help" class=HELP>"2 to 27 lowercase letters, digits or underscores. It is part of the return address and can never change after saving."</p>
            </div>
            <div>
                <TextField id="server-address" label="Address of the server" value=draft.address disabled=busy kind="url"
                    help="The exact address of the issuer, starting with https://. After saving it can't change." />
                <Show when=too_long>
                    <div class="mt-2 flex flex-wrap items-center gap-3 rounded-lg border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-700 dark:border-blue-400 dark:bg-blue-900/30 dark:text-blue-200">
                        <p class="min-w-0 flex-1 basis-48 [overflow-wrap:anywhere]">"/.well-known/openid-configuration does not belong here. Permesi adds it by itself."</p>
                        <button type="button" class=SECONDARY on:click=move |_| {
                            if let Some(short) = draft.address.with_untracked(|it| servers::without_document(it).map(str::to_owned)) { draft.address.set(short); }
                        }>"Remove it"</button>
                    </div>
                </Show>
            </div>
            <p role="status" class="flex items-center gap-3 text-sm text-gray-600 [overflow-wrap:anywhere] empty:hidden dark:text-gray-300">
                {move || busy.get().then(|| view! { <Spinner /><span class="min-w-0">{format!("Reading what {} says about itself…", draft.address.with(|address| host(address).to_owned()))}</span> })}
            </p>
            <Refusal id="server-check-error" error />
            <div class="flex flex-wrap justify-end gap-3">
                <A href=paths::SIGN_IN_PROVIDERS attr:class=SECONDARY>"Cancel"</A>
                <Button button_type="submit" disabled=blocked>{move || if busy.get() { "Checking…" } else { "Check server" }}</Button>
            </div>
        </form>
    }
}

/// What the server says about itself, to be confirmed.
#[component]
fn Review(draft: Draft) -> impl IntoView {
    let heading = focused_heading();
    let Some(checked) = draft.checked.get_untracked() else {
        return ().into_any();
    };
    let server = checked.server.clone();
    let written = (server.issuer != draft.address.get_untracked()).then(|| {
        format!(
            "The server writes its address as {}. Permesi stores exactly that.",
            server.issuer
        )
    });
    let needs_tick = !server.other_hosts.is_empty();
    let blocked = Signal::derive(move || needs_tick && !draft.hosts.get());
    view! {
        <section id="server-review" class=format!("space-y-5 {CARD}") aria-labelledby="server-review-heading">
            <div>
                <h2 id="server-review-heading" node_ref=heading tabindex="-1" class="text-lg font-medium outline-none">"Look at the addresses we found"</h2>
                <p class="mt-1 text-sm text-gray-600 [overflow-wrap:anywhere] dark:text-gray-300">{move || format!("For {} ({}). Permesi stores them and never follows changes by itself.", draft.shown_name(), draft.id())}</p>
            </div>
            {written.map(|message| view! { <Alert kind=AlertKind::Info message quiet=true /> })}
            <SubjectsNotice subjects=checked.subjects />
            {address_list(&server)}
            {host_check(&server, draft.hosts)}
            <div class="flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY on:click=move |_| draft.step.set(Step::Address)>"Back"</button>
                <Button disabled=blocked on_click=move |_| draft.step.set(Step::Details)>"Confirm addresses and continue"</Button>
            </div>
        </section>
    }
    .into_any()
}

/// Moves the focus to the heading of a step that replaced the one with the pressed button.
fn focused_heading() -> NodeRef<leptos::html::H2> {
    let heading = NodeRef::<leptos::html::H2>::new();
    Effect::new(move |_| {
        if let Some(heading) = heading.get() {
            let _ = heading.focus();
        }
    });
    heading
}

/// The confirmed server above the registration.
#[component]
fn Summary(draft: Draft, #[prop(into)] disabled: Signal<bool>) -> impl IntoView {
    view! {
        <section aria-label="Confirmed server" class=format!("flex flex-wrap items-center gap-4 {CARD}")>
            <div class="min-w-0 flex-1 basis-60">
                <p class="flex flex-wrap items-center gap-2 [overflow-wrap:anywhere]">
                    <span class="min-w-0 font-semibold">{move || draft.shown_name()}</span>
                    <code class="min-w-0 text-xs text-gray-500 dark:text-gray-400">{move || draft.id()}</code>
                    <StatusBadge tone=StatusTone::Positive label="Addresses confirmed" />
                </p>
                <p class="mt-1 break-all font-mono text-xs text-gray-600 dark:text-gray-300">{move || draft.checked.get().map(|checked| checked.server.issuer)}</p>
            </div>
            <div class="flex flex-wrap gap-2">
                <button type="button" class=SECONDARY disabled=move || disabled.get() on:click=move |_| draft.step.set(Step::Address)>"Change"</button>
                <button type="button" class=SECONDARY disabled=move || disabled.get() on:click=move |_| draft.step.set(Step::Review)>"Review addresses"</button>
            </div>
        </section>
    }
}

#[component]
fn Details(
    known: StoredValue<Vec<Settings>>,
    draft: Draft,
    #[prop(into)] busy: Signal<bool>,
    error: RwSignal<Option<AppError>>,
    #[prop(into)] on_submit: Callback<()>,
) -> impl IntoView {
    let heading = focused_heading();
    let microsoft = draft.checked.with_untracked(|checked| {
        checked
            .as_ref()
            .is_some_and(|one| one.server.is_microsoft())
    });
    let id = untrack(move || draft.id());
    let address = known.with_value(|known| return_address(known, &id));
    let signup = known.with_value(|known| {
        known
            .iter()
            .find_map(|one| one.signup.as_ref().map(Signup::note))
    });
    let blocked = Signal::derive(move || {
        busy.get() || error.with(|error| error.as_ref().is_some_and(|error| error.wait().is_some()))
    });
    let has_domains = Signal::derive(move || draft.domains.list.with(|list| !list.is_empty()));
    view! {
        <form id="server-details" class=format!("space-y-6 {CARD}") autocomplete="off" on:submit=move |ev| {
            ev.prevent_default();
            if !blocked.get_untracked() { on_submit.run(()); }
        }>
            <div class="space-y-3">
                <h2 node_ref=heading tabindex="-1" class="text-lg font-medium outline-none [overflow-wrap:anywhere]">{move || format!("Register Permesi at {}", draft.shown_name())}</h2>
                <Steps microsoft />
            </div>
            <ReturnAddress address id />
            <TextField id="server-client-id" label="Client ID" value=draft.client disabled=busy help="The name of this registration at the server." />
            <SecretField value=draft.secret disabled=busy needed=true label="Client secret" />
            <DomainsField name=Signal::derive(move || draft.shown_name()) stored=Vec::new() new=draft.domains disabled=busy />
            <EnabledField value=draft.enabled disabled=busy />
            <AccessFields draft=draft.access has_domains disabled=busy signup companies=Companies { domains: draft.domains.list, listed: draft.companies } />
            <Refusal id="server-save-error" error />
            <div class="flex flex-wrap justify-end gap-3">
                <A href=paths::SIGN_IN_PROVIDERS attr:class=SECONDARY>"Cancel"</A>
                <Button button_type="submit" disabled=blocked>{move || if busy.get() { "Saving…" } else { "Save server" }}</Button>
            </div>
        </form>
    }
}

/// What to do at the other server. A Microsoft tenant proves addresses in its own way.
#[component]
fn Steps(microsoft: bool) -> impl IntoView {
    let proof = if microsoft {
        "Allow the scopes openid and email. To let new people in, add the optional claim xms_edov to the ID token."
    } else {
        "Allow the scopes openid and email. To let new people in, the server must say that an email address is verified (email_verified: true)."
    };
    view! {
        <p class="text-sm">"Turning this on doesn't connect your own account. Connect it under "<A href=paths::ACCOUNT_SECURITY attr:class=LINK attr:target="_blank">"Security"</A>"."</p>
        <ol class="list-decimal space-y-1.5 pl-5 text-sm text-gray-700 marker:text-gray-400 dark:text-gray-300">
            <li>"Create a confidential client (web application) with the authorization code flow and PKCE (S256)."</li>
            <li>"Enter the return address below as its redirect URI."</li>
            <li>{proof}</li>
            <li>"Copy the client ID and the client secret to this page."</li>
        </ol>
    }
}

#[component]
fn ReturnAddress(address: Option<String>, id: String) -> impl IntoView {
    view! {
        <div class="min-w-0">
            <p class=LABEL>"Return address"</p>
            {match address {
                Some(address) => view! { <CopyValue value=address label="return address" code_id="provider-redirect" /> }.into_any(),
                None => view! { <p class="text-sm">{format!("The issuer of this Permesi, followed by /v1/auth/provider/{id}/callback")}</p> }.into_any(),
            }}
            <p class=HELP>"Enter exactly this address at the server, character by character."</p>
        </div>
    }
}
