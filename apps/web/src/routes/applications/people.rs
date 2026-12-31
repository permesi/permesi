//! Who can sign in: the rule of the application and the people it does not decide about.
//!
//! Addresses and companies that may come in without an account are a list of their own.
//!
//! Flow Overview: the rule answers for everybody without an entry; an entry allows or blocks
//! one person. Changes that take access away are confirmed first, because the server ends the
//! affected sessions with this application at once. Every change needs a recent sign-in: the
//! password dialog opens when the server asks, and the operator then repeats the change.

use super::connections::ConnectedPeople;
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, DateTime, IconName, PageCursor, Pager, StatusBadge, StatusTone,
        ui::Dialog,
    },
    features::{
        applications::{
            client,
            types::{
                Access, AddPersonRequest, ApplicationUser, PatchApplicationRequest, PersonStatus,
            },
        },
        oauth::paths::ApplicationPaths,
        providers::{self, RuleOwner},
    },
    routes::{
        entry_rules::{Confirmer, EntryRules},
        oauth::{
            common::{
                CARD, EmptyState, FormError, INPUT, LABEL, LINK, Loading, SECONDARY,
                application_context, error_message,
            },
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::components::A;

/// One change of who may sign in.
#[derive(Clone, PartialEq, Eq)]
enum Change {
    Rule(Access),
    Add(String, PersonStatus),
    Set(ApplicationUser, PersonStatus),
    Remove(ApplicationUser),
}

impl Change {
    async fn send(self, paths: &ApplicationPaths) -> Result<(), AppError> {
        match self {
            Self::Rule(access) => {
                let request = PatchApplicationRequest {
                    access: Some(access),
                    ..Default::default()
                };
                client::patch(paths, &request).await.map(drop)
            }
            Self::Add(email, status) => {
                client::add_person(paths, &AddPersonRequest { email, status })
                    .await
                    .map(drop)
            }
            Self::Set(person, status) => client::put_person(paths, &person.user_id, status)
                .await
                .map(drop),
            Self::Remove(person) => client::remove_person(paths, &person.user_id).await,
        }
    }

    /// What the operator has to know before confirming.
    fn effect(&self, rule: Access) -> String {
        const ENDS: &str = "Their open sessions with this application end now; an access token issued before stays valid until it expires.";
        match self {
            Self::Rule(Access::Assigned) => format!(
                "Only people on the list can sign in from now on. Everybody else loses access. {ENDS}"
            ),
            Self::Rule(Access::Everyone) => {
                "Every person with an account can sign in from now on, except people you blocked."
                    .to_owned()
            }
            Self::Add(email, PersonStatus::Allowed)
            | Self::Set(ApplicationUser { email, .. }, PersonStatus::Allowed) => {
                format!("{email} can sign in from now on.")
            }
            Self::Add(email, PersonStatus::Blocked)
            | Self::Set(ApplicationUser { email, .. }, PersonStatus::Blocked) => {
                format!("{email} cannot sign in any more. {ENDS}")
            }
            Self::Remove(person) if rule == Access::Everyone => {
                format!("{} can sign in like everybody else.", person.email)
            }
            Self::Remove(person) => {
                format!("{} cannot sign in any more. {ENDS}", person.email)
            }
        }
    }
}

/// Shows and changes the rule, and lists the people with an entry of their own.
#[component]
pub(crate) fn PeoplePage() -> impl IntoView {
    let Some(context) = application_context() else {
        return view! { <Alert kind=AlertKind::Error message="Application unavailable.".to_owned() /> }.into_any();
    };
    let rule = context.application.access;
    let paths = StoredValue::new(context.paths);
    let changed = context.changed;
    let cursor = PageCursor::new();
    let people = LocalResource::new(move || {
        let after = cursor.after();
        let paths = paths.get_value();
        async move { client::list_people(&paths, after.as_deref()).await }
    });
    let pending = RwSignal::new(None::<Change>);
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let email = RwSignal::new(String::new());
    let decided = RwSignal::new(0_u32);
    let send = Action::new_local(move |change: &Change| {
        let change = change.clone();
        let paths = paths.get_value();
        async move { (change.clone(), change.send(&paths).await) }
    });
    Effect::new(move |_| match send.value().get() {
        Some((change, Ok(()))) => {
            open.set(false);
            decided.update(|count| *count += 1);
            match change {
                Change::Rule(_) => changed.run(()),
                Change::Add(..) => {
                    email.set(String::new());
                    cursor.restart();
                    people.refetch();
                }
                Change::Set(..) | Change::Remove(_) => people.refetch(),
            }
        }
        Some((_, Err(err))) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some((Change::Add(..), Err(AppError::Http { status: 404, .. }))) => {
            error
                .set("No account has this e-mail address. Let the address in without an account below, or ask the person to sign up. If they did, reload this page: the application may have been deleted.".into());
        }
        Some((_, Err(err))) => error.set(error_message(&err)),
        None => {}
    });
    let busy = send.pending();
    let ask = Callback::new(move |change: Change| {
        error.set(String::new());
        pending.set(Some(change));
        open.set(true);
    });
    view! { <div class="space-y-6">
        <RuleForm rule ask />
        <AddPersonForm rule email ask />
        <section class="space-y-3" aria-labelledby="people-heading">
            <h2 id="people-heading" class="text-lg font-medium">{if rule == Access::Everyone { "Exceptions" } else { "People" }}</h2>
            <Suspense fallback=|| view! { <Loading message="Loading people…" /> }>
                {move || match people.get() {
                    Some(Ok(page)) if cursor.nothing_listed(&page) => match rule {
                        Access::Everyone => view! { <EmptyState title="No exceptions" message="Everybody with an account can sign in. Block a person above if you need to." icon=IconName::Users /> },
                        Access::Assigned => view! { <EmptyState title="Nobody added yet" message="Add the first person above." icon=IconName::Users /> },
                    }.into_any(),
                    Some(Ok(page)) => view! {
                        <ul aria-label="People" class="divide-y divide-gray-200 rounded-xl border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-800">
                            {page.items.into_iter().map(|person| view! { <PersonRow person ask /> }).collect_view()}
                        </ul>
                        <Pager cursor next=page.next_cursor />
                    }.into_any(),
                    Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                    None => view! { <Loading message="Loading people…" /> }.into_any(),
                }}
            </Suspense>
        </section>
        <Newcomers paths decided />
        <ConnectedPeople paths reload=decided.into() />
        <Dialog id="access-change" title="Change who can sign in" icon=IconName::Users open busy>
            <p class="mb-4 break-words text-sm">{move || pending.get().map(|change| change.effect(rule))}</p>
            <FormError id="access-change-error" error />
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                <Button disabled=busy on_click=move |_| {
                    if busy.get_untracked() { return; }
                    if let Some(change) = pending.get_untracked() { error.set(String::new()); send.dispatch(change); }
                }>{move || if busy.get() { "Saving…" } else { "Confirm" }}</Button>
            </div>
        </Dialog>
        <ReauthenticateDialog id="access-reauth" error_id="access-reauth-error" open=reauth verified=move |()| open.set(true) />
    </div> }.into_any()
}

/// Addresses and companies that may use this application without having registered. It needs a
/// provider that hosts addresses and that the operators have set up.
#[component]
fn Newcomers(paths: StoredValue<ApplicationPaths>, decided: RwSignal<u32>) -> impl IntoView {
    let providers = LocalResource::new(|| async { providers::settings().await });
    view! {
        <Suspense>{move || providers.get().map(|result| match result {
            Ok(list) => {
                let ready: Vec<_> = list.into_iter()
                    .filter(|settings| settings.enabled && settings.supports_rules() && settings.entry.is_some())
                    .map(|settings| Confirmer { domains: settings.domains(), provider: settings.provider })
                    .collect();
                if ready.is_empty() {
                    view! {
                        <p class="text-sm text-gray-600 dark:text-gray-300">
                            "To list addresses or companies, turn on Google, or add a server with email domains, under "
                            <A href=paths::SIGN_IN_PROVIDERS attr:class=LINK>"Sign-in providers"</A>" first."
                        </p>
                    }.into_any()
                } else {
                    view! { <EntryRules
                        owner=RuleOwner::Application(paths.get_value())
                        providers=ready
                        on_change=Callback::new(move |()| decided.update(|count| *count = count.wrapping_add(1)))
                    /> }.into_any()
                }
            }
            Err(err) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
        })}</Suspense>
    }
}

/// Edits the rule for people without an entry.
#[component]
fn RuleForm(rule: Access, ask: Callback<Change>) -> impl IntoView {
    let choice = RwSignal::new(rule);
    view! {
        <form class=format!("space-y-4 {CARD}") on:submit=move |ev| {
            ev.prevent_default();
            let choice = choice.get_untracked();
            if choice != rule { ask.run(Change::Rule(choice)); }
        }>
            <fieldset class="space-y-3">
                <legend class="mb-3 text-lg font-medium">"Who can sign in?"</legend>
                {Access::ALL.into_iter().map(|option| view! {
                    <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-gray-200 p-3 hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-700">
                        <input type="radio" name="access" class="mt-1" value=match option { Access::Everyone => "everyone", Access::Assigned => "assigned" }
                            prop:checked=move || choice.get() == option on:change=move |_| choice.set(option) />
                        <span class="min-w-0"><span class="block text-sm font-medium">{option.label()}</span><span class="block text-sm text-gray-500 dark:text-gray-400">{option.description()}</span></span>
                    </label>
                }).collect_view()}
            </fieldset>
            <Button button_type="submit" disabled=Signal::derive(move || choice.get() == rule)>"Save"</Button>
        </form>
    }
}

/// Adds one account by its address. Which status makes sense depends on the rule.
#[component]
fn AddPersonForm(rule: Access, email: RwSignal<String>, ask: Callback<Change>) -> impl IntoView {
    let (status, action) = match rule {
        Access::Everyone => (PersonStatus::Blocked, "Block person"),
        Access::Assigned => (PersonStatus::Allowed, "Add person"),
    };
    view! {
        <form class=format!("space-y-3 {CARD}") on:submit=move |ev| {
            ev.prevent_default();
            let address = email.get_untracked().trim().to_owned();
            if !address.is_empty() { ask.run(Change::Add(address, status)); }
        }>
            <label for="add-person" class=LABEL>{format!("{action} by e-mail address")}</label>
            <div class="flex flex-wrap items-start gap-3">
                <div class="min-w-0 flex-1 basis-60"><input id="add-person" type="email" class=INPUT required maxlength="255" autocomplete="off" prop:value=move || email.get() on:input=move |ev| email.set(event_target_value(&ev)) /></div>
                <Button button_type="submit">{action}</Button>
            </div>
        </form>
    }
}

/// One person with an entry of their own.
#[component]
fn PersonRow(person: ApplicationUser, ask: Callback<Change>) -> impl IntoView {
    let (tone, label, other, action) = match person.status {
        PersonStatus::Allowed => (
            StatusTone::Positive,
            "Allowed",
            PersonStatus::Blocked,
            "Block",
        ),
        PersonStatus::Blocked => (
            StatusTone::Danger,
            "Blocked",
            PersonStatus::Allowed,
            "Allow",
        ),
    };
    let entry = StoredValue::new(person.clone());
    let email = person.email.clone();
    view! {
        <li class="flex min-w-0 flex-wrap items-center gap-3 px-4 py-3.5 sm:px-5">
            <div class="min-w-0 flex-1 basis-60">
                <A href=paths::user_detail(&person.user_id) attr:class=format!("break-all text-sm font-medium {LINK}")>{person.email}</A>
                <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">"Added "<DateTime value=person.created_at /></p>
            </div>
            <StatusBadge tone label />
            <div class="flex gap-2">
                <button type="button" class=SECONDARY aria-label=format!("{action} {email}") on:click=move |_| ask.run(Change::Set(entry.get_value(), other))>{action}</button>
                <button type="button" class=SECONDARY aria-label=format!("Remove {email}") on:click=move |_| ask.run(Change::Remove(entry.get_value()))>"Remove"</button>
            </div>
        </li>
    }
}
