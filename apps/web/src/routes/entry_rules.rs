//! The list of addresses and companies that may come in without registering.
//!
//! Flow Overview: the same list serves a provider, for the whole instance, and one application.
//! Adding and removing are saved at once. Removing is confirmed first, because the server signs out
//! whoever has no other way in. Both need a recent password or passkey: the confirmation opens when
//! the server asks, and the operator then repeats the change.

use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, IconName, StatusBadge, StatusTone, ui::Dialog},
    features::providers::{self, EntryRule, Provider, RuleKind, RuleOwner, servers},
    routes::oauth::{
        common::{CARD, DESTRUCTIVE, FormError, INPUT, LABEL, Loading, SECONDARY, error_message},
        reauth::{ReauthenticateDialog, needs_reauthentication},
    },
};
use leptos::prelude::*;

#[derive(Clone)]
enum Change {
    Add { provider: String, value: String },
    Remove(EntryRule),
}

/// A provider that can confirm addresses. An added server does so only in its own domains.
#[derive(Clone)]
pub(super) struct Confirmer {
    pub provider: Provider,
    /// None for a built-in provider, which knows its addresses itself.
    pub domains: Option<Vec<String>>,
}

impl Confirmer {
    /// What a rule can be for, below the field.
    fn help(&self) -> String {
        const COMPANY: &str = "you let in everybody whose account that company manages. They can only sign in through the company.";
        match self.domains.as_deref() {
            Some([first, ..]) => format!(
                "{} confirms addresses in {}. With @{first} {COMPANY}",
                self.provider.name,
                self.named_domains()
            ),
            _ => format!("With @example.com {COMPANY}"),
        }
    }

    fn named_domains(&self) -> String {
        const SHOWN: usize = 5;
        let all = self.domains.as_deref().unwrap_or_default();
        let first = all
            .iter()
            .take(SHOWN)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        match all.len().saturating_sub(SHOWN) {
            0 => first,
            more => format!("{first} and {more} more"),
        }
    }

    fn explain(&self, error: &AppError) -> String {
        if servers::code(error) == Some("domain_not_confirmed") {
            format!(
                "{} is not set up to confirm this domain, only {}. Add the domain to it under Sign-in providers first, or choose the provider that manages it.",
                self.provider.name,
                self.named_domains()
            )
        } else {
            error_message(error)
        }
    }
}

/// `providers` are the ones that can confirm an address; there is at least one. `on_change` hears of
/// every saved rule, because removing one can end somebody's access.
#[component]
pub(super) fn EntryRules(
    owner: RuleOwner,
    providers: Vec<Confirmer>,
    #[prop(optional)] on_change: Option<Callback<()>>,
) -> impl IntoView {
    let everywhere = matches!(owner, RuleOwner::Provider(_));
    let owner = StoredValue::new(owner);
    let choice = RwSignal::new(
        providers
            .first()
            .map_or_default(|first| first.provider.id.clone()),
    );
    let providers = StoredValue::new(providers);
    let chosen = move || {
        let id = choice.get();
        providers.with_value(|all| all.iter().find(|one| one.provider.id == id).cloned())
    };
    let value = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let removing = RwSignal::new(None::<EntryRule>);
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let rules =
        LocalResource::new(move || async move { providers::rules(&owner.get_value()).await });
    let send = Action::new_local(move |change: &Change| {
        let (change, owner) = (change.clone(), owner.get_value());
        async move {
            match change {
                Change::Add { provider, value } => providers::add_rule(&owner, &provider, &value)
                    .await
                    .map(|_| true),
                Change::Remove(rule) => providers::remove_rule(&owner, &rule.id)
                    .await
                    .map(|()| false),
            }
        }
    });
    Effect::new(move |_| match send.value().get() {
        Some(Ok(added)) => {
            if added {
                value.set(String::new());
            }
            open.set(false);
            rules.refetch();
            if let Some(on_change) = on_change {
                on_change.run(());
            }
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(err)) => error.set(
            untrack(chosen).map_or_else(|| error_message(&err), |chosen| chosen.explain(&err)),
        ),
        None => {}
    });
    let busy = send.pending();
    let intro = if everywhere {
        "They can sign in here, without registering, and use every application that is open to anyone with an account."
    } else {
        "They can sign in to this application without registering. It gives them no other application."
    };
    view! {
        <section class="space-y-3" aria-labelledby="entry-rules-heading">
            <div>
                <h2 id="entry-rules-heading" class="text-lg font-medium">"People without an account"</h2>
                <p class="text-sm text-gray-600 dark:text-gray-300">{intro}</p>
            </div>
            <form class=format!("space-y-3 {CARD}") on:submit=move |ev| {
                ev.prevent_default();
                let value = value.get_untracked().trim().to_owned();
                if busy.get_untracked() || value.is_empty() { return; }
                error.set(String::new());
                send.dispatch(Change::Add { provider: choice.get_untracked(), value });
            }>
                <label for="entry-rule" class=LABEL>"Address, or @company"</label>
                <div class="flex flex-wrap items-start gap-3">
                    <ProviderChoice providers choice />
                    <div class="min-w-0 flex-1 basis-60"><input id="entry-rule" class=INPUT required maxlength="255" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="entry-rule-help entry-rule-error"
                        prop:value=move || value.get() disabled=move || busy.get() on:input=move |ev| value.set(event_target_value(&ev)) /></div>
                    <Button button_type="submit" disabled=busy>"Let in"</Button>
                </div>
                <p id="entry-rule-help" class="text-xs text-gray-500 [overflow-wrap:anywhere] dark:text-gray-400">{move || chosen().map(|chosen| chosen.help())}</p>
                <Show when=move || !open.get()><FormError id="entry-rule-error" error /></Show>
            </form>
            <RuleList rules providers ask=Callback::new(move |rule| { error.set(String::new()); removing.set(Some(rule)); open.set(true); }) />
        </section>
        <Dialog id="entry-rule-removal" title="Stop letting them in" icon=IconName::Users open busy>
            <p class="mb-4 break-words text-sm">{move || removing.get().map(|rule| format!("{} can no longer come in this way. Whoever has no other way in is signed out now, also from applications.", rule.label()))}</p>
            <FormError id="entry-rule-removal-error" error />
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=DESTRUCTIVE disabled=move || busy.get() on:click=move |_| {
                    if busy.get_untracked() { return; }
                    if let Some(rule) = removing.get_untracked() { error.set(String::new()); send.dispatch(Change::Remove(rule)); }
                }>{move || if busy.get() { "Removing…" } else { "Remove" }}</button>
            </div>
        </Dialog>
        <ReauthenticateDialog id="entry-rule-reauth" error_id="entry-rule-reauth-error" open=reauth verified=move |()| {
            error.set("Confirmed. Repeat your change now.".to_owned());
        } />
    }
}

/// The rules, each with the provider that confirms it.
#[component]
fn RuleList(
    rules: LocalResource<Result<Vec<EntryRule>, AppError>>,
    providers: StoredValue<Vec<Confirmer>>,
    ask: Callback<EntryRule>,
) -> impl IntoView {
    view! {
            {move || match rules.get() {
                Some(Ok(list)) if list.is_empty() => ().into_any(),
                Some(Ok(list)) => view! {
                    <ul aria-label="People without an account" class="divide-y divide-gray-200 rounded-xl border border-gray-200 bg-white dark:divide-gray-700 dark:border-gray-700 dark:bg-gray-800">
                        {list.into_iter().map(|rule| {
                            let name = providers.with_value(|all| all.iter().find(|one| one.provider.id == rule.provider).map(|one| one.provider.name.clone()));
                            view! { <Row rule name ask /> }
                        }).collect_view()}
                    </ul>
                }.into_any(),
                Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
                None => view! { <Loading message="Loading addresses…" /> }.into_any(),
            }}
    }
}

/// Which provider has to confirm the address. With only one there is nothing to choose.
#[component]
fn ProviderChoice(
    providers: StoredValue<Vec<Confirmer>>,
    choice: RwSignal<String>,
) -> impl IntoView {
    let list = providers.get_value();
    (list.len() > 1).then(|| {
        view! {
            <select class=format!("{INPUT} min-w-0 max-w-full sm:w-48") aria-label="Provider" on:change=move |ev| choice.set(event_target_value(&ev))>
                {list.into_iter().map(|Confirmer { provider, .. }| view! { <option value=provider.id>{provider.name}</option> }).collect_view()}
            </select>
        }
    })
}

#[component]
fn Row(rule: EntryRule, name: Option<String>, ask: Callback<EntryRule>) -> impl IntoView {
    let label = rule.label();
    let state = match (rule.kind, rule.used) {
        (RuleKind::Domain, _) => (StatusTone::Neutral, "Company"),
        (RuleKind::Address, true) => (StatusTone::Positive, "Came in"),
        (RuleKind::Address, false) => (StatusTone::Neutral, "Not yet used"),
    };
    let entry = StoredValue::new(rule);
    view! {
        <li class="flex min-w-0 flex-wrap items-center gap-3 px-4 py-3.5 sm:px-5">
            <div class="min-w-0 flex-1 basis-60">
                <p class="break-all text-sm font-medium">{label.clone()}</p>
                {name.map(|name| view! { <p class="mt-1 text-xs text-gray-500 [overflow-wrap:anywhere] dark:text-gray-400">{format!("Confirmed by {name}")}</p> })}
            </div>
            <StatusBadge tone=state.0 label=state.1 />
            <button type="button" class=SECONDARY aria-label=format!("Remove {label}") on:click=move |_| ask.run(entry.get_value())>"Remove"</button>
        </li>
    }
}
