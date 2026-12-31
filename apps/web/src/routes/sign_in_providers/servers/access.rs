//! Who may come in with a server without an account here.
//!
//! The two ways to let people in differ in what they create: a listed company gets company
//! accounts, which end with the job, while "anyone" creates personal ones that stay. The choices say
//! so. Without a domain the server confirms nobody's address; the choices stay visible then, with
//! the reason.

use super::{CHOICE, CHOICE_LABEL, HELP};
use crate::{
    components::{Alert, AlertKind},
    features::providers::{Entry, NewPeople},
    routes::oauth::common::{INPUT, LABEL},
};
use leptos::prelude::*;

const DEFAULT_HOURS: u16 = 24;

/// The choice as shown. [`AccessFields`] takes it back to nobody when the last domain goes, so that a
/// domain added later doesn't let people in by a choice that nobody saw any more.
#[derive(Clone, Copy)]
pub(super) struct AccessDraft {
    pub people: RwSignal<NewPeople>,
    /// As typed, so that the browser can point out what is wrong with it.
    pub hours: RwSignal<String>,
}

impl AccessDraft {
    pub fn of(entry: Option<Entry>) -> Self {
        let entry = entry.unwrap_or(Entry {
            new_people: NewPeople::Nobody,
            company_hours: DEFAULT_HOURS,
        });
        Self {
            people: RwSignal::new(entry.new_people),
            hours: RwSignal::new(entry.company_hours.to_string()),
        }
    }

    pub fn reset(self, entry: Option<Entry>) {
        let now = Self::of(entry);
        self.people.set(now.people.get_untracked());
        self.hours.set(now.hours.get_untracked());
    }

    /// What stays without a domain. Hours that can't be sent would be out of sight then.
    fn close(self) {
        if self.people.get_untracked() != NewPeople::Nobody {
            self.people.set(NewPeople::Nobody);
        }
        let hours = self.hours.get_untracked();
        if !hours
            .trim()
            .parse()
            .is_ok_and(|hours| (1..=720).contains(&hours))
        {
            self.hours.set(DEFAULT_HOURS.to_string());
        }
    }

    /// What to send. Without a domain only nobody is possible, and there is nothing to send.
    pub fn entry(self, has_domains: bool) -> Option<Entry> {
        has_domains.then(|| Entry {
            new_people: self.people.get_untracked(),
            company_hours: self
                .hours
                .get_untracked()
                .trim()
                .parse()
                .unwrap_or(DEFAULT_HOURS),
        })
    }
}

const CHOICES: [(NewPeople, &str, &str, &str); 3] = [
    (
        NewPeople::Nobody,
        "nobody",
        "Nobody",
        "People must connect this server to an account they already have here.",
    ),
    (
        NewPeople::Listed,
        "listed",
        "Only addresses and companies I list (recommended for staff)",
        "A listed company gets company accounts: people can sign in only through this server, and lose access when they leave the company. You can also list single addresses after saving.",
    ),
    (
        NewPeople::Anyone,
        "anyone",
        "Anyone with an address in the domains above",
        "Creates personal accounts. People can add their own passkey or password and keep the account when they leave the company. To end access then, list the company instead.",
    ),
];

/// Domains that can be listed together with a new server, and the chosen ones.
#[derive(Clone, Copy)]
pub(super) struct Companies {
    pub domains: RwSignal<Vec<String>>,
    pub listed: RwSignal<Vec<String>>,
}

/// `companies` are offered only while a server is added.
#[component]
pub(super) fn AccessFields(
    draft: AccessDraft,
    #[prop(into)] has_domains: Signal<bool>,
    #[prop(into)] disabled: Signal<bool>,
    /// What the signup setting means for anyone.
    signup: Option<String>,
    #[prop(optional)] companies: Option<Companies>,
) -> impl IntoView {
    let signup = StoredValue::new(signup);
    let chosen = move |choice| draft.people.get() == choice;
    Effect::new(move |_| {
        if !has_domains.get() {
            draft.close();
        }
    });
    if let Some(Companies { domains, listed }) = companies {
        // The same for a company whose domain was taken out and typed again.
        Effect::new(move |_| {
            domains.with(|domains| {
                if listed.with_untracked(|all| all.iter().any(|one| !domains.contains(one))) {
                    listed.update(|all| all.retain(|one| domains.contains(one)));
                }
            });
        });
    }
    view! {
        <fieldset class="min-w-0 space-y-3">
            <legend class="text-sm font-medium">"Who may come in without registering first?"</legend>
            <p class=HELP>"People on an application’s list can still come in, even with Nobody or closed signup."</p>
            <Show when=move || !has_domains.get()>
                <Alert kind=AlertKind::Info quiet=true message="Add an email domain above if you want new people to come in without an account.".to_owned() />
            </Show>
            {CHOICES.into_iter().map(|(choice, value, label, help)| view! {
                <div class=CHOICE>
                    <label class=CHOICE_LABEL>
                        <input type="radio" name="server-new-people" class="mt-1" value=value prop:checked=move || chosen(choice)
                            disabled=move || disabled.get() || (choice != NewPeople::Nobody && !has_domains.get()) on:change=move |_| draft.people.set(choice) />
                        <span class="min-w-0">
                            <span class="block text-sm font-medium">{label}</span>
                            <span class="block text-sm text-gray-500 dark:text-gray-400">{move || if choice != NewPeople::Nobody && !has_domains.get() { "Needs an email domain above." } else { help }}</span>
                            {(choice == NewPeople::Nobody && companies.is_none()).then(|| view! {
                                <span class="block text-sm text-gray-500 dark:text-gray-400">"Whoever came in through it before can't sign in any more."</span>
                            })}
                            {(choice == NewPeople::Anyone).then(|| signup.get_value()).flatten().map(|note| view! {
                                <span id="server-signup-mode" class="mt-1 block text-sm font-medium text-gray-700 [overflow-wrap:anywhere] dark:text-gray-200">{note}</span>
                            })}
                        </span>
                    </label>
                    {(choice == NewPeople::Listed).then_some(companies).flatten().map(|companies| view! {
                        <Show when=move || chosen(NewPeople::Listed)><CompanyChoice companies disabled /></Show>
                    })}
                </div>
            }).collect_view()}
        </fieldset>
        <Show when=move || has_domains.get()>
            <div>
                <label for="server-company-hours" class=LABEL>"Ask the company again after (hours)"</label>
                <input id="server-company-hours" type="number" min="1" max="720" step="1" required class=format!("{INPUT} max-w-32") aria-describedby="server-company-hours-help"
                    prop:value=move || draft.hours.get() disabled=move || disabled.get() on:input=move |ev| draft.hours.set(event_target_value(&ev)) />
                <p id="server-company-hours-help" class=HELP>"From 1 hour to 720 hours (30 days). Only for people whom a company lets in. When the time is over they sign in again, also in applications. So somebody who left the company is out by then at the latest."</p>
            </div>
        </Show>
    }
}

/// Offers to list a whole company together with the new server. Nobody is let in unasked.
#[component]
fn CompanyChoice(companies: Companies, disabled: Signal<bool>) -> impl IntoView {
    let Companies { domains, listed } = companies;
    let none =
        move || domains.with(|all| !all.iter().any(|one| listed.with(|list| list.contains(one))));
    view! {
        <fieldset class="ml-7 mt-3 min-w-0 space-y-2">
            <legend class="text-sm font-medium">"List these companies when saving:"</legend>
            {move || domains.get().into_iter().map(|domain| {
                let label = format!("Let in everyone at @{domain}");
                let is_listed = { let domain = domain.clone(); move || listed.with(|list| list.contains(&domain)) };
                view! {
                    <label class=CHOICE_LABEL>
                        <input type="checkbox" name="server-company" class="mt-1" value=domain.clone() prop:checked=is_listed disabled=move || disabled.get()
                            on:change=move |ev| listed.update(|list| {
                                list.retain(|one| *one != domain);
                                if event_target_checked(&ev) { list.push(domain.clone()); }
                            }) />
                        <span class="min-w-0 text-sm [overflow-wrap:anywhere]">{label}</span>
                    </label>
                }
            }).collect_view()}
            <p class=HELP>{move || none().then_some("Nobody is listed yet. Choose a company here, or add addresses after saving.")}</p>
        </fieldset>
    }
}
