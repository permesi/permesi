//! The email domains a server may confirm.
//!
//! New domains wait in the page until the form is saved. A stored one is removed by itself, after
//! the operator read who loses access, because that signs people out at once.

use super::HELP;
use crate::{
    components::{DraftBadge, Icon, IconName, icon_size},
    features::{
        oauth::model::DraftItemState,
        providers::servers::{self, Domain},
    },
    routes::oauth::common::{FormError, INPUT, LABEL, SECONDARY},
};
use leptos::prelude::*;

const MAXIMUM: usize = 50;

/// Domains that are not stored yet, and the one being typed.
#[derive(Clone, Copy)]
pub(super) struct NewDomains {
    pub list: RwSignal<Vec<String>>,
    pub typed: RwSignal<String>,
    pub error: RwSignal<String>,
}

impl NewDomains {
    pub fn new() -> Self {
        Self {
            list: RwSignal::new(Vec::new()),
            typed: RwSignal::new(String::new()),
            error: RwSignal::new(String::new()),
        }
    }

    pub fn clear(self) {
        self.list.set(Vec::new());
        self.typed.set(String::new());
        self.error.set(String::new());
    }

    /// Whether something waits to be saved.
    pub fn is_dirty(self) -> bool {
        self.list.with(|list| !list.is_empty()) || self.typed.with(|typed| !typed.trim().is_empty())
    }

    /// Takes the typed domain into the list. Returns false if it has to be corrected first.
    pub fn take_typed(self, stored: &[String]) -> bool {
        let typed = self.typed.get_untracked();
        if typed.trim().is_empty() {
            return true;
        }
        let Some(domain) = servers::domain(&typed) else {
            self.error
                .set("Enter a domain such as example.com, without an address.".to_owned());
            return false;
        };
        let known =
            stored.contains(&domain) || self.list.with_untracked(|new| new.contains(&domain));
        if !known && stored.len() + self.list.with_untracked(Vec::len) >= MAXIMUM {
            self.error
                .set("A server can confirm up to 50 domains.".to_owned());
            return false;
        }
        if !known {
            self.list.update(|list| list.push(domain));
        }
        self.typed.set(String::new());
        self.error.set(String::new());
        true
    }
}

/// `stored` is empty while a server is added; then no badges are needed.
#[component]
pub(super) fn DomainsField(
    #[prop(into)] name: Signal<String>,
    #[prop(into)] stored: Signal<Vec<Domain>>,
    new: NewDomains,
    #[prop(into)] disabled: Signal<bool>,
    #[prop(optional)] on_remove: Option<Callback<Domain>>,
) -> impl IntoView {
    let known = move || {
        stored.with_untracked(|all| all.iter().map(|one| one.name.clone()).collect::<Vec<_>>())
    };
    let add = move || new.take_typed(&known());
    let editing = on_remove.is_some();
    view! {
        <fieldset class="min-w-0 space-y-3">
            <legend class="text-sm font-medium">"Email domains this server confirms (optional)"</legend>
            <p id="server-domains-help" class=HELP>
                {move || format!("Only email addresses in exactly these domains count as confirmed by {}. A subdomain is a domain of its own. Leave this empty if people should only connect it to accounts they already have here.", name.get())}
            </p>
            <ul aria-label="Email domains" class="space-y-2 empty:hidden">
                {move || stored.get().into_iter().map(|domain| {
                    let label = domain.name.clone();
                    view! {
                        <Row label state=Some(DraftItemState::Saved) disabled on_remove=move |()| {
                            if let Some(on_remove) = on_remove { on_remove.run(domain.clone()); }
                        } />
                    }
                }).collect_view()}
                {move || new.list.get().into_iter().map(|domain| {
                    let label = domain.clone();
                    view! {
                        <Row label state=editing.then_some(DraftItemState::PendingAdd) disabled on_remove=move |()| {
                            new.list.update(|list| list.retain(|one| *one != domain));
                        } />
                    }
                }).collect_view()}
            </ul>
            <div>
                <label for="server-domain" class=LABEL>"Add a domain"</label>
                <div class="flex min-w-0 flex-wrap items-start gap-3">
                    <div class="min-w-0 flex-1 basis-48">
                        <input id="server-domain" class=INPUT maxlength="253" spellcheck="false" autocapitalize="none" autocomplete="off" aria-describedby="server-domains-help server-domain-error"
                            prop:value=move || new.typed.get() disabled=move || disabled.get()
                            on:input=move |ev| new.typed.set(event_target_value(&ev))
                            on:keydown=move |ev| if ev.key() == "Enter" { ev.prevent_default(); add(); } />
                    </div>
                    <button type="button" class=SECONDARY disabled=move || disabled.get() on:click=move |_| { add(); }>"Add domain"</button>
                </div>
            </div>
            <FormError id="server-domain-error" error=new.error />
        </fieldset>
    }
}

#[component]
fn Row(
    label: String,
    state: Option<DraftItemState>,
    disabled: Signal<bool>,
    #[prop(into)] on_remove: Callback<()>,
) -> impl IntoView {
    view! {
        <li class="flex min-w-0 flex-wrap items-center gap-3 rounded-lg border border-gray-200 px-3 py-2 dark:border-gray-700">
            <span class="min-w-0 flex-1 basis-32 break-all font-mono text-sm">{label.clone()}</span>
            {state.map(|state| view! { <DraftBadge state /> })}
            <button type="button" class=SECONDARY disabled=move || disabled.get() aria-label=format!("Remove {label}") on:click=move |_| on_remove.run(())>
                <Icon name=IconName::Delete size=icon_size::INLINE />"Remove"
            </button>
        </li>
    }
}
