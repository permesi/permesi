//! How many requests per second a Permesi replica accepts, and the form to change it.
//!
//! Flow Overview:
//! 1. The server says the limits in force, its own settings and the bounds.
//! 2. A changed number is a draft. New numbers from the server never overwrite it.
//! 3. A lower limit turns people away, so it is confirmed first.
//! 4. A change names the limits it was decided about. When somebody else changed them meanwhile,
//!    the server refuses, and the operator decides again about the new numbers.
//! 5. After a change without a clear answer the form waits until the limits were read again.
//!
//! Security boundary: the server checks elevation and bounds and records who changed what. The
//! limits here never hold back the management requests that undo them.

use super::{
    admin::setting_request,
    oauth::common::{DESTRUCTIVE, LABEL, LINK, SECONDARY},
};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, DateTime, Icon, IconName, StatusBadge, StatusTone, UnsavedChangesBanner,
        icon_size, ui::Dialog, use_unsaved_changes_guard,
    },
    features::auth::{client, state::use_auth},
    routes::paths,
};
use leptos::{prelude::*, wasm_bindgen::JsCast, web_sys::HtmlElement};
use leptos_router::components::A;
use permesi_web::dashboard::traffic::{Limit, OutOfBounds, RequestLimits, RequestLimitsChange};

const NUMBER: &str = "w-28 max-w-full rounded-lg border border-gray-300 bg-gray-50 px-3 py-2 text-sm font-semibold tabular-nums text-gray-900 focus:border-blue-500 focus:ring-2 focus:ring-blue-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-60 dark:border-gray-600 dark:bg-gray-700 dark:text-white";

/// Everything the parts of the form share.
#[derive(Clone, Copy)]
struct Form {
    saved: RwSignal<Option<RequestLimits>>,
    public: RwSignal<String>,
    protocol: RwSignal<String>,
    /// Nothing can be changed: a change runs, or its result is not known yet.
    busy: Signal<bool>,
    pending: Memo<bool>,
    /// A change that waits for a yes, because it lowers a limit.
    staged: RwSignal<Option<RequestLimitsChange>>,
    confirm: RwSignal<bool>,
    send: Callback<RequestLimitsChange>,
}

impl Form {
    /// What the drafts ask for. Nothing before the limits are known.
    fn wanted(self) -> Option<Result<RequestLimitsChange, OutOfBounds>> {
        let (public, protocol) = (self.public.get(), self.protocol.get());
        self.saved.with(|saved| {
            let saved = saved.as_ref()?;
            Some(saved.public.parse(&public).and_then(|public| {
                let protocol = saved.protocol.parse(&protocol)?;
                Ok(RequestLimitsChange {
                    revision: saved.revision,
                    public,
                    protocol,
                })
            }))
        })
    }

    fn dirty(self) -> bool {
        let (public, protocol) = (self.public.get(), self.protocol.get());
        self.saved.with(|saved| {
            saved.as_ref().is_some_and(|saved| {
                public.trim() != saved.public.effective.to_string()
                    || protocol.trim() != saved.protocol.effective.to_string()
            })
        })
    }

    /// Takes limits that were read again. A number nobody changed here follows them, so that it
    /// never looks like a wish of this operator. An answer older than the known limits is ignored.
    fn take(self, limits: RequestLimits) {
        let before = self.saved.get_untracked();
        if before
            .as_ref()
            .is_some_and(|before| before.revision > limits.revision)
        {
            return;
        }
        let fields = [
            (
                self.public,
                before.as_ref().map(|b| b.public),
                limits.public,
            ),
            (
                self.protocol,
                before.as_ref().map(|b| b.protocol),
                limits.protocol,
            ),
        ];
        self.saved.set(Some(limits));
        for (draft, before, now) in fields {
            let text = draft.get_untracked();
            if before.is_none_or(|before| text.trim() == before.effective.to_string()) {
                draft.set(now.effective.to_string());
            }
        }
    }

    /// Puts the limits in force into the form.
    fn discard(self) {
        if let Some(saved) = self.saved.get_untracked() {
            self.public.set(saved.public.effective.to_string());
            self.protocol.set(saved.protocol.effective.to_string());
        }
    }

    /// Sends a change, after a question when it lowers a limit.
    fn request(self, change: RequestLimitsChange) {
        let lowers = self
            .saved
            .with_untracked(|saved| saved.as_ref().is_none_or(|saved| saved.lowered_by(change)));
        if lowers {
            self.staged.set(Some(change));
            self.confirm.set(true);
        } else {
            self.send.run(change);
        }
    }
}

/// Reads the limits, and again when `refresh` changes, and shows the form.
#[component]
pub(super) fn RequestLimitsSection(refresh: RwSignal<u32>) -> impl IntoView {
    let auth = use_auth();
    let saved = RwSignal::new(None::<RequestLimits>);
    let unreadable = RwSignal::new(false);
    let unconfirmed = RwSignal::new(false);
    let message = RwSignal::new(None::<(AlertKind, &'static str)>);
    let changes = StoredValue::new(0_u32);
    let state = LocalResource::new(move || {
        refresh.track();
        let began = changes.get_value();
        async move {
            let answer = setting_request(auth, client::admin_request_limits()).await;
            (began, answer.map_err(|_| ()))
        }
    });
    let change = Action::new_local(move |change: &RequestLimitsChange| {
        let change = *change;
        async move { setting_request(auth, client::admin_set_request_limits(change)).await }
    });
    let pending = change.pending();
    let form = Form {
        saved,
        public: RwSignal::new(String::new()),
        protocol: RwSignal::new(String::new()),
        busy: Signal::derive(move || pending.get() || unconfirmed.get() || unreadable.get()),
        pending,
        staged: RwSignal::new(None),
        confirm: RwSignal::new(false),
        send: Callback::new(move |wanted| {
            if !pending.get_untracked() {
                message.set(None);
                change.dispatch(wanted);
            }
        }),
    };
    // A read that began before the last change ended can be older than it.
    Effect::new(move |_| {
        if let Some((began, answer)) = state.get()
            && began == changes.get_value()
        {
            unreadable.set(answer.is_err());
            if let Ok(limits) = answer {
                unconfirmed.set(false);
                form.take(limits);
            }
        }
    });
    Effect::new(move |_| {
        if let Some(result) = change.value().get() {
            changes.update_value(|count| *count = count.wrapping_add(1));
            form.confirm.set(false);
            match result {
                Ok(limits) => {
                    saved.set(Some(limits));
                    form.discard();
                    message.set(Some((
                        AlertKind::Success,
                        "Saved. This replica uses the new limits, and the others follow within seconds.",
                    )));
                    keep_focus();
                }
                Err(error) => {
                    unconfirmed.set(!is_refusal(&error));
                    message.set(Some((AlertKind::Error, change_failed(&error))));
                    state.refetch();
                }
            }
        }
    });
    let dirty = Signal::derive(move || form.dirty());
    use_unsaved_changes_guard(dirty);

    view! {
        <section
            id="request-limits"
            aria-labelledby="request-limits-heading"
            class="min-w-0 space-y-4 rounded-xl border border-gray-200 bg-slate-50/90 p-3.5 sm:p-6 dark:border-gray-700/80 dark:bg-gray-900/60"
        >
            <Heading />
            <div aria-live="polite">
                {move || message.get().map(|(kind, message)| view! {
                    <Alert kind=kind message=message.to_owned() quiet=true />
                })}
                {move || unreadable.get().then(|| view! {
                    <p class="mt-2 text-sm text-gray-700 dark:text-gray-200">
                        "The current limits could not be read. Choose Refresh to try again."
                    </p>
                })}
            </div>
            <Show when=move || saved.with(Option::is_some)>
                <LimitsForm form dirty />
            </Show>
            <LowerDialog form />
        </section>
    }
}

#[component]
fn Heading() -> impl IntoView {
    view! {
            <div class="min-w-0 space-y-1">
                <h2 id="request-limits-heading" tabindex="-1" class="flex items-center gap-2 text-base font-semibold text-gray-900 dark:text-white">
                    <Icon name=IconName::Settings size=icon_size::CONTROL class="text-gray-400 dark:text-gray-500" />
                    "Request limits"
                </h2>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                    "How many requests per second each replica accepts before it turns more away. A change reaches every replica within seconds and stays after a restart. Accounts, images and these pages have limits of their own, so a low number never locks you out."
                </p>
            </div>
    }
}

/// A saved change switches off or removes the button that sent it. The keyboard then continues at
/// the heading, unless the operator went on to something else meanwhile.
fn keep_focus() {
    request_animation_frame(|| {
        let lost = document()
            .active_element()
            .is_none_or(|element| element.tag_name() == "BODY");
        let heading = document()
            .get_element_by_id("request-limits-heading")
            .and_then(|heading| heading.dyn_into::<HtmlElement>().ok());
        if lost && let Some(heading) = heading {
            let _ = heading.focus();
        }
    });
}

/// Whether the server answered that it changed nothing. Any other failure leaves that open.
const fn is_refusal(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Http {
            status: 400..=499,
            ..
        }
    )
}

fn change_failed(error: &AppError) -> &'static str {
    match error {
        AppError::Http {
            status: 400 | 422, ..
        } => "Not accepted: a limit is outside of the numbers that are allowed.",
        AppError::Http {
            status: 401 | 403, ..
        } => "Not changed: confirm that it's you and try again.",
        AppError::Http { status: 409, .. } => {
            "Not changed: somebody else changed the limits meanwhile. Look at the numbers and save again."
        }
        _ => "The change could not be confirmed. The limits are being read again.",
    }
}

#[component]
fn LimitsForm(form: Form, dirty: Signal<bool>) -> impl IntoView {
    let summary = Signal::derive(move || {
        let Some(Ok(wanted)) = form.wanted() else {
            return "a number is not allowed".to_owned();
        };
        form.saved
            .get()
            .map_or_else(String::new, |saved| describe(&saved, wanted).join(", "))
    });
    let blocked = Memo::new(move |_| {
        form.busy.get() || !dirty.get() || !matches!(form.wanted(), Some(Ok(_)))
    });
    let public = Signal::derive(move || form.saved.get().map(|saved| saved.public));
    let protocol = Signal::derive(move || form.saved.get().map(|saved| saved.protocol));
    view! {
        <form
            class="space-y-4"
            novalidate=true
            on:submit=move |event| {
                event.prevent_default();
                if !blocked.get_untracked()
                    && let Some(Ok(wanted)) = untrack(move || form.wanted())
                {
                    form.request(wanted);
                }
            }
        >
            <UnsavedChangesBanner
                visible=dirty
                summary
                busy=form.busy
                on_discard=Callback::new(move |()| form.discard())
            />
            <div class="grid min-w-0 grid-cols-1 gap-4 md:grid-cols-2">
                <LimitCard
                    id="limit-public"
                    title="Requests of people"
                    scope="Signing in and up, and resetting a password."
                    limit=public
                    draft=form.public
                    busy=form.busy
                    reset=Callback::new(move |()| if let Some(saved) = form.saved.get_untracked() {
                        form.request(RequestLimitsChange { public: None, ..saved.current() });
                    })
                />
                <LimitCard
                    id="limit-protocol"
                    title="Requests of applications"
                    scope="Applications that sign people in and check tokens."
                    limit=protocol
                    draft=form.protocol
                    busy=form.busy
                    reset=Callback::new(move |()| if let Some(saved) = form.saved.get_untracked() {
                        form.request(RequestLimitsChange { protocol: None, ..saved.current() });
                    })
                />
            </div>
            <div class="flex min-w-0 flex-wrap items-center justify-between gap-3">
                <div class="min-w-0 space-y-1 text-xs text-gray-600 dark:text-gray-300">
                    {move || form.saved.get().map(|saved| view! { <LastChange saved /> })}
                    <p>
                        "To stop or allow a single network, open "
                        <A href={paths::ADMIN_NETWORK_LIMITS} {..} class=LINK>"Network Limits"</A>
                        "."
                    </p>
                </div>
                <button
                    type="submit"
                    disabled=move || blocked.get()
                    class="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 focus-visible:ring-2 focus-visible:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto dark:bg-blue-600 dark:hover:bg-blue-700"
                >
                    {move || if form.pending.get() { "Saving…" } else { "Save limits" }}
                </button>
            </div>
        </form>
    }
}

#[component]
fn LastChange(saved: RequestLimits) -> impl IntoView {
    match saved.changed_at {
        None => view! { <p>"Both limits are the settings of the server."</p> }.into_any(),
        Some(at) => view! {
            <p class="break-words">
                "Last changed "
                <DateTime value=at />
            </p>
        }
        .into_any(),
    }
}

/// What `change` does to the limits in force, in words.
fn describe(saved: &RequestLimits, change: RequestLimitsChange) -> Vec<String> {
    [
        ("people", saved.public, change.public),
        ("applications", saved.protocol, change.protocol),
    ]
    .into_iter()
    .filter(|(_, limit, requested)| *requested != limit.requested)
    .map(|(whose, limit, requested)| {
        format!(
            "Requests of {whose}: {} → {} per second",
            limit.effective,
            limit.after(requested)
        )
    })
    .collect()
}

#[component]
fn LimitCard(
    id: &'static str,
    title: &'static str,
    scope: &'static str,
    limit: Signal<Option<Limit>>,
    draft: RwSignal<String>,
    busy: Signal<bool>,
    reset: Callback<()>,
) -> impl IntoView {
    let hint = format!("{id}-hint");
    let described_by = hint.clone();
    let wrong = Memo::new(move |_| {
        limit
            .get()
            .is_some_and(|limit| limit.parse(&draft.get()).is_err())
    });
    let bounds = move || limit.get().map(|limit| (limit.min, limit.max));
    view! {
        <div class="min-w-0 space-y-2.5 rounded-lg border border-gray-200 bg-white p-4 dark:border-gray-700 dark:bg-gray-800">
            <div class="flex min-w-0 flex-wrap items-start justify-between gap-2">
                <label for=id class=LABEL>{title}</label>
                {move || limit.get().map(|limit| {
                    let (tone, label) = match limit.requested {
                        None => (StatusTone::Neutral, "Server setting"),
                        Some(_) if limit.effective < limit.default => (StatusTone::Warning, "Lowered"),
                        Some(_) => (StatusTone::Neutral, "Changed"),
                    };
                    view! { <StatusBadge tone label /> }
                })}
            </div>
            <p class="text-xs text-gray-600 dark:text-gray-300">{scope}</p>
            <div class="flex min-w-0 flex-wrap items-center gap-2">
                <input
                    id=id
                    class=NUMBER
                    type="text"
                    inputmode="numeric"
                    autocomplete="off"
                    maxlength="9"
                    aria-describedby=described_by
                    aria-invalid=move || wrong.get().to_string()
                    disabled=move || busy.get()
                    prop:value=draft
                    on:input=move |event| draft.set(event_target_value(&event))
                />
                <span class="text-sm text-gray-600 dark:text-gray-300">"per second"</span>
            </div>
            <p
                id=hint
                class=move || if wrong.get() {
                    "text-xs font-medium text-red-700 dark:text-red-300"
                } else {
                    "text-xs text-gray-500 dark:text-gray-400"
                }
            >
                {move || bounds().map(|(min, max)| format!("A whole number from {min} to {max}."))}
            </p>
            {move || limit.get().filter(|limit| limit.requested.is_some()).map(|limit| view! {
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| reset.run(())>
                    <Icon name=IconName::Recovery size=icon_size::INLINE />
                    {format!("Use the server setting ({})", limit.default)}
                </button>
            })}
        </div>
    }
}

/// Asks before a limit goes down, because people notice that.
#[component]
fn LowerDialog(form: Form) -> impl IntoView {
    let lines = move || {
        form.staged
            .get()
            .zip(form.saved.get())
            .map_or_else(Vec::new, |(change, saved)| describe(&saved, change))
    };
    view! {
        <Dialog id="lower-request-limits" title="Lower a request limit?" icon=IconName::Warning open=form.confirm busy=form.busy>
            <div class="space-y-4 text-sm text-gray-700 dark:text-gray-200">
                <ul class="list-disc space-y-1 pl-5">
                    {move || lines().into_iter().map(|line| view! { <li>{line}</li> }).collect_view()}
                </ul>
                <p>"While more requests arrive, real people and applications can be turned away too and have to try again."</p>
                <p>"These pages keep working, so you can raise the limit again at any time."</p>
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=form.busy on:click=move |_| form.confirm.set(false)>
                        "Cancel"
                    </button>
                    <button
                        type="button"
                        class=DESTRUCTIVE
                        disabled=form.busy
                        on:click=move |_| if let Some(change) = form.staged.get_untracked() {
                            form.send.run(change);
                        }
                    >
                        {move || if form.pending.get() { "Lowering…" } else { "Lower" }}
                    </button>
                </div>
            </div>
        </Dialog>
    }
}
