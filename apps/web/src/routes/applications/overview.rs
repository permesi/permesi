//! One application: its frame, and the page with its values, name and status.
//!
//! Flow Overview: the layout loads the application and provides it to its pages. A saved change
//! loads it again, so header and pages never disagree. Pausing works at once, because it may be
//! urgent; the server wants a recent sign-in for resuming and deleting.

use super::{ApplicationStatus, deletion::DeleteApplication};
use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Breadcrumb, BreadcrumbItem, Button, CopyValue, DateTime, EntityHeader,
        IconName, MetaItem, ui::Dialog,
    },
    features::applications::{client, types::PatchApplicationRequest},
    routes::{
        oauth::{
            common::{
                ApplicationContext, ApplicationNav, CARD, FormError, INPUT, LABEL, Loading,
                ResourceParams, SECONDARY, application_context, error_message,
            },
            reauth::{ReauthenticateDialog, needs_reauthentication},
        },
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::{components::Outlet, hooks::use_params};

/// Loads the application before mounting its pages.
#[component]
pub(crate) fn ApplicationLayout() -> impl IntoView {
    let params = use_params::<ResourceParams>();
    let path = Memo::new(move |_| params.get().ok().and_then(|value| value.application()));
    let application = LocalResource::new(move || {
        let path = path.get();
        async move {
            let paths = path.ok_or_else(|| AppError::Config("Invalid path.".to_owned()))?;
            let application = client::get(&paths).await?;
            Ok::<_, AppError>((paths, application))
        }
    });
    let changed = Callback::new(move |()| application.refetch());
    view! { <Suspense fallback=|| view! { <Loading message="Loading application…" /> }>
        {move || match application.get() {
            Some(Ok((paths, application))) => view! { <ApplicationFrame context=ApplicationContext { paths, application, changed } /> }.into_any(),
            Some(Err(err)) => view! { <Alert kind=AlertKind::Error message=error_message(&err) /> }.into_any(),
            None => view! { <Loading message="Loading application…" /> }.into_any(),
        }}
    </Suspense> }
}

#[component]
fn ApplicationFrame(context: ApplicationContext) -> impl IntoView {
    provide_context(context.clone());
    let application = context.application;
    let name = application.name.clone();
    view! { <div class="min-w-0 space-y-6 text-gray-900 dark:text-white">
        <Breadcrumb items=vec![
            BreadcrumbItem::link("Applications", paths::APPLICATIONS),
            BreadcrumbItem::current(name.clone()),
        ] />
        <header class="flex min-w-0 flex-wrap items-center gap-3">
            <h1 class="min-w-0 break-words text-2xl font-semibold">{name}</h1>
            <ApplicationStatus application />
        </header>
        <ApplicationNav paths=StoredValue::new(context.paths) />
        <Outlet />
    </div> }
}

/// Shows what a client has to be configured with, and changes name and status.
#[component]
pub(crate) fn ApplicationOverviewPage() -> impl IntoView {
    let Some(context) = application_context() else {
        return view! { <Alert kind=AlertKind::Error message="Application unavailable.".to_owned() /> }.into_any();
    };
    let application = context.application.clone();
    let issuer = application.issuer().map(str::to_owned);
    view! { <div class="space-y-6">
        <section class=CARD aria-label="Application details">
            <EntityHeader icon=IconName::Overview>"Details"</EntityHeader>
            <dl class="mt-3">
                {issuer.map(|issuer| view! { <MetaItem icon=IconName::Globe label="Issuer"><CopyValue value=issuer label="issuer" compact=true /></MetaItem> })}
                <MetaItem icon=IconName::Scopes label="Audience"><CopyValue value=application.audience label="audience" compact=true /></MetaItem>
                <MetaItem icon=IconName::Identifier label="Application ID"><CopyValue value=application.id label="application ID" compact=true /></MetaItem>
                <MetaItem icon=IconName::Users label="Who can sign in">{application.access.label()}</MetaItem>
                <MetaItem icon=IconName::Calendar label="Created"><DateTime value=application.created_at /></MetaItem>
            </dl>
        </section>
        <RenameForm context=context.clone() />
        <PauseSection context=context.clone() />
        <DeleteApplication context />
    </div> }.into_any()
}

#[component]
fn RenameForm(context: ApplicationContext) -> impl IntoView {
    let saved = StoredValue::new(context.application.name.clone());
    let name = RwSignal::new(context.application.name.clone());
    let error = RwSignal::new(String::new());
    let context = StoredValue::new(context);
    let rename = Action::new_local(move |name: &String| {
        let request = PatchApplicationRequest {
            name: Some(name.clone()),
            ..Default::default()
        };
        let paths = context.with_value(|context| context.paths.clone());
        async move { client::patch(&paths, &request).await }
    });
    Effect::new(move |_| match rename.value().get() {
        Some(Ok(_)) => context.with_value(|context| context.changed.run(())),
        Some(Err(err)) => error.set(error_message(&err)),
        None => {}
    });
    let busy = rename.pending();
    let unchanged = Signal::derive(move || {
        let name = name.get();
        name.trim().is_empty() || name.trim() == saved.get_value()
    });
    view! {
        <form class=format!("space-y-3 {CARD}") on:submit=move |ev| {
            ev.prevent_default();
            if busy.get_untracked() || unchanged.get_untracked() { return; }
            error.set(String::new());
            rename.dispatch(name.get_untracked().trim().to_owned());
        }>
            <label for="rename-application" class=LABEL>"Name"</label>
            <div class="flex flex-wrap items-start gap-3">
                <div class="min-w-0 flex-1 basis-60"><input id="rename-application" class=INPUT required maxlength="255" autocomplete="off" aria-describedby="rename-application-error" prop:value=move || name.get() disabled=move || busy.get() on:input=move |ev| name.set(event_target_value(&ev)) /></div>
                <Button button_type="submit" disabled=Signal::derive(move || busy.get() || unchanged.get())>{move || if busy.get() { "Saving…" } else { "Save name" }}</Button>
            </div>
            <FormError id="rename-application-error" error />
        </form>
    }
}

/// Pauses or resumes sign-in. Pausing also ends what people already have.
#[component]
fn PauseSection(context: ApplicationContext) -> impl IntoView {
    let paused = context.application.disabled_at.is_some();
    let context = StoredValue::new(context);
    let open = RwSignal::new(false);
    let reauth = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let change = Action::new_local(move |(): &()| {
        let request = PatchApplicationRequest {
            disabled: Some(!paused),
            ..Default::default()
        };
        let paths = context.with_value(|context| context.paths.clone());
        async move { client::patch(&paths, &request).await }
    });
    Effect::new(move |_| match change.value().get() {
        Some(Ok(_)) => {
            open.set(false);
            context.with_value(|context| context.changed.run(()));
        }
        Some(Err(err)) if needs_reauthentication(&err) => {
            open.set(false);
            reauth.set(true);
        }
        Some(Err(err)) => error.set(error_message(&err)),
        None => {}
    });
    let busy = change.pending();
    let title = if paused {
        "Resume sign-in"
    } else {
        "Pause sign-in"
    };
    let effect = if paused {
        "People can sign in again and are asked for their approval once more. The secrets of clients and machines still work."
    } else {
        "Nobody can sign in until you resume, and machines get no tokens. Open sessions with this application end now. An access token issued before stays valid until it expires."
    };
    view! {
        <section class=format!("space-y-3 {CARD}") aria-labelledby="pause-heading">
            <h2 id="pause-heading" class="text-lg font-medium">{title}</h2>
            <p class="text-sm text-gray-600 dark:text-gray-300">{effect}</p>
            <button type="button" class=SECONDARY on:click=move |_| { error.set(String::new()); open.set(true); }>{title}</button>
        </section>
        <Dialog id="pause-application" title open busy>
            <p class="mb-4 text-sm">{effect}</p>
            <FormError id="pause-application-error" error />
            <div class="mt-4 flex flex-wrap justify-end gap-3">
                <button type="button" class=SECONDARY disabled=move || busy.get() on:click=move |_| open.set(false)>"Cancel"</button>
                <Button disabled=busy on_click=move |_| { if !busy.get_untracked() { error.set(String::new()); change.dispatch(()); } }>{move || if busy.get() { "Saving…" } else { title }}</Button>
            </div>
        </Dialog>
        <ReauthenticateDialog id="pause-reauth" error_id="pause-reauth-error" open=reauth verified=move |()| open.set(true) />
    }
}
