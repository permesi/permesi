//! Active session inspection and individual session revocation for the current account.
//!
//! Backed by `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{sid}` and `DELETE /v1/me/sessions`,
//! which also ends the access of applications. If revoking a
//! session invalidates the current browser session, the subsequent refresh reconciles
//! local auth state with the server instead of showing a stale view.

use crate::{
    app_lib::{AppError, Page},
    components::{
        Alert, AlertKind, DateTime, EmptyValue, Icon, IconName, MetaItem, PageCursor, Pager,
        Spinner, StatusBadge, StatusTone, icon_size, ui::Dialog,
    },
    features::{
        auth::state::use_auth,
        me::{client, types::SessionSummary},
    },
    routes::{
        oauth::common::{DESTRUCTIVE, SECONDARY},
        paths,
    },
};
use leptos::prelude::*;

/// Displays active sessions for the signed-in user and lets them sign out individual sessions.
#[component]
pub(super) fn SessionsSection() -> impl IntoView {
    let auth = use_auth();
    let notice = RwSignal::new(String::new());
    let cursor = PageCursor::new();
    let sessions: LocalResource<Result<Page<SessionSummary>, AppError>> =
        LocalResource::new(move || {
            let after = cursor.after();
            async move {
                let result = client::list_sessions(after.as_deref()).await;
                auth.reconcile_if_unauthorized(&result);
                result
            }
        });

    view! {
        <section aria-labelledby="active-sessions-heading" class="border border-gray-200 dark:border-gray-700 rounded-lg overflow-hidden bg-white dark:bg-gray-800">
            <div class="px-6 py-3 bg-gray-50 dark:bg-gray-900/50 border-b border-gray-200 dark:border-gray-700 flex flex-wrap items-center justify-between gap-3">
                <div>
                    <h2 id="active-sessions-heading" class="text-lg font-medium text-gray-900 dark:text-white">
                        "Active sessions"
                    </h2>
                    <p class="text-xs text-gray-500 dark:text-gray-400">
                        "Signed-in browsers and devices currently holding a valid session for your account."
                    </p>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                <SignOutEverywhere />
                <button
                    type="button"
                    on:click=move |_| {
                        notice.set(String::new());
                        cursor.restart();
                        sessions.refetch();
                    }
                    class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-800"
                >
                    <Icon name=IconName::Refresh size=icon_size::INLINE />
                    "Refresh"
                </button>
                </div>
            </div>

            <div class="p-6 space-y-4">
                <div aria-live="polite">
                    {move || {
                        let msg = notice.get();
                        (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=msg /> })
                    }}
                </div>
                <Suspense fallback=move || view! { <Spinner /> }>
                    {move || match sessions.get() {
                        Some(Ok(page)) if cursor.nothing_listed(&page) => view! {
                            <p class="text-sm text-gray-500 dark:text-gray-400">
                                "No active sessions found."
                            </p>
                        }.into_any(),
                        Some(Ok(page)) => view! {
                            <ul class="divide-y divide-gray-200 dark:divide-gray-700">
                                {page.items
                                    .into_iter()
                                    .enumerate()
                                    .map(|(index, session)| view! {
                                        <SessionRow
                                            index=index + 1
                                            session=session
                                            sessions=sessions
                                            notice=notice
                                        />
                                    })
                                    .collect_view()}
                            </ul>
                            <Pager cursor next=page.next_cursor />
                        }.into_any(),
                        Some(Err(err)) => {
                            let msg = err.friendly_message(
                                "We couldn't load your active sessions right now. Please try again in a moment.",
                            );
                            view! {
                                <div role="alert" class="space-y-3">
                                    <Alert kind=AlertKind::Error message=msg />
                                    <button
                                        type="button"
                                        class="cursor-pointer rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-700"
                                        on:click=move |_| { cursor.restart(); sessions.refetch(); }
                                    >
                                        "Try again"
                                    </button>
                                </div>
                            }.into_any()
                        }
                        None => view! { <Spinner /> }.into_any(),
                    }}
                </Suspense>
            </div>
        </section>
    }
}

/// Ends all sessions and the access of all applications after a confirmation.
#[component]
fn SignOutEverywhere() -> impl IntoView {
    let auth = use_auth();
    let open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let end = Action::new_local(move |(): &()| client::sign_out_everywhere());
    let navigate = leptos_router::hooks::use_navigate();
    Effect::new(move |_| {
        if let Some(result) = end.value().get() {
            match result {
                Ok(()) => {
                    auth.clear_session();
                    navigate(paths::LOGIN, leptos_router::NavigateOptions::default());
                }
                Err(AppError::Http { status: 401, .. }) => {
                    open.set(false);
                    auth.reconcile_session_after_refusal();
                }
                Err(err) => error.set(err.friendly_message(
                    "We couldn't sign you out everywhere right now. Please try again in a moment.",
                )),
            }
        }
    });
    view! {
        <button type="button" class=DESTRUCTIVE on:click=move |_| { error.set(String::new()); open.set(true); }>
            <Icon name=IconName::SignOut size=icon_size::INLINE />
            "Sign out everywhere"
        </button>
        <Dialog id="sign-out-everywhere" title="Sign out everywhere" icon=IconName::SignOut open=open busy=end.pending()>
            <form class="space-y-4" on:submit=move |ev| {
                ev.prevent_default();
                if !end.pending().get_untracked() {
                    end.dispatch(());
                }
            }>
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "This signs you out of every browser and device, also this one, and ends what connected apps can do for you until you sign in to them again. An app that can't be told may keep its own session a little longer. Your apps stay connected."
                </p>
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "If somebody may know your password, change it instead. That signs you out everywhere too."
                </p>
                {move || (!error.get().is_empty()).then(|| view! {
                    <Alert kind=AlertKind::Error message=error.get() />
                })}
                <div class="flex flex-wrap justify-end gap-3">
                    <button type="button" class=SECONDARY disabled=move || end.pending().get() on:click=move |_| open.set(false)>
                        "Cancel"
                    </button>
                    <button type="submit" class=DESTRUCTIVE disabled=move || end.pending().get()>
                        {move || if end.pending().get() { "Signing out…" } else { "Sign out of everything" }}
                    </button>
                </div>
            </form>
        </Dialog>
    }
}

/// Renders one active session row and owns its sign-out confirmation dialog.
#[component]
fn SessionRow(
    index: usize,
    session: SessionSummary,
    sessions: LocalResource<Result<Page<SessionSummary>, AppError>>,
    notice: RwSignal<String>,
) -> impl IntoView {
    let auth = use_auth();
    let open = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let sid = StoredValue::new(session.id.clone());
    let is_current = session.current;
    let button_label = if is_current == Some(true) {
        "Sign out session (current)".to_owned()
    } else {
        format!("Sign out session {index} started at {}", session.created_at)
    };
    let revoke = Action::new_local(move |(): &()| {
        let id = sid.get_value();
        async move { client::revoke_session(&id).await }
    });
    Effect::new(move |_| {
        if let Some(result) = revoke.value().get() {
            match result {
                Ok(()) => {
                    open.set(false);
                    notice.set("Session signed out.".to_owned());
                    sessions.refetch();
                }
                Err(AppError::Http { status: 404, .. }) => {
                    open.set(false);
                    notice.set("That session has already ended.".to_owned());
                    sessions.refetch();
                }
                Err(AppError::Http { status: 401, .. }) => {
                    open.set(false);
                    auth.reconcile_session_after_refusal();
                }
                Err(err) => error.set(err.friendly_message(
                    "We couldn't end that session right now. Please try again in a moment.",
                )),
            }
        }
    });

    view! {
        <li class="flex flex-wrap items-start justify-between gap-4 py-4 first:pt-0 last:pb-0">
            <div class="min-w-0 flex-1 space-y-2">
                <div class="flex flex-wrap items-center gap-2">
                    <p class="text-sm font-medium text-gray-900 dark:text-white">
                        {format!("Session {index}")}
                    </p>
                    {(is_current == Some(true)).then(|| view! {
                        <StatusBadge tone=StatusTone::Positive label="Current session" />
                    })}
                </div>
                <dl class="min-w-0">
                    <MetaItem icon=IconName::Calendar label="Started">
                        <DateTime value=session.created_at with_time=true />
                    </MetaItem>
                    <MetaItem icon=IconName::Clock label="Last active">
                        {session.last_seen_at.map_or_else(
                            || view! { <EmptyValue text="Not recorded" /> }.into_any(),
                            |at| view! { <DateTime value=at with_time=true /> }.into_any(),
                        )}
                    </MetaItem>
                    <MetaItem icon=IconName::Clock label="Expires">
                        <DateTime value=session.expires_at with_time=true />
                    </MetaItem>
                </dl>
            </div>
            <button
                type="button"
                aria-label=button_label
                class=DESTRUCTIVE
                on:click=move |_| {
                    error.set(String::new());
                    open.set(true);
                }
            >
                <Icon name=IconName::SignOut size=icon_size::INLINE />
                "Sign out session"
            </button>

            <Dialog
                id=format!("revoke-session-{}", session.id)
                title=if is_current == Some(true) { "Sign out current session" } else { "Sign out session" }
                icon=IconName::SignOut
                open=open
                busy=revoke.pending()
            >
                <form
                    class="space-y-4"
                    on:submit=move |ev| {
                        ev.prevent_default();
                        if !revoke.pending().get_untracked() {
                            revoke.dispatch(());
                        }
                    }
                >
                    <p class="text-sm text-gray-700 dark:text-gray-200">
                        {match is_current {
                            Some(true) => "This is your current browser session. Ending it will sign you out immediately and require signing in again.",
                            Some(false) => "End this active session? That browser or device will be signed out and will need to sign in again.",
                            None => "End this active session? If this is your current browser session, you will be signed out and asked to sign in again.",
                        }}
                    </p>
                    {move || (!error.get().is_empty()).then(|| view! {
                        <Alert kind=AlertKind::Error message=error.get() />
                    })}
                    <div class="flex flex-wrap justify-end gap-3">
                        <button
                            type="button"
                            class=SECONDARY
                            disabled=move || revoke.pending().get()
                            on:click=move |_| open.set(false)
                        >
                            "Cancel"
                        </button>
                        <button
                            type="submit"
                            class=DESTRUCTIVE
                            disabled=move || revoke.pending().get()
                        >
                            {move || if revoke.pending().get() { "Signing out…" } else { "End session" }}
                        </button>
                    </div>
                </form>
            </Dialog>
        </li>
    }
}
