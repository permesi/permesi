//! Admin claim page for platform operator bootstrap and elevation.
//!
//! Flow Overview: Fetch admin status, render the appropriate form, then submit
//! the OpenBao token to bootstrap or elevate. The server holds the elevation against
//! the session; its expiry is kept in memory and a new step-up is needed afterwards.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, DateTime, ErrorNotice, Icon, IconName, Spinner, icon_size,
    },
    features::auth::{
        client::{self, is_token_expired},
        state::use_auth,
        types::{
            AdminBootstrapRequest, AdminElevateRequest, AdminElevateResponse, AdminStatusResponse,
        },
    },
    routes::paths,
};
use leptos::{ev::SubmitEvent, prelude::*};
use leptos_router::{components::A, hooks::use_navigate};

#[derive(Clone)]
struct ClaimInput {
    status: AdminStatusResponse,
    token: String,
    note: Option<String>,
}

#[derive(Clone)]
enum ClaimOutcome {
    Elevated(AdminElevateResponse),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PageState {
    Form,
    Success,
}

/// Reactive presentation updates for the current claim attempt.
#[derive(Clone, Copy)]
struct ClaimUiState {
    error: WriteSignal<Option<AppError>>,
    success: WriteSignal<Option<String>>,
    openbao_token: WriteSignal<String>,
    note: WriteSignal<String>,
    page_state: WriteSignal<PageState>,
}

#[component]
pub fn AdminClaimPage() -> impl IntoView {
    let auth = use_auth();
    let (openbao_token, set_openbao_token) = signal(String::new());
    let (note, set_note) = signal(String::new());
    let (error, set_error) = signal::<Option<AppError>>(None);
    let (success, set_success) = signal::<Option<String>>(None);
    let (page_state, set_page_state) = signal(PageState::Form);

    let status_key = Signal::derive(move || auth.session.get().map(|session| session.user_id));

    let status_resource = LocalResource::new(move || {
        let user_id = status_key.get();
        async move {
            if user_id.is_none() {
                // Should not happen if AuthLayout works, but safe fallback
                return Err(AppError::Config("Sign in required.".to_string()));
            }
            client::admin_status().await
        }
    });

    let status_signal =
        Signal::derive(move || status_resource.get().and_then(std::result::Result::ok));

    watch_bootstrap_status(status_signal, auth);

    let claim_action = Action::new_local(move |input: &ClaimInput| {
        let input = input.clone();
        async move { perform_claim(input).await }
    });

    watch_claim_results(
        claim_action,
        ClaimUiState {
            error: set_error,
            success: set_success,
            openbao_token: set_openbao_token,
            note: set_note,
            page_state: set_page_state,
        },
        status_resource,
        auth,
    );

    let on_claim_submit = move |event: SubmitEvent| {
        submit_claim(
            &event,
            openbao_token,
            note,
            status_signal,
            claim_action,
            set_error,
            set_success,
        );
    };

    view! {
        <div class="max-w-xl mx-auto space-y-6">
            <div class="space-y-2">
                <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                    "Admin Claim"
                </h1>
                <p class="text-sm text-gray-600 dark:text-gray-300">
                    "The admin pages need one more proof: a trusted passkey or a short-lived OpenBao token."
                </p>
            </div>

            {move || {
                if page_state.get() == PageState::Success {
                    view! { <AdminClaimSuccess success /> }.into_any()
                } else {
                    status_resource
                        .get().map_or_else(|| view! { <Spinner /> }.into_any(), |result: Result<AdminStatusResponse, _>| match result {
                            Ok(status) => render_admin_forms(
                                &status,
                                openbao_token,
                                set_openbao_token,
                                note,
                                set_note,
                                on_claim_submit,
                                claim_action.pending().into(),
                                auth.admin_elevation,
                            ).into_any(),
                            Err(err) => view! {
                                <Alert kind=AlertKind::Error message=err.to_string() />
                            }
                            .into_any(),
                        })
                }
            }}

            {move || {
                if page_state.get() == PageState::Form {
                     view! {
                         {move || error.get().map(|err| view! { <Alert kind=AlertKind::Error message=err.to_string() /> })}
                         {move || success.get().map(|msg| view! { <Alert kind=AlertKind::Success message=msg /> })}
                     }.into_any()
                } else {
                    ().into_any()
                }
            }}
        </div>
    }
}

/// Shows the post-claim navigation only after server-confirmed elevation.
#[component]
fn AdminClaimSuccess(success: ReadSignal<Option<String>>) -> impl IntoView {
    let navigate = use_navigate();
    view! {
        <div class="space-y-4">
            {move || success.get().map(|msg| view! { <Alert kind=AlertKind::Success message=msg /> })}
            <div class="mt-4">
                <button
                    type="button"
                    on:click=move |_| navigate(paths::ADMIN, leptos_router::NavigateOptions::default())
                    class="inline-flex items-center px-5 py-2.5 text-sm font-medium text-white bg-green-600 rounded-lg hover:bg-green-700 focus:ring-4 focus:outline-none focus:ring-green-300 dark:bg-green-500 dark:hover:bg-green-600 dark:focus:ring-green-800 transition-all cursor-pointer"
                >
                    <Icon name=IconName::AdminPanel size=icon_size::INLINE class="mr-2" />
                    "Go Admin"
                </button>
            </div>
        </div>
    }
}

#[allow(clippy::too_many_arguments)]
fn render_admin_forms(
    status: &AdminStatusResponse,
    openbao_token: ReadSignal<String>,
    set_openbao_token: WriteSignal<String>,
    note: ReadSignal<String>,
    set_note: WriteSignal<String>,
    on_claim_submit: impl Fn(SubmitEvent) + Copy + Send + 'static,
    claim_pending: Signal<bool>,
    admin_elevation: RwSignal<Option<crate::features::auth::types::AdminElevateResponse>>,
) -> impl IntoView {
    let bootstrap_open = status.bootstrap_open;
    let operator = status.operator;
    let usable_passkeys = status.usable_passkeys;
    let cooldown_message = if status.cooldown_seconds > 0 {
        Some(format!(
            "Cooldown active: {}s remaining.",
            status.cooldown_seconds
        ))
    } else {
        None
    };
    let has_active_token = Signal::derive(move || {
        admin_elevation
            .get()
            .is_some_and(|token| !is_token_expired(&token.expires_at))
    });

    view! {
        <div class="space-y-4">
            {cooldown_message.map(|message| {
                view! { <Alert kind=AlertKind::Info message=message /> }
            })}
            {active_token_notice(admin_elevation)}
        </div>

        {move || {
            if has_active_token.get() {
                ().into_any()
            } else if bootstrap_open && !operator {
                view! {
                    <form class="space-y-4" on:submit=on_claim_submit>
                        <div>
                            <label for="openbao_token" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">
                                "OpenBao token"
                            </label>
                            <input
                                id="openbao_token"
                                type="password"
                                autocomplete="off"
                                class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                                on:input=move |event| set_openbao_token.set(event_target_value(&event))
                                value=openbao_token.get()
                                placeholder="s.xxxxx"
                            />
                        </div>
                        <div>
                            <label for="operator_note" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">
                                "Note"
                            </label>
                            <input
                                id="operator_note"
                                type="text"
                                class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                                on:input=move |event| set_note.set(event_target_value(&event))
                                value=note.get()
                                placeholder="Initial operator"
                            />
                        </div>
                        <Button button_type="submit" disabled=claim_pending>
                            "Bootstrap operator"
                        </Button>
                        {move || claim_pending.get().then_some(view! { <Spinner /> })}
                    </form>
                }
                .into_any()
            } else if operator && !has_active_token.get() {
                view! {
                    {(usable_passkeys > 0).then(|| view! { <PasskeyElevation /> })}
                    <form class="space-y-4" on:submit=on_claim_submit>
                        <div>
                            <label for="openbao_token" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">
                                "OpenBao token"
                            </label>
                            <input
                                id="openbao_token"
                                type="password"
                                autocomplete="off"
                                class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                                on:input=move |event| set_openbao_token.set(event_target_value(&event))
                                value=openbao_token.get()
                                placeholder="s.xxxxx"
                            />
                        </div>
                        <Button button_type="submit" disabled=claim_pending>
                            "Elevate"
                        </Button>
                        {move || claim_pending.get().then_some(view! { <Spinner /> })}
                    </form>
                }
                .into_any()
            } else {
                ().into_any()
            }
        }}
    }
}

/// Opens the admin pages with a trusted passkey, for operators without an OpenBao token.
#[component]
fn PasskeyElevation() -> impl IntoView {
    let auth = use_auth();
    let navigate = use_navigate();
    let (error, set_error) = signal::<Option<AppError>>(None);
    let elevate = Action::new_local(|(): &()| crate::features::operator_passkey::prove(None));
    Effect::new(move |_| match elevate.value().get() {
        Some(Ok(elevation)) => {
            auth.set_admin_elevation(elevation);
            navigate(paths::ADMIN, leptos_router::NavigateOptions::default());
        }
        Some(Err(err)) => set_error.set(Some(err)),
        None => {}
    });
    view! {
        <div class="space-y-4">
            <Button
                on_click=move |_| { set_error.set(None); elevate.dispatch(()); }
                disabled=elevate.pending()
            >
                "Use passkey"
            </Button>
            {move || elevate.pending().get().then(|| view! { <Spinner /> })}
            {move || error.get().map(|error| view! {
                <ErrorNotice error on_end=move |()| set_error.set(None) />
            })}
            <p class="text-sm text-gray-600 dark:text-gray-300">"Or use an OpenBao token."</p>
        </div>
    }
}

/// Shows only a still-valid administrator elevation and its navigation link.
fn active_token_notice(
    admin_elevation: RwSignal<Option<crate::features::auth::types::AdminElevateResponse>>,
) -> impl IntoView {
    view! {
            {move || {
                admin_elevation
                    .get()
                    .and_then(|token| {
                        if is_token_expired(&token.expires_at) {
                            None
                        } else {
                            Some(
                                view! {
                                <div role="status" class="text-sm text-green-700 dark:text-green-300">
                                    "Admin elevation active until "<DateTime value=token.expires_at />"."
                                </div>
                                <div class="mt-4">
                                    <A
                                        href={paths::ADMIN}
                                        {..}
                                        class="inline-flex items-center px-5 py-2.5 text-sm font-medium text-white bg-green-600 rounded-lg hover:bg-green-700 focus:ring-4 focus:outline-none focus:ring-green-300 dark:bg-green-500 dark:hover:bg-green-600 dark:focus:ring-green-800 transition-all"
                                    >
                                        <Icon name=IconName::AdminPanel size=icon_size::INLINE class="mr-2" />
                                        "Go Admin"
                                    </A>
                                </div>
                            }
                                .into_any(),
                            )
                        }
                    })
                    .unwrap_or_else(|| ().into_any())
            }}
    }
}

/// Performs bootstrap only when server status requires it, then elevates with the same token.
async fn perform_claim(input: ClaimInput) -> Result<ClaimOutcome, AppError> {
    if input.status.bootstrap_open && !input.status.operator {
        let request = AdminBootstrapRequest {
            openbao_token: input.token.clone(),
            note: input.note.clone(),
        };
        let response = client::admin_bootstrap(&request).await?;
        if !response.ok {
            return Err(AppError::Config("Bootstrap failed.".to_string()));
        }
    }
    let response = client::admin_elevate(&AdminElevateRequest {
        openbao_token: input.token,
    })
    .await?;
    Ok(ClaimOutcome::Elevated(response))
}

/// Validates the visible OpenBao token and current status before dispatching the claim.
fn submit_claim(
    event: &SubmitEvent,
    openbao_token: ReadSignal<String>,
    note: ReadSignal<String>,
    status_signal: Signal<Option<AdminStatusResponse>>,
    claim_action: Action<ClaimInput, Result<ClaimOutcome, AppError>>,
    set_error: WriteSignal<Option<AppError>>,
    set_success: WriteSignal<Option<String>>,
) {
    event.prevent_default();
    set_error.set(None);
    set_success.set(None);
    let token = openbao_token.get_untracked();
    if token.trim().is_empty() {
        set_error.set(Some(AppError::Config(
            "OpenBao token is required.".to_string(),
        )));
        return;
    }
    let Some(status) = status_signal.get_untracked() else {
        set_error.set(Some(AppError::Config(
            "Unable to load admin status.".to_string(),
        )));
        return;
    };
    let note_value = note.get_untracked().trim().to_string();
    claim_action.dispatch(ClaimInput {
        status,
        token: token.trim().to_string(),
        note: if note_value.is_empty() {
            None
        } else {
            Some(note_value)
        },
    });
}

/// Invalidates browser-held elevation when the server reopens bootstrap.
fn watch_bootstrap_status(
    status_signal: Signal<Option<AdminStatusResponse>>,
    auth: crate::features::auth::state::AuthContext,
) {
    Effect::new(move |_| {
        if let Some(status) = status_signal.get() {
            // Security Fix: If the backend says bootstrap is open (meaning no operators exist),
            // any client-side elevation state is semantically invalid. Clear it so the
            // console does not show a stale elevation when the DB is wiped.
            if status.bootstrap_open && auth.admin_elevation.get_untracked().is_some() {
                auth.clear_admin_elevation();
            }
        }
    });
}

/// Applies only the server-returned elevation result and refreshes session state.
fn watch_claim_results(
    claim_action: Action<ClaimInput, Result<ClaimOutcome, AppError>>,
    state: ClaimUiState,
    status_resource: LocalResource<Result<AdminStatusResponse, AppError>>,
    auth: crate::features::auth::state::AuthContext,
) {
    let ClaimUiState {
        error: set_error,
        success: set_success,
        openbao_token: set_openbao_token,
        note: set_note,
        page_state: set_page_state,
    } = state;
    let auth_for_claim = auth;
    Effect::new(move |_| {
        if claim_action.pending().get() {
            set_success.set(None); // Clear previous success messages when a new elevation starts
        }
        if let Some(result) = claim_action.value().get() {
            match result {
                Ok(outcome) => {
                    set_error.set(None);
                    set_openbao_token.set(String::new());
                    set_note.set(String::new());
                    match outcome {
                        ClaimOutcome::Elevated(token) => {
                            auth_for_claim.set_admin_elevation(token);
                            // We set success state, but simpler logic below relies on has_active_token
                            set_page_state.set(PageState::Success);
                            set_success.set(Some(
                                "Claimed successfully. You are now a platform operator."
                                    .to_string(),
                            ));
                        }
                    }
                    status_resource.refetch();
                    auth_for_claim.refresh_session();
                }
                Err(err) => {
                    set_error.set(Some(err));
                    set_success.set(None);
                }
            }
        }
    });
}
