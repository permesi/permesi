//! Admin claim page for platform operator bootstrap and elevation.
//!
//! Flow Overview: Fetch admin status, render the appropriate form, then submit
//! the OpenBao token to bootstrap or elevate, with a passkey that shall open the pages from now
//! on if the person wants that. The server holds the elevation against
//! the session; its expiry is kept in memory and a new step-up is needed afterwards.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, DateTime, ErrorNotice, Icon, IconName, Spinner, icon_size,
    },
    features::{
        auth::{
            client::{self, is_token_expired},
            state::use_auth,
            types::{
                AdminBootstrapRequest, AdminElevateRequest, AdminElevateResponse,
                AdminStatusResponse,
            },
        },
        operator_passkey,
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
    trust_passkey: bool,
}

/// The fields of the form. The token stays in memory and is dropped once it was accepted.
#[derive(Clone, Copy)]
struct ClaimFields {
    openbao_token: RwSignal<String>,
    note: RwSignal<String>,
    trust_passkey: RwSignal<bool>,
}

#[component]
pub fn AdminClaimPage() -> impl IntoView {
    let auth = use_auth();
    let fields = ClaimFields {
        openbao_token: RwSignal::new(String::new()),
        note: RwSignal::new(String::new()),
        trust_passkey: RwSignal::new(false),
    };
    let (error, set_error) = signal::<Option<AppError>>(None);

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

    watch_claim_results(claim_action, set_error, fields, status_resource, auth);

    let on_claim_submit = move |event: SubmitEvent| {
        submit_claim(&event, fields, status_signal, claim_action, set_error);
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
                    status_resource
                        .get().map_or_else(|| view! { <Spinner /> }.into_any(), |result: Result<AdminStatusResponse, _>| match result {
                            Ok(status) => render_admin_forms(
                                &status,
                                fields,
                                on_claim_submit,
                                claim_action.pending().into(),
                                auth.admin_elevation,
                            ).into_any(),
                            Err(err) => view! {
                                <Alert kind=AlertKind::Error message=err.to_string() />
                            }
                            .into_any(),
                        })
            }}

            {move || error.get().map(|err| view! { <Alert kind=AlertKind::Error message=err.to_string() /> })}
        </div>
    }
}

fn render_admin_forms(
    status: &AdminStatusResponse,
    fields: ClaimFields,
    on_claim_submit: impl Fn(SubmitEvent) + Copy + Send + 'static,
    claim_pending: Signal<bool>,
    admin_elevation: RwSignal<Option<AdminElevateResponse>>,
) -> impl IntoView {
    let bootstrap = status.bootstrap_open && !status.operator;
    let operator = status.operator;
    let usable_passkeys = status.usable_passkeys;
    let offer_passkey = status.untrusted_passkeys > 0;
    let cooldown_message = (status.cooldown_seconds > 0)
        .then(|| format!("Cooldown active: {}s remaining.", status.cooldown_seconds));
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

        {move || (!has_active_token.get() && (bootstrap || operator)).then(|| view! {
            {(operator && usable_passkeys > 0).then(|| view! { <PasskeyElevation /> })}
            <TokenForm fields bootstrap offer_passkey pending=claim_pending on_submit=on_claim_submit />
        })}
    }
}

/// Takes the OpenBao token, to name the first operator or to open the admin pages. With a passkey
/// that does not open them yet, the person can make it do so in the same step.
#[component]
fn TokenForm(
    fields: ClaimFields,
    bootstrap: bool,
    offer_passkey: bool,
    pending: Signal<bool>,
    on_submit: impl Fn(SubmitEvent) + Copy + Send + 'static,
) -> impl IntoView {
    const INPUT: &str = "bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500";
    const LABEL: &str = "block mb-2 text-sm font-medium text-gray-900 dark:text-white";
    let ClaimFields {
        openbao_token,
        note,
        trust_passkey,
    } = fields;
    view! {
        <form class="space-y-4" on:submit=on_submit>
            <div>
                <label for="openbao_token" class=LABEL>"OpenBao token"</label>
                <input
                    id="openbao_token"
                    type="password"
                    autocomplete="off"
                    class=INPUT
                    on:input=move |event| openbao_token.set(event_target_value(&event))
                    prop:value=openbao_token
                    placeholder="s.xxxxx"
                />
            </div>
            {bootstrap.then(|| view! {
                <div>
                    <label for="operator_note" class=LABEL>"Note"</label>
                    <input
                        id="operator_note"
                        type="text"
                        class=INPUT
                        on:input=move |event| note.set(event_target_value(&event))
                        prop:value=note
                        placeholder="Initial operator"
                    />
                </div>
            })}
            {offer_passkey.then(|| view! {
                <label class="flex cursor-pointer items-start gap-3 rounded-lg p-2 text-sm hover:bg-gray-100 dark:hover:bg-gray-700">
                    <input
                        id="trust_passkey"
                        type="checkbox"
                        class="mt-0.5 size-4 cursor-pointer"
                        prop:checked=trust_passkey
                        on:change=move |event| trust_passkey.set(event_target_checked(&event))
                    />
                    <span>
                        <span class="font-medium text-gray-900 dark:text-white">"Use my passkey from now on"</span>
                        <span class="block text-gray-600 dark:text-gray-300">
                            "You confirm with your passkey now. Next time it opens the admin pages without a token."
                        </span>
                    </span>
                </label>
            })}
            <Button button_type="submit" disabled=pending>
                {if bootstrap { "Bootstrap operator" } else { "Elevate" }}
            </Button>
            {move || pending.get().then_some(view! { <Spinner /> })}
        </form>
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
fn active_token_notice(admin_elevation: RwSignal<Option<AdminElevateResponse>>) -> impl IntoView {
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

/// Performs bootstrap only when server status requires it, then elevates with the same token, and
/// with a passkey if the person wants to use one from now on.
async fn perform_claim(input: ClaimInput) -> Result<AdminElevateResponse, AppError> {
    let bootstrap = input.status.bootstrap_open && !input.status.operator;
    if bootstrap {
        let request = AdminBootstrapRequest {
            openbao_token: input.token.clone(),
            note: input.note.clone(),
        };
        let response = client::admin_bootstrap(&request).await?;
        if !response.ok {
            return Err(AppError::Config("Bootstrap failed.".to_string()));
        }
    }
    if input.trust_passkey {
        return operator_passkey::trust(input.token).await;
    }
    client::admin_elevate(&AdminElevateRequest {
        openbao_token: input.token,
    })
    .await
}

/// Validates the visible OpenBao token and current status before dispatching the claim.
fn submit_claim(
    event: &SubmitEvent,
    fields: ClaimFields,
    status_signal: Signal<Option<AdminStatusResponse>>,
    claim_action: Action<ClaimInput, Result<AdminElevateResponse, AppError>>,
    set_error: WriteSignal<Option<AppError>>,
) {
    event.prevent_default();
    set_error.set(None);
    let token = fields.openbao_token.get_untracked();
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
    let note_value = fields.note.get_untracked().trim().to_string();
    // A box that is not shown any more does not count.
    let trust_passkey = fields.trust_passkey.get_untracked() && status.untrusted_passkeys > 0;
    claim_action.dispatch(ClaimInput {
        status,
        trust_passkey,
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

/// Opens the admin pages after success. After a failure it asks for the status again: the first of
/// two steps may have worked, for example when the person then closed the passkey dialog, and the
/// form has to offer what is left to do.
fn watch_claim_results(
    claim_action: Action<ClaimInput, Result<AdminElevateResponse, AppError>>,
    set_error: WriteSignal<Option<AppError>>,
    fields: ClaimFields,
    status_resource: LocalResource<Result<AdminStatusResponse, AppError>>,
    auth: crate::features::auth::state::AuthContext,
) {
    let navigate = use_navigate();
    Effect::new(move |_| match claim_action.value().get() {
        Some(Ok(elevation)) => {
            fields.openbao_token.set(String::new());
            fields.note.set(String::new());
            auth.set_admin_elevation(elevation);
            auth.refresh_session();
            let page = if fields.trust_passkey.get_untracked() {
                format!("{}?passkey=trusted", paths::ADMIN)
            } else {
                paths::ADMIN.to_owned()
            };
            navigate(&page, leptos_router::NavigateOptions::default());
        }
        Some(Err(err)) => {
            set_error.set(Some(err));
            status_resource.refetch();
            auth.refresh_session();
        }
        None => {}
    });
}
