//! Auth session state and context for the frontend. The provider hydrates the
//! session on mount using cookie-based API calls and exposes derived auth signals for
//! guards and routes. All tabs share one session cookie, so a tab asks the server again
//! when the user returns to it and reloads if another account signed in. The admin
//! elevation lives on the server; only its expiry is kept here, in memory.

use crate::features::auth::{
    client,
    types::{AccountKind, AdminElevateResponse, UserSession},
};
use leptos::{prelude::*, task::spawn_local};

/// Set in local storage while a session cookie may exist, so that a visitor without one causes no
/// request. It says nothing about who is signed in; the server decides that.
const SIGNED_IN_MARKER: &str = "permesi_logged_in";

fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

/// True once another account was found signed in and this page is being reloaded. Drafts
/// belong to the previous account, so nothing may offer to keep them.
#[derive(Clone, Copy)]
pub struct AccountChanged(pub RwSignal<bool>);

#[derive(Clone, Copy)]
/// Auth session context shared through Leptos.
pub struct AuthContext {
    pub session: RwSignal<Option<UserSession>>,
    pub admin_elevation: RwSignal<Option<AdminElevateResponse>>,
    pub is_authenticated: Signal<bool>,
    pub is_full_session: Signal<bool>,
    pub is_operator: Signal<bool>,
    /// What the owner proves themselves with. It keeps its last value after signing out, so that a
    /// page on its way out is not rebuilt.
    pub account: Signal<AccountKind>,
    pub is_loading: RwSignal<bool>,
    /// True while the server could not be asked whether somebody is signed in.
    pub is_unreachable: RwSignal<bool>,
    /// True once browser navigation to `/authorize/resume` has been initiated so
    /// reactive layout guards do not hijack the transition back to `/account`.
    pub oauth_resuming: RwSignal<bool>,
}

impl AuthContext {
    /// Builds a context around the provided session signal.
    fn new(
        session: RwSignal<Option<UserSession>>,
        admin_elevation: RwSignal<Option<AdminElevateResponse>>,
        is_loading: RwSignal<bool>,
    ) -> Self {
        // They tell only of a real change. The session is stored again after every answer of the
        // server, and a page that is rebuilt for that loses what somebody typed.
        let is_authenticated = Memo::new(move |_| session.get().is_some()).into();
        let is_full_session = Memo::new(move |_| {
            session
                .get()
                .is_some_and(|s| s.session_kind == crate::features::auth::types::SessionKind::Full)
        })
        .into();
        let is_operator =
            Memo::new(move |_| session.get().is_some_and(|session| session.is_operator)).into();
        let account = Memo::new(move |before: Option<&AccountKind>| {
            session.with(|session| {
                session.as_ref().map_or_else(
                    || before.copied().unwrap_or_default(),
                    |session| session.account,
                )
            })
        })
        .into();
        let oauth_resuming = RwSignal::new(false);
        Self {
            session,
            admin_elevation,
            is_authenticated,
            is_full_session,
            is_operator,
            account,
            is_loading,
            is_unreachable: RwSignal::new(false),
            oauth_resuming,
        }
    }

    /// Updates the session and resumes a pending OAuth login before route navigation.
    /// Only full sessions on login/challenge resume; MFA setup waits for recovery-code acknowledgement,
    /// and the sign-in page for the answer about a wanted provider or a demanded sign-in.
    /// Returns `true` when browser navigation to `/authorize/resume` was started so callers and
    /// reactive layout guards do not redirect the user to the account home during a third-party
    /// authentication flow. The backend validates every stored binding.
    pub fn set_session(&self, session: UserSession) -> bool {
        let full = session.session_kind == crate::features::auth::types::SessionKind::Full;
        let resuming =
            full && web_sys::window().is_some_and(|window| {
                window
                    .location()
                    .pathname()
                    .is_ok_and(|path| super::authorization::automatic_resume_path(&path))
            }) && !super::authorization::choice_waits()
                && !super::authorization::sign_in_waits()
                && self.resume_authorization();
        self.set_session_preserving_mfa(session);
        resuming
    }

    /// Leaves for the pending authorization and says whether there was one. The server checks it.
    pub fn resume_authorization(&self) -> bool {
        let resuming = super::authorization::resume_after_authentication(
            &crate::app_lib::config::AppConfig::load().api_base_url,
        );
        if resuming {
            self.oauth_resuming.set(true);
        }
        resuming
    }

    /// Updates a verified server session without leaving an MFA recovery/enrollment flow.
    /// This changes presentation only; the server still enforces session authentication.
    pub fn set_session_preserving_mfa(&self, session: UserSession) {
        if let Some(storage) = local_storage() {
            let _ = storage.set_item(SIGNED_IN_MARKER, "true");
        }
        self.is_unreachable.set(false);
        self.session.set(Some(session));
    }

    /// Remembers until when the server holds this session elevated (in-memory only).
    pub fn set_admin_elevation(&self, elevation: AdminElevateResponse) {
        self.admin_elevation.set(Some(elevation));
    }

    /// Forgets the session after the server ended it.
    pub fn clear_session(&self) {
        if let Some(storage) = local_storage() {
            let _ = storage.remove_item(SIGNED_IN_MARKER);
        }
        self.session.set(None);
        self.admin_elevation.set(None);
        self.oauth_resuming.set(false);
    }

    /// Ends the session on the server, and only then here. After a failure the person is still
    /// signed in, and the page has to say so: somebody else may use this computer next.
    pub async fn sign_out(&self) -> Result<(), crate::app_lib::AppError> {
        client::logout().await?;
        self.clear_session();
        Ok(())
    }

    /// Asks the server who is signed in, when the page opens and after a failed attempt.
    pub fn load_session(&self) {
        let auth = *self;
        let expected = local_storage()
            .and_then(|storage| storage.get_item(SIGNED_IN_MARKER).ok().flatten())
            .is_some_and(|value| value == "true");
        auth.is_loading.set(true);
        spawn_local(async move {
            if expected {
                match client::fetch_session().await {
                    Ok(Some(session)) => {
                        auth.set_session(session);
                    }
                    Ok(None) | Err(crate::app_lib::AppError::Http { status: 401, .. }) => {
                        auth.is_unreachable.set(false);
                        auth.clear_session();
                    }
                    Err(_) => auth.is_unreachable.set(true),
                }
            }
            auth.is_loading.set(false);
        });
    }

    /// Forgets the elevation; the server-side grant ends with the session or its expiry.
    pub fn clear_admin_elevation(&self) {
        self.admin_elevation.set(None);
    }

    /// Forgets the elevation the server just refused, unless a newer one replaced it
    /// while that request was in flight. Returns whether it was forgotten.
    pub fn forget_rejected_elevation(&self, rejected: Option<&AdminElevateResponse>) -> bool {
        let current = self.admin_elevation.get_untracked();
        let same = match (current.as_ref(), rejected) {
            (Some(current), Some(rejected)) => current.expires_at == rejected.expires_at,
            _ => false,
        };
        if same {
            self.admin_elevation.set(None);
        }
        same
    }

    /// Brings the local session in line with the server after it refused a request as
    /// unauthenticated. A session that still exists is applied as the server describes
    /// it, so a session that became limited is routed to its MFA step. When the session
    /// is gone the page is reloaded at the entry point, which reads the session from the
    /// server again; local state is left alone until then, because tearing the console
    /// down in place while its views are mounted is not safe. A failed check changes
    /// nothing, and so does an answer that arrives after the console has moved on to
    /// another account: it describes a session this tab no longer shows.
    pub fn reconcile_session_after_refusal(&self) {
        let auth = *self;
        let shown = move || auth.session.get_untracked().map(|session| session.user_id);
        let asked_for = shown();
        spawn_local(async move {
            let answer = client::fetch_session().await;
            if shown() != asked_for {
                return;
            }
            match answer {
                Ok(Some(session)) if Some(&session.user_id) == asked_for.as_ref() => {
                    auth.set_session(session);
                }
                Ok(Some(_)) | Err(_) => {}
                Ok(None) => {
                    if let Some(window) = web_sys::window() {
                        let _ = window.location().set_href("/");
                    }
                }
            }
        });
    }

    /// Reloads the page when the session cookie now belongs to another account, because
    /// another tab signed in. Every mounted view still holds the previous account's data
    /// and drafts, and saving them would write to the new account, so nothing is kept and
    /// the user is not asked. A missing session or a failed check changes nothing: a
    /// session being replaced can look missing for a moment, and the next refused request
    /// handles one that is really gone.
    fn reload_if_account_changed(&self, changed: AccountChanged) {
        let auth = *self;
        let shown = move || auth.session.get_untracked().map(|session| session.user_id);
        let Some(asked_for) = shown() else {
            return;
        };
        spawn_local(async move {
            let Ok(Some(session)) = client::fetch_session().await else {
                return;
            };
            if session.user_id == asked_for || shown().as_ref() != Some(&asked_for) {
                return;
            }
            changed.0.set(true);
            if let Some(window) = web_sys::window() {
                let _ = window.location().reload();
            }
        });
    }

    /// Reconciles local auth state when an API call returns HTTP 401.
    pub fn reconcile_if_unauthorized<T>(&self, result: &Result<T, crate::app_lib::AppError>) {
        if matches!(
            result,
            Err(crate::app_lib::AppError::Http { status: 401, .. })
        ) {
            self.reconcile_session_after_refusal();
        }
    }

    /// Refetches the session from the server to update roles/flags.
    pub fn refresh_session(&self) {
        let auth = *self;
        spawn_local(async move {
            if let Ok(Some(session)) = client::fetch_session().await {
                auth.set_session(session);
            }
        });
    }
}

/// Provides auth context and hydrates the session once on mount.
#[component]
pub fn AuthProvider(children: Children) -> impl IntoView {
    super::authorization::capture_request();
    let session = RwSignal::new(None);
    let admin_elevation = RwSignal::new(None);
    let is_loading = RwSignal::new(true);
    let auth = AuthContext::new(session, admin_elevation, is_loading);
    provide_context(auth);
    let changed = AccountChanged(RwSignal::new(false));
    provide_context(changed);

    // Clear oauth_resuming if the browser restores a cached login/MFA page via Back navigation.
    let pageshow_handle = window_event_listener(leptos::ev::pageshow, move |event| {
        if event.persisted() {
            auth.oauth_resuming.set(false);
            auth.reload_if_account_changed(changed);
        }
    });
    on_cleanup(move || pageshow_handle.remove());
    watch_for_account_change(auth, changed);

    // Automatically forget the elevation when it expires.
    Effect::new(move |_| {
        if let Some(token) = auth.admin_elevation.get() {
            let expires_at_ms = js_sys::Date::parse(&token.expires_at);
            if expires_at_ms.is_nan() {
                return;
            }
            let now_ms = js_sys::Date::now();
            let diff = expires_at_ms - now_ms;

            if diff <= 0.0 {
                auth.clear_admin_elevation();
            } else {
                let Ok(delay) = std::time::Duration::try_from_secs_f64(diff / 1000.0) else {
                    auth.clear_admin_elevation();
                    return;
                };
                let auth_retry = auth;
                spawn_local(async move {
                    gloo_timers::future::sleep(delay).await;
                    // Clear only the elevation this timer was started for.
                    if let Some(current) = auth_retry.admin_elevation.get_untracked()
                        && current.expires_at == token.expires_at
                    {
                        auth_retry.clear_admin_elevation();
                    }
                });
            }
        }
    });

    auth.load_session();

    view! { {children()} }
}

/// Checks the signed-in account whenever the user returns to this tab. Switching tabs changes
/// visibility; moving between two visible windows only changes focus. Browsers often report
/// both together, so a second report within half a second does not ask again.
fn watch_for_account_change(auth: AuthContext, changed: AccountChanged) {
    let last_check = StoredValue::new(0.0_f64);
    let returned = move || {
        let now = js_sys::Date::now();
        if document().hidden() || (now - last_check.get_value()).abs() < 500.0 {
            return;
        }
        last_check.set_value(now);
        auth.reload_if_account_changed(changed);
    };
    let focus = window_event_listener(leptos::ev::focus, move |_| returned());
    let visible = window_event_listener_untyped("visibilitychange", move |_| returned());
    on_cleanup(move || {
        focus.remove();
        visible.remove();
    });
}

/// Returns the current auth context or a fallback empty context.
pub fn use_auth() -> AuthContext {
    use_context::<AuthContext>().unwrap_or_else(|| {
        let session = RwSignal::new(None);
        let admin_elevation = RwSignal::new(None);
        let is_loading = RwSignal::new(false); // Not loading if provider is missing
        AuthContext::new(session, admin_elevation, is_loading)
    })
}
