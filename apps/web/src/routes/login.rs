//! Login route that implements the client-side OPAQUE exchange. It keeps passwords
//! local, uses zero-token headers for permesi calls, and hydrates session state
//! via cookie-based auth.
//!
//! Flow Overview: Start OPAQUE with the server, finish the exchange, then fetch
//! the session and redirect to the home route. A provider such as Google leaves this app and
//! returns to this page with a session that the server already set. An application can ask for a
//! provider; `choice` then comes before the form. It can also ask for a new sign-in, which `fresh`
//! explains on the form.

mod choice;
mod fresh;
mod passkey;
mod password;
mod provider;

use crate::{
    components::{Alert, AlertKind, AlreadySignedInPanel},
    features::auth::{
        state::use_auth,
        types::{SessionKind, UserSession},
    },
    routes::paths,
};
use choice::{ProviderChoice, ProviderWish};
use fresh::{FreshSignIn, FreshSignInPage};
use leptos::prelude::*;
use password::LoginForm;
pub(super) use provider::{FIRST, ProviderSignIn};
use provider::{Newcomer, ProviderReturn, Solving};

/// Session returned after the server has established its authentication cookie.
#[derive(Clone)]
struct LoginResult {
    session: UserSession,
}

/// Renders the login form and drives the OPAQUE login flow.
/// On success it fetches the session cookie and updates auth state.
#[component]
pub fn LoginPage() -> impl IntoView {
    let auth = use_auth();
    // Read before anything clears the address, and kept while the form comes and goes.
    provide_context(Newcomer::from_address());
    provide_context(Solving::default());
    let expired_authorization = crate::features::auth::authorization::expired_request_hint();
    let wish = ProviderWish::from_page();
    let fresh = FreshSignIn::from_page(wish, provider::signed_in());
    view! {
        <ProviderReturn />
        <ProviderChoice wish />
        {move || {
            if wish.is_open() {
                ().into_any()
            } else if fresh.is_open() {
                view! { <FreshSignInPage fresh /> }.into_any()
            } else if auth.is_full_session.get() && !wish.wants_sign_in() && !fresh.wants_sign_in() {
                let expired_authorization = expired_authorization || fresh.is_expired();
                view! {
                    {expired_authorization.then(|| view! { <Alert kind=AlertKind::Info message="The authorization request expired. Start sign-in again from the application; this login cannot resume it.".to_owned() /> })}
                    <AlreadySignedInPanel />
                }.into_any()
            } else {
                view! { <LoginForm expired_authorization=expired_authorization || fresh.is_expired() fresh /> }.into_any()
            }
        }}
    }
}

/// Applies only a server-issued session and follows its full or limited session kind.
/// Skips local account navigation when resuming a third-party OAuth authorization flow.
fn accept_login<N>(
    auth: crate::features::auth::state::AuthContext,
    navigate: N,
    session: &UserSession,
) where
    N: Fn(&str, leptos_router::NavigateOptions),
{
    // Somebody signed in just now, so nothing holds the application back any longer.
    crate::features::auth::authorization::release_choice();
    let resumed_oauth = auth.set_session(session.clone());
    match session.session_kind {
        SessionKind::Full => {
            if !resumed_oauth {
                navigate(paths::ACCOUNT, leptos_router::NavigateOptions::default());
            }
        }
        SessionKind::MfaBootstrap => {
            navigate(paths::MFA_SETUP, leptos_router::NavigateOptions::default());
        }
        SessionKind::MfaChallenge => {
            navigate(
                paths::MFA_CHALLENGE,
                leptos_router::NavigateOptions::default(),
            );
        }
    }
}
