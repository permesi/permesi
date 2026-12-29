//! Proving again who is there before a sensitive change.
//!
//! Most accounts prove it with their password. An account that came in with a sign-in provider has
//! none, so its passkey takes the place: the browser asks for it, and the server renews the proof of
//! the session as it does after a password. Which one it is only decides what a page shows; the
//! server checks both.

use super::{
    client,
    opaque::reauthenticate,
    state::AuthContext,
    types::{AccountKind, OperatorPasskeyRequest},
    webauthn,
};
use crate::app_lib::AppError;
use leptos::prelude::*;

impl AuthContext {
    /// Whether a form still waits for the password.
    pub fn lacks_password(&self, password: &str) -> bool {
        self.account.get_untracked() == AccountKind::Password && password.trim().is_empty()
    }
}

/// Proves the signed-in account: with `password`, or with a passkey if the account has none. Success
/// changes nothing but the time of the proof.
pub async fn confirm(auth: AuthContext, password: String) -> Result<(), AppError> {
    let session = auth
        .session
        .get_untracked()
        .ok_or_else(|| AppError::Config("Your session has expired. Sign in again.".to_owned()))?;
    if session.account == AccountKind::Password {
        return reauthenticate(&session.email, password).await;
    }
    let start = client::passkey_reauth_start().await.map_err(explain)?;
    let response = webauthn::authenticate_key(&start.challenge).await?;
    let request = OperatorPasskeyRequest {
        auth_id: start.auth_id,
        response,
    };
    client::passkey_reauth_finish(&request)
        .await
        .map_err(explain)
}

/// The two refusals a person can do something about.
fn explain(error: AppError) -> AppError {
    let text = match &error {
        AppError::Http { status: 409, .. } => {
            "This needs a passkey, and your account has none yet. Sign out, sign in again, and create one under Security within ten minutes."
        }
        AppError::Http { status: 401, .. } => {
            "That passkey was not accepted, or your session has expired."
        }
        _ => return error,
    };
    AppError::Config(text.to_owned())
}
