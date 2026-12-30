//! Fetches short-lived admission (zero) tokens from genesis. These tokens gate
//! auth calls into permesi, so they must be handled carefully and never logged
//! or persisted beyond the request.

use crate::app_lib::{AppError, config::AppConfig, get_json_with_base};
use serde::Deserialize;

/// Deserializes the genesis token response payload.
#[derive(Deserialize)]
struct TokenResponse {
    token: String,
}

/// What a token is for. Genesis signs it into the token, and Permesi refuses the token elsewhere.
#[derive(Clone, Copy)]
pub enum Purpose {
    /// Signing up, confirming the address, and sending that mail again.
    Signup,
    /// Signing in with a password, a passkey or a provider.
    Login,
    /// Resetting a forgotten password.
    Reset,
    /// Changing the password or passkeys, and confirming a sign-in.
    Account,
    /// Asking for a higher limit.
    Limit,
}

impl Purpose {
    const fn name(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Login => "login",
            Self::Reset => "reset",
            Self::Account => "account",
            Self::Limit => "limit",
        }
    }
}

/// Requests a zero token from genesis for one purpose and validates required config.
/// The token is short-lived and must never be logged.
pub async fn fetch_zero_token(purpose: Purpose) -> Result<String, AppError> {
    let config = AppConfig::load();
    let base_url = config.token_base_url.trim();
    if base_url.is_empty() {
        return Err(AppError::Config(
            "Admission token host is not configured.".to_string(),
        ));
    }

    let client_id = config.client_id.trim();
    if client_id.is_empty() {
        return Err(AppError::Config(
            "Admission client ID is not configured.".to_string(),
        ));
    }

    let path = format!("/token?client_id={client_id}&purpose={}", purpose.name());
    let response: TokenResponse = get_json_with_base(&config.token_base_url, &path).await?;
    Ok(response.token)
}
