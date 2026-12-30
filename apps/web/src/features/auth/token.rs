//! Fetches short-lived admission (zero) tokens from genesis. These tokens gate
//! auth calls into permesi, so they must be handled carefully and never logged
//! or persisted beyond the ceremony they were requested for.
//!
//! Each token costs Genesis a signature and a database row. So the start and the finish of one
//! ceremony share a token while it is fresh ([`ZeroToken::for_next_step`]); Permesi checks it at
//! both. Separate actions never share one.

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

/// How long after its request a token is used for another step. Genesis issues it for two minutes,
/// so the rest covers a slow request and clocks that differ.
const REUSE_MS: f64 = 60_000.0;

/// An admission token in the memory of one ceremony. It has no `Debug`, so it can't be logged.
#[derive(Clone)]
pub struct ZeroToken {
    token: String,
    purpose: Purpose,
    requested_at: f64,
}

impl ZeroToken {
    /// The token for the next step of the same ceremony: this one, or a new one when it got old,
    /// for example because somebody took a while to find their passkey.
    pub async fn for_next_step(self) -> Result<Self, AppError> {
        if is_fresh(js_sys::Date::now() - self.requested_at) {
            return Ok(self);
        }
        fetch_zero_token(self.purpose).await
    }
}

impl std::ops::Deref for ZeroToken {
    type Target = str;

    fn deref(&self) -> &str {
        &self.token
    }
}

/// Whether a token of this age in milliseconds fits another step. A clock that was set back
/// makes the age negative and says nothing about the token.
fn is_fresh(age: f64) -> bool {
    (0.0..REUSE_MS).contains(&age)
}

/// Requests a zero token from genesis for one purpose and validates required config.
/// The token is short-lived and must never be logged.
pub async fn fetch_zero_token(purpose: Purpose) -> Result<ZeroToken, AppError> {
    // Before the request: the token may have been issued right after it was sent.
    let requested_at = js_sys::Date::now();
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
    Ok(ZeroToken {
        token: response.token,
        purpose,
        requested_at,
    })
}

#[cfg(test)]
mod tests {
    use super::{REUSE_MS, is_fresh};

    #[test]
    fn a_token_is_reused_only_while_it_is_fresh() {
        assert!(is_fresh(0.0));
        assert!(is_fresh(REUSE_MS - 1.0));
        for age in [REUSE_MS, 120_000.0, -1.0, f64::NAN] {
            assert!(!is_fresh(age), "{age}");
        }
    }
}
