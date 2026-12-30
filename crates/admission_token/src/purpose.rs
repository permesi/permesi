//! What a caller wants an admission token for.
//!
//! The web app names the purpose when it asks Genesis for a token, Genesis signs it, and every step
//! of Permesi accepts exactly one. That proves nothing about the caller, who can ask for any
//! purpose; it lets rules differ per purpose. A purpose that this version doesn't know makes a
//! token invalid.

use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// The steps that one admission token can be used for.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AdmissionPurpose {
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

/// The text names no [`AdmissionPurpose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownPurpose;

impl FromStr for AdmissionPurpose {
    type Err = UnknownPurpose;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "signup" => Ok(Self::Signup),
            "login" => Ok(Self::Login),
            "reset" => Ok(Self::Reset),
            "account" => Ok(Self::Account),
            "limit" => Ok(Self::Limit),
            _ => Err(UnknownPurpose),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AdmissionPurpose;

    #[test]
    fn purpose_is_read_from_a_request_as_it_is_written_into_a_token()
    -> Result<(), serde_json::Error> {
        for purpose in [
            AdmissionPurpose::Signup,
            AdmissionPurpose::Login,
            AdmissionPurpose::Reset,
            AdmissionPurpose::Account,
            AdmissionPurpose::Limit,
        ] {
            let written = serde_json::to_value(purpose)?;
            assert_eq!(written.as_str().map(str::parse), Some(Ok(purpose)));
        }
        for unknown in ["", "Login", "admission", "login "] {
            assert!(unknown.parse::<AdmissionPurpose>().is_err(), "{unknown}");
        }
        Ok(())
    }
}
