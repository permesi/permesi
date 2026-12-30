//! Request/response types for auth endpoints.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use super::session_kind::SessionKind;

#[derive(ToSchema, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct OpaqueSignupStartRequest {
    pub email: String,
    pub registration_request: String,
    /// Token of the human check, when a previous answer was `challenge_required`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueSignupStartResponse {
    pub registration_response: String,
    /// Send it back with signup finish. Present only where a human check is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signup_ticket: Option<String>,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct OpaqueSignupFinishRequest {
    pub email: String,
    pub registration_record: String,
    /// The value signup start returned for this address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signup_ticket: Option<String>,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueSignupFinishResponse {
    pub message: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueLoginStartRequest {
    pub email: String,
    pub credential_request: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueLoginStartResponse {
    /// Unguessable single-attempt reference; only its hash is stored in shared PostgreSQL.
    pub login_id: String,
    pub credential_response: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueLoginFinishRequest {
    pub login_id: String,
    /// Compatibility field; authority comes from the server-bound exchange identity.
    pub email: String,
    pub credential_finalization: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueReauthStartRequest {
    pub credential_request: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaqueReauthFinishRequest {
    pub login_id: String,
    pub credential_finalization: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaquePasswordStartRequest {
    pub registration_request: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaquePasswordStartResponse {
    pub registration_response: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct OpaquePasswordFinishRequest {
    pub registration_record: String,
}

#[derive(ToSchema, Serialize, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct ResendVerificationRequest {
    pub email: String,
    /// Token of the human check, when a previous answer was `challenge_required`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
}

/// What the owner can sign in and confirm sensitive changes with.
#[derive(ToSchema, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    /// It has a password.
    Password,
    /// It came in with a sign-in provider and has no password. A passkey can sign it in too.
    Provider,
    /// A company lets it in: only its provider signs it in, and a passkey only confirms changes.
    Company,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct SessionResponse {
    pub user_id: String,
    pub email: String,
    pub is_operator: bool,
    pub session_kind: SessionKind,
    pub totp_enabled: bool,
    pub webauthn_enabled: bool,
    pub account: AccountKind,
}

/// Payload for verifying an MFA recovery code during challenge.
#[derive(ToSchema, Serialize, Deserialize)]
pub struct MfaRecoveryRequest {
    pub code: String,
}

#[derive(ToSchema, Serialize, Deserialize)]
pub struct MfaTotpEnrollStartResponse {
    pub secret: String,
    pub qr_code_url: String,
    pub credential_id: String,
}

#[derive(ToSchema, Serialize, Deserialize)]
pub struct MfaTotpEnrollFinishRequest {
    pub code: String,
    pub credential_id: String,
}

#[derive(ToSchema, Serialize, Deserialize)]
pub struct MfaTotpVerifyRequest {
    pub code: String,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct WebauthnRegisterStartResponse {
    pub reg_id: String,
    pub challenge: serde_json::Value,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct WebauthnRegisterFinishRequest {
    pub reg_id: String,
    pub label: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.create()`.
    #[schema(value_type = Object)]
    pub response: RegisterPublicKeyCredential,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct WebauthnAuthenticateStartResponse {
    pub auth_id: String,
    pub challenge: serde_json::Value,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct WebauthnAuthenticateFinishRequest {
    pub auth_id: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub response: PublicKeyCredential,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct AdminStatusResponse {
    /// Nobody ever ran this instance, so an OpenBao token or a one-time link names the first operator.
    pub bootstrap_open: bool,
    pub operator: bool,
    /// Passkeys this account may use here: the trusted ones of an operator, or all while
    /// `bootstrap_open`.
    pub usable_passkeys: usize,
    /// Passkeys this account could trust together with an OpenBao token.
    pub untrusted_passkeys: usize,
    pub cooldown_seconds: u64,
}

#[derive(ToSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminBootstrapRequest {
    pub openbao_token: String,
    pub note: Option<String>,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct AdminBootstrapResponse {
    pub ok: bool,
    pub bootstrap_complete: bool,
}

#[derive(ToSchema, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminElevateRequest {
    pub openbao_token: String,
}

/// Challenge for `navigator.credentials.get()`, bound to the account and the session.
#[derive(ToSchema, Serialize)]
pub struct OperatorPasskeyStartResponse {
    pub auth_id: String,
    pub challenge: serde_json::Value,
}

#[derive(ToSchema, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPasskeyRequest {
    pub auth_id: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub response: PublicKeyCredential,
}

/// One of the operator's passkeys together with the OpenBao token that lets them trust it. Never
/// logged.
#[derive(ToSchema, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPasskeyTrustRequest {
    pub openbao_token: String,
    pub auth_id: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub response: PublicKeyCredential,
}

/// The code of a one-time link together with the passkey it shall trust. Never logged.
#[derive(ToSchema, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorLinkRequest {
    pub code: String,
    pub auth_id: String,
    /// `PublicKeyCredential` JSON returned by `navigator.credentials.get()`.
    #[schema(value_type = Object)]
    pub response: PublicKeyCredential,
}

/// The elevation is held server-side against the session; nothing here is a credential.
#[derive(ToSchema, Serialize, Deserialize)]
pub struct AdminElevateResponse {
    /// When the session's elevation ends (RFC 3339, UTC, to the microsecond).
    pub expires_at: String,
}

/// Aggregate infrastructure status for the replica serving the request.
#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct AdminInfraResponse {
    pub database: DatabaseStats,
    pub openbao: OpenBaoStatus,
    pub platform: PlatformStats,
    /// IDs of the public Genesis keys whose admission tokens Permesi accepts, to compare with the
    /// key Genesis signs with. Null while Permesi accepts no token: it could not read the
    /// keys lately, or all of them were withdrawn.
    #[serde(default)]
    pub admission_key_ids: Option<Vec<String>>,
    /// Short, process-local traffic history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<crate::api::traffic::TrafficHistory>,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct DatabaseStats {
    pub status: String,
    pub pool_size: u32,
    pub active_connections: u32,
    pub idle_connections: u32,
    pub permesi_size_bytes: Option<i64>,
}

/// Latest OpenBao health and known service token expiry.
#[derive(ToSchema, Serialize, Deserialize, Debug, Clone)]
pub struct OpenBaoStatus {
    pub status: String,
    /// Numeric release from the health response, or `unknown`.
    pub version: String,
    /// Missing when OpenBao could not be asked, so that nobody unseals one that only the network
    /// hides.
    pub sealed: Option<bool>,
    /// Whether this node is on standby when reported by OpenBao.
    #[serde(default)]
    pub standby: Option<bool>,
    /// Expiry of the service token in RFC 3339, when known.
    #[serde(default)]
    pub token_expires_at: Option<String>,
    /// Whether the token is within the expiry alert threshold, when its deadline is known.
    #[serde(default)]
    pub token_ending: Option<bool>,
}

#[derive(ToSchema, Serialize, Deserialize, Debug)]
pub struct PlatformStats {
    /// Operator designations, enabled or not; `null` when the count could not be read.
    #[schema(required = true)]
    #[serde(rename = "operator_count")]
    pub operators: Option<i64>,
    /// Bootstrap and elevation attempts in the last hour; `null` when unreadable.
    #[schema(required = true)]
    pub recent_attempts_count: Option<i64>,
    /// Attempts still flagged as failures, including in-progress attempts.
    #[serde(default)]
    pub failed_attempts_count: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};

    #[test]
    fn opaque_signup_start_request_round_trips() -> Result<()> {
        let request = OpaqueSignupStartRequest {
            challenge_token: None,
            email: "alice@example.com".to_string(),
            registration_request: "opaque".to_string(),
        };
        let value = serde_json::to_value(&request)?;
        let email = value
            .get("email")
            .and_then(serde_json::Value::as_str)
            .context("missing email")?;
        assert_eq!(email, "alice@example.com");
        let decoded: OpaqueSignupStartRequest = serde_json::from_value(value)?;
        assert_eq!(decoded.registration_request, "opaque");
        Ok(())
    }

    #[test]
    fn resend_verification_request_round_trips() -> Result<()> {
        let request = ResendVerificationRequest {
            challenge_token: None,
            email: "bob@example.com".to_string(),
        };
        let value = serde_json::to_value(&request)?;
        let decoded: ResendVerificationRequest = serde_json::from_value(value)?;
        assert_eq!(decoded.email, "bob@example.com");
        Ok(())
    }

    #[test]
    fn opaque_reauth_start_request_round_trips() -> Result<()> {
        let request = OpaqueReauthStartRequest {
            credential_request: "opaque".to_string(),
        };
        let value = serde_json::to_value(&request)?;
        let decoded: OpaqueReauthStartRequest = serde_json::from_value(value)?;
        assert_eq!(decoded.credential_request, "opaque");
        Ok(())
    }

    #[test]
    fn opaque_password_finish_request_round_trips() -> Result<()> {
        let request = OpaquePasswordFinishRequest {
            registration_record: "record".to_string(),
        };
        let value = serde_json::to_value(&request)?;
        let decoded: OpaquePasswordFinishRequest = serde_json::from_value(value)?;
        assert_eq!(decoded.registration_record, "record");
        Ok(())
    }
}
