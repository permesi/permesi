//! Request and response types for auth-related API calls. These payloads carry
//! OPAQUE transcripts and verification tokens, so they must never be logged.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueSignupStartRequest {
    pub email: String,
    pub registration_request: String,
    /// Token of the human check, when the server asked for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueSignupStartResponse {
    pub registration_response: String,
    /// Goes back with the finish; absent where no human check is configured.
    #[serde(default)]
    pub signup_ticket: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueSignupFinishRequest {
    pub email: String,
    pub registration_record: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signup_ticket: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueLoginStartRequest {
    pub email: String,
    pub credential_request: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueLoginStartResponse {
    pub login_id: String,
    pub credential_response: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueLoginFinishRequest {
    pub login_id: String,
    pub email: String,
    pub credential_finalization: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueReauthStartRequest {
    pub credential_request: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaqueReauthFinishRequest {
    pub login_id: String,
    pub credential_finalization: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaquePasswordStartRequest {
    pub registration_request: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaquePasswordStartResponse {
    pub registration_response: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpaquePasswordFinishRequest {
    pub registration_record: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResendVerificationRequest {
    pub email: String,
    /// Token of the human check, when the server asked for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
}

/// Public sign-in features of the server this console talks to.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AuthSettings {
    pub password_reset_enabled: bool,
    /// A server before 0.7.4 doesn't say it. Then the form is shown, and the server decides.
    #[serde(default = "assume_enabled")]
    pub email_registration_enabled: bool,
}

const fn assume_enabled() -> bool {
    true
}

/// When visitors have to pass the human check.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HumanCheckMode {
    Off,
    Automatic,
    Always,
}

impl HumanCheckMode {
    pub const ALL: [Self; 3] = [Self::Off, Self::Automatic, Self::Always];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Automatic => "Automatic",
            Self::Always => "Always",
        }
    }
}

/// What visitors have to pass.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HumanCheckProvider {
    Turnstile,
    ProofOfWork,
}

/// The human check as operators see it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct HumanCheckStatus {
    pub configured: bool,
    pub provider: Option<HumanCheckProvider>,
    pub mode: HumanCheckMode,
    pub automatic_after: Option<i64>,
}

/// Asks for a reset link. The answer is the same whether or not the address has an account.
#[derive(Serialize)]
pub struct PasswordResetRequest {
    pub email: String,
    /// Token of the human check, when the server asked for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
}

/// Carries the mailed reset token; deliberately not `Debug` or `Clone` so it cannot be
/// logged or copied by accident.
#[derive(Serialize)]
pub struct PasswordResetStartRequest {
    pub token: String,
    pub registration_request: String,
}

/// `client_identifier` is the account's canonical OPAQUE identity, disclosed only to the
/// holder of a current reset token. It must stay in memory for the ceremony and never
/// be rendered, stored or logged.
#[derive(Deserialize)]
pub struct PasswordResetStartResponse {
    pub registration_response: String,
    pub client_identifier: String,
}

/// Carries the mailed reset token with the new registration record; never logged.
#[derive(Serialize)]
pub struct PasswordResetFinishRequest {
    pub token: String,
    pub registration_record: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Full,
    MfaBootstrap,
    MfaChallenge,
}

/// What the owner proves themselves with. It decides only what a page offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    #[default]
    Password,
    /// It came in with a sign-in provider and has no password.
    Provider,
    /// Only the sign-in of a company lets it in; a passkey just confirms changes.
    Company,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// Session summary returned by the API to hydrate auth state.
/// This mirrors cookie-backed session state and contains no secrets.
pub struct UserSession {
    pub user_id: String,
    pub email: String,
    pub is_operator: bool,
    pub session_kind: SessionKind,
    pub totp_enabled: bool,
    pub webauthn_enabled: bool,
    #[serde(default)]
    pub account: AccountKind,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MfaTotpEnrollStartResponse {
    pub secret: String,
    pub qr_code_url: String,
    pub credential_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MfaTotpEnrollFinishRequest {
    pub code: String,
    pub credential_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MfaTotpVerifyRequest {
    pub code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebauthnRegisterStartResponse {
    pub reg_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebauthnRegisterFinishRequest {
    pub reg_id: String,
    pub label: String,
    pub response: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebauthnAuthenticateStartResponse {
    pub auth_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebauthnAuthenticateFinishRequest {
    pub auth_id: String,
    pub response: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyLoginStartRequest {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyLoginStartResponse {
    pub auth_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyLoginFinishRequest {
    pub auth_id: String,
    pub response: serde_json::Value,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MfaRecoveryRequest {
    pub code: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryCodesResponse {
    pub codes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminStatusResponse {
    pub bootstrap_open: bool,
    pub operator: bool,
    /// Passkeys of this account that open the admin pages, or could become the first that does.
    pub usable_passkeys: usize,
    /// Passkeys that this account could make open them, together with an OpenBao token.
    #[serde(default)]
    pub untrusted_passkeys: usize,
    pub cooldown_seconds: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AdminBootstrapRequest {
    pub openbao_token: String,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminBootstrapResponse {
    pub ok: bool,
    pub bootstrap_complete: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AdminElevateRequest {
    pub openbao_token: String,
}

/// Challenge for an operator's passkey, valid for this session and once.
#[derive(Clone, Deserialize)]
pub struct OperatorPasskeyStartResponse {
    pub auth_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Clone, Serialize)]
pub struct OperatorPasskeyRequest {
    pub auth_id: String,
    pub response: serde_json::Value,
}

/// A passkey with the OpenBao token that lets an operator trust it. Never logged or stored.
#[derive(Clone, Serialize)]
pub struct OperatorPasskeyTrustRequest {
    pub openbao_token: String,
    pub auth_id: String,
    pub response: serde_json::Value,
}

/// The code of the one-time link with the passkey it shall trust. Never logged or stored.
#[derive(Clone, Serialize)]
pub struct OperatorLinkRequest {
    pub code: String,
    pub auth_id: String,
    pub response: serde_json::Value,
}

/// The server holds the elevation against the session; the browser keeps only its expiry.
#[derive(Clone, Serialize, Deserialize)]
pub struct AdminElevateResponse {
    pub expires_at: String,
}

/// Request of a visitor behind a blocked network (`/v1/auth/network-limit-requests`).
#[derive(Clone, Debug, Serialize)]
pub struct HigherLimitRequest {
    pub note: Option<String>,
}

/// What operators see about network limits (`/v1/auth/admin/network-limits`).
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct NetworkLimits {
    pub blocked: Vec<BlockedNetwork>,
    pub requests: Vec<LimitRequest>,
    pub raised: Vec<RaisedLimit>,
    pub banned: Vec<NetworkBan>,
}

/// A network or provider whose requests are all refused.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct NetworkBan {
    pub target: String,
    pub reason: String,
    #[serde(default)]
    pub created_by: Option<String>,
    pub expires_at: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct BlockedNetwork {
    pub network: String,
    pub country: Option<String>,
    pub asn: Option<i64>,
    pub action: String,
    pub times: i16,
    pub blocked_until: String,
    pub blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct LimitRequest {
    pub network: String,
    pub country: Option<String>,
    pub asn: Option<i64>,
    /// Typed by an unknown visitor; only ever shown as text.
    pub note: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct RaisedLimit {
    pub target: String,
    pub factor: i16,
    pub reason: String,
    #[serde(default)]
    pub created_by: Option<String>,
    pub expires_at: String,
}

/// One change an operator asks for.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum NetworkLimitChange {
    Raise {
        target: String,
        factor: i16,
        days: i32,
        reason: String,
    },
    Remove {
        target: String,
    },
    Unblock {
        network: String,
        action: String,
    },
    Dismiss {
        network: String,
    },
    Ban {
        target: String,
        days: i32,
        reason: String,
    },
    LiftBan {
        target: String,
    },
}

/// Registration with an email address as operators see it.
#[derive(Clone, Debug, Deserialize)]
pub struct EmailRegistration {
    pub enabled: bool,
    pub provider_accepts_new_people: bool,
    pub signup: crate::features::providers::Signup,
}

/// Platform-wide switch for user-uploaded images (`/v1/auth/admin/user-images`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserImagesSwitch {
    pub enabled: bool,
}

/// What Permesi says about the steps of the flow test it can judge.
#[derive(Clone, Debug, Deserialize)]
pub struct FlowCheck {
    /// The replica that did the check, which may not be the one the dashboard shows.
    #[serde(default)]
    pub replica: Option<String>,
    /// `accepted`, `rejected`, or `unavailable` when Permesi has no keys to check with.
    pub token: String,
    pub database: permesi_web::dashboard::Probe,
    pub openbao: permesi_web::dashboard::Probe,
}

/// A present null reports zero accepted keys. Only omission skips comparison.
fn null_is_none_accepted<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Ok(Some(
        Option::<Vec<String>>::deserialize(value)?.unwrap_or_default(),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInfraResponse {
    pub database: DatabaseStats,
    pub openbao: OpenBaoStatus,
    pub platform: PlatformStats,
    /// PASERK key IDs (`k4.pid.…`) accepted by Permesi for admission tokens.
    /// `None` from an older server that does not report them. `null` means that Permesi accepts none
    /// right now, so it reads as an empty list.
    #[serde(default, deserialize_with = "null_is_none_accepted")]
    pub admission_key_ids: Option<Vec<String>>,
    /// Numbers of the replica that answered. Absent on servers up to 0.7.4.
    #[serde(default)]
    pub history: Option<permesi_web::dashboard::History>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseStats {
    pub status: String,
    pub pool_size: u32,
    pub active_connections: u32,
    pub idle_connections: u32,
    pub permesi_size_bytes: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenBaoStatus {
    pub status: String,
    pub version: String,
    /// `None` when the server could not ask OpenBao.
    pub sealed: Option<bool>,
    /// Whether another node does the work. `None` when unknown, as below.
    #[serde(default)]
    pub standby: Option<bool>,
    /// When the token that Permesi uses itself ends unless it is renewed.
    #[serde(default)]
    pub token_expires_at: Option<String>,
    /// Whether that is so soon that a renewal must have failed.
    #[serde(default)]
    pub token_ending: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformStats {
    pub operator_count: Option<i64>,
    pub recent_attempts_count: Option<i64>,
    /// How many of them did not succeed. Absent on servers up to 0.7.4.
    #[serde(default, rename = "failed_attempts_count")]
    pub failed_attempts: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Absent on servers up to 0.7.1.
    #[serde(default)]
    pub version: Option<String>,
    pub commit: String,
    pub status: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_response_serialization() -> Result<(), serde_json::Error> {
        let health = HealthResponse {
            version: None,
            commit: "abcdef1".to_string(),
            status: "ok".to_string(),
        };

        let json = serde_json::to_string(&health)?;
        assert!(json.contains("abcdef1"));
        assert!(json.contains("ok"));

        let deserialized: HealthResponse = serde_json::from_str(&json)?;
        assert_eq!(deserialized.commit, "abcdef1");
        assert_eq!(deserialized.status, "ok");
        Ok(())
    }

    #[test]
    fn admin_infra_response_accepts_optional_admission_key_ids() -> Result<(), serde_json::Error> {
        let absent: AdminInfraResponse = serde_json::from_str(
            r#"{
                "database": {"status":"ok","pool_size":5,"active_connections":1,"idle_connections":4,"permesi_size_bytes":1024},
                "openbao": {"status":"ok","version":"2.1.0","sealed":false},
                "platform": {"operator_count":1,"recent_attempts_count":0}
            }"#,
        )?;
        assert_eq!(absent.admission_key_ids, None);

        let explicit_null: AdminInfraResponse = serde_json::from_str(
            r#"{
                "database": {"status":"ok","pool_size":5,"active_connections":1,"idle_connections":4,"permesi_size_bytes":1024},
                "openbao": {"status":"ok","version":"2.1.0","sealed":false},
                "platform": {"operator_count":1,"recent_attempts_count":0},
                "admission_key_ids": null
            }"#,
        )?;
        assert_eq!(explicit_null.admission_key_ids, Some(Vec::new()));

        let populated: AdminInfraResponse = serde_json::from_str(
            r#"{
                "database": {"status":"ok","pool_size":5,"active_connections":1,"idle_connections":4,"permesi_size_bytes":1024},
                "openbao": {"status":"ok","version":"2.1.0","sealed":false},
                "platform": {"operator_count":1,"recent_attempts_count":0},
                "admission_key_ids": ["k4.pid.abc"]
            }"#,
        )?;
        assert_eq!(
            populated.admission_key_ids,
            Some(vec!["k4.pid.abc".to_owned()])
        );
        Ok(())
    }
}
