//! Client wrappers for permesi auth API endpoints. These helpers centralize
//! headers and session-aware requests, keeping auth flows consistent and
//! preventing token leakage in route code.

use crate::{
    app_lib::{
        AppError,
        api::{post_empty_with_headers_with_credentials_response, put_json_with_credentials},
        get_json_with_credentials, get_optional_json_with_credentials, get_public_json,
        post_empty_with_credentials, post_json_with_headers, post_json_with_headers_response,
        post_json_with_headers_with_credentials, post_json_with_headers_with_credentials_response,
    },
    features::auth::types::{
        AdminBootstrapRequest, AdminBootstrapResponse, AdminElevateRequest, AdminElevateResponse,
        AdminInfraResponse, AdminStatusResponse, AuthSettings, EmailRegistration, FlowCheck,
        HigherLimitRequest, HumanCheckMode, HumanCheckStatus, MfaRecoveryRequest,
        MfaTotpEnrollFinishRequest, MfaTotpEnrollStartResponse, MfaTotpVerifyRequest,
        NetworkLimitChange, NetworkLimits, OpaqueLoginFinishRequest, OpaqueLoginStartRequest,
        OpaqueLoginStartResponse, OpaquePasswordFinishRequest, OpaquePasswordStartRequest,
        OpaquePasswordStartResponse, OpaqueReauthFinishRequest, OpaqueReauthStartRequest,
        OpaqueSignupFinishRequest, OpaqueSignupStartRequest, OpaqueSignupStartResponse,
        OperatorLinkRequest, OperatorPasskeyRequest, OperatorPasskeyStartResponse,
        OperatorPasskeyTrustRequest, PasskeyLoginFinishRequest, PasskeyLoginStartRequest,
        PasskeyLoginStartResponse, PasswordResetFinishRequest, PasswordResetRequest,
        PasswordResetStartRequest, PasswordResetStartResponse, RecoveryCodesResponse,
        ResendVerificationRequest, UserImagesSwitch, UserSession, VerifyEmailRequest,
        WebauthnAuthenticateFinishRequest, WebauthnAuthenticateStartResponse,
        WebauthnRegisterFinishRequest, WebauthnRegisterStartResponse,
    },
};
use permesi_web::dashboard::traffic::{RequestLimits, RequestLimitsChange};

/// Starts OPAQUE signup and returns the server response.
/// Requires a zero-token header and must never log the registration payload.
pub async fn opaque_signup_start(
    request: &OpaqueSignupStartRequest,
    zero_token: &str,
) -> Result<OpaqueSignupStartResponse, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_response("/v1/auth/opaque/signup/start", request, &headers).await
}

/// Finishes OPAQUE signup by sending the registration record.
/// Requires a zero-token header and must never log the record.
/// Sent with credentials so the browser keeps the signup-binding cookie that the
/// verification link needs.
pub async fn opaque_signup_finish(
    request: &OpaqueSignupFinishRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials("/v1/auth/opaque/signup/finish", request, &headers)
        .await
}

/// Starts OPAQUE login and returns the server response.
/// Requires a zero-token header and must never log the credential request. Cookies go along so
/// the server recognizes a browser that signed in before and counts its attempts separately.
pub async fn opaque_login_start(
    request: &OpaqueLoginStartRequest,
    zero_token: &str,
) -> Result<OpaqueLoginStartResponse, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials_response(
        "/v1/auth/opaque/login/start",
        request,
        &headers,
    )
    .await
}

/// Finishes OPAQUE login and allows the server to set session cookies.
/// The request must include credentials so the `HttpOnly` cookie is set.
pub async fn opaque_login_finish(
    request: &OpaqueLoginFinishRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials("/v1/auth/opaque/login/finish", request, &headers).await
}

/// Starts a discoverable passkey login without disclosing an account identifier.
pub async fn passkey_login_start(
    request: &PasskeyLoginStartRequest,
    zero_token: &str,
) -> Result<PasskeyLoginStartResponse, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_response("/v1/auth/passkey/login/start", request, &headers).await
}

/// Finishes passkey login and allows the server to set session cookies.
pub async fn passkey_login_finish(
    request: &PasskeyLoginFinishRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials("/v1/auth/passkey/login/finish", request, &headers)
        .await
}

/// Starts OPAQUE re-auth to refresh the session auth timestamp.
/// Requires a zero-token header and must never log the credential request.
pub async fn opaque_reauth_start(
    request: &OpaqueReauthStartRequest,
    zero_token: &str,
) -> Result<OpaqueLoginStartResponse, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials_response(
        "/v1/auth/opaque/reauth/start",
        request,
        &headers,
    )
    .await
}

/// Finishes OPAQUE re-auth after the password proof.
/// The request must include credentials so the session cookie is present.
pub async fn opaque_reauth_finish(
    request: &OpaqueReauthFinishRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials("/v1/auth/opaque/reauth/finish", request, &headers)
        .await
}

/// Starts OPAQUE password change and returns the registration response.
/// Requires a zero-token header and must never log the registration payload.
pub async fn opaque_password_start(
    request: &OpaquePasswordStartRequest,
    zero_token: &str,
) -> Result<OpaquePasswordStartResponse, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials_response(
        "/v1/auth/opaque/password/start",
        request,
        &headers,
    )
    .await
}

/// Finishes OPAQUE password change after sending the registration record.
/// The request must include credentials so the server can clear cookies.
pub async fn opaque_password_finish(
    request: &OpaquePasswordFinishRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials("/v1/auth/opaque/password/finish", request, &headers)
        .await
}

/// Verifies an email token after the user follows the link.
/// Requires a zero-token header and must never log the token.
/// Sent with credentials: the server activates the account only when the link arrives
/// with the signup-binding cookie of the browser that registered.
pub async fn verify_email(request: &VerifyEmailRequest, zero_token: &str) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials("/v1/auth/verify-email", request, &headers).await
}

/// Requests a new verification email without leaking account existence.
/// Requires a zero-token header and should not log the email address.
pub async fn resend_verification(
    request: &ResendVerificationRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers("/v1/auth/resend-verification", request, &headers).await
}

/// Asks the operators to raise the limit of this network. The server answers the same whether or
/// not it keeps the request.
pub async fn request_higher_limit(note: &str, zero_token: &str) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    let request = HigherLimitRequest {
        note: (!note.trim().is_empty()).then(|| note.trim().to_string()),
    };
    post_json_with_headers("/v1/auth/network-limit-requests", &request, &headers).await
}

/// Reads the server's public sign-in features; sends no cookies.
pub async fn auth_settings() -> Result<AuthSettings, AppError> {
    get_public_json("/v1/auth/settings").await
}

/// Asks for a password reset link without learning whether the address has an account.
/// Requires a zero-token header, sends no cookies and should not log the email address.
pub async fn password_reset_request(
    request: &PasswordResetRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers("/v1/auth/opaque/password-reset/request", request, &headers).await
}

/// Starts the OPAQUE registration that replaces a password under a mailed reset token.
/// Requires a zero-token header and sends no cookies. The response carries the account's
/// canonical identifier; neither it nor the token may be logged or stored.
pub async fn password_reset_start(
    request: &PasswordResetStartRequest,
    zero_token: &str,
) -> Result<PasswordResetStartResponse, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_response("/v1/auth/opaque/password-reset/start", request, &headers).await
}

/// Finishes a password reset by uploading the new registration record with the token.
/// Sent with credentials only so the browser applies the server's session-cookie clear;
/// the server never creates a session here and must never log the token or record.
pub async fn password_reset_finish(
    request: &PasswordResetFinishRequest,
    zero_token: &str,
) -> Result<(), AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_json_with_headers_with_credentials(
        "/v1/auth/opaque/password-reset/finish",
        request,
        &headers,
    )
    .await
}

/// Starts TOTP enrollment and returns the secret and QR code URL.
pub async fn mfa_totp_enroll_start() -> Result<MfaTotpEnrollStartResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/auth/mfa/totp/enroll/start", &(), &[])
        .await
}

/// Finishes TOTP enrollment and returns recovery codes.
pub async fn mfa_totp_enroll_finish(
    request: &MfaTotpEnrollFinishRequest,
) -> Result<RecoveryCodesResponse, AppError> {
    post_json_with_headers_with_credentials_response(
        "/v1/auth/mfa/totp/enroll/finish",
        request,
        &[],
    )
    .await
}

/// Verifies a TOTP code during challenge.
pub async fn mfa_totp_verify(request: &MfaTotpVerifyRequest) -> Result<(), AppError> {
    post_json_with_headers_with_credentials("/v1/auth/mfa/totp/verify", request, &[]).await
}

/// Verifies a recovery code during challenge.
pub async fn mfa_recovery(request: &MfaRecoveryRequest) -> Result<(), AppError> {
    post_json_with_headers_with_credentials("/v1/auth/mfa/recovery", request, &[]).await
}

/// Disables TOTP MFA.
pub async fn mfa_totp_disable() -> Result<(), AppError> {
    crate::app_lib::delete_json_with_headers_with_credentials("/v1/me/mfa/totp", &[]).await
}

/// Regenerates MFA recovery codes.
pub async fn regenerate_recovery_codes() -> Result<RecoveryCodesResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/me/mfa/recovery-codes", &(), &[]).await
}

/// Starts `WebAuthn` registration.
pub async fn mfa_webauthn_register_start() -> Result<WebauthnRegisterStartResponse, AppError> {
    post_json_with_headers_with_credentials_response(
        "/v1/auth/mfa/webauthn/register/start",
        &(),
        &[],
    )
    .await
}

/// Finishes `WebAuthn` registration.
pub async fn mfa_webauthn_register_finish(
    request: &WebauthnRegisterFinishRequest,
) -> Result<(), AppError> {
    post_json_with_headers_with_credentials("/v1/auth/mfa/webauthn/register/finish", request, &[])
        .await
}

/// Starts `WebAuthn` authentication.
pub async fn mfa_webauthn_authenticate_start() -> Result<WebauthnAuthenticateStartResponse, AppError>
{
    post_json_with_headers_with_credentials_response(
        "/v1/auth/mfa/webauthn/authenticate/start",
        &(),
        &[],
    )
    .await
}

/// Finishes `WebAuthn` authentication.
pub async fn mfa_webauthn_authenticate_finish(
    request: &WebauthnAuthenticateFinishRequest,
) -> Result<(), AppError> {
    post_json_with_headers_with_credentials(
        "/v1/auth/mfa/webauthn/authenticate/finish",
        request,
        &[],
    )
    .await
}

/// Fetches the current session using cookie-based auth.
/// Returns `None` when the session is missing or expired.
pub async fn fetch_session() -> Result<Option<UserSession>, AppError> {
    get_optional_json_with_credentials("/v1/auth/session").await
}

/// Clears the current session on the server.
/// Uses cookie-based auth to invalidate the server-side session.
pub async fn logout() -> Result<(), AppError> {
    post_empty_with_credentials("/v1/auth/logout").await
}

/// Fetches admin bootstrap/elevation status for the current session.
pub async fn admin_status() -> Result<AdminStatusResponse, AppError> {
    get_json_with_credentials("/v1/auth/admin/status").await
}

/// Fetches detailed infrastructure status for operators while preserving any
/// `Retry-After` seconds on `429` or `503` responses for the live dashboard monitor.
/// The server checks the full session and enabled operator designation on each
/// request. The overview needs no elevation and reads do not extend the session.
pub(crate) async fn admin_infra() -> Result<AdminInfraResponse, (AppError, Option<u32>)> {
    crate::app_lib::api::get_json_with_credentials_and_retry_after("/v1/auth/admin/infra").await
}

/// Asks Permesi whether it would accept this entry token for a sign-in, and whether its database
/// and `OpenBao` answer. Permesi does not use the token up and writes nothing. The server checks
/// the operator's session first. The token must never be logged.
pub(crate) async fn admin_flow_check(zero_token: &str) -> Result<FlowCheck, AppError> {
    let headers = vec![("X-Permesi-Zero-Token".to_string(), zero_token.to_string())];
    post_empty_with_headers_with_credentials_response("/v1/auth/admin/flow-check", &headers).await
}

/// Reads how many requests a replica accepts; the server requires an elevated operator.
pub(crate) async fn admin_request_limits() -> Result<RequestLimits, AppError> {
    get_json_with_credentials("/v1/auth/admin/request-limits").await
}

/// Changes how many requests every replica accepts; the server requires an elevated operator,
/// checks the bounds and records who did it.
pub(crate) async fn admin_set_request_limits(
    change: RequestLimitsChange,
) -> Result<RequestLimits, AppError> {
    put_json_with_credentials("/v1/auth/admin/request-limits", &change).await
}

/// Reads the platform-wide user image switch; the server requires an elevated operator.
pub async fn admin_user_images() -> Result<UserImagesSwitch, AppError> {
    get_json_with_credentials("/v1/auth/admin/user-images").await
}

/// Reads whether people can register with an email address; the server requires an elevated operator.
pub async fn admin_email_registration() -> Result<EmailRegistration, AppError> {
    get_json_with_credentials("/v1/auth/admin/email-registration").await
}

/// Turns registration with an email address on or off; the server requires an elevated operator.
pub async fn admin_set_email_registration(enabled: bool) -> Result<EmailRegistration, AppError> {
    put_json_with_credentials(
        "/v1/auth/admin/email-registration",
        &serde_json::json!({ "enabled": enabled }),
    )
    .await
}

/// Reads when visitors must pass the human check; the server requires an elevated operator.
pub async fn admin_human_check() -> Result<HumanCheckStatus, AppError> {
    get_json_with_credentials("/v1/auth/admin/human-check").await
}

/// Changes when visitors must pass the human check; the server requires an elevated operator.
pub async fn admin_set_human_check(mode: HumanCheckMode) -> Result<HumanCheckStatus, AppError> {
    put_json_with_credentials(
        "/v1/auth/admin/human-check",
        &serde_json::json!({ "mode": mode }),
    )
    .await
}

/// Reads blocked networks, requests and raised limits; the server requires an elevated operator.
pub async fn admin_network_limits() -> Result<NetworkLimits, AppError> {
    get_json_with_credentials("/v1/auth/admin/network-limits").await
}

/// Makes one change to network limits and returns the new state; the server requires an elevated
/// operator.
pub async fn admin_change_network_limits(
    change: &NetworkLimitChange,
) -> Result<NetworkLimits, AppError> {
    post_json_with_headers_with_credentials_response("/v1/auth/admin/network-limits", change, &[])
        .await
}

/// Turns user images on or off for everyone; the server requires an elevated operator.
pub async fn admin_set_user_images(
    request: &UserImagesSwitch,
) -> Result<UserImagesSwitch, AppError> {
    put_json_with_credentials("/v1/auth/admin/user-images", request).await
}

/// Attempts to bootstrap the first platform operator.
pub async fn admin_bootstrap(
    request: &AdminBootstrapRequest,
) -> Result<AdminBootstrapResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/auth/admin/bootstrap", request, &[]).await
}

/// Steps the current session up with an OpenBao token; the response gives the expiry.
pub async fn admin_elevate(
    request: &AdminElevateRequest,
) -> Result<AdminElevateResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/auth/admin/elevate", request, &[]).await
}

/// Asks for a passkey challenge that confirms this session.
pub async fn passkey_reauth_start() -> Result<OperatorPasskeyStartResponse, AppError> {
    let path = "/v1/auth/passkey/reauth/start";
    post_json_with_headers_with_credentials_response(path, &serde_json::json!({}), &[]).await
}

/// Renews the proof of this session with the answer of a passkey.
pub async fn passkey_reauth_finish(request: &OperatorPasskeyRequest) -> Result<(), AppError> {
    post_json_with_headers_with_credentials("/v1/auth/passkey/reauth/finish", request, &[]).await
}

/// Asks for a passkey challenge as an operator, or as the one who may become the first.
pub async fn operator_passkey_start() -> Result<OperatorPasskeyStartResponse, AppError> {
    let path = "/v1/auth/admin/passkey/start";
    post_json_with_headers_with_credentials_response(path, &serde_json::json!({}), &[]).await
}

/// Steps the current session up with a trusted passkey; the response gives the expiry.
pub async fn operator_passkey_elevate(
    request: &OperatorPasskeyRequest,
) -> Result<AdminElevateResponse, AppError> {
    let path = "/v1/auth/admin/passkey/elevate";
    post_json_with_headers_with_credentials_response(path, request, &[]).await
}

/// Asks for a challenge for the operator's passkeys that do not open the admin pages yet.
pub async fn operator_passkey_trust_start() -> Result<OperatorPasskeyStartResponse, AppError> {
    let path = "/v1/auth/admin/passkey/trust/start";
    post_json_with_headers_with_credentials_response(path, &serde_json::json!({}), &[]).await
}

/// Makes a passkey open the admin pages from now on, and steps the current session up.
pub async fn operator_passkey_trust(
    request: &OperatorPasskeyTrustRequest,
) -> Result<AdminElevateResponse, AppError> {
    let path = "/v1/auth/admin/passkey/trust";
    post_json_with_headers_with_credentials_response(path, request, &[]).await
}

/// Becomes the first operator with a one-time link and a passkey.
pub async fn operator_link(
    request: &OperatorLinkRequest,
) -> Result<AdminElevateResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/auth/admin/link", request, &[]).await
}

/// Checks if an expiration timestamp string (ISO format) is in the past.
pub fn is_token_expired(expires_at: &str) -> bool {
    let parsed = js_sys::Date::parse(expires_at);
    if parsed.is_nan() {
        return false;
    }
    parsed <= js_sys::Date::now()
}

/// Fetches the system health status.
pub async fn fetch_health() -> Result<crate::features::auth::types::HealthResponse, AppError> {
    crate::app_lib::get_json_with_credentials("/health").await
}
