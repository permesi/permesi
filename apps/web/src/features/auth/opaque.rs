//! OPAQUE client helpers and suite configuration for the frontend. These helpers
//! must stay aligned with the server suite to preserve protocol correctness and
//! password security, and they must never log derived material.
//!
//! Flow Overview: Routes use these helpers to build identifiers and KSF parameters
//! before running the OPAQUE start/finish steps.
//! Password reauthentication reuses the existing admission-protected endpoints and
//! only refreshes the current session's authentication time; it performs no mutation.
//! Password reset registers a new password under a mailed token and signs nobody in.

use argon2::Argon2;
use opaque_ke::{CipherSuite, Identifiers, key_exchange::tripledh::TripleDh};

/// OPAQUE cipher suite used by the client; must match the server configuration.
/// Backend and browser use the same pinned upstream revision and crypto versions;
/// changing the suite requires a coordinated migration that preserves stored records.
pub struct OpaqueSuite;

impl CipherSuite for OpaqueSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

/// Seeds a fresh CSPRNG from OS/browser entropy for one OPAQUE ceremony.
/// Entropy failure rejects the operation before any protocol request is sent.
pub fn crypto_rng() -> Result<rand::rngs::StdRng, crate::app_lib::AppError> {
    use rand::SeedableRng as _;
    rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng).map_err(|_| {
        crate::app_lib::AppError::Config("Secure randomness is unavailable.".to_owned())
    })
}

/// Normalizes emails for stable OPAQUE identifiers and API requests.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Constructs OPAQUE identifiers to bind client and server identities.
/// These identifiers are part of the protocol transcript and must be stable.
pub fn identifiers<'a>(client_id: &'a [u8], server_id: &'a [u8]) -> Identifiers<'a> {
    Identifiers {
        client: Some(client_id),
        server: Some(server_id),
    }
}

/// Returns the key stretching function used by OPAQUE; must match server policy.
/// Mismatched parameters will break login and signup flows.
pub fn ksf() -> Argon2<'static> {
    Argon2::default()
}

/// Proves the current account's password without transmitting the password itself.
/// Callers own confirmation and identity checks; success never triggers a destructive action.
/// Plaintext stays transient in this future and is never logged or stored in browser storage.
pub async fn reauthenticate(email: &str, password: String) -> Result<(), crate::app_lib::AppError> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};

    use crate::{
        app_lib::{AppError, config::AppConfig},
        features::auth::{
            client, token,
            types::{OpaqueReauthFinishRequest, OpaqueReauthStartRequest},
        },
    };

    let client_id = normalize_email(email);
    let server_id = AppConfig::load().opaque_server_id;
    let mut rng = crypto_rng()?;
    let start = ClientLogin::<OpaqueSuite>::start(&mut rng, password.as_bytes())
        .map_err(|_| AppError::Config("Unable to start secure re-authentication.".to_owned()))?;
    let request = OpaqueReauthStartRequest {
        credential_request: STANDARD.encode(start.message.serialize()),
    };
    let admission = token::fetch_zero_token(token::Purpose::Account).await?;
    let response = client::opaque_reauth_start(&request, &admission).await?;
    let bytes = STANDARD
        .decode(response.credential_response)
        .map_err(|_| AppError::Config("Invalid re-authentication response.".to_owned()))?;
    let credential_response = CredentialResponse::<OpaqueSuite>::deserialize(&bytes)
        .map_err(|_| AppError::Config("Invalid re-authentication response.".to_owned()))?;
    let ksf_params = ksf();
    let params = ClientLoginFinishParameters::new(
        None,
        identifiers(client_id.as_bytes(), server_id.as_bytes()),
        Some(&ksf_params),
    );
    let finish = start
        .state
        .finish(&mut rng, password.as_bytes(), credential_response, params)
        .map_err(|_| AppError::Config("Unable to verify password. Please try again.".to_owned()))?;
    drop(password);
    let request = OpaqueReauthFinishRequest {
        login_id: response.login_id,
        credential_finalization: STANDARD.encode(finish.message.serialize()),
    };
    let admission = token::fetch_zero_token(token::Purpose::Account).await?;
    client::opaque_reauth_finish(&request, &admission).await
}

/// Why a password reset did not complete.
#[derive(Clone)]
pub enum PasswordResetError {
    /// The API will not honour this token. It answers alike for an unknown, expired,
    /// used or superseded token and for a deployment with reset disabled, so the link
    /// is finished and the caller must drop the token.
    Refused,
    /// Admission, transport, throttling or a local protocol step failed before the API
    /// accepted the new record. The caller may retry with the same token.
    Interrupted(crate::app_lib::AppError),
}

impl From<crate::app_lib::AppError> for PasswordResetError {
    fn from(err: crate::app_lib::AppError) -> Self {
        Self::Interrupted(err)
    }
}

/// Reads the reset API's own answer: 400 and 404 are its uniform refusals. Only calls to
/// that API pass through here, so an admission failure is never mistaken for a dead link.
fn reset_refusal(err: crate::app_lib::AppError) -> PasswordResetError {
    match err {
        crate::app_lib::AppError::Http {
            status: 400 | 404, ..
        } => PasswordResetError::Refused,
        other => PasswordResetError::Interrupted(other),
    }
}

/// Registers a new password under a mailed reset token; it never signs the browser in.
/// The client identity bound into the registration is the canonical identifier the server
/// returns to the token holder, never user input, paired with the configured server
/// identifier so the next ordinary login derives the same transcript.
/// The token, that identifier and the plaintext live only in this future: nothing is
/// logged, rendered or written to browser storage. Callers own the explicit confirmation.
pub async fn reset_password(
    reset_token: String,
    password: String,
) -> Result<(), PasswordResetError> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use opaque_ke::{ClientRegistration, ClientRegistrationFinishParameters, RegistrationResponse};

    use crate::{
        app_lib::{AppError, config::AppConfig},
        features::auth::{
            client, token,
            types::{PasswordResetFinishRequest, PasswordResetStartRequest},
        },
    };

    let server_id = AppConfig::load().opaque_server_id;
    let mut rng = crypto_rng()?;
    let start = ClientRegistration::<OpaqueSuite>::start(&mut rng, password.as_bytes())
        .map_err(|_| AppError::Config("Unable to start password reset.".to_owned()))?;
    let request = PasswordResetStartRequest {
        token: reset_token.clone(),
        registration_request: STANDARD.encode(start.message.serialize()),
    };
    let admission = token::fetch_zero_token(token::Purpose::Reset).await?;
    let response = client::password_reset_start(&request, &admission)
        .await
        .map_err(reset_refusal)?;
    let bytes = STANDARD
        .decode(response.registration_response)
        .map_err(|_| AppError::Config("Invalid password reset response.".to_owned()))?;
    let registration_response = RegistrationResponse::<OpaqueSuite>::deserialize(&bytes)
        .map_err(|_| AppError::Config("Invalid password reset response.".to_owned()))?;
    let ksf_params = ksf();
    let params = ClientRegistrationFinishParameters::new(
        identifiers(response.client_identifier.as_bytes(), server_id.as_bytes()),
        Some(&ksf_params),
    );
    let finish = start
        .state
        .finish(&mut rng, password.as_bytes(), registration_response, params)
        .map_err(|_| AppError::Config("Unable to complete password reset.".to_owned()))?;
    drop(password);
    let request = PasswordResetFinishRequest {
        token: reset_token,
        registration_record: STANDARD.encode(finish.message.serialize()),
    };
    let admission = token::fetch_zero_token(token::Purpose::Reset).await?;
    client::password_reset_finish(&request, &admission)
        .await
        .map_err(reset_refusal)
}
