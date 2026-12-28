//! An operator's passkey proof: opening the admin pages, or becoming the first operator by link.
//!
//! Flow Overview: every press fetches its own challenge, because the server accepts each one
//! once. The browser asks the person, and the answer goes back together with the code of a
//! one-time link if there is one. The server decides which passkeys count.

use crate::{
    app_lib::AppError,
    features::auth::{
        client,
        types::{
            AdminElevateResponse, OperatorLinkRequest, OperatorPasskeyRequest,
            OperatorPasskeyTrustRequest,
        },
        webauthn,
    },
};

/// Proves a passkey and returns until when this session may use the admin pages. With `code`
/// the account also becomes the first operator and the passkey a trusted one.
pub async fn prove(code: Option<String>) -> Result<AdminElevateResponse, AppError> {
    let start = client::operator_passkey_start().await?;
    let response = webauthn::authenticate_key(&start.challenge).await?;
    let auth_id = start.auth_id;
    match code {
        Some(code) => {
            client::operator_link(&OperatorLinkRequest {
                code,
                auth_id,
                response,
            })
            .await
        }
        None => {
            client::operator_passkey_elevate(&OperatorPasskeyRequest { auth_id, response }).await
        }
    }
}

/// Makes the passkey that the person confirms with open the admin pages from now on, and opens
/// them for this session. The server checks the OpenBao token and the passkey together.
pub async fn trust(openbao_token: String) -> Result<AdminElevateResponse, AppError> {
    let start = client::operator_passkey_trust_start().await?;
    let response = webauthn::authenticate_key(&start.challenge).await?;
    client::operator_passkey_trust(&OperatorPasskeyTrustRequest {
        openbao_token,
        auth_id: start.auth_id,
        response,
    })
    .await
}
