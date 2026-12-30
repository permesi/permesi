//! Signs admission requests only for this fixture's disposable local authority.

use admission_token::{
    AdmissionTokenClaims, AdmissionTokenFooter, PaserkKey, build_token, encode_signing_input,
    rfc3339_from_unix,
};
use anyhow::Result;
use ed25519_dalek::{Signer as _, SigningKey};
use uuid::Uuid;

use crate::fixture::ADMISSION_ISSUER;

/// Issues a unique, short-lived proof for a single served IAM request; raw proofs stay in memory.
pub(in super::super) fn admission(
    issuer: &SigningKey,
    purpose: admission_token::AdmissionPurpose,
) -> Result<String> {
    let now = jiff::Timestamp::now().as_second();
    let claims = AdmissionTokenClaims {
        iss: ADMISSION_ISSUER.into(),
        aud: "permesi".into(),
        iat: rfc3339_from_unix(now)?,
        exp: rfc3339_from_unix(now + 120)?,
        jti: Uuid::new_v4().to_string(),
        sub: None,
        purpose: Some(purpose),
        action: "admission".into(),
    };
    let footer = AdmissionTokenFooter {
        kid: PaserkKey::from_ed25519_public_key_bytes(&issuer.verifying_key().to_bytes())?.kid,
    };
    let input = encode_signing_input(&claims, &footer)?;
    let signature = issuer.sign(&input.pre_auth);
    Ok(build_token(
        &input.payload,
        &input.footer,
        &signature.to_bytes(),
    ))
}
