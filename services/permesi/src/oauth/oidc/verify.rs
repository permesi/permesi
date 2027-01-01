//! Verification of issued access JWTs before issuer-side claim disclosure.
//!
//! Flow Overview: after a hash-only issuance receipt matches the exact Bearer value,
//! parse only the bounded header to select a retained OpenBao public key, verify the
//! RS256 signature, then parse and validate fixed issuer, expected audience, type and lifetime.
//! The caller names the kind of principal by the type of the claims, from the receipt it found:
//! claims of a person never pass for a machine or the reverse.
//! Callers must also compare every authority claim to the immutable receipt; neither
//! an unverified payload nor a database-only fabricated receipt is sufficient.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::{Jwk, OAuthState};
use crate::oauth::tokens::{PRINCIPAL_MACHINE, PRINCIPAL_USER};

/// Fixed size bound for header-carried compact access JWTs.
pub(crate) const MAX_ACCESS_JWT_BYTES: usize = 8192;
const MAX_ACCESS_TTL_SECONDS: i64 = 3600;

/// The claims of one kind of principal. Unknown and missing ones are refused by each type.
pub(crate) trait AccessTokenClaims: DeserializeOwned {
    const KIND: &'static str;

    fn common(&self) -> CommonClaims<'_>;
}

/// What [`OAuthState::verify_access_token`] checks for every kind.
pub(crate) struct CommonClaims<'a> {
    iss: &'a str,
    aud: &'a str,
    principal_kind: &'a str,
    iat: i64,
    exp: i64,
}

/// Verified fixed-format RFC 9068 claims of a person, never trusted before signature validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessClaims {
    pub iss: String,
    pub sub: Uuid,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
    pub client_id: Uuid,
    pub scope: String,
    pub principal_kind: String,
    pub application_id: Uuid,
    pub grant_id: Uuid,
    /// Not issued yet. A later version writes both, and this one has to read its tokens when they run
    /// side by side. Either may be missing, but null is no value that any version writes.
    #[serde(default, deserialize_with = "present")]
    pub auth_time: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    pub acr: Option<String>,
}

/// Reads a claim that is there, and so refuses null.
fn present<'de, D, T>(claim: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(claim).map(Some)
}

impl AccessTokenClaims for AccessClaims {
    const KIND: &'static str = PRINCIPAL_USER;

    fn common(&self) -> CommonClaims<'_> {
        CommonClaims {
            iss: &self.iss,
            aud: &self.aud,
            principal_kind: &self.principal_kind,
            iat: self.iat,
            exp: self.exp,
        }
    }
}

/// As [`AccessClaims`], for a machine. There is no consent, and the subject is no account.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MachineClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
    pub client_id: Uuid,
    pub scope: String,
    pub principal_kind: String,
    pub application_id: Uuid,
}

impl AccessTokenClaims for MachineClaims {
    const KIND: &'static str = PRINCIPAL_MACHINE;

    fn common(&self) -> CommonClaims<'_> {
        CommonClaims {
            iss: &self.iss,
            aud: &self.aud,
            principal_kind: &self.principal_kind,
            iat: self.iat,
            exp: self.exp,
        }
    }
}

/// Separates invalid Bearer material from temporarily unavailable public keys.
pub(crate) enum AccessVerifyError {
    Invalid,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

impl OAuthState {
    /// Verifies a compact RS256 access JWT with a shared retained OpenBao public key. `audience`
    /// must come from a server record, never from the token.
    pub(crate) async fn verify_access_token<C: AccessTokenClaims>(
        &self,
        token: &str,
        audience: &str,
        now: i64,
    ) -> Result<C, AccessVerifyError> {
        if token.len() > MAX_ACCESS_JWT_BYTES {
            return Err(AccessVerifyError::Invalid);
        }
        let mut parts = token.split('.');
        let (Some(encoded_header), Some(encoded_claims), Some(encoded_signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AccessVerifyError::Invalid);
        };
        if encoded_header.is_empty() || encoded_claims.is_empty() || encoded_signature.is_empty() {
            return Err(AccessVerifyError::Invalid);
        }
        let header: Header = serde_json::from_slice(&decode(encoded_header)?)
            .map_err(|_| AccessVerifyError::Invalid)?;
        if header.alg != "RS256"
            || header.typ != "at+jwt"
            || header.kid.is_empty()
            || header.kid.len() > 128
        {
            return Err(AccessVerifyError::Invalid);
        }
        let keys = self
            .jwks()
            .await
            .map_err(|_| AccessVerifyError::Unavailable)?;
        let key = if let Some(key) = keys.keys.iter().find(|key| key.kid == header.kid) {
            key.clone()
        } else {
            self.refresh_jwks()
                .await
                .map_err(|_| AccessVerifyError::Unavailable)?
                .keys
                .into_iter()
                .find(|key| key.kid == header.kid)
                .ok_or(AccessVerifyError::Invalid)?
        };
        verify_signature(&key, encoded_header, encoded_claims, encoded_signature)?;
        let claims: C = serde_json::from_slice(&decode(encoded_claims)?)
            .map_err(|_| AccessVerifyError::Invalid)?;
        let common = claims.common();
        if common.iss != self.config.issuer
            || common.aud != audience
            || common.principal_kind != C::KIND
            || common.iat > now
            || common.exp <= now
            || common.exp <= common.iat
            || common.exp.saturating_sub(common.iat) > MAX_ACCESS_TTL_SECONDS
        {
            return Err(AccessVerifyError::Invalid);
        }
        Ok(claims)
    }
}

/// Accepts canonical base64url only, so alternate encodings cannot bypass exact-token rules.
fn decode(segment: &str) -> Result<Vec<u8>, AccessVerifyError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| AccessVerifyError::Invalid)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != segment {
        return Err(AccessVerifyError::Invalid);
    }
    Ok(bytes)
}

/// Verifies the JWS signing input with the selected retained RSA public version.
fn verify_signature(
    key: &Jwk,
    header: &str,
    claims: &str,
    signature: &str,
) -> Result<(), AccessVerifyError> {
    if key.kty != "RSA" || key.alg != "RS256" || key.usage != "sig" {
        return Err(AccessVerifyError::Invalid);
    }
    let modulus = decode(&key.n)?;
    let exponent = decode(&key.e)?;
    let public = PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(&modulus),
        BoxedUint::from_be_slice_vartime(&exponent),
        2048..=2048,
    )
    .map_err(|_| AccessVerifyError::Invalid)?;
    let signing_input = format!("{header}.{claims}");
    public
        .verify(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signing_input.as_bytes()),
            &decode(signature)?,
        )
        .map_err(|_| AccessVerifyError::Invalid)
}
