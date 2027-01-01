//! Minimal delegated access claims and OIDC authentication claims, signed before commit.
//!
//! PostgreSQL supplies time; exact redeemed scopes/application/user/nonce supply authority.
//! Access and ID tokens use distinct typ/audience boundaries. No internal Principal scopes,
//! profile attributes, refresh tokens or browser-submitted authority enter these claims.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::SignedDuration;
use jiff_sqlx::Timestamp;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Serialize, Serializer, ser::SerializeStruct as _};
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    super::{
        authorization::redemption::RedeemedCode,
        oidc::{MAX_ACCESS_JWT_BYTES, OAuthState},
    },
    TokenError,
};

/// Successful protocol response. Secrets have no Debug and serialize only at the wire boundary.
#[derive(ToSchema)]
pub(crate) struct TokenResponse {
    #[schema(value_type=String)]
    pub access_token: SecretString,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub scope: String,
    #[schema(value_type=Option<String>)]
    pub id_token: Option<SecretString>,
    #[schema(value_type=Option<String>)]
    pub refresh_token: Option<SecretString>,
}

impl Serialize for TokenResponse {
    /// Exposes bearer material exclusively at the response encoder; omits absent ID tokens.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut output = serializer.serialize_struct(
            "TokenResponse",
            4 + usize::from(self.id_token.is_some()) + usize::from(self.refresh_token.is_some()),
        )?;
        output.serialize_field("access_token", self.access_token.expose_secret())?;
        output.serialize_field("token_type", self.token_type)?;
        output.serialize_field("expires_in", &self.expires_in)?;
        output.serialize_field("scope", &self.scope)?;
        if let Some(token) = &self.id_token {
            output.serialize_field("id_token", token.expose_secret())?;
        }
        if let Some(token) = &self.refresh_token {
            output.serialize_field("refresh_token", token.expose_secret())?;
        }
        output.end()
    }
}

/// Internal immutable receipt inputs; signed bearer strings remain redacted.
pub(super) struct Issued {
    pub response: TokenResponse,
    pub jti: Uuid,
    pub created_at: Timestamp,
    pub access_expires_at: Timestamp,
    pub id_expires_at: Option<Timestamp>,
}

/// `principal_kind` of a token issued to a person.
pub(crate) const PRINCIPAL_USER: &str = "user";
/// `principal_kind` of a token issued to a machine, which acts for no person.
pub(crate) const PRINCIPAL_MACHINE: &str = "machine";

/// RFC 9068 access token with an explicit single application/grant boundary.
#[derive(Serialize)]
struct AccessClaims<'a> {
    iss: &'a str,
    sub: Uuid,
    aud: &'a str,
    iat: i64,
    exp: i64,
    jti: Uuid,
    client_id: Uuid,
    scope: &'a str,
    /// Who acts. A machine has claims and a signer of its own.
    principal_kind: &'a str,
    application_id: Uuid,
    grant_id: Uuid,
}

/// OIDC identity proof; client audience and access-token hash prevent token substitution.
#[derive(Serialize)]
struct IdClaims<'a> {
    iss: &'a str,
    sub: Uuid,
    aud: Uuid,
    iat: i64,
    exp: i64,
    /// Left out when nobody knows when the person last proved who they are, so it never says more than
    /// Permesi knows. A demand of the application was met, and then it is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    /// Left out when the client sent none, never null or empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    at_hash: String,
}

/// Uses a fresh shared OpenBao key and DB clock, signing both tokens before receipt/commit.
pub(super) async fn issue(
    oauth: &OAuthState,
    key: &crate::oauth::oidc::SigningKey,
    tx: &mut Transaction<'_, Postgres>,
    code: &RedeemedCode,
    include_id: bool,
) -> Result<Issued, TokenError> {
    let issued_at: Timestamp = sqlx::query_scalar("SELECT date_trunc('second',clock_timestamp())")
        .fetch_one(&mut **tx)
        .await?;
    let access_expires_at = issued_at
        .to_jiff()
        .checked_add(SignedDuration::from_secs(oauth.config.tokens.access_ttl))
        .map_err(|_| TokenError::Unavailable)?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| TokenError::Unavailable)?;
    let jti = uuid::Builder::from_random_bytes(random).into_uuid();
    let scope = code
        .scopes
        .iter()
        .map(crate::oauth::scope::OAuthScope::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let access_token = oauth
        .sign_jwt(
            key,
            "at+jwt",
            &AccessClaims {
                iss: &code.issuer,
                sub: code.user_id,
                aud: &code.audience,
                iat: issued_at.to_jiff().as_second(),
                exp: access_expires_at.as_second(),
                jti,
                client_id: code.client_id,
                scope: &scope,
                principal_kind: PRINCIPAL_USER,
                application_id: code.application_id,
                grant_id: code.grant_id,
            },
        )
        .await
        .map_err(|_| TokenError::Unavailable)?;
    // Every reader refuses a longer token. Refusing here rolls back, so the code stays usable
    // and nobody gets a token that works nowhere. A long issuer or audience can cause this.
    if access_token.expose_secret().len() > MAX_ACCESS_JWT_BYTES {
        return Err(TokenError::InvalidScope);
    }
    let (id_token, id_expires_at) =
        if include_id && code.scopes.iter().any(|s| s.as_str() == "openid") {
            let expires = issued_at
                .to_jiff()
                .checked_add(SignedDuration::from_secs(oauth.config.tokens.id_ttl))
                .map_err(|_| TokenError::Unavailable)?;
            let digest = Sha256::digest(access_token.expose_secret().as_bytes());
            let token = oauth
                .sign_jwt(
                    key,
                    "JWT",
                    &IdClaims {
                        iss: &code.issuer,
                        sub: code.user_id,
                        aud: code.client_id,
                        iat: issued_at.to_jiff().as_second(),
                        exp: expires.as_second(),
                        auth_time: code.proved_at.map(|at| at.to_jiff().as_second()),
                        nonce: code.nonce.as_deref(),
                        at_hash: URL_SAFE_NO_PAD
                            .encode(digest.get(..16).ok_or(TokenError::Unavailable)?),
                    },
                )
                .await
                .map_err(|_| TokenError::Unavailable)?;
            (Some(token), Some(expires.into()))
        } else {
            (None, None)
        };
    Ok(Issued {
        response: TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: oauth.config.tokens.access_ttl,
            scope,
            id_token,
            refresh_token: None,
        },
        jti,
        created_at: issued_at,
        access_expires_at: access_expires_at.into(),
        id_expires_at,
    })
}
