//! Whether an access token still counts, answered from current state (RFC 7662).
//!
//! Flow Overview: a confidential client proves its secret, then the exact token hash finds the
//! receipt of an access token of the same application. `oauth_access_token_live` decides from the
//! account, consent, application, client and revocations as they are now, and the signature and
//! every claim must match the receipt.
//!
//! An application's API is one of its confidential clients, so it can ask about tokens issued to
//! the application's other clients, such as its web page. Every other token, including a refresh
//! or ID token, gets the same answer as a made-up one: not active, and nothing else.

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{TokenError, request::RevocationRequest};
use crate::oauth::{
    oidc::{AccessVerifyError, OAuthState},
    userinfo::{self, UserInfoError},
};
use secrecy::ExposeSecret as _;

/// The answer about one token. Everything but `active` is present only for a token that counts.
#[derive(Serialize, ToSchema)]
pub(crate) struct Introspection {
    active: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    #[schema(inline)]
    token: Option<ActiveToken>,
}

/// The claims of a token that counts, the same as inside the token.
#[derive(Serialize, ToSchema)]
pub(crate) struct ActiveToken {
    token_type: &'static str,
    iss: String,
    #[schema(value_type=String, format="uuid")]
    sub: Uuid,
    aud: String,
    #[schema(value_type=String, format="uuid")]
    client_id: Uuid,
    scope: String,
    iat: i64,
    exp: i64,
    #[schema(value_type=String, format="uuid")]
    jti: Uuid,
    /// Who acts. Only `user` today.
    principal_kind: String,
}

const INACTIVE: Introspection = Introspection {
    active: false,
    token: None,
};

/// Answers for an authenticated client of `application`; the caller must have proved it.
/// A failed lookup is an error, never "not active" or "active".
pub(crate) async fn introspect(
    pool: &PgPool,
    oauth: &OAuthState,
    application: Uuid,
    request: &RevocationRequest,
) -> Result<Introspection, TokenError> {
    let token = request.token.expose_secret();
    let row = sqlx::query(
        "SELECT clock_timestamp() AS db_now,i.user_id,i.scope_names,i.access_jti,
                c.client_id AS public_client_id,i.application_id,i.audience,i.grant_id,
                i.issued_at,i.access_expires_at
         FROM oauth_token_issuances i JOIN oauth_clients c ON c.id=i.client_id
         WHERE i.access_token_hash=$1 AND i.issuer=$2 AND i.application_id=$3
           AND oauth_access_token_live(i.access_jti)",
    )
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .bind(&oauth.config.issuer)
    .bind(application)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(INACTIVE);
    };
    let now: jiff_sqlx::Timestamp = row.try_get("db_now")?;
    let audience: String = row.try_get("audience")?;
    let claims = match oauth
        .verify_access_token(token, &audience, now.to_jiff().as_second())
        .await
    {
        Ok(claims) => claims,
        Err(AccessVerifyError::Invalid) => return Ok(INACTIVE),
        Err(AccessVerifyError::Unavailable) => return Err(TokenError::Unavailable),
    };
    match userinfo::check_receipt(&row, &claims) {
        Ok(_) => {}
        Err(UserInfoError::InvalidToken) => return Ok(INACTIVE),
        Err(
            UserInfoError::InsufficientScope | UserInfoError::Limited | UserInfoError::Unavailable,
        ) => {
            return Err(TokenError::Unavailable);
        }
    }
    Ok(Introspection {
        active: true,
        token: Some(ActiveToken {
            token_type: "Bearer",
            iss: claims.iss,
            sub: claims.sub,
            aud: claims.aud,
            client_id: claims.client_id,
            scope: claims.scope,
            iat: claims.iat,
            exp: claims.exp,
            jti: claims.jti,
            principal_kind: claims.principal_kind,
        }),
    })
}
