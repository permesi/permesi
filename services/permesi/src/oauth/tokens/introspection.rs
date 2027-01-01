//! Whether an access token still counts, answered from current state (RFC 7662).
//!
//! Flow Overview: a confidential client proves its secret, then the exact token hash finds the
//! receipt of an access token of the same application. `oauth_access_token_live` decides from the
//! account, consent, application, client and revocations as they are now, and the signature and
//! every claim must match the receipt. A token without such a receipt may belong to a machine: then
//! `application_machine_token_live` decides from the machine, its secret, its permissions and the
//! application.
//!
//! An application's API is one of its confidential clients, so it can ask about tokens issued to
//! the application's other clients, such as its web page. Every other token, including a refresh
//! or ID token, gets the same answer as a made-up one: not active, and nothing else.

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _, postgres::PgRow};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{TokenError, request::RevocationRequest};
use crate::oauth::{
    machines,
    oidc::{AccessClaims, AccessTokenClaims, AccessVerifyError, MachineClaims, OAuthState},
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
    /// The ID of a person, or `machine_` and the ID of a machine.
    sub: String,
    aud: String,
    #[schema(value_type=String, format="uuid")]
    client_id: Uuid,
    scope: String,
    iat: i64,
    exp: i64,
    #[schema(value_type=String, format="uuid")]
    jti: Uuid,
    /// Who acts: `user` or `machine`.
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
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    let found = match person(pool, oauth, application, token, &hash).await? {
        None => machine(pool, oauth, application, token, &hash).await?,
        found => found,
    };
    Ok(found.map_or(INACTIVE, |token| Introspection {
        active: true,
        token: Some(token),
    }))
}

/// Verifies signature and claims against what the receipt says. `None` means the token is not good.
async fn verified<C: AccessTokenClaims>(
    oauth: &OAuthState,
    token: &str,
    row: &PgRow,
) -> Result<Option<C>, TokenError> {
    let now: jiff_sqlx::Timestamp = row.try_get("db_now")?;
    let audience: String = row.try_get("audience")?;
    match oauth
        .verify_access_token(token, &audience, now.to_jiff().as_second())
        .await
    {
        Ok(claims) => Ok(Some(claims)),
        Err(AccessVerifyError::Invalid) => Ok(None),
        Err(AccessVerifyError::Unavailable) => Err(TokenError::Unavailable),
    }
}

/// The token of a person that counts now.
async fn person(
    pool: &PgPool,
    oauth: &OAuthState,
    application: Uuid,
    token: &str,
    hash: &[u8],
) -> Result<Option<ActiveToken>, TokenError> {
    let row = sqlx::query(
        "SELECT clock_timestamp() AS db_now,i.user_id,i.scope_names,i.access_jti,
                c.client_id AS public_client_id,i.application_id,i.audience,i.grant_id,
                i.issued_at,i.access_expires_at,i.proved_at,i.acr
         FROM oauth_token_issuances i JOIN oauth_clients c ON c.id=i.client_id
         WHERE i.access_token_hash=$1 AND i.issuer=$2 AND i.application_id=$3
           AND oauth_access_token_live(i.access_jti)",
    )
    .bind(hash)
    .bind(&oauth.config.issuer)
    .bind(application)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Some(claims) = verified::<AccessClaims>(oauth, token, &row).await? else {
        return Ok(None);
    };
    match userinfo::check_receipt(&row, &claims) {
        Ok(_) => {}
        Err(UserInfoError::InvalidToken) => return Ok(None),
        Err(
            UserInfoError::InsufficientScope | UserInfoError::Limited | UserInfoError::Unavailable,
        ) => {
            return Err(TokenError::Unavailable);
        }
    }
    Ok(Some(ActiveToken {
        token_type: "Bearer",
        iss: claims.iss,
        sub: claims.sub.to_string(),
        aud: claims.aud,
        client_id: claims.client_id,
        scope: claims.scope,
        iat: claims.iat,
        exp: claims.exp,
        jti: claims.jti,
        principal_kind: claims.principal_kind,
    }))
}

/// The token of a machine that counts now. Its receipts are in a table of their own, so nothing
/// that answers for people, such as `UserInfo`, can find one.
async fn machine(
    pool: &PgPool,
    oauth: &OAuthState,
    application: Uuid,
    token: &str,
    hash: &[u8],
) -> Result<Option<ActiveToken>, TokenError> {
    let row = sqlx::query(
        "SELECT clock_timestamp() AS db_now,machine_id,scope_names,access_jti,audience,
                issued_at,expires_at
         FROM application_machine_tokens
         WHERE token_hash=$1 AND issuer=$2 AND application_id=$3
           AND application_machine_token_live(access_jti)",
    )
    .bind(hash)
    .bind(&oauth.config.issuer)
    .bind(application)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Some(claims) = verified::<MachineClaims>(oauth, token, &row).await? else {
        return Ok(None);
    };
    let machine: Uuid = row.try_get("machine_id")?;
    let issued_at: jiff_sqlx::Timestamp = row.try_get("issued_at")?;
    let expires_at: jiff_sqlx::Timestamp = row.try_get("expires_at")?;
    if claims.client_id != machine
        || claims.sub != machines::subject(machine)
        || claims.jti != row.try_get::<Uuid, _>("access_jti")?
        || claims.application_id != application
        || claims.iat != issued_at.to_jiff().as_second()
        || claims.exp != expires_at.to_jiff().as_second()
        || claims.scope != row.try_get::<Vec<String>, _>("scope_names")?.join(" ")
    {
        return Ok(None);
    }
    Ok(Some(ActiveToken {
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
    }))
}
