//! Transaction-owned code redemption for the token service and security tests.
//!
//! Flow Overview: hash external code, lock active application/client, lock the matching
//! unused code, verify exact context/redirect/S256, lock current user before consent,
//! recheck access and grant revision,
//! then atomically mark consumed. The caller owns the transaction and must commit
//! consumption with token issuance; rollback restores usability after failed issuance.
//! This API does not authenticate confidential clients and is not an HTTP endpoint.
//! Future token adapters must authenticate the client before invoking this function.

use jiff_sqlx::Timestamp;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use super::{
    crypto::{CodeVerifier, PkceChallenge, SecretValue},
    request::lacks_required_nonce,
    storage::{
        access_allowed, current_scopes, grant_covers, lock_client, registered_redirect,
        set_lock_timeout,
    },
};
use crate::oauth::{config::OAuthConfig, scope::OAuthScope};

/// Client/resource binding supplied by the authenticated token adapter.
pub struct RedemptionInput<'a> {
    pub code: &'a str,
    pub client_id: Uuid,
    pub redirect_uri: &'a str,
    pub code_verifier: &'a str,
}

/// Verified code snapshot, usable only when consumption and token issuance commit together.
/// No raw authorization code, verifier, session cookie, or internal Principal scope appears.
pub struct RedeemedCode {
    pub client_id: Uuid,
    pub user_id: Uuid,
    pub application_id: Uuid,
    pub grant_id: Uuid,
    pub scopes: Vec<OAuthScope>,
    /// As the client sent it. Only a confidential client may have sent none with `openid`.
    pub nonce: Option<String>,
    pub issuer: String,
    pub audience: String,
    /// When the person proved who they are. Missing if they came in with a provider only, or with a
    /// session of unknown age.
    pub proved_at: Option<Timestamp>,
}

/// Value-free failure. It names no reason why a code is refused.
#[derive(Debug, thiserror::Error)]
pub enum RedemptionError {
    /// Shared by wrong, expired, reused or no-longer-authorized codes.
    #[error("invalid_grant")]
    Refused,
    /// The database did not answer in time, so nothing is known about the code.
    #[error("unavailable")]
    Unavailable,
}

/// Validates and consumes a code within the caller's transaction. Row locks and the
/// final guarded UPDATE permit exactly one concurrent committed redemption across replicas.
/// Wrong bindings and failed PKCE never consume a valid code. Client authentication
/// remains the caller's responsibility, and no tokens are issued by this helper.
/// The configured lock timeout applies to the caller's entire remaining transaction;
/// token adapters must preserve it or choose a stricter bound through issuance.
///
/// # Errors
/// Returns the same value-free error for all invalid codes, and another one for database failures.
pub async fn redeem_authorization_code(
    tx: &mut Transaction<'_, Postgres>,
    config: &OAuthConfig,
    input: RedemptionInput<'_>,
) -> Result<RedeemedCode, RedemptionError> {
    redeem(tx, config, input).await.map_err(|error| {
        if error.database {
            RedemptionError::Unavailable
        } else {
            RedemptionError::Refused
        }
    })
}

/// Keeps every code check under one transaction and excludes SQL/secret values from errors.
async fn redeem(
    tx: &mut Transaction<'_, Postgres>,
    config: &OAuthConfig,
    input: RedemptionInput<'_>,
) -> Result<RedeemedCode, super::Error> {
    set_lock_timeout(tx, config).await?;
    let invalid = || super::Error::protocol(super::ProtocolError::InvalidGrant);
    let code = SecretValue::parse(input.code).map_err(|_| invalid())?;
    let verifier = CodeVerifier::parse(input.code_verifier).map_err(|_| invalid())?;
    let context = lock_client(tx, input.client_id).await?;
    if !registered_redirect(tx, &context, input.redirect_uri).await? {
        return Err(invalid());
    }
    let row = sqlx::query("SELECT * FROM oauth_authorization_codes WHERE code_hash=$1 AND client_id=$2 AND application_id=$3 AND redirect_uri=$4 AND issuer=$5 AND audience=$6 AND consumed_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE")
        .bind(code.hash()).bind(context.id).bind(context.application_id).bind(input.redirect_uri).bind(&config.issuer).bind(&context.audience)
        .fetch_optional(&mut **tx).await?.ok_or_else(invalid)?;
    let challenge = PkceChallenge::parse(
        row.try_get("code_challenge")?,
        row.try_get("code_challenge_method")?,
    )
    .map_err(|_| invalid())?;
    if !challenge.matches(&verifier) {
        return Err(invalid());
    }
    let user_id: Uuid = row.try_get("user_id")?;
    let grant_id: Uuid = row.try_get("grant_id")?;
    let active: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id=$1 AND status='active' AND authorization_revision=$2 FOR SHARE")
        .bind(user_id).bind(row.try_get::<Uuid,_>("authorization_revision")?)
        .fetch_optional(&mut **tx).await?;
    if active.is_none() || !access_allowed(tx, context.application_id, user_id).await? {
        return Err(invalid());
    }
    let grant = sqlx::query_scalar::<_, Uuid>("SELECT id FROM oauth_grants WHERE id=$1 AND user_id=$2 AND client_id=$3 AND application_id=$4 AND audience=$5 AND revoked_at IS NULL FOR SHARE")
        .bind(grant_id).bind(user_id).bind(context.id).bind(context.application_id).bind(&context.audience)
        .fetch_optional(&mut **tx).await?;
    if grant.is_none() {
        return Err(invalid());
    }
    let ids: Vec<Uuid> = row.try_get("scope_ids")?;
    let names: Vec<String> = row.try_get("scope_names")?;
    current_scopes(tx, context.id, context.application_id, &ids, &names).await?;
    if !grant_covers(tx, grant_id, &ids).await? {
        return Err(invalid());
    }
    let nonce: Option<String> = row.try_get("nonce")?;
    // The kind of the client may differ from the one that the request was accepted for.
    if lacks_required_nonce(
        context.client_type,
        names.iter().any(|name| name == "openid"),
        nonce.as_deref(),
    ) {
        return Err(invalid());
    }
    let scopes = names
        .into_iter()
        .map(OAuthScope::parse)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let changed = sqlx::query("UPDATE oauth_authorization_codes SET consumed_at=clock_timestamp() WHERE code_hash=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()")
        .bind(code.hash()).execute(&mut **tx).await?;
    if changed.rows_affected() != 1 {
        return Err(invalid());
    }
    Ok(RedeemedCode {
        client_id: input.client_id,
        user_id,
        application_id: context.application_id,
        grant_id,
        scopes,
        nonce,
        issuer: row.try_get("issuer")?,
        audience: row.try_get("audience")?,
        proved_at: row.try_get("proved_at")?,
    })
}
