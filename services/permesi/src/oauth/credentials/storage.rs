//! Shared credential authority and transaction-owned locks; SQL selects never return plaintext.

use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use super::{AuthenticatedClient, CredentialError, SecretMetadata};
use crate::api::mutation::{lock_application, lock_operator};
use crate::oauth::{
    authorization::storage::lock_client, client::AuthMethod, service::ApplicationContext,
};

/// Bounds individual lock attempts and whole statements with the configured OAuth limit.
pub(super) async fn timeout(
    tx: &mut Transaction<'_, Postgres>,
    timeout_ms: i64,
) -> Result<(), CredentialError> {
    crate::oauth::locking::deadline(tx, timeout_ms).await?;
    Ok(())
}

/// Resolves a confidential client for a platform operator, whom every read and write rechecks.
/// Writes hold the application and the client, so they run one after the other and never beside
/// a lifecycle change.
pub(super) async fn management_client(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    client: Uuid,
    write: bool,
    active: bool,
) -> Result<Uuid, CredentialError> {
    if write
        && !crate::oauth::locking::lock_owned_client(tx, context.application_id, client).await?
    {
        return Err(CredentialError::NotFound);
    }
    if !lock_application(tx, context.application_id).await? {
        return Err(CredentialError::NotFound);
    }
    let query = if write {
        "SELECT id,client_type,disabled_at FROM oauth_clients WHERE application_id=$1 AND client_id=$2 AND deleted_at IS NULL FOR UPDATE"
    } else {
        "SELECT id,client_type,disabled_at FROM oauth_clients WHERE application_id=$1 AND client_id=$2 AND deleted_at IS NULL"
    };
    let row = sqlx::query(query)
        .bind(context.application_id)
        .bind(client)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(CredentialError::NotFound)?;
    if !lock_operator(tx, context.user_id).await? {
        return Err(CredentialError::Forbidden);
    }
    if write && !context.recent_session_holds(tx).await? {
        return Err(CredentialError::StaleSession);
    }
    if row.try_get::<&str, _>("client_type")? != "confidential"
        || (active
            && row
                .try_get::<Option<jiff_sqlx::Timestamp>, _>("disabled_at")?
                .is_some())
    {
        return Err(CredentialError::Invalid);
    }
    Ok(row.try_get("id")?)
}

/// Reads the at-most-two usable metadata records; the client lock guards mutation races.
pub(super) async fn live(
    tx: &mut Transaction<'_, Postgres>,
    client: Uuid,
) -> Result<Vec<SecretMetadata>, CredentialError> {
    Ok(sqlx::query_as("SELECT id,created_at,expires_at FROM oauth_client_secrets WHERE client_id=$1
        AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()) ORDER BY created_at,id")
        .bind(client).fetch_all(&mut **tx).await?)
}

/// Retires the previous current credential without extending any existing deadline.
pub(super) async fn retire(
    tx: &mut Transaction<'_, Postgres>,
    secret: Uuid,
    grace: i64,
) -> Result<SecretMetadata, CredentialError> {
    Ok(sqlx::query_as("UPDATE oauth_client_secrets SET expires_at=clock_timestamp()+($2*INTERVAL '1 second')
        WHERE id=$1 AND expires_at IS NULL AND revoked_at IS NULL RETURNING id,created_at,expires_at")
        .bind(secret).bind(grace).fetch_one(&mut **tx).await?)
}

/// Stores only a PHC hash and returns reviewed metadata; the unique current index is a backstop.
pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    client: Uuid,
    id: Uuid,
    hash: &str,
) -> Result<SecretMetadata, CredentialError> {
    Ok(sqlx::query_as("INSERT INTO oauth_client_secrets(id,client_id,secret_hash,created_at) VALUES($1,$2,$3,clock_timestamp())
        RETURNING id,created_at,expires_at").bind(id).bind(client).bind(hash).fetch_one(&mut **tx).await?)
}

/// Soft-revokes an owned record; foreign-client IDs return not found and revoked IDs are idempotent.
pub(super) async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    client: Uuid,
    secret: Uuid,
) -> Result<(), CredentialError> {
    let result = sqlx::query("UPDATE oauth_client_secrets SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE client_id=$1 AND id=$2")
        .bind(client).bind(secret).execute(&mut **tx).await?;
    if result.rows_affected() == 0 {
        return Err(CredentialError::NotFound);
    }
    Ok(())
}

/// Loads a candidate PHC without locks; expensive verification grants no authority until rechecked.
pub(super) async fn verification_hash(
    tx: &mut Transaction<'_, Postgres>,
    client: Uuid,
    secret: Uuid,
) -> Result<String, CredentialError> {
    sqlx::query_scalar("SELECT s.secret_hash FROM oauth_client_secrets s JOIN oauth_clients c ON c.id=s.client_id
        WHERE c.client_id=$1 AND s.id=$2 AND s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at>clock_timestamp())")
        .bind(client).bind(secret).fetch_optional(&mut **tx).await?.ok_or(CredentialError::InvalidCredentials)
}

/// Locks and reloads all current authority after hashing. The final expiry query runs AFTER
/// lock acquisition so a wait cannot authenticate a credential whose overlap just expired.
pub(super) async fn verified_client(
    tx: &mut Transaction<'_, Postgres>,
    client: Uuid,
    secret: Uuid,
    hash: &str,
) -> Result<AuthenticatedClient, CredentialError> {
    let context = lock_client(tx, client).await.map_err(|error| {
        if error.database {
            CredentialError::Unavailable
        } else {
            CredentialError::InvalidCredentials
        }
    })?;
    if context.auth_method != Some(AuthMethod::ClientSecretBasic) {
        return Err(CredentialError::InvalidCredentials);
    }
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM oauth_client_secrets WHERE id=$1 AND client_id=$2 AND secret_hash=$3 FOR SHARE")
        .bind(secret).bind(context.id).bind(hash).fetch_optional(&mut **tx).await?.ok_or(CredentialError::InvalidCredentials)?;
    let valid: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())
        FROM oauth_client_secrets WHERE id=$1",
    )
    .bind(secret)
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        return Err(CredentialError::InvalidCredentials);
    }
    Ok(AuthenticatedClient {
        client,
        application: context.application_id,
    })
}
