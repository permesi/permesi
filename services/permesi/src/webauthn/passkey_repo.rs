//! Passkeys of an account as they are stored. The caller authorizes every use.

use crate::webauthn::models::PasskeyCredential;
use anyhow::{Context, Result};
use sqlx::PgPool;
use uuid::Uuid;

pub struct PasskeyRepo;

impl PasskeyRepo {
    /// Whether the account holds as many passkeys as it may. Decisive only in a transaction
    /// that locked the user, as the session guards do.
    pub(crate) async fn is_full<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        user_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar("SELECT count(*) >= $2 FROM passkeys WHERE user_id = $1")
            .bind(user_id)
            .bind(super::MAX_CREDENTIALS)
            .fetch_one(executor)
            .await
    }

    /// Saves a new passkey credential.
    ///
    /// # Errors
    /// Returns error if the database query fails.
    pub async fn create_passkey(
        pool: &PgPool,
        user_id: Uuid,
        credential_id: &[u8],
        passkey_data: &[u8],
        label: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            r"
            INSERT INTO passkeys (credential_id, user_id, label, passkey_data)
            VALUES ($1, $2, $3, $4)
            ",
        )
        .bind(credential_id)
        .bind(user_id)
        .bind(label)
        .bind(passkey_data)
        .execute(pool)
        .await
        .context("Failed to insert passkey")?;

        Ok(())
    }

    /// Lists all passkeys for a user.
    ///
    /// # Errors
    /// Returns error if the database query fails.
    pub async fn list_user_passkeys(
        pool: &PgPool,
        user_id: Uuid,
    ) -> Result<Vec<PasskeyCredential>> {
        sqlx::query_as::<_, PasskeyCredential>(
            "SELECT * FROM passkeys WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
        .context("Failed to list passkeys")
    }
}
