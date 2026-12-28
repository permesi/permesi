//! Database storage helpers for user MFA state and recovery codes.
//!
//! This module provides functions to load and update MFA enrollment status,
//! manage recovery code batches, and handle session revocation during recovery.

use anyhow::{Context, Result};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use super::MfaState;

/// MFA state and active factor data for a user.
#[derive(Clone, Debug)]
pub struct MfaStateRecord {
    pub state: MfaState,
    pub recovery_batch_id: Option<Uuid>,
}

/// Load the MFA state for a user.
///
/// # Errors
/// Returns an error if the database query fails.
pub async fn load_mfa_state<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> Result<Option<MfaStateRecord>> {
    let query = r"
        SELECT state::text AS state, recovery_batch_id
        FROM user_mfa_state
        WHERE user_id = $1
        LIMIT 1
    ";
    let row = sqlx::query(query)
        .bind(user_id)
        .fetch_optional(executor)
        .await
        .context("failed to load MFA state")?;
    row.map(|row| {
        let state_text: String = row.get("state");
        let state = MfaState::from_str(&state_text)
            .with_context(|| format!("invalid persisted MFA state: {state_text}"))?;
        Ok(MfaStateRecord {
            state,
            recovery_batch_id: row.get("recovery_batch_id"),
        })
    })
    .transpose()
}

/// Which second factors an account can sign in with.
pub struct SecondFactors {
    pub totp: bool,
    pub security_key: bool,
}

/// Reads the factors themselves. Recovery codes are no factor, and neither is an enrollment that
/// was never confirmed.
pub async fn load_second_factors(pool: &PgPool, user_id: Uuid) -> Result<SecondFactors> {
    let (totp, security_key) = sqlx::query_as(
        "SELECT EXISTS(SELECT FROM totp_credentials WHERE user_id=$1 AND confirmed_at IS NOT NULL),
                EXISTS(SELECT FROM security_keys WHERE user_id=$1)",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .context("failed to load second factors")?;
    Ok(SecondFactors { totp, security_key })
}

/// Upsert MFA state and active recovery batch for a user.
pub async fn upsert_mfa_state<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: Uuid,
    state: MfaState,
    recovery_batch_id: Option<Uuid>,
) -> Result<()> {
    let query = r"
        INSERT INTO user_mfa_state (user_id, state, recovery_batch_id, updated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (user_id) DO UPDATE
        SET state = $2,
            recovery_batch_id = $3,
            updated_at = NOW()
    ";
    sqlx::query(query)
        .bind(user_id)
        .bind(state.as_str())
        .bind(recovery_batch_id)
        .execute(executor)
        .await
        .context("failed to upsert MFA state")?;
    Ok(())
}

/// Inserts the entire recovery batch through the caller's guarded transaction.
pub async fn insert_recovery_codes_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    batch_id: Uuid,
    code_hashes: &[String],
) -> Result<()> {
    let query = r"
        INSERT INTO user_mfa_recovery_codes (user_id, batch_id, code_hash)
        VALUES ($1, $2, $3)
    ";
    for hash in code_hashes {
        sqlx::query(query)
            .bind(user_id)
            .bind(batch_id)
            .bind(hash)
            .execute(&mut *connection)
            .await
            .context("failed to insert recovery code")?;
    }
    Ok(())
}

/// List recovery code hashes for the active batch.
pub async fn list_recovery_code_hashes(
    pool: &PgPool,
    user_id: Uuid,
    batch_id: Uuid,
) -> Result<Vec<String>> {
    let query = r"
        SELECT code_hash
        FROM user_mfa_recovery_codes
        WHERE user_id = $1
          AND batch_id = $2
          AND used_at IS NULL
    ";
    let rows = sqlx::query(query)
        .bind(user_id)
        .bind(batch_id)
        .fetch_all(pool)
        .await
        .context("failed to list recovery codes")?;
    Ok(rows
        .into_iter()
        .map(|row| row.get::<String, _>("code_hash"))
        .collect())
}

/// Mark a recovery code as used (atomic).
pub async fn consume_recovery_code_hash<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: Uuid,
    batch_id: Uuid,
    code_hash: &str,
) -> Result<bool> {
    let query = r"
        UPDATE user_mfa_recovery_codes
        SET used_at = NOW()
        WHERE user_id = $1
          AND batch_id = $2
          AND code_hash = $3
          AND used_at IS NULL
        RETURNING user_id
    ";
    let row = sqlx::query(query)
        .bind(user_id)
        .bind(batch_id)
        .bind(code_hash)
        .fetch_optional(executor)
        .await
        .context("failed to consume recovery code")?;
    Ok(row.is_some())
}

/// Delete all full sessions for a user and return how many there were.
pub async fn delete_full_sessions<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> Result<u64> {
    let query = "DELETE FROM user_sessions WHERE user_id = $1";
    let result = sqlx::query(query)
        .bind(user_id)
        .execute(executor)
        .await
        .context("failed to delete full sessions")?;
    Ok(result.rows_affected())
}

/// Delete all MFA challenge sessions for a user.
pub async fn delete_mfa_challenge_sessions<'a>(
    executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> Result<()> {
    let query = "DELETE FROM user_mfa_challenge_sessions WHERE user_id = $1";
    sqlx::query(query)
        .bind(user_id)
        .execute(executor)
        .await
        .context("failed to delete MFA challenge sessions")?;
    Ok(())
}
