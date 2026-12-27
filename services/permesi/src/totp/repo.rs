use crate::totp::models::TotpCredential;
use anyhow::{Context, Result};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub struct TotpRepo;

impl TotpRepo {
    /// Creates a new TOTP credential in unconfirmed state.
    ///
    /// # Errors
    /// Returns an error if database insertion fails.
    pub async fn create_credential(
        pool: &PgPool,
        credential_id: Uuid,
        user_id: Uuid,
        dek_id: Uuid,
        seed_ciphertext: &[u8],
        label: Option<&str>,
    ) -> Result<()> {
        let mut transaction = service_utils::database::begin(pool).await?;
        Self::create_credential_on(
            &mut transaction,
            credential_id,
            user_id,
            dek_id,
            seed_ciphertext,
            label,
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Applies credential lifecycle changes through the caller's current-authority transaction.
    ///
    /// # Errors
    /// Returns storage failure; the caller must roll back its transaction.
    pub async fn create_credential_on(
        connection: &mut PgConnection,
        credential_id: Uuid,
        user_id: Uuid,
        dek_id: Uuid,
        seed_ciphertext: &[u8],
        label: Option<&str>,
    ) -> Result<()> {
        // Remove any existing unconfirmed attempts for this user to keep the table clean.
        sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NULL")
            .bind(user_id)
            .execute(&mut *connection)
            .await?;

        sqlx::query(
            r"
            INSERT INTO totp_credentials 
            (credential_id, user_id, dek_id, seed_ciphertext, label, algo, digits, period)
            VALUES ($1, $2, $3, $4, $5, 'SHA1', 6, 30)
            ",
        )
        .bind(credential_id)
        .bind(user_id)
        .bind(dek_id)
        .bind(seed_ciphertext)
        .bind(label)
        .execute(&mut *connection)
        .await
        .context("Failed to insert TOTP credential")?;

        Ok(())
    }

    /// Gets a credential by ID.
    ///
    /// # Errors
    /// Returns an error if database query fails.
    pub async fn get_credential<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        credential_id: Uuid,
    ) -> Result<Option<TotpCredential>> {
        sqlx::query_as::<_, TotpCredential>(
            "SELECT * FROM totp_credentials WHERE credential_id = $1",
        )
        .bind(credential_id)
        .fetch_optional(executor)
        .await
        .context("Failed to fetch credential")
    }

    /// Gets the active (confirmed, not disabled) credential for a user.
    ///
    /// # Errors
    /// Returns an error if database query fails.
    pub async fn get_active_credential<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        user_id: Uuid,
    ) -> Result<Option<TotpCredential>> {
        sqlx::query_as::<_, TotpCredential>(
            r"
            SELECT * FROM totp_credentials 
            WHERE user_id = $1 
              AND confirmed_at IS NOT NULL 
            ORDER BY created_at DESC
            LIMIT 1
            ",
        )
        .bind(user_id)
        .fetch_optional(executor)
        .await
        .context("Failed to fetch active credential")
    }

    /// Marks a credential as confirmed and disables all other credentials for the user.
    ///
    /// # Errors
    /// Returns an error if database update fails.
    pub async fn confirm_credential(
        pool: &PgPool,
        user_id: Uuid,
        credential_id: Uuid,
    ) -> Result<()> {
        let mut transaction = service_utils::database::begin(pool).await?;
        Self::confirm_credential_on(&mut transaction, user_id, credential_id).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Applies credential lifecycle changes through the caller's current-authority transaction.
    ///
    /// # Errors
    /// Returns storage failure; the caller must roll back its transaction.
    pub async fn confirm_credential_on(
        connection: &mut PgConnection,
        user_id: Uuid,
        credential_id: Uuid,
    ) -> Result<()> {
        // 1. Hard delete all other credentials for this user (confirmed or otherwise)
        sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1 AND credential_id != $2")
            .bind(user_id)
            .bind(credential_id)
            .execute(&mut *connection)
            .await?;

        // 2. Confirm the target credential
        sqlx::query("UPDATE totp_credentials SET confirmed_at = NOW() WHERE credential_id = $1")
            .bind(credential_id)
            .execute(&mut *connection)
            .await
            .context("Failed to confirm credential")?;

        Ok(())
    }

    /// Records `step` as used and reports whether it was new.
    ///
    /// RFC 6238 section 5.2 requires a code to be accepted once. The guarded
    /// update only advances the stored step, so a code for the same or an earlier
    /// time step is refused, and two concurrent submissions of one code cannot
    /// both win. `last_used_at` moves with it.
    ///
    /// # Errors
    /// Returns an error if the step does not fit the column or the update fails.
    pub async fn accept_step<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        credential_id: Uuid,
        step: u64,
    ) -> Result<bool> {
        let step = i64::try_from(step).context("TOTP time step out of range")?;
        let updated = sqlx::query(
            "UPDATE totp_credentials
             SET last_step = $2, last_used_at = NOW(), failures = 0, locked_until = NULL
             WHERE credential_id = $1 AND (last_step IS NULL OR last_step < $2)",
        )
        .bind(credential_id)
        .bind(step)
        .execute(executor)
        .await
        .context("Failed to record TOTP step")?;
        Ok(updated.rows_affected() == 1)
    }

    /// Seconds until the user's authenticator codes are accepted again, if they are locked.
    ///
    /// # Errors
    /// Returns an error if database query fails.
    pub async fn locked_for<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        user_id: Uuid,
    ) -> Result<Option<i64>> {
        sqlx::query_scalar(
            "SELECT ceil(extract(epoch FROM max(locked_until) - clock_timestamp()))::bigint
             FROM totp_credentials
             WHERE user_id = $1 AND confirmed_at IS NOT NULL AND locked_until > clock_timestamp()",
        )
        .bind(user_id)
        .fetch_one(executor)
        .await
        .context("Failed to read the TOTP lock")
    }

    /// Counts a wrong code. Every tenth in a row locks the credential: for an hour, then for
    /// four hours, then for a day each time. A six-digit code can be guessed by somebody who has
    /// the password and enough attempts, and the limits per window alone give them more every
    /// day; the lock leaves about ten a day.
    ///
    /// # Errors
    /// Returns an error if database update fails.
    pub async fn record_failure<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        credential_id: Uuid,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE totp_credentials SET failures = failures + 1,
                 locked_until = CASE WHEN (failures + 1) % 10 = 0 THEN clock_timestamp()
                     + CASE failures + 1 WHEN 10 THEN 1 WHEN 20 THEN 4 ELSE 24 END
                     * INTERVAL '1 hour' ELSE locked_until END
             WHERE credential_id = $1",
        )
        .bind(credential_id)
        .execute(executor)
        .await
        .context("Failed to count a wrong TOTP code")?;
        Ok(())
    }

    /// Hard deletes all TOTP credentials for a user.
    ///
    /// # Errors
    /// Returns an error if database execution fails.
    pub async fn disable_active_credentials(pool: &PgPool, user_id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await
            .context("Failed to delete TOTP credentials")?;
        Ok(())
    }

    /// Logs a TOTP audit action.
    ///
    /// # Errors
    /// Returns an error if database insertion fails.
    pub async fn log_audit<'a>(
        executor: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
        user_id: Uuid,
        credential_id: Option<Uuid>,
        action: &str,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            r"
            INSERT INTO totp_audit_log (user_id, credential_id, action, ip_address, user_agent)
            VALUES ($1, $2, $3, $4::inet, $5)
            ",
        )
        .bind(user_id)
        .bind(credential_id)
        .bind(action)
        .bind(ip)
        .bind(ua)
        .execute(executor)
        .await
        .context("Failed to write audit log")?;
        Ok(())
    }
}
