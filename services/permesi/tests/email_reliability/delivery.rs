//! SQL observations of the original outbox job and verifier across SMTP stages.

use anyhow::{Result, ensure};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

pub(super) struct Delivery {
    job: Uuid,
    verifier: Uuid,
    pub(super) hash: Vec<u8>,
    expires: String,
    deliver_by: String,
    pub(super) message_id: String,
    pub(super) attempts: i64,
    pub(super) claim: Option<Uuid>,
    live_claim: Option<Uuid>,
    pending: bool,
    pub(super) sent: bool,
    pub(super) activated: bool,
}

impl Delivery {
    /// Compares stable facts without printing a hash, address, or message ID.
    pub(super) fn assert_same(&self, original: &Self) -> Result<()> {
        ensure!(
            self.job == original.job
                && self.verifier == original.verifier
                && self.hash == original.hash
                && self.expires == original.expires
                && self.deliver_by == original.deliver_by
                && self.message_id == original.message_id,
            "Original job, verifier, digest, expiry or Message-ID changed"
        );
        Ok(())
    }

    /// Qualifies only a pending record with its original non-consumed authority.
    pub(super) fn is_pending(&self) -> bool {
        self.pending && self.hash.len() == 32 && self.expires == self.deliver_by
    }

    /// No RCPT or unacknowledged DATA may erase or complete the pending claim.
    pub(super) fn assert_held(&self, original: &Self, claim: Uuid) -> Result<()> {
        self.assert_same(original)?;
        ensure!(
            self.is_pending() && self.live_claim == Some(claim) && self.claim == Some(claim),
            "Original job did not remain pending under its live lease before SMTP acknowledgement"
        );
        Ok(())
    }
}

/// Reads exact job and verifier cardinality throughout; acceptance clears the outbox verifier FK.
pub(super) async fn observe(pool: &PgPool, email: &str) -> Result<Delivery> {
    let rows = sqlx::query(
        "SELECT e.id AS job, v.id AS verifier, v.token_hash AS hash, v.expires_at::text AS expires,
                e.deliver_by::text AS deliver_by, e.message_id, e.attempts, e.claim_id AS claim,
                CASE WHEN e.claim_expires_at > clock_timestamp() THEN e.claim_id END AS live_claim,
                (e.status='pending' AND e.sealed_payload IS NOT NULL AND e.verification_id=v.id
                 AND u.status='pending_verification' AND v.consumed_at IS NULL
                 AND v.expires_at > clock_timestamp()) AS pending,
                (e.status='sent' AND e.outcome='smtp_accepted' AND e.sealed_payload IS NULL
                 AND e.claim_id IS NULL) AS sent,
                (u.status='active' AND u.email_verified_at IS NOT NULL
                 AND COALESCE(v.consumed_at < v.expires_at, false)) AS activated
         FROM email_outbox e JOIN users u ON u.id=e.user_id
         JOIN email_verification_tokens v ON u.id=v.user_id
         WHERE u.email=$1 AND e.to_email=u.email AND e.purpose='verify_email'",
    )
    .bind(email)
    .fetch_all(pool)
    .await
    .map_err(|_| anyhow::anyhow!("Cannot observe owned outbox state"))?;
    let [row]: [_; 1] = rows.try_into().map_err(|_| {
        anyhow::anyhow!("Expected exactly one original verification job and verifier")
    })?;
    Ok(Delivery {
        job: row.try_get("job")?,
        verifier: row.try_get("verifier")?,
        hash: row.try_get("hash")?,
        expires: row.try_get("expires")?,
        deliver_by: row.try_get("deliver_by")?,
        message_id: row.try_get("message_id")?,
        attempts: row.try_get("attempts")?,
        claim: row.try_get("claim")?,
        live_claim: row.try_get("live_claim")?,
        pending: row.try_get("pending")?,
        sent: row.try_get("sent")?,
        activated: row.try_get("activated")?,
    })
}
