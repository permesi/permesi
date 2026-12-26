//! Reserve database capacity before account lookup; attach both locked slots only on enqueue.
//! The same transaction owns verifier, pending account write, sealed job and capacity assignment.
use super::{
    metrics::{EmailMetrics, Event},
    payload::{Identity, KeyRing, Purpose},
};
use anyhow::{Result, ensure};
use jiff_sqlx::Timestamp;
use sqlx::{PgConnection, Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;

/// Finished messages kept per account for diagnosis; older ones leave before the weekly purge.
const FINISHED_MAIL_PER_USER: i64 = 4;

#[derive(Clone, Debug)]
pub(crate) struct MailWriter {
    pub keys: Arc<KeyRing>,
    pub domain: String,
}
pub(crate) struct Slots {
    retained: i32,
    pending: i32,
}
impl Slots {
    pub(crate) async fn reserve(
        tx: &mut Transaction<'_, Postgres>,
        purpose: Purpose,
    ) -> Result<Self> {
        let (retained, pending) =
            sqlx::query_as("SELECT retained,pending FROM reserve_email_slots($1)")
                .bind(purpose == Purpose::PasswordReset)
                .fetch_one(&mut **tx)
                .await?;
        Ok(Self { retained, pending })
    }
    /// Bind the job to the exact persisted verifier and return the inserted job's ID.
    /// The caller holds the user lock, so one account's history is trimmed by one request at a time.
    pub(crate) async fn enqueue(
        self,
        tx: &mut Transaction<'_, Postgres>,
        writer: &MailWriter,
        cap: Capability<'_>,
    ) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let identity = Identity {
            purpose: cap.purpose,
            id,
            user: cap.user,
            revision: cap.revision,
            verifier: cap.id,
            recipient: cap.recipient.to_owned(),
            deadline_us: cap.deadline.to_jiff().as_microsecond(),
            message_id: format!("<{id}@{}>", writer.domain),
        };
        let (kid, sealed) = writer.keys.seal(&identity, cap.link)?;
        sqlx::query("INSERT INTO email_outbox(id,to_email,purpose,user_id,user_revision,verification_id,reset_id,deliver_by,message_id,key_id,sealed_payload) VALUES($1,$2,$10,$3,$4,CASE WHEN $10='verify_email' THEN $5 END,CASE WHEN $10='password_reset' THEN $5 END,$6,$7,$8,$9)")
            .bind(id).bind(cap.recipient).bind(cap.user).bind(cap.revision).bind(cap.id).bind(cap.deadline).bind(identity.message_id).bind(kid).bind(sealed).bind(cap.purpose.name()).execute(&mut **tx).await?;
        let assigned=sqlx::query("UPDATE email_outbox_slot SET holder=$1 WHERE holder IS NULL AND ((kind='retained' AND slot_no=$2) OR (kind='pending' AND slot_no=$3))").bind(id).bind(self.retained).bind(self.pending).execute(&mut **tx).await?;
        ensure!(
            assigned.rows_affected() == 2,
            "outbox slot assignment failed"
        );
        // Every message holds a retained slot until it is purged. Without this, asking for
        // mail to one address again and again would fill the queue for everyone.
        sqlx::query(
            "DELETE FROM email_outbox WHERE id IN (
                SELECT id FROM email_outbox WHERE user_id=$1 AND terminal_at IS NOT NULL
                ORDER BY terminal_at DESC,id OFFSET $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(cap.user)
        .bind(FINISHED_MAIL_PER_USER)
        .execute(&mut **tx)
        .await?;
        Ok(id)
    }
}
pub(crate) struct Capability<'a> {
    pub purpose: Purpose,
    pub user: Uuid,
    pub id: Uuid,
    pub revision: Uuid,
    pub recipient: &'a str,
    pub deadline: Timestamp,
    pub link: &'a str,
}

/// One queued job and the pending jobs cancelled in the same transaction.
pub(crate) struct EnqueueReceipt {
    pub job_id: Uuid,
    pub purpose: Purpose,
    pub cancelled: u64,
}

/// Records one committed enqueue and the pending jobs cancelled by the same transaction.
///
/// Call only after a positively acknowledged commit that really queued a job; no-op, cooldown
/// and rolled-back paths must not reach it. Correlation comes from the server-generated request
/// span's `request_id`. The event itself adds only fixed fields, including the worker's job ID.
pub(crate) fn record_committed(
    metrics: Option<&Arc<EmailMetrics>>,
    EnqueueReceipt {
        job_id,
        purpose,
        cancelled,
    }: EnqueueReceipt,
) {
    tracing::info!(%job_id, purpose = purpose.name(), cancelled, "email job enqueued");
    if let Some(metrics) = metrics {
        metrics.record(purpose, Event::Enqueued, 1);
        if cancelled > 0 {
            metrics.record(purpose, Event::Cancelled, cancelled);
        }
    }
}

/// While holding the user lock, revoke outstanding reset verifiers and only their pending jobs.
/// Returns the number of pending jobs cancelled; the caller counts them only after commit.
pub(crate) async fn retire_reset(
    connection: &mut PgConnection,
    user: Uuid,
) -> Result<u64, sqlx::Error> {
    let cancelled = sqlx::query(
        "WITH retired AS (
        UPDATE password_reset_tokens SET consumed_at=clock_timestamp()
        WHERE user_id=$1 AND consumed_at IS NULL
    ) UPDATE email_outbox e SET status='failed',outcome='cancelled'
      FROM password_reset_tokens t WHERE t.user_id=$1 AND e.user_id=t.user_id
      AND e.reset_id=t.id AND e.purpose='password_reset' AND e.status='pending'",
    )
    .bind(user)
    .execute(connection)
    .await?
    .rows_affected();
    Ok(cancelled)
}

/// Retires a user's verification authority and cancels jobs bound to those exact verifiers.
/// The caller holds the user lock in its transaction; the outbox trigger erases pending payloads
/// and releases their slots. Already-terminal jobs and other capabilities are not changed.
pub(crate) async fn retire_verification(
    connection: &mut PgConnection,
    user: Uuid,
) -> Result<u64, sqlx::Error> {
    let cancelled = sqlx::query(
        "WITH retired AS (
            UPDATE email_verification_tokens SET consumed_at=clock_timestamp()
            WHERE user_id=$1 AND consumed_at IS NULL
         )
         UPDATE email_outbox AS mail SET status='failed',outcome='cancelled'
         FROM email_verification_tokens AS verifier
         WHERE verifier.user_id=$1 AND mail.user_id=verifier.user_id
           AND mail.verification_id=verifier.id
           AND mail.purpose='verify_email' AND mail.status='pending'",
    )
    .bind(user)
    .execute(connection)
    .await?
    .rows_affected();
    Ok(cancelled)
}
