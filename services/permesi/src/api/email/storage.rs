//! Fence sealed outbox work against its exact live lease and capability.
//!
//! Flow Overview: claim, preflight and maintenance expose observations only after commit.
//! SMTP runs outside those transactions; completion is a separate live-lease CAS.
use super::{
    DeliveryConfig, EmailWorkerConfig,
    payload::{Identity, Purpose},
};
use anyhow::{Context, Result};
use sqlx::{PgPool, Row};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub(super) struct Claim {
    pub identity: Identity,
    pub lease: Uuid,
    pub attempts: i64,
    pub kid: String,
    pub sealed: Vec<u8>,
    /// Age on the database clock when the lease was assigned.
    pub queue_age: Duration,
    /// Monotonic point captured on receipt of the database sample, before commit.
    pub claimed_at: Instant,
    /// The replaced claim was still present but its lease had expired.
    pub recovered: bool,
}

/// The result of a positively acknowledged preflight transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Preflight {
    Ready,
    NotReady,
    RetiredExpired,
    RetiredCancelled,
}

/// Worker-observed expiry transitions, excluding purges and external maintenance.
pub(super) struct ExpiredCounts {
    pub verification: u64,
    pub password_reset: u64,
    pub security_notice: u64,
}

/// Run a bounded maintenance pass and expose its tallies only after commit.
pub(super) async fn maintain(pool: &PgPool, delivery: &DeliveryConfig) -> Result<ExpiredCounts> {
    super::bounded(delivery, async {
        let mut tx =
            crate::api::handlers::auth::operations::begin(pool, delivery.database_timeout_ms)
                .await?;
        let (verification, password_reset, security_notice): (i64, i64, i64) = sqlx::query_as(
            "SELECT verification, password_reset, security_notice FROM public.maintain_email_outbox()",
        )
        .fetch_one(&mut *tx)
        .await?;
        let counts = ExpiredCounts {
            verification: u64::try_from(verification)?,
            password_reset: u64::try_from(password_reset)?,
            security_notice: u64::try_from(security_notice)?,
        };
        tx.commit().await?;
        Ok(counts)
    })
    .await
}
/// Leases the job of this purpose that is due longest; every other purpose has its own sender.
/// A lost commit acknowledgement cannot authorize a send.
/// PostgreSQL indexes the later of retry and lease expiry and ignores a null lease.
/// A single statement cutoff lets an idle poll stop before the first future entry.
pub(super) async fn claim(
    pool: &PgPool,
    delivery: &DeliveryConfig,
    purpose: Purpose,
) -> Result<Option<Claim>> {
    super::bounded(delivery,async {
        let mut tx=crate::api::handlers::auth::operations::begin(pool,delivery.database_timeout_ms).await?;
        let lease=Uuid::new_v4();
        let row=sqlx::query(
            "WITH candidate AS (
                 SELECT id,claim_id IS NOT NULL AS recovered
                 FROM email_outbox
                 WHERE status='pending' AND purpose=$3
                   AND greatest(next_attempt_at,claim_expires_at)<=statement_timestamp()
                 ORDER BY greatest(next_attempt_at,claim_expires_at),id
                 LIMIT 1 FOR UPDATE SKIP LOCKED
             )
             UPDATE email_outbox e SET
                 claim_id=$1,claim_expires_at=clock_timestamp()+$2*INTERVAL '1 second',
                 attempts=CASE WHEN attempts<9223372036854775807 THEN attempts+1 ELSE attempts END
             FROM candidate WHERE e.id=candidate.id
             RETURNING e.id,e.user_id,e.user_revision,
                 COALESCE(e.verification_id,e.reset_id,e.id) AS verifier,e.to_email::text,e.message_id,
                 (extract(epoch FROM e.deliver_by)*1000000)::bigint AS deadline,
                 e.attempts,e.key_id,e.sealed_payload,candidate.recovered,
                 least(9223372036854775807, greatest(0,
                     (extract(epoch FROM clock_timestamp())-extract(epoch FROM e.created_at))*1000000
                 ))::bigint AS age_us",
        )
        .bind(lease)
        .bind(delivery.lease_seconds)
        .bind(purpose.name())
        .fetch_optional(&mut *tx)
        .await?;
        let claimed_at = Instant::now();
        let claim = row.map(|r| {
            anyhow::Ok(Claim {
                identity: Identity {
                    purpose,id:r.try_get("id")?,user:r.try_get("user_id")?,
                    revision:r.try_get("user_revision")?,verifier:r.try_get("verifier")?,
                    recipient:r.try_get("to_email")?,message_id:r.try_get("message_id")?,
                    deadline_us:r.try_get("deadline")?,
                },
                lease,attempts:r.try_get("attempts")?,kid:r.try_get("key_id")?,
                sealed:r.try_get("sealed_payload")?,
                queue_age: Duration::from_micros(u64::try_from(r.try_get::<i64,_>("age_us")?)?),
                claimed_at,recovered:r.try_get("recovered")?,
            })
        }).transpose()?;
        tx.commit().await?;
        Ok(claim)
    }).await
}
/// Deadline and authority are checked on the database clock after composition. A short lease
/// is not an expired token. Final SQL can retire revoked/expired work without an SMTP call.
pub(super) async fn preflight(pool: &PgPool, d: &DeliveryConfig, c: &Claim) -> Result<Preflight> {
    super::bounded(d,async {
      let budget_ms=i64::try_from(d.smtp.timeout.as_millis())? + d.database_timeout_ms + 1000;
      let mut tx=crate::api::handlers::auth::operations::begin(pool,d.database_timeout_ms).await?;
      let row=sqlx::query("SELECT EXISTS(SELECT FROM email_live_capability v WHERE v.id=e.id) AS live, deliver_by<=clock_timestamp() OR EXISTS(SELECT FROM email_verification_tokens t WHERE t.id=e.verification_id AND t.expires_at<=clock_timestamp()) OR EXISTS(SELECT FROM password_reset_tokens t WHERE t.id=e.reset_id AND t.expires_at<=clock_timestamp()) AS expired,claim_expires_at>clock_timestamp()+$3*INTERVAL '1 millisecond' AS budget FROM email_outbox e WHERE e.id=$1 AND e.status='pending' AND e.claim_id=$2 AND e.claim_expires_at>clock_timestamp() AND e.purpose=$12 AND COALESCE(e.verification_id,e.reset_id,e.id)=$4 AND e.user_id=$5 AND e.user_revision=$6 AND e.to_email::text=$7 AND e.message_id=$8 AND (extract(epoch FROM e.deliver_by)*1000000)::bigint=$9 AND e.key_id=$10 AND e.sealed_payload=$11 FOR UPDATE").bind(c.identity.id).bind(c.lease).bind(budget_ms).bind(c.identity.verifier).bind(c.identity.user).bind(c.identity.revision).bind(&c.identity.recipient).bind(&c.identity.message_id).bind(c.identity.deadline_us).bind(&c.kid).bind(&c.sealed).bind(c.identity.purpose.name()).fetch_optional(&mut *tx).await?;
      let outcome = match row {
          None => Preflight::NotReady,
          Some(row) if row.try_get::<bool, _>("live")? && d.permits_recipient(c.identity.purpose, &c.identity.recipient) => {
              if row.try_get("budget")? { Preflight::Ready } else { Preflight::NotReady }
          }
          Some(row) => {
              let (code, retired) = if row.try_get::<bool, _>("expired")? {
                  ("expired", Preflight::RetiredExpired)
              } else {
                  ("cancelled", Preflight::RetiredCancelled)
              };
              let updated = sqlx::query(
                  "UPDATE email_outbox SET status='failed',outcome=$3
                   WHERE id=$1 AND claim_id=$2 AND status='pending' AND claim_expires_at>clock_timestamp()",
              )
              .bind(c.identity.id)
              .bind(c.lease)
              .bind(code)
              .execute(&mut *tx)
              .await?;
              if updated.rows_affected() == 1 { retired } else { Preflight::NotReady }
          }
      };
      tx.commit().await?;
      Ok(outcome)
    }).await
}
/// Settle only the live owner. A definitive permanent refusal erases the payload in the
/// same statement as acceptance would. A retry preserves its original authority.
pub(super) async fn complete(
    pool: &PgPool,
    d: &DeliveryConfig,
    config: &EmailWorkerConfig,
    c: &Claim,
    outcome: Result<(), super::transport::Failure>,
) -> Result<bool> {
    use super::transport::{Failure, RelayFailure};

    let terminal = match outcome {
        Ok(()) => Some("smtp_accepted"),
        Err(Failure::Relay(RelayFailure::Permanent)) => Some("smtp_rejected"),
        Err(_) => None,
    };
    let delay = i64::try_from(
        super::backoff_delay(
            u32::try_from(c.attempts).unwrap_or(u32::MAX),
            config.backoff_base(),
            config.backoff_max(),
        )
        .as_millis(),
    )
    .context("invalid backoff")?;
    super::bounded(d, async {
        let mut tx = crate::api::handlers::auth::operations::begin(pool, d.database_timeout_ms).await?;
        let row = sqlx::query(
            "UPDATE email_outbox SET status = CASE $3::text
                 WHEN 'smtp_accepted' THEN 'sent'::email_outbox_status
                 WHEN 'smtp_rejected' THEN 'failed'::email_outbox_status ELSE status END,
             outcome=$3, claim_id=NULL, claim_expires_at=NULL,
             next_attempt_at=CASE WHEN $5 THEN deliver_by ELSE clock_timestamp()+$4*INTERVAL '1 millisecond' END
             WHERE id=$1 AND claim_id=$2 AND status='pending' AND claim_expires_at>clock_timestamp()",
        )
        .bind(c.identity.id)
        .bind(c.lease)
        .bind(terminal)
        .bind(delay)
        .bind(outcome == Err(Failure::Quarantine))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.rows_affected() == 1)
    })
    .await
}
