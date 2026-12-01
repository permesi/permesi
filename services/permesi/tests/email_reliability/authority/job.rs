//! Reads exact authority identity across worker transitions without rendering secret fields.
//!
//! Flow Overview: snapshot the issued intent, compare sealed bytes while pending, and
//! wait for a database-observed transition before moving the SMTP fixture.

use anyhow::{Context, Result, ensure};
use sqlx::{PgPool, Row as _};
use tokio::time::{Duration, interval, timeout};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) enum Purpose {
    Signup,
    Reset,
}

impl Purpose {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Signup => "verify_email",
            Self::Reset => "password_reset",
        }
    }

    pub(super) const fn link_path(self) -> &'static str {
        match self {
            Self::Signup => "/verify-email",
            Self::Reset => "/reset-password",
        }
    }
}

#[derive(PartialEq, Eq)]
struct Identity {
    id: Uuid,
    recipient: String,
    verifier: Uuid,
    revision: Uuid,
    hash: Vec<u8>,
    expires: String,
    deadline: String,
    message_id: String,
}

pub(super) struct Job {
    identity: Identity,
    pub(super) attempts: i64,
    pub(super) claim: Option<Uuid>,
    sealed: Option<Vec<u8>>,
    key_id: Option<String>,
    pub(super) live: bool,
    pub(super) authority: Verifier,
    pub(super) pending: bool,
    pub(super) deferred: bool,
    pub(super) outcome: Option<String>,
    links: PendingLinks,
}

pub(super) struct Verifier {
    pub(super) expired: bool,
    pub(super) consumed: bool,
    pub(super) active: bool,
}

struct PendingLinks {
    slot_held: bool,
    linked: bool,
}

impl Job {
    pub(super) const fn id(&self) -> Uuid {
        self.identity.id
    }

    pub(super) const fn verifier(&self) -> Uuid {
        self.identity.verifier
    }

    pub(super) fn hash(&self) -> &[u8] {
        &self.identity.hash
    }

    pub(super) fn message_id(&self) -> &str {
        &self.identity.message_id
    }

    /// Stable identity includes envelope recipient, original verifier deadline and message ID.
    pub(super) fn same(&self, original: &Self) -> Result<()> {
        ensure!(
            self.identity == original.identity,
            "Original job, recipient, verifier, expiry or Message-ID changed"
        );
        Ok(())
    }

    /// An observed refusal must retain the exact protected payload, not merely a due row.
    pub(super) fn pending_same(&self, original: &Self) -> Result<()> {
        self.same(original)?;
        ensure!(
            self.pending
                && self.live
                && self.links.linked
                && self.links.slot_held
                && self.identity.expires == self.identity.deadline
                && self.identity.hash.len() == 32
                && self.sealed.is_some()
                && self.sealed == original.sealed
                && self.key_id.is_some()
                && self.key_id == original.key_id,
            "Live original intent or its sealed payload was not preserved"
        );
        Ok(())
    }

    /// A terminal job retains its audit identity, but holds neither authority nor a pending slot.
    pub(super) fn retired(&self, original: &Self, outcome: &str) -> Result<()> {
        self.same(original)?;
        ensure!(
            self.outcome.as_deref() == Some(outcome)
                && !self.pending
                && !self.live
                && !self.links.linked
                && !self.links.slot_held
                && self.sealed.is_none()
                && self.key_id.is_none()
                && self.claim.is_none(),
            "Terminal transition left protected authority or the wrong disposition"
        );
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Booking<'a> {
    pub(super) pool: &'a PgPool,
    pub(super) email: &'a str,
    pub(super) purpose: Purpose,
}

impl Booking<'_> {
    /// Join by isolated fixture user so erased links cannot prevent reading terminal history.
    pub(super) async fn observe(self) -> Result<Job> {
        let rows = sqlx::query(
            "SELECT e.id,e.to_email::text AS recipient,v.id AS verifier,e.user_revision AS revision,
                    v.token_hash AS hash,v.expires_at::text AS expires,e.deliver_by::text AS deadline,
                    e.message_id,e.attempts,e.claim_id AS claim,e.sealed_payload AS sealed,e.key_id,
                    EXISTS(SELECT FROM email_live_capability l WHERE l.id=e.id) AS live,
                    v.expires_at<=clock_timestamp() AND e.deliver_by<=clock_timestamp() AS expired,
                    v.consumed_at IS NOT NULL AS consumed,u.status='active' AS active,
                    e.status='pending' AS pending,e.next_attempt_at>clock_timestamp() AS deferred,
                    e.outcome,COALESCE(COALESCE(e.reset_id,e.verification_id)=v.id,false) AS linked,
                    EXISTS(SELECT FROM email_outbox_slot s WHERE s.kind='pending' AND s.holder=e.id)
                        AS slot_held
             FROM email_outbox e JOIN users u ON u.id=e.user_id
             JOIN LATERAL (
                 SELECT id,token_hash,expires_at,consumed_at FROM email_verification_tokens
                     WHERE user_id=u.id AND e.purpose='verify_email'
                 UNION ALL
                 SELECT id,token_hash,expires_at,consumed_at FROM password_reset_tokens
                     WHERE user_id=u.id AND e.purpose='password_reset'
             ) v ON true
             WHERE u.email=$1 AND e.to_email=u.email AND e.purpose=$2",
        )
        .bind(self.email)
        .bind(self.purpose.name())
        .fetch_all(self.pool)
        .await
        .map_err(|_| anyhow::anyhow!("Cannot read isolated outbox authority"))?;
        let [row]: [_; 1] = rows.try_into().map_err(|_| {
            anyhow::anyhow!("Expected exactly one issued job and verifier for the purpose")
        })?;
        Ok(Job {
            identity: Identity {
                id: row.try_get("id")?,
                recipient: row.try_get("recipient")?,
                verifier: row.try_get("verifier")?,
                revision: row.try_get("revision")?,
                hash: row.try_get("hash")?,
                expires: row.try_get("expires")?,
                deadline: row.try_get("deadline")?,
                message_id: row.try_get("message_id")?,
            },
            attempts: row.try_get("attempts")?,
            claim: row.try_get("claim")?,
            sealed: row.try_get("sealed")?,
            key_id: row.try_get("key_id")?,
            live: row.try_get("live")?,
            authority: Verifier {
                expired: row.try_get("expired")?,
                consumed: row.try_get("consumed")?,
                active: row.try_get("active")?,
            },
            pending: row.try_get("pending")?,
            deferred: row.try_get("deferred")?,
            outcome: row.try_get("outcome")?,
            links: PendingLinks {
                slot_held: row.try_get("slot_held")?,
                linked: row.try_get("linked")?,
            },
        })
    }

    /// Poll only the durable state; the deadline is a circuit breaker, not a synchronization step.
    pub(super) async fn until(self, test: impl Fn(&Job) -> Result<bool>) -> Result<Job> {
        timeout(Duration::from_secs(80), async {
            let mut timer = interval(Duration::from_millis(50));
            loop {
                timer.tick().await;
                let job = self.observe().await?;
                if test(&job)? {
                    return Ok(job);
                }
            }
        })
        .await
        .context("Original authority did not reach its expected durable barrier")?
    }

    /// Test-only schedule adjustment after observing a real negative and an unclaimed live row.
    /// The optional historical count does not fabricate the negative or a later SMTP attempt.
    pub(super) async fn make_due(self, job: &Job, historical_attempts: Option<i64>) -> Result<()> {
        let result = sqlx::query(
            "UPDATE email_outbox SET next_attempt_at=clock_timestamp(),attempts=COALESCE($2,attempts)
             WHERE id=$1 AND status='pending' AND claim_id IS NULL AND attempts=$3",
        )
        .bind(job.id())
        .bind(historical_attempts)
        .bind(job.attempts)
        .execute(self.pool)
        .await
        .map_err(|_| anyhow::anyhow!("Cannot make isolated retry due"))?;
        ensure!(
            result.rows_affected() == 1,
            "Retry lost original idle fence"
        );
        Ok(())
    }
}
