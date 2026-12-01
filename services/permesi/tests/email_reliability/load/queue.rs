//! Exact outbox observations for the load witness, read through the assertion pool.
//!
//! Rows are matched to the synthetic recipients the workload created, so the
//! witness compares identity (job, verifier, token digest, Message-ID, expiry)
//! before and after recovery instead of trusting aggregate counts. Raw values stay
//! in memory; only counts and one digest over them leave this module.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use std::{collections::HashSet, time::Duration};
use tokio::time::{interval, timeout};
use uuid::Uuid;

/// One synthetic signup's job and verifier as PostgreSQL sees them now.
pub(super) struct Row {
    pub(super) email: String,
    pub(super) message_id: String,
    job: Uuid,
    verifier: Uuid,
    hash: Vec<u8>,
    expires: String,
    deliver_by: String,
    stage: Stage,
    pub(super) attempts: i64,
    pub(super) token_live: bool,
    pub(super) delivered_in_validity: bool,
    pub(super) remaining_seconds: f64,
}

/// Where a job is: live and unsent, acknowledged by the relay, or anything else.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Pending,
    Sent,
    Other,
}

impl Row {
    pub(super) fn is_pending(&self) -> bool {
        self.stage == Stage::Pending
    }

    pub(super) fn is_sent(&self) -> bool {
        self.stage == Stage::Sent
    }

    /// The stable facts a recovery must not change: no replacement, no new token, no new Message-ID.
    pub(super) fn same_identity(&self, earlier: &Self) -> bool {
        self.job == earlier.job
            && self.verifier == earlier.verifier
            && self.hash == earlier.hash
            && self.expires == earlier.expires
            && self.deliver_by == earlier.deliver_by
            && self.message_id == earlier.message_id
            && self.email == earlier.email
    }
}

/// Reads exactly one job per recipient, ordered by job id; a missing or extra row is an error.
pub(super) async fn rows(pool: &PgPool, recipients: &[String]) -> Result<Vec<Row>> {
    let found = sqlx::query(
        "SELECT u.email::text AS email, e.id AS job, v.id AS verifier, v.token_hash AS hash,
                e.message_id, v.expires_at::text AS expires, e.deliver_by::text AS deliver_by,
                e.attempts,
                CASE WHEN e.status = 'pending' AND e.sealed_payload IS NOT NULL
                          AND e.verification_id = v.id AND u.status = 'pending_verification' THEN 'pending'
                     WHEN e.status = 'sent' AND e.outcome = 'smtp_accepted' AND e.sealed_payload IS NULL
                          AND e.claim_id IS NULL THEN 'sent'
                     ELSE 'other' END AS stage,
                (v.consumed_at IS NULL AND v.expires_at > clock_timestamp()) AS token_live,
                COALESCE(e.terminal_at < LEAST(e.deliver_by, v.expires_at), false) AS in_validity,
                extract(epoch FROM v.expires_at - clock_timestamp())::float8 AS remaining
         FROM email_outbox e
         JOIN users u ON u.id = e.user_id AND e.to_email = u.email
         JOIN email_verification_tokens v ON v.user_id = u.id
         WHERE e.purpose = 'verify_email' AND u.email = ANY($1::citext[])
         ORDER BY e.id",
    )
    .bind(recipients)
    .fetch_all(pool)
    .await
    .context("Cannot read the synthetic jobs")?;
    anyhow::ensure!(
        found.len() == recipients.len(),
        "Expected exactly one job and verifier per synthetic signup"
    );
    found
        .iter()
        .map(|row| {
            Ok(Row {
                email: row.try_get("email")?,
                message_id: row.try_get("message_id")?,
                job: row.try_get("job")?,
                verifier: row.try_get("verifier")?,
                hash: row.try_get("hash")?,
                expires: row.try_get("expires")?,
                deliver_by: row.try_get("deliver_by")?,
                stage: match row.try_get::<&str, _>("stage")? {
                    "pending" => Stage::Pending,
                    "sent" => Stage::Sent,
                    _ => Stage::Other,
                },
                attempts: row.try_get("attempts")?,
                token_live: row.try_get("token_live")?,
                delivered_in_validity: row.try_get("in_validity")?,
                remaining_seconds: row.try_get("remaining")?,
            })
        })
        .collect()
}

/// One digest over the identity facts of every row, so a report can name the set without leaking it.
pub(super) fn identity_digest(rows: &[Row]) -> String {
    let mut digest = Sha256::new();
    for row in rows {
        digest.update(row.job.as_bytes());
        digest.update(row.verifier.as_bytes());
        digest.update(&row.hash);
        digest.update(row.message_id.as_bytes());
        digest.update(row.expires.as_bytes());
    }
    super::report::hex(&digest.finalize())
}

/// Every job, verifier, token digest, Message-ID and recipient is unique within the set.
pub(super) fn distinct(rows: &[Row]) -> bool {
    let jobs: HashSet<_> = rows.iter().map(|r| r.job).collect();
    let verifiers: HashSet<_> = rows.iter().map(|r| r.verifier).collect();
    let hashes: HashSet<_> = rows.iter().map(|r| &r.hash).collect();
    let ids: HashSet<_> = rows.iter().map(|r| &r.message_id).collect();
    let emails: HashSet<_> = rows.iter().map(|r| &r.email).collect();
    [
        jobs.len(),
        verifiers.len(),
        hashes.len(),
        ids.len(),
        emails.len(),
    ]
    .iter()
    .all(|&n| n == rows.len())
}

/// Whole-table stage counts: where every job is, regardless of who created it.
pub(super) struct Counts {
    pub(super) pending: i64,
    pub(super) sent: i64,
    pub(super) failed: i64,
    pub(super) leased: i64,
    pub(super) attempts_total: i64,
    pub(super) attempts_max: i64,
}

impl Counts {
    pub(super) fn json(&self) -> Value {
        json!({
            "pending": self.pending, "sent": self.sent, "failed": self.failed,
            "live_leases": self.leased, "attempts_total": self.attempts_total,
            "attempts_max_per_job": self.attempts_max,
        })
    }
}

pub(super) async fn counts(pool: &PgPool) -> Result<Counts> {
    let row = sqlx::query(
        "SELECT (count(*) FILTER (WHERE status = 'pending'))::bigint AS pending,
                (count(*) FILTER (WHERE status = 'sent'))::bigint AS sent,
                (count(*) FILTER (WHERE status = 'failed'))::bigint AS failed,
                (count(*) FILTER (WHERE claim_expires_at > clock_timestamp()))::bigint AS leased,
                COALESCE(sum(attempts), 0)::bigint AS attempts_total,
                COALESCE(max(attempts), 0)::bigint AS attempts_max
         FROM email_outbox",
    )
    .fetch_one(pool)
    .await
    .context("Cannot count outbox stages")?;
    Ok(Counts {
        pending: row.try_get("pending")?,
        sent: row.try_get("sent")?,
        failed: row.try_get("failed")?,
        leased: row.try_get("leased")?,
        attempts_total: row.try_get("attempts_total")?,
        attempts_max: row.try_get("attempts_max")?,
    })
}

/// Blocks on an observed outbox state with a deadline; there is no fixed sleep to tune.
pub(super) async fn wait(
    pool: &PgPool,
    budget: Duration,
    reached: impl Fn(&Counts) -> bool,
) -> Result<Counts> {
    timeout(budget, async {
        let mut ticks = interval(Duration::from_millis(200));
        loop {
            ticks.tick().await;
            let current = counts(pool).await?;
            if reached(&current) {
                return Ok(current);
            }
        }
    })
    .await
    .context("Outbox did not reach the awaited state within its budget")?
}
