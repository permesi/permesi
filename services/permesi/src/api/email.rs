//! Account email delivery with durable PostgreSQL leases and no secret-bearing logs.
//!
//! Each replica has one sender for verification mail and one for password resets. Anyone can cause
//! verification mail, so a backlog of it must not delay a reset.
//!
//! Flow Overview: senders claim one row and commit, send under a network deadline, then acknowledge
//! only their live claim. No network call holds a database lock or pool connection.
//! Delivery is at least once across crashes; verification capabilities remain single-use.
//! Relay observations and committed outbox transitions are recorded independently.

mod compose;
mod config;
#[cfg(test)]
pub(crate) mod fixtures;
pub(crate) mod metrics;
pub(crate) mod notice;
pub(crate) mod payload;
pub(crate) mod producer;
mod storage;
#[cfg(test)]
mod tests;
mod transport;
use super::handlers::auth::operations::BeginDeadline;
use anyhow::Result;
pub use config::DeliveryConfig;
use metrics::{EmailMetrics, Event};
use payload::Purpose;
use rand::RngExt;
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
pub use transport::smoke::external_smtp_smoke;
use transport::{Failure, RelayFailure};

/// Secret-bearing outbox content has no Debug implementation and is never emitted to telemetry.
pub(super) struct EmailMessage {
    purpose: payload::Purpose,
    to_email: String,
    message_id: String,
    link: String,
}

#[derive(Clone, Copy, Debug)]
pub struct EmailWorkerConfig {
    poll_interval: Duration,
    batch_size: usize,
    backoff_base: Duration,
    backoff_max: Duration,
}

impl EmailWorkerConfig {
    /// Default worker config: 5s poll interval, 10 messages per batch,
    /// uncapped retries, and 5s->5m exponential backoff with jitter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            batch_size: 10,
            backoff_base: Duration::from_secs(5),
            backoff_max: Duration::from_mins(5),
        }
    }

    #[must_use]
    pub fn with_poll_interval_seconds(mut self, seconds: u64) -> Self {
        self.poll_interval = Duration::from_secs(seconds);
        self
    }

    #[must_use]
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size;
        self
    }

    #[must_use]
    pub fn with_backoff_base_seconds(mut self, seconds: u64) -> Self {
        self.backoff_base = Duration::from_secs(seconds);
        self
    }

    #[must_use]
    pub fn with_backoff_max_seconds(mut self, seconds: u64) -> Self {
        self.backoff_max = Duration::from_secs(seconds);
        self
    }

    #[must_use]
    pub fn normalize(self) -> Self {
        let poll_interval = if self.poll_interval.is_zero() {
            Duration::from_secs(1)
        } else {
            self.poll_interval
        };
        let batch_size = if self.batch_size == 0 {
            1
        } else {
            self.batch_size
        };
        let backoff_base = if self.backoff_base.is_zero() {
            Duration::from_secs(1)
        } else {
            self.backoff_base
        };
        let backoff_max = if self.backoff_max < backoff_base {
            backoff_base
        } else {
            self.backoff_max
        };
        Self {
            poll_interval,
            batch_size,
            backoff_base,
            backoff_max,
        }
    }

    #[must_use]
    pub fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    #[must_use]
    pub fn batch_size(&self) -> usize {
        self.batch_size
    }

    #[must_use]
    pub fn backoff_base(&self) -> Duration {
        self.backoff_base
    }

    #[must_use]
    pub fn backoff_max(&self) -> Duration {
        self.backoff_max
    }
}

impl Default for EmailWorkerConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Starts the sole SMTP worker with an independent sender per purpose, each with its own
/// connection and cooldown. Relay availability is independent of IAM readiness.
pub(crate) fn spawn_outbox_worker(
    pool: PgPool,
    delivery: DeliveryConfig,
    config: EmailWorkerConfig,
    keys: Arc<payload::KeyRing>,
    metrics: Arc<EmailMetrics>,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    let mut verification = transport::Sender::new(delivery.smtp.clone())?;
    let mut reset = transport::Sender::new(delivery.smtp.clone())?;
    let mut notice = transport::Sender::new(delivery.smtp.clone())?;
    Ok(tokio::spawn(async move {
        let batch = Batch {
            pool: &pool,
            delivery: &delivery,
            keys: &keys,
            config: &config,
            metrics: &metrics,
            cancel: &cancel,
        };
        // Cancel at any await, dropping the active attempt and the idle owner. If an
        // acknowledgement did not commit, the durable lease makes the same intent retryable.
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            _ = batch.run(&mut verification, Purpose::Verification) => {}
            _ = batch.run(&mut reset, Purpose::PasswordReset) => {}
            _ = batch.run(&mut notice, Purpose::SecurityNotice) => {}
        }
    }))
}

/// Says why the outbox could not be read or written, without the text of the error, which could
/// hold an address. One failure that the next poll recovers from is only a warning.
fn report_storage_failure(purpose: Purpose, failures: u32, error: &anyhow::Error) {
    let purpose = purpose.name();
    let reason = if let Some(deadline) = error.downcast_ref::<DeadlineExceeded>() {
        deadline.to_string()
    } else if let Some(deadline) = error.downcast_ref::<BeginDeadline>() {
        // It has the same limit as the whole step, and usually answers first.
        deadline.to_string()
    } else {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<sqlx::Error>())
            .map_or_else(
                || "not a database error".to_owned(),
                service_utils::database::safe_error_summary,
            )
    };
    if failures > 1 {
        tracing::error!(
            purpose,
            failures,
            reason,
            "email outbox storage unavailable"
        );
    } else {
        tracing::warn!(purpose, reason, "email outbox storage unavailable");
    }
}

/// Dependencies shared by the senders of one worker.
struct Batch<'a> {
    pool: &'a PgPool,
    delivery: &'a DeliveryConfig,
    keys: &'a payload::KeyRing,
    config: &'a EmailWorkerConfig,
    metrics: &'a EmailMetrics,
    cancel: &'a CancellationToken,
}

impl Batch<'_> {
    /// Send mail of one purpose until the caller drops this future.
    async fn run(
        &self,
        sender: &mut transport::Sender,
        purpose: Purpose,
    ) -> std::convert::Infallible {
        let mut failures = 0_u32;
        loop {
            let wait = match self.process(sender, purpose).await {
                Ok(cooldown) => {
                    failures = 0;
                    let pause = self.config.poll_interval();
                    cooldown.map_or(pause, |cooldown| cooldown.max(pause))
                }
                Err(error) => {
                    failures = failures.saturating_add(1);
                    report_storage_failure(purpose, failures, &error);
                    self.config.poll_interval()
                }
            };
            sender.wait(wait).await;
        }
    }

    /// Claim and process independently leased jobs without holding a database lock over SMTP.
    async fn process(
        &self,
        sender: &mut transport::Sender,
        purpose: Purpose,
    ) -> Result<Option<Duration>> {
        self.metrics.heartbeat(purpose);
        let expired = storage::maintain(self.pool, self.delivery).await?;
        for (purpose, count) in [
            (Purpose::Verification, expired.verification),
            (Purpose::PasswordReset, expired.password_reset),
            (Purpose::SecurityNotice, expired.security_notice),
        ] {
            self.metrics.record(purpose, Event::Expired, count);
        }
        for _ in 0..self.config.batch_size() {
            if self.cancel.is_cancelled() {
                break;
            }
            let Some(claim) = storage::claim(self.pool, self.delivery, purpose).await? else {
                break;
            };
            if claim.recovered {
                self.metrics.record(purpose, Event::LeaseRecovered, 1);
            }
            let message = self.compose(&claim);
            match storage::preflight(self.pool, self.delivery, &claim).await? {
                storage::Preflight::Ready => {}
                storage::Preflight::NotReady => continue,
                storage::Preflight::RetiredExpired => {
                    self.metrics.record(purpose, Event::Expired, 1);
                    continue;
                }
                storage::Preflight::RetiredCancelled => {
                    self.metrics.record(purpose, Event::Cancelled, 1);
                    continue;
                }
            }
            if self.cancel.is_cancelled() {
                break;
            }
            let result = match message {
                Ok(mail) => sender
                    .submit(mail, &claim, self.metrics)
                    .await
                    .map_err(Failure::from),
                Err(reason) => {
                    self.metrics.record(purpose, Event::LocalFailure, 1);
                    tracing::warn!(
                        job_id = %claim.identity.id, attempt_id = %claim.lease,
                        outcome = %reason, "email local delivery failure"
                    );
                    Err(reason)
                }
            };
            self.metrics.heartbeat(purpose);
            self.complete(&claim, result).await?;
            match result {
                Err(Failure::Relay(
                    RelayFailure::Operational
                    | RelayFailure::Authentication
                    | RelayFailure::Tls
                    | RelayFailure::Refused
                    | RelayFailure::Ambiguous,
                )) => return Ok(Some(Duration::from_secs(rand::rng().random_range(5..=60)))),
                Ok(())
                | Err(
                    Failure::Relay(RelayFailure::Transient | RelayFailure::Permanent)
                    | Failure::Quarantine
                    | Failure::MissingKey,
                ) => {}
            }
        }
        Ok(None)
    }

    /// Decode authenticated metadata once; unreadable work never reaches the relay.
    fn compose(&self, claim: &storage::Claim) -> Result<lettre::Message, Failure> {
        if !self.keys.contains(&claim.kid) {
            return Err(Failure::MissingKey);
        }
        self.keys
            .open(&claim.identity, &claim.kid, &claim.sealed)
            .and_then(|link| {
                compose::render(
                    &self.delivery.smtp.from,
                    &EmailMessage {
                        purpose: claim.identity.purpose,
                        to_email: claim.identity.recipient.clone(),
                        message_id: claim.identity.message_id.clone(),
                        link,
                    },
                )
            })
            .map_err(|_| Failure::Quarantine)
    }

    /// Report only a confirmed live-lease CAS as a durable effect.
    async fn complete(&self, claim: &storage::Claim, result: Result<(), Failure>) -> Result<()> {
        let updated =
            match storage::complete(self.pool, self.delivery, self.config, claim, result).await {
                Ok(updated) => updated,
                Err(error) => {
                    tracing::warn!(job_id = %claim.identity.id, attempt_id = %claim.lease,
                    outcome = "ack_unconfirmed", "email outbox acknowledgement");
                    return Err(error);
                }
            };
        if !updated {
            tracing::warn!(job_id = %claim.identity.id, attempt_id = %claim.lease,
                outcome = "claim_no_longer_live", "email outbox acknowledgement");
            return Ok(());
        }
        let purpose = claim.identity.purpose;
        match result {
            Ok(()) => {
                self.metrics.record(purpose, Event::DurableAccepted, 1);
                tracing::info!(job_id = %claim.identity.id, attempt_id = %claim.lease,
                    outcome = "smtp_accepted", "email outbox acknowledgement");
            }
            Err(Failure::Relay(RelayFailure::Permanent)) => {
                self.metrics.record(purpose, Event::PermanentFailure, 1);
            }
            Err(Failure::Quarantine) => {}
            Err(Failure::Relay(_) | Failure::MissingKey) => {
                self.metrics.record(purpose, Event::RetryScheduled, 1);
            }
        }
        Ok(())
    }
}

/// A SQL phase took longer than its limit. The text goes to the log and holds nothing else.
#[derive(Debug, thiserror::Error)]
#[error("email database deadline exceeded after {limit_ms} ms")]
struct DeadlineExceeded {
    limit_ms: u64,
}

/// Bounds each complete SQL phase including acquisition, lock waits and commit.
async fn bounded<T>(
    config: &DeliveryConfig,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let limit_ms = u64::try_from(config.database_timeout_ms)?;
    tokio::time::timeout(Duration::from_millis(limit_ms), operation)
        .await
        .map_err(|_| DeadlineExceeded { limit_ms })?
}

fn backoff_delay(attempt: u32, base: Duration, max: Duration) -> Duration {
    let shift = attempt.saturating_sub(1).min(31);
    let factor = 1u32 << shift;
    let delay = base.checked_mul(factor).unwrap_or(max);
    let capped = if delay > max { max } else { delay };
    jitter_delay(capped)
}

fn jitter_delay(delay: Duration) -> Duration {
    let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
    if delay_ms < 2 {
        return delay;
    }
    let half = delay_ms / 2;
    let jitter = rand::rng().random_range(0..=half);
    Duration::from_millis((half + jitter).max(1000))
}
