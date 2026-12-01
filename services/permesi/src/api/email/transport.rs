//! The worker owns one SMTP session at most. A deadline-bound attempt takes that session,
//! establishes the configured TLS policy on new connections, and returns the session only
//! after a positive final DATA reply. Dropping the attempt or idle owner closes the socket.
//! Command scope determines the disposition. Provider text never leaves lettre.
pub(super) mod smoke;
mod transaction;

use super::{
    config::{Security, SmtpSettings},
    metrics::{AttemptOutcome, AttemptTiming, EmailMetrics},
    storage::Claim,
};
use anyhow::{Result, anyhow};
use lettre::{
    Message,
    transport::smtp::{
        authentication::DEFAULT_MECHANISMS,
        client::{AsyncSmtpConnection, CertificateStore, TlsParameters},
        extension::ClientId,
    },
};
use std::time::{Duration, Instant as MonotonicInstant};
use tokio::time::{self, Instant};

const IDLE_LIFETIME: Duration = Duration::from_secs(60);

/// Fixed attempt disposition; provider text, including forwarding suggestions, never leaves lettre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum Failure {
    #[error(transparent)]
    Relay(#[from] RelayFailure),
    #[error("email_key_unavailable")]
    MissingKey,
    #[error("email_envelope_quarantined")]
    Quarantine,
}

/// Only results observable through a real SMTP invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum RelayFailure {
    #[error("smtp_transient")]
    Transient,
    #[error("smtp_operational")]
    Operational,
    #[error("smtp_authentication_failure")]
    Authentication,
    #[error("smtp_tls_failure")]
    Tls,
    #[error("smtp_refused_scope_unknown")]
    Refused,
    #[error("smtp_permanent_rejection")]
    Permanent,
    #[error("smtp_ambiguous")]
    Ambiguous,
}
impl RelayFailure {
    /// Before DATA, losing the connection cannot mean the relay accepted the message.
    fn before_body(e: &lettre::transport::smtp::Error) -> Self {
        match e.status().map(u16::from) {
            Some(421) => Self::Operational,
            Some(400..=499) => Self::Transient,
            Some(530 | 534 | 535 | 538) => Self::Authentication,
            Some(500..=599) => Self::Refused,
            _ if e.is_tls() => Self::Tls,
            _ => {
                // Tokio TLS handshakes may wrap rustls in an I/O error.
                let mut cause = std::error::Error::source(e);
                while let Some(err) = cause {
                    if err
                        .downcast_ref::<std::io::Error>()
                        .and_then(std::io::Error::get_ref)
                        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
                    {
                        return Self::Tls;
                    }
                    cause = err.source();
                }
                Self::Operational
            }
        }
    }
}

/// Constructed only on first poll; dropping it before a relay result records interruption.
struct Attempt<'a> {
    claim: &'a Claim,
    metrics: &'a EmailMetrics,
    started: MonotonicInstant,
    outcome: AttemptOutcome,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.metrics.attempt(
            self.claim.identity.purpose,
            self.outcome,
            AttemptTiming {
                age_at_start: self.claim.queue_age.saturating_add(
                    self.started
                        .saturating_duration_since(self.claim.claimed_at),
                ),
                elapsed: self.started.elapsed(),
            },
        );
        let job_id = self.claim.identity.id;
        let attempt_id = self.claim.lease;
        let outcome = match self.outcome {
            AttemptOutcome::Accepted => {
                tracing::info!(%job_id, %attempt_id, outcome = "smtp_final_reply_positive", "email delivery attempt");
                return;
            }
            AttemptOutcome::Permanent => "smtp_permanent_rejection",
            AttemptOutcome::Transient => "smtp_transient",
            AttemptOutcome::UnknownScopeRejection => "smtp_refused_scope_unknown",
            AttemptOutcome::Ambiguous => "smtp_ambiguous",
            AttemptOutcome::Tls => "smtp_tls_failure",
            AttemptOutcome::Authentication => "smtp_authentication_failure",
            AttemptOutcome::Operational => "smtp_operational",
            AttemptOutcome::Interrupted => "smtp_interrupted",
        };
        tracing::warn!(%job_id, %attempt_id, outcome, "email delivery attempt");
    }
}
enum SecurityMode {
    Local,
    Implicit(TlsParameters),
    StartTls(TlsParameters),
}

pub(super) struct Sender {
    settings: SmtpSettings,
    security: SecurityMode,
    idle: Option<AsyncSmtpConnection>,
    expires_at: Instant,
}
impl Sender {
    /// Prepares strict TLS settings without contacting the relay.
    pub(super) fn new(settings: SmtpSettings) -> Result<Self> {
        let tls = || {
            let mut builder = TlsParameters::builder(settings.host.clone())
                .certificate_store(CertificateStore::WebpkiRoots);
            if let Some(cert) = settings.ca.clone() {
                builder = builder.add_root_certificate(cert);
            }
            builder
                .build_rustls()
                .map_err(|_| anyhow!("invalid SMTP TLS parameters"))
        };
        let security = match settings.security {
            Security::Local => SecurityMode::Local,
            Security::Implicit => SecurityMode::Implicit(tls()?),
            Security::StartTls => SecurityMode::StartTls(tls()?),
        };
        Ok(Self {
            settings,
            security,
            idle: None,
            expires_at: Instant::now(),
        })
    }

    /// On STARTTLS, lettre upgrades the socket and issues EHLO again before we can authenticate.
    async fn connect(&self) -> Result<AsyncSmtpConnection, RelayFailure> {
        let hello = ClientId::default();
        let implicit = match &self.security {
            SecurityMode::Implicit(params) => Some(params.clone()),
            SecurityMode::Local | SecurityMode::StartTls(_) => None,
        };
        let mut connection = AsyncSmtpConnection::connect_tokio1(
            (self.settings.host.as_str(), self.settings.port),
            Some(self.settings.timeout),
            &hello,
            implicit,
            None,
        )
        .await
        .map_err(|err| RelayFailure::before_body(&err))?;
        if let SecurityMode::StartTls(params) = &self.security {
            if !connection.can_starttls() {
                return Err(RelayFailure::Tls);
            }
            connection
                .starttls(params.clone(), &hello)
                .await
                .map_err(|_| RelayFailure::Tls)?;
        }
        if connection.is_encrypted()
            && let Some(credentials) = self.settings.credentials()
        {
            let reply = connection
                .auth(DEFAULT_MECHANISMS, credentials)
                .await
                .map_err(|_| RelayFailure::Authentication)?;
            if !reply.has_code(235) {
                return Err(RelayFailure::Authentication);
            }
        }
        Ok(connection)
    }

    /// Reuse a healthy session. If an idle relay closed before answering MAIL, drop the
    /// stale socket and open at most one replacement within the caller's original deadline.
    async fn begin(
        &self,
        idle: Option<AsyncSmtpConnection>,
        mail: &Message,
        bytes: &[u8],
    ) -> Result<AsyncSmtpConnection, RelayFailure> {
        if let Some(mut connection) = idle
            && transaction::begin(&mut connection, mail, bytes).await?
        {
            return Ok(connection);
        }
        // TLS connection setup is the large, infrequent branch of session reuse.
        let mut connection = Box::pin(self.connect()).await?;
        if transaction::begin(&mut connection, mail, bytes).await? {
            Ok(connection)
        } else {
            Err(RelayFailure::Operational)
        }
    }

    /// Cancelling this future directly drops the socket, including during lettre's error cleanup.
    /// A positive end-of-DATA response is accepted without waiting for QUIT.
    pub(super) async fn send(&mut self, mail: Message) -> Result<(), RelayFailure> {
        let idle = self
            .idle
            .take()
            .filter(|_| Instant::now() < self.expires_at);
        let sender = &*self;
        let mut body_started = false;
        let connection = time::timeout(self.settings.timeout, async {
            let [recipient] = mail.envelope().to() else {
                return Err(RelayFailure::Operational);
            };
            let bytes = mail.formatted();
            let mut connection = sender.begin(idle, &mail, &bytes).await?;
            transaction::submit(&mut connection, recipient, &bytes, &mut body_started).await?;
            Ok(connection)
        })
        .await
        .map_err(|_| {
            if body_started {
                RelayFailure::Ambiguous
            } else {
                RelayFailure::Operational
            }
        })??;
        self.idle = Some(connection);
        self.expires_at = Instant::now() + IDLE_LIFETIME;
        Ok(())
    }

    /// Observe a real poll of delivery, before the worker attempts a durable acknowledgement.
    pub(super) async fn submit(
        &mut self,
        mail: Message,
        claim: &Claim,
        metrics: &EmailMetrics,
    ) -> Result<(), RelayFailure> {
        let mut attempt = Attempt {
            claim,
            metrics,
            started: MonotonicInstant::now(),
            outcome: AttemptOutcome::Interrupted,
        };
        let result = self.send(mail).await;
        attempt.outcome = match result {
            Ok(()) => AttemptOutcome::Accepted,
            Err(RelayFailure::Permanent) => AttemptOutcome::Permanent,
            Err(RelayFailure::Transient) => AttemptOutcome::Transient,
            Err(RelayFailure::Refused) => AttemptOutcome::UnknownScopeRejection,
            Err(RelayFailure::Operational) => AttemptOutcome::Operational,
            Err(RelayFailure::Tls) => AttemptOutcome::Tls,
            Err(RelayFailure::Authentication) => AttemptOutcome::Authentication,
            Err(RelayFailure::Ambiguous) => AttemptOutcome::Ambiguous,
        };
        result
    }

    /// Close expired idle sockets even during a long retry cooldown without delaying the next poll.
    pub(super) async fn wait(&mut self, duration: Duration) {
        let next_poll = Instant::now() + duration;
        if self.idle.is_some() && self.expires_at <= next_poll {
            time::sleep_until(self.expires_at).await;
            self.idle = None;
        }
        time::sleep_until(next_poll).await;
    }
}
