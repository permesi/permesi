//! Task 9 authority tests against served IAM, real SQL and an owned SMTP endpoint.
//!
//! Flow Overview: observe the single originating issuance, drive an actual SMTP
//! failure or authority barrier, then test the original mail without issuing a replacement.

#[path = "authority/invalidation.rs"]
mod invalidation;
#[path = "authority/job.rs"]
mod job;
#[path = "authority/capture.rs"]
mod mailbox;
#[path = "authority/reset.rs"]
mod reset;
#[path = "authority/smtp.rs"]
mod smtp;

use super::{
    fixture::{FRONTEND, Fixture, ServeOptions, Served, SmtpTls},
    peer::Relay,
    signup::Signup,
};
use anyhow::{Context, Result, ensure};
use job::{Booking, Job, Purpose};
use mailbox::{capture, redeem_signup, token};
use std::{io::ErrorKind, net::SocketAddr};
use test_support::{
    mailpit::{CapturedMessage, synthetic_recipient},
    relay::OfflineRelay,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Duration, Instant, timeout, timeout_at},
};

const CASE_BUDGET: Duration = Duration::from_secs(320);
const WINDOW: Duration = Duration::from_secs(85);

/// Exercises one signup issued during an actual relay outage through single-use redemption.
#[tokio::test]
async fn outage_signup() -> Result<()> {
    run(ServeOptions::default(), async |fixture, app, endpoint| {
        refused_address(endpoint.address()?).await?;
        let email = synthetic_recipient();
        let signup = Signup::register(app, &fixture.admission, (&email, None)).await?;
        let booking = fixture.booking(&email, Purpose::Signup);
        let original = booking.observe().await?;
        let idle = negative(booking, &original, 1).await?;
        attempt_counts(app, Purpose::Signup, "operational", 1).await?;
        let listener = endpoint.listen()?;
        booking.make_due(&idle, None).await?;
        let (_, captured) = deliver(fixture, booking, (&listener, &original, 2)).await?;
        redeem_signup(booking, &original, signup, &captured).await
    })
    .await?;
    println!("outage_signup: selected=1 passed=1 refused=1 capture=1 redeemed=1 cleanup=true");
    Ok(())
}

/// The reset request remains opaque and the first recovered mail rotates the real OPAQUE password.
#[tokio::test]
async fn outage_reset() -> Result<()> {
    with_fixture(reset::outage).await?;
    println!(
        "outage_reset: selected=1 passed=1 refused=1 reset_capture=1 redeemed=1 replay=400 rotated=1 cleanup=true"
    );
    Ok(())
}

/// Expired and revoked work closes before SMTP; an already-submitted stale link cannot redeem.
#[tokio::test]
async fn expiry_and_revocation() -> Result<()> {
    run(
        ServeOptions {
            verification_ttl_seconds: 60,
            ..ServeOptions::default()
        },
        invalidation::exercise,
    )
    .await?;
    println!(
        "expiry_and_revocation: selected=1 passed=1 preflight_expired=1 preflight_revoked=1 stale_redemption=400 cleanup=true"
    );
    Ok(())
}

/// A MAIL FROM refusal is retryable after operator repair. The same 550 at RCPT retires this job.
#[tokio::test]
async fn stage_scoped_550_disposition() -> Result<()> {
    for stage in [smtp::Reject::Mail550, smtp::Reject::Rcpt550] {
        run(ServeOptions::default(), async |fixture, app, endpoint| {
            smtp::disposition(fixture, app, (endpoint, stage, None)).await
        })
        .await?;
    }
    println!(
        "stage_scoped_550_disposition: selected=1 passed=1 mail_550=1 rcpt_550=1 data_on_negative=0 retired=1 redeemed=1 cleanup=true"
    );
    Ok(())
}

/// A greeting refusal is retryable. A 551 at encrypted RCPT retires this job.
#[tokio::test]
async fn stage_scoped_551_disposition() -> Result<()> {
    let tls = smtp::Tls::new()?;
    for stage in [smtp::Reject::Greeting551, smtp::Reject::EncryptedRcpt551] {
        run(
            ServeOptions {
                smtp_tls: SmtpTls::StartTls {
                    ca_pem: &tls.ca_pem,
                },
                ..ServeOptions::default()
            },
            async |fixture, app, endpoint| {
                smtp::disposition(fixture, app, (endpoint, stage, Some(&tls))).await
            },
        )
        .await?;
    }
    tls.close()?;
    println!(
        "stage_scoped_551_disposition: selected=1 passed=1 greeting_551=1 starttls_rcpt_551=1 data_on_negative=0 retired=1 redeemed=1 cleanup=true"
    );
    Ok(())
}

/// Two real negative results after attempts 5 and 100 do not terminalize the original job.
#[tokio::test]
async fn retry_past_removed_attempt_limits() -> Result<()> {
    run(ServeOptions::default(), smtp::retry_limits).await?;
    println!(
        "retry_past_removed_attempt_limits: selected=1 passed=1 negative=3 pending_at=5,100 positive_at=101 redeemed=1 cleanup=true"
    );
    Ok(())
}

/// Bounds the owned fixture and scenario; explicitly reaps both even after a scenario failure.
async fn run(
    options: ServeOptions<'_>,
    exercise: impl AsyncFnOnce(&Fixture, &Served, OfflineRelay) -> Result<()>,
) -> Result<()> {
    with_fixture(async |fixture| {
        serve_case(fixture, options, Instant::now() + CASE_BUDGET, exercise).await
    })
    .await
}

/// Reaps the dependencies after all the candidate processes in one case exit.
async fn with_fixture(exercise: impl AsyncFnOnce(&Fixture) -> Result<()>) -> Result<()> {
    let fixture = timeout(Duration::from_secs(120), Fixture::start())
        .await
        .context("Owned authority fixtures did not start")??;
    let result = exercise(&fixture).await;
    let removed = Box::pin(fixture.close()).await;
    result?;
    removed
}

/// Runs one monitored candidate against a reserved relay, then reaps it even on failure.
async fn serve_case(
    fixture: &Fixture,
    options: ServeOptions<'_>,
    deadline: Instant,
    exercise: impl AsyncFnOnce(&Fixture, &Served, OfflineRelay) -> Result<()>,
) -> Result<()> {
    let relay = OfflineRelay::reserve()?;
    let app = fixture
        .serve_with(
            relay.address()?,
            ServeOptions {
                email_metrics: true,
                ..options
            },
        )
        .await?;
    let verdict = timeout_at(deadline, async {
        tokio::select! {
            result = app.monitor_health() => result,
            result = exercise(fixture, &app, relay) => result,
        }
    })
    .await
    .context("Authority case exceeded its budget");
    let stopped = app.stop().await;
    verdict??;
    stopped
}

impl Fixture {
    /// Selects one authority type for this isolated account, including its terminal history.
    fn booking<'a>(&'a self, email: &'a str, purpose: Purpose) -> Booking<'a> {
        Booking {
            pool: &self.pool,
            email,
            purpose,
        }
    }
}

/// Proves there is no service on the exact configured relay address before issuance.
async fn refused_address(address: SocketAddr) -> Result<()> {
    ensure!(
        matches!(TcpStream::connect(address).await, Err(error) if error.kind() == ErrorKind::ConnectionRefused),
        "Original loopback relay did not actually refuse connections"
    );
    Ok(())
}

/// The negative must have completed durably; an active claim or an early send does not qualify.
async fn negative(booking: Booking<'_>, original: &Job, attempts: i64) -> Result<Job> {
    booking
        .until(|job| {
            job.pending_same(original)?;
            ensure!(
                job.attempts <= attempts,
                "Worker retried before the negative barrier"
            );
            Ok(job.attempts == attempts && job.claim.is_none() && job.deferred)
        })
        .await
}

/// Counts real transport outcomes and durable retry events; no provider text or inferred stages.
async fn attempt_counts(app: &Served, purpose: Purpose, outcome: &str, count: u64) -> Result<()> {
    let permanent = if outcome == "permanent_rejection" {
        count
    } else {
        0
    };
    let samples = app.email_metrics().await?;
    for (family, label, value, expected) in [
        ("attempts", "outcome", outcome, count),
        ("attempts", "outcome", "ambiguous", 0),
        ("events", "event", "permanent_failure", permanent),
        ("events", "event", "retry_scheduled", count - permanent),
    ] {
        let key = format!(
            "permesi_email_{family}_total{{purpose=\"{}\",{label}=\"{value}\"}} ",
            purpose.name()
        );
        let actual = samples
            .lines()
            .find_map(|line| line.strip_prefix(&key))
            .context("Missing fixed SMTP metric sample")?
            .parse::<u64>()?;
        ensure!(
            actual == expected,
            "Wrong outcome or durable retry count: {family}/{value} expected {expected}, observed {actual}"
        );
    }
    Ok(())
}

/// Acknowledges unchanged wire DATA through owned Mailpit and checks the precise attempt fence.
async fn deliver(
    fixture: &Fixture,
    booking: Booking<'_>,
    shipment: (&TcpListener, &Job, i64),
) -> Result<(Relay, CapturedMessage)> {
    let (listener, original, attempts) = shipment;
    timeout(WINDOW, async {
        let mut relay = Relay::await_rcpt(listener, booking.email).await?;
        let held = booking.observe().await?;
        held.pending_same(original)?;
        ensure!(
            held.claim.is_some() && held.attempts == attempts,
            "Unexpected claim at restored RCPT"
        );
        let wire = relay.receive_data().await?;
        relay.acknowledge(fixture.mail.smtp_port(), &wire).await?;
        accepted(booking, original, attempts).await?;
        let captured = capture(fixture, booking, original).await?;
        Ok((relay, captured))
    })
    .await
    .context("Restored relay did not deliver the original message")?
}

/// Rejects replaced jobs and retry/ack drift before redemption.
async fn accepted(booking: Booking<'_>, original: &Job, attempts: i64) -> Result<()> {
    booking
        .until(|job| {
            job.same(original)?;
            ensure!(
                job.attempts == attempts,
                "Worker repeated the accepted submission"
            );
            if job.outcome.is_none() {
                job.pending_same(original)?;
                return Ok(false);
            }
            job.retired(original, "smtp_accepted")?;
            ensure!(
                !job.authority.expired && !job.authority.consumed,
                "SMTP accepted no longer live authority"
            );
            Ok(true)
        })
        .await?;
    Ok(())
}
