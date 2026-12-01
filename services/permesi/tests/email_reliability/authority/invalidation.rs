//! Proves that authority invalidation on the real database clock fences delivery and redemption.
//!
//! Flow Overview: retire an expired and a revoked pending job without permitting an SMTP
//! conversation; then hold an already-preflighted job and revoke before its submission.

use super::{
    Booking, Fixture, Job, Purpose, Relay, Served, Signup, WINDOW, capture, negative,
    refused_address, smtp, token,
};
use anyhow::{Context, Result, ensure};
use reqwest::StatusCode;
use std::net::SocketAddr;
use test_support::mailpit::synthetic_recipient;
use tokio::{net::TcpListener, time::timeout};

/// Both preflight cases stay in IAM's normal routing and outbox worker; the stale wire case
/// passes the actual captured link to the exact original signup binding after revocation.
pub(super) async fn exercise(fixture: &Fixture, app: &Served, address: SocketAddr) -> Result<()> {
    expire_pending(fixture, app, address).await?;
    revoke_pending(fixture, app, address).await?;
    revoke_in_flight(fixture, app, address).await
}

/// Lets the unmodified issued verifier expire naturally on the observed database clock.
async fn expire_pending(fixture: &Fixture, app: &Served, address: SocketAddr) -> Result<()> {
    refused_address(address).await?;
    let email = synthetic_recipient();
    let _signup = Signup::register(app, &fixture.admission, (&email, None)).await?;
    let booking = fixture.booking(&email, Purpose::Signup);
    let original = booking.observe().await?;
    let idle = negative(booking, &original, 1).await?;
    let parked = sqlx::query(
        "UPDATE email_outbox SET next_attempt_at=deliver_by
         WHERE id=$1 AND status='pending' AND claim_id IS NULL AND attempts=$2",
    )
    .bind(idle.id())
    .bind(idle.attempts)
    .execute(booking.pool)
    .await?;
    ensure!(
        parked.rows_affected() == 1,
        "Could not park the isolated retry at its original deadline"
    );
    let listener = Relay::bind(address).await?;
    let retired = timeout(
        WINDOW,
        no_smtp_while_retiring(booking, &original, (&listener, "expired")),
    )
    .await
    .context("The real database deadline did not retire pending authority")??;
    ensure!(
        retired.authority.expired
            && !retired.authority.active
            && !retired.authority.consumed
            && retired.attempts == 1,
        "Original authority did not expire unconsumed before SMTP retry"
    );
    ensure!(
        fixture.mail.messages_to(&email).await?.is_empty(),
        "Expired authority reached Mailpit"
    );
    Ok(())
}

/// Fence a still-in-window but revoked capability at the worker's actual preflight boundary.
async fn revoke_pending(fixture: &Fixture, app: &Served, address: SocketAddr) -> Result<()> {
    let listener = Relay::bind(address).await?;
    let email = synthetic_recipient();
    let _signup = Signup::register(app, &fixture.admission, (&email, None)).await?;
    let booking = fixture.booking(&email, Purpose::Signup);
    let original = booking.observe().await?;
    // A transient MAIL refusal has no relay-wide cooldown, so revocation and natural expiry
    // cannot race across the 60s real validity window.
    smtp::transient(&listener, &email).await?;
    let idle = negative(booking, &original, 1).await?;
    revoke(booking, &idle).await?;
    booking.make_due(&idle, None).await?;
    let retired = no_smtp_while_retiring(booking, &original, (&listener, "cancelled")).await?;
    ensure!(
        !retired.authority.expired
            && !retired.authority.active
            && retired.authority.consumed
            && retired.attempts == 2,
        "Revoked authority was not cancelled inside its original validity"
    );
    ensure!(
        fixture.mail.messages_to(&email).await?.is_empty(),
        "Revoked authority reached Mailpit"
    );
    Ok(())
}

/// Uses an actual SMTP command barrier to put revocation strictly after preflight.
async fn revoke_in_flight(fixture: &Fixture, app: &Served, address: SocketAddr) -> Result<()> {
    let listener = Relay::bind(address).await?;
    let email = synthetic_recipient();
    let signup = Signup::register(app, &fixture.admission, (&email, None)).await?;
    let booking = fixture.booking(&email, Purpose::Signup);
    let original = booking.observe().await?;
    let mut relay = timeout(WINDOW, Relay::await_rcpt(&listener, &email))
        .await
        .context("No SMTP RCPT barrier for live in-flight authority")??;
    let live = booking.observe().await?;
    live.pending_same(&original)?;
    ensure!(
        live.claim.is_some() && live.attempts == 1,
        "In-flight original claim was not live"
    );
    revoke(booking, &live).await?;
    let stale = booking.observe().await?;
    stale.same(&original)?;
    ensure!(
        stale.pending
            && stale.claim == live.claim
            && stale.authority.consumed
            && !stale.live
            && !stale.authority.expired,
        "Database did not revoke the original capability in flight"
    );
    let wire = relay.receive_data().await?;
    relay.acknowledge(fixture.mail.smtp_port(), &wire).await?;
    let captured = capture(fixture, booking, &original).await?;
    ensure!(
        signup
            .native_verify_status(token(&captured, Purpose::Signup, &original)?)
            .await?
            == StatusCode::BAD_REQUEST,
        "An in-flight stale capability redeemed with the original binding"
    );
    let retired = booking
        .until(|job| {
            job.same(&original)?;
            ensure!(
                job.attempts == 1 && !job.authority.active && job.authority.consumed,
                "Stale redemption changed the account or repeated SMTP"
            );
            if let Some(outcome) = job.outcome.as_deref() {
                ensure!(
                    matches!(outcome, "smtp_accepted" | "cancelled"),
                    "Wrong in-flight retirement outcome"
                );
                job.retired(&original, outcome)?;
                return Ok(true);
            }
            Ok(false)
        })
        .await?;
    ensure!(
        !retired.authority.expired,
        "In-flight revocation result was confounded with expiry"
    );
    tokio::select! {
        biased;
        connection = listener.accept() => {
            connection?;
            anyhow::bail!("Stale authority unexpectedly reconnected to SMTP")
        }
        () = std::future::ready(()) => Ok(()),
    }
}

/// Revokes only the original isolated fixture verifier, without shortening or reissuing it.
async fn revoke(booking: Booking<'_>, original: &Job) -> Result<()> {
    let result = sqlx::query(
        "UPDATE email_verification_tokens SET consumed_at=clock_timestamp()
         WHERE id=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp()",
    )
    .bind(original.verifier())
    .execute(booking.pool)
    .await?;
    ensure!(
        result.rows_affected() == 1,
        "Fixture verifier could not be revoked while valid"
    );
    Ok(())
}

/// Fails on any real TCP connection prior to durable terminal erasure.
async fn no_smtp_while_retiring(
    booking: Booking<'_>,
    original: &Job,
    barrier: (&TcpListener, &str),
) -> Result<Job> {
    let (listener, outcome) = barrier;
    let terminal = booking.until(|job| {
        job.same(original)?;
        if job.outcome.is_none() {
            return Ok(false);
        }
        job.retired(original, outcome)?;
        Ok(true)
    });
    tokio::select! {
        biased;
        connection = listener.accept() => {
            connection?;
            anyhow::bail!("Candidate contacted SMTP for invalidated pending authority")
        }
        job = terminal => job,
    }
}
