//! Proves that actual obsolete SMTP completions cannot mutate a replacement's live claim.
//!
//! Flow Overview: advance only an existing lease's expiry in the disposable fixture,
//! then use a test-owned table barrier to identify the real stale SQL completion.

use super::{
    super::{
        delivery::observe,
        fixture::{Fixture, ServeOptions},
    },
    AckLock, ClaimGate, Identity, assert_captures, profile, settle,
};
use anyhow::{Context, Result, ensure};
use test_support::relay::OfflineRelay;
use tokio::time::{Duration, interval, timeout};

#[derive(Clone, Copy)]
enum PreviousReply {
    Accepted,
    Disconnected,
}

/// Releases both a stale success and a stale error while the new lease is held.
pub(super) async fn reject_completions(fixture: &Fixture) -> Result<()> {
    for reply in [PreviousReply::Accepted, PreviousReply::Disconnected] {
        reject_one(fixture, reply).await?;
    }
    Ok(())
}

/// Uses fresh processes and separate endpoints to attribute both SMTP attempts to their owners.
async fn reject_one(fixture: &Fixture, reply: PreviousReply) -> Result<()> {
    let primary = OfflineRelay::reserve()?.listen()?;
    let secondary = OfflineRelay::reserve()?.listen()?;
    // The first DATA socket must outlive the standby's bounded 30s startup and handoff.
    let options = ServeOptions {
        send_seconds: 45,
        lease_seconds: 60,
        // The fence below also stops the idle senders of the other purposes when they look for
        // mail. Each keeps its connection then, and the stale completion needs one of its own.
        max_connections: Some(4),
        ..profile()
    };
    let app = fixture.serve_with(primary.local_addr()?, options).await?;
    let identity = Identity::new()?;
    let email = &identity.email;
    let binding = identity.register(&app, fixture).await?;
    let original = observe(&fixture.pool, email).await?;
    let mut previous = ClaimGate::open(fixture, &primary, (email, &original)).await?;
    let old_lease = previous.claimed.claim.context("Missing first SMTP lease")?;
    let prior = previous.claimed.attempts;
    ensure!(
        prior == 1,
        "Unexpected initial attempt: prior={prior} data_held=false"
    );
    let wire = previous.data().await?;
    let standby = fixture.serve_with(secondary.local_addr()?, options).await?;
    observe(&fixture.pool, email)
        .await?
        .assert_held(&original, old_lease)?;
    expire_fixture_lease(fixture, (email, old_lease)).await?;

    let replacement = timeout(Duration::from_secs(8), async {
        tokio::select! {
            biased;
            _ = previous.relay.closed_or_advanced() => {
                anyhow::bail!("Original SMTP phase changed: prior={prior} data_held=false replacement_rcpt=false")
            }
            gate = ClaimGate::open(fixture, &secondary, (email, &original)) => gate,
        }
    })
    .await
    .context("Replacement did not reach RCPT during the bounded lease handoff")??;
    let new_lease = replacement
        .claimed
        .claim
        .context("Missing replacement lease")?;
    let current = replacement.claimed.attempts;
    let new_fence = new_lease != old_lease;
    ensure!(
        new_fence && current == prior + 1,
        "Expired sandbox lease was not replaced exactly once: prior={prior} current={current} new_fence={new_fence} data_held=true replacement_rcpt=true"
    );

    let barrier = AckLock::fence_statement(fixture).await?;
    let expected = match reply {
        PreviousReply::Accepted => {
            previous.positive(fixture, &wire).await?;
            2
        }
        PreviousReply::Disconnected => {
            drop(previous.relay);
            1
        }
    };
    let backend = barrier.wait_for_completion(fixture).await?;
    barrier.release().await?;
    wait_for_candidate_commit(fixture, backend).await?;
    let pending = observe(&fixture.pool, email).await?;
    pending.assert_held(&original, new_lease)?;
    ensure!(
        pending.attempts == current,
        "Stale completion changed attempt count: prior={current} current={} same_fence=true",
        pending.attempts
    );
    settle(fixture, &secondary, replacement, (&app, &binding)).await?;
    assert_captures(fixture, email, expected).await?;
    tokio::try_join!(app.stop(), standby.stop())?;
    Ok(())
}

/// Makes only the owned live test lease due, without changing any original job or token identity.
async fn expire_fixture_lease(fixture: &Fixture, booking: (&str, uuid::Uuid)) -> Result<()> {
    let (email, claim) = booking;
    let updated = sqlx::query(
        "UPDATE email_outbox SET claim_expires_at=clock_timestamp()-interval '1 second'
         WHERE to_email=$1 AND claim_id=$2 AND claim_expires_at>clock_timestamp()",
    )
    .bind(email)
    .bind(claim)
    .execute(&fixture.pool)
    .await
    .map_err(|_| anyhow::anyhow!("Cannot expire owned sandbox lease"))?;
    ensure!(
        updated.rows_affected() == 1,
        "Sandbox control did not expire the selected lease"
    );
    Ok(())
}

/// The observed candidate transaction must exit the completion phase before checking persistence.
async fn wait_for_candidate_commit(fixture: &Fixture, backend: i32) -> Result<()> {
    timeout(Duration::from_secs(3), async {
        let mut ticks = interval(Duration::from_millis(15));
        loop {
            ticks.tick().await;
            let ended = sqlx::query_scalar::<_, bool>(
                "SELECT xact_start IS NULL FROM pg_stat_activity WHERE pid=$1",
            )
            .bind(backend)
            .fetch_one(&fixture.pool)
            .await
            .map_err(|_| anyhow::anyhow!("Cannot observe candidate completion transaction"))?;
            if ended {
                return Ok(());
            }
        }
    })
    .await
    .context("Candidate did not exit stale completion transaction")?
}
