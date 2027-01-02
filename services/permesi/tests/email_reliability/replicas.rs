//! Exercises worker lifecycle using real served candidates and an isolated SQL/SMTP boundary.
//!
//! Flow Overview: accept the original identity once, stop or block the worker at an
//! observed protocol stage, then drive the real replacement through durable completion.

#[path = "replicas/barriers.rs"]
mod barriers;
#[path = "replicas/identity.rs"]
mod identity;
#[path = "replicas/producer.rs"]
mod producer;
#[path = "replicas/stale.rs"]
mod stale;

use super::{
    delivery::observe,
    fixture::{Fixture, ServeOptions, Served},
    wait_for_acceptance, wait_for_refusal,
};
use anyhow::{Context, Result, ensure};
use barriers::{AckLock, ClaimGate, copy_without_reply, idle_database, wait_for_negative};
use identity::{Binding, Identity};
use test_support::relay::OfflineRelay;
use tokio::{
    net::TcpListener,
    time::{Duration, timeout},
};

// A cold relay failure may impose a real worker cooldown of at most 60s.
const STEP: Duration = Duration::from_secs(75);

/// Short lease and retry windows with a one-connection candidate pool.
fn profile() -> ServeOptions<'static> {
    ServeOptions {
        send_seconds: 8,
        lease_seconds: 18,
        backoff_seconds: Some(2),
        rate_limit_attempts: Some(100),
        max_connections: Some(1),
        ..ServeOptions::default()
    }
}

/// Each scenario owns its complete sandbox and reports completion only after cleanup.
async fn run(name: &str, case: impl AsyncFnOnce(&Fixture) -> Result<()>) -> Result<()> {
    let fixture = timeout(Duration::from_secs(120), Fixture::start())
        .await
        .context("Replica fixture startup exceeded budget")??;
    let verdict = timeout(Duration::from_secs(120), case(&fixture)).await;
    let cleanup = timeout(STEP, Box::pin(fixture.close())).await;
    verdict.context("Replica case exceeded budget")??;
    cleanup.context("Replica fixture cleanup exceeded budget")??;
    println!("{name}: selected=1 executed=1 passed=1 cleanup=true");
    Ok(())
}

/// Restarts with an unclaimed negative completion still pending, without resubmitting signup.
#[tokio::test]
async fn restart_pending() -> Result<()> {
    run("restart_pending", async |fixture| {
        let endpoint = OfflineRelay::reserve()?;
        let address = endpoint.address()?;
        let first = fixture.serve_with(address, profile()).await?;
        let identity = Identity::new()?;
        let binding = identity.register(&first, fixture).await?;
        let email = &identity.email;
        let original = observe(&fixture.pool, email).await?;
        let negative = wait_for_refusal(&fixture.pool, email, &original).await?;
        let port = first.https_port();
        let options = ServeOptions {
            https_port: Some(&port),
            ..profile()
        };
        first.stop().await?;
        let persisted = observe(&fixture.pool, email).await?;
        persisted.assert_same(&original)?;
        ensure!(
            persisted.is_pending() && persisted.claim.is_none(),
            "Restart lost pending intent"
        );
        let listener = endpoint.listen()?;
        let second = fixture.serve_with(address, options).await?;
        let gate = ClaimGate::open(fixture, &listener, (email, &original)).await?;
        ensure!(
            gate.claimed.attempts == persisted.attempts + 1
                && persisted.attempts == negative.attempts,
            "Replacement did not claim the next exact attempt"
        );
        settle(fixture, &listener, gate, (&second, &binding)).await?;
        second.stop().await
    })
    .await
}

/// Recovers an abandoned, unexpired lease after the database clock makes it due.
#[tokio::test]
async fn recover_dead_worker() -> Result<()> {
    run("recover_dead_worker", async |fixture| {
        abandoned(fixture, CrashPoint::BeforeData).await
    })
    .await
}

/// A genuine SMTP 250 reaches the worker, but an owned row lock prevents durable completion.
#[tokio::test]
async fn crash_after_positive_before_ack() -> Result<()> {
    run("crash_after_positive_before_ack", async |fixture| {
        abandoned(fixture, CrashPoint::AfterPositive).await
    })
    .await
}

#[derive(Clone, Copy)]
enum CrashPoint {
    BeforeData,
    AfterPositive,
}

/// Preserves its original binding across a verified kill and exact-lease recovery.
async fn abandoned(fixture: &Fixture, point: CrashPoint) -> Result<()> {
    let listener = OfflineRelay::reserve()?.listen()?;
    let address = listener.local_addr()?;
    let first = fixture.serve_with(address, profile()).await?;
    let identity = Identity::new()?;
    let email = &identity.email;
    let binding = identity.register(&first, fixture).await?;
    let original = observe(&fixture.pool, email).await?;
    let mut gate = ClaimGate::open(fixture, &listener, (email, &original)).await?;
    idle_database(fixture, &first, email).await?;
    let port = first.https_port();
    let options = ServeOptions {
        https_port: Some(&port),
        ..profile()
    };
    let lock = match point {
        CrashPoint::BeforeData => None,
        CrashPoint::AfterPositive => {
            let wire = gate.data().await?;
            let lock = AckLock::acquire(fixture, email).await?;
            gate.positive(fixture, &wire).await?;
            lock.wait_for_completion(fixture).await?;
            Some(lock)
        }
    };
    first.crash().await?;
    if let Some(lock) = lock {
        lock.release().await?;
    }
    let dead = observe(&fixture.pool, email).await?;
    let stale = gate.claimed.claim.context("Missing abandoned claim")?;
    dead.assert_held(&original, stale)?;
    ensure!(
        dead.attempts == gate.claimed.attempts,
        "Dead worker unexpectedly completed"
    );
    drop(gate);
    let second = fixture.serve_with(address, options).await?;
    let recovered = ClaimGate::open(fixture, &listener, (email, &original)).await?;
    ensure!(
        recovered.claimed.claim != Some(stale) && recovered.claimed.attempts == dead.attempts + 1,
        "Replacement did not recover exactly one abandoned attempt"
    );
    settle(fixture, &listener, recovered, (&second, &binding)).await?;
    let expected = match point {
        CrashPoint::BeforeData => 1,
        CrashPoint::AfterPositive => 2,
    };
    assert_captures(fixture, email, expected).await?;
    second.stop().await
}

/// Both active replicas compete, but exactly one claims each ordinary positive delivery.
#[tokio::test]
async fn dual_replica_claim() -> Result<()> {
    run("dual_replica_claim", async |fixture| {
        let listener = OfflineRelay::reserve()?.listen()?;
        let address = listener.local_addr()?;
        let (a, b) = tokio::try_join!(
            fixture.serve_with(address, profile()),
            fixture.serve_with(address, profile())
        )?;
        let identity = Identity::new()?;
        let email = &identity.email;
        let binding = identity.register(&a, fixture).await?;
        let original = observe(&fixture.pool, email).await?;
        let mut gate = ClaimGate::open(fixture, &listener, (email, &original)).await?;
        super::hold(
            &mut gate.relay,
            (
                &listener,
                tokio::time::Instant::now() + Duration::from_secs(2),
            ),
            (&fixture.pool, email, &gate.claimed),
        )
        .await?;
        idle_database(fixture, &a, email).await?;
        b.healthy().await?;
        ensure!(gate.claimed.attempts == 1, "Ordinary job was claimed twice");
        settle(fixture, &listener, gate, (&a, &binding)).await?;
        assert_captures(fixture, email, 1).await?;
        tokio::try_join!(a.stop(), b.stop())?;
        stale::reject_completions(fixture).await
    })
    .await
}

/// Mailpit accepts real DATA but the worker never receives a final reply from its peer.
#[tokio::test]
async fn lost_positive_reply() -> Result<()> {
    run("lost_positive_reply", async |fixture| {
        let listener = OfflineRelay::reserve()?.listen()?;
        let app = fixture
            .serve_with(listener.local_addr()?, profile())
            .await?;
        let identity = Identity::new()?;
        let email = &identity.email;
        let binding = identity.register(&app, fixture).await?;
        let original = observe(&fixture.pool, email).await?;
        let mut gate = ClaimGate::open(fixture, &listener, (email, &original)).await?;
        let wire = gate.data().await?;
        copy_without_reply(fixture, email, &wire).await?;
        drop(gate.relay);
        let negative = wait_for_negative(fixture, (email, &original), &gate.claimed).await?;
        let retry = ClaimGate::open(fixture, &listener, (email, &original)).await?;
        ensure!(
            retry.claimed.attempts == negative.attempts + 1
                && retry.claimed.claim != gate.claimed.claim,
            "Lost reply did not produce a distinct retry"
        );
        settle(fixture, &listener, retry, (&app, &binding)).await?;
        assert_captures(fixture, email, 2).await?;
        app.stop().await
    })
    .await
}

#[tokio::test]
async fn atomic_rollback_and_capacity() -> Result<()> {
    run(
        "atomic_rollback_and_capacity",
        producer::rollback_and_capacity,
    )
    .await
}

#[tokio::test]
async fn relay_outage_iam_ready() -> Result<()> {
    run("relay_outage_iam_ready", producer::iam_during_outage).await
}

/// Completes the SMTP and SQL positive path, then redeems the exact original capability.
async fn settle(
    fixture: &Fixture,
    listener: &TcpListener,
    mut gate: ClaimGate<'_>,
    authority: (&Served, &Binding),
) -> Result<()> {
    let (app, binding) = authority;
    let wire = gate.data().await?;
    gate.positive(fixture, &wire).await?;
    wait_for_acceptance(
        (&fixture.pool, gate.email, &gate.claimed),
        &mut gate.relay,
        listener,
    )
    .await?;
    binding
        .redeem(app, fixture, (gate.email, &gate.claimed))
        .await
}

/// Counts actual undeduplicated captures, without emitting envelope or MIME.
async fn assert_captures(fixture: &Fixture, email: &str, expected: usize) -> Result<()> {
    let captures = fixture
        .mail
        .messages_to(email)
        .await
        .map_err(|_| anyhow::anyhow!("Cannot count owned captures"))?;
    ensure!(
        captures.len() == expected,
        "Wrong number of real SMTP captures (expected {expected})"
    );
    Ok(())
}
