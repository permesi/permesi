//! A fresh canonical deployment keeps its original email intents across outage, SQL reapplication and restart.
//!
//! Flow Overview: bootstrap an empty cluster and start the candidate with a working relay so
//! one account becomes active. Take the relay away, then take a real signup and a real reset
//! request while it is gone. Hold a live lease on one original job, reapply the canonical SQL
//! over those candidate-format rows, stop the process, restore the relay at the same address
//! and restart the same bytes. Both original capabilities must redeem once and nothing may be
//! resubmitted or sent again.

use super::{
    delivery::{Delivery, observe},
    fixture::{BINARY, Fixture, Launch, Served, loopback_address},
    outbox::{Counts, Rows, assert_runtime_grants, hex, schema_digest},
    relay::Relay,
    reset,
    signup::{Signup, redeem_captured},
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use std::{fs, net::SocketAddr};
use test_support::mailpit::synthetic_recipient;
use tokio::{
    net::TcpListener,
    time::{Duration, Instant, interval, timeout},
};

const FIXTURE_BUDGET: Duration = Duration::from_secs(150);
// Two relay cooldowns, a 40s held send, the 70s lease that outlives the stopped process and delivery.
const CASE_BUDGET: Duration = Duration::from_secs(480);

/// Runs the whole case and returns its secret-free evidence line, tearing down on every path.
pub(super) async fn run() -> Result<String> {
    let fixture = timeout(FIXTURE_BUDGET, Fixture::start())
        .await
        .context("Owned fixture startup exceeded its budget")??;
    let verdict = timeout(CASE_BUDGET, scenario(&fixture))
        .await
        .context("Fresh deployment case exceeded its budget");
    let removed = Box::pin(fixture.close()).await;
    let evidence = verdict??;
    removed?;
    Ok(format!("{evidence} cleanup=true"))
}

/// One serving candidate and its two accounts, carried through the phases of the case.
struct Case<'a> {
    fixture: &'a Fixture,
    address: SocketAddr,
    launch: Launch,
    app: Served,
    email_a: String,
    email_b: String,
}

impl<'a> Case<'a> {
    /// Serves the candidate against a working relay at a fixed address.
    async fn start(fixture: &'a Fixture) -> Result<(Self, Relay)> {
        let address = loopback_address()?;
        let launch = Launch::new(address);
        let relay = Relay::forward(address, fixture.mail.smtp_port()).await?;
        let app = fixture.serve(&launch).await?;
        let case = Self {
            fixture,
            address,
            launch,
            app,
            email_a: synthetic_recipient(),
            email_b: synthetic_recipient(),
        };
        Ok((case, relay))
    }

    /// Account A becomes active through the working relay so it can later request a reset.
    async fn activate_first(&self, relay: Relay) -> Result<()> {
        let (fixture, pool) = (self.fixture, &self.fixture.pool);
        let signup = Signup::register(&self.app, &fixture.admission, (&self.email_a, None)).await?;
        let sent = wait_for_sent(pool, &self.email_a).await?;
        redeem_captured(fixture, signup, (&self.email_a, &sent)).await?;
        relay.stop().await
    }

    /// Both original intents are accepted while the relay is absent and none is delivered.
    async fn accept_during_outage(&self) -> Result<(Signup<'_>, Delivery, Rows)> {
        let (fixture, pool) = (self.fixture, &self.fixture.pool);
        let signup = Signup::register(&self.app, &fixture.admission, (&self.email_b, None)).await?;
        let original = observe(pool, &self.email_b).await?;
        ensure!(
            original.is_pending(),
            "Signup did not queue a pending verifier"
        );
        reset::request(&self.app, &fixture.admission, &self.email_a).await?;
        self.app.healthy().await?;
        let outage = wait_for(pool, Rows::has_failed_attempt, "a failed relay attempt").await?;
        ensure!(
            outage.pending() == 2 && outage.sent() == 1 && outage.len() == 3,
            "Expected one delivered and two pending original jobs"
        );
        ensure!(
            fixture.mail.messages_to(&self.email_b).await?.is_empty()
                && fixture.mail.messages_to(&self.email_a).await?.len() == 1,
            "Mailpit received mail during the outage"
        );
        Ok((signup, original, outage))
    }

    /// Observes a live lease before the silent relay accepts its connection.
    /// The same lease and both payloads must survive schema reapplication and shutdown.
    async fn lease_and_reapply(&self, schema: &str) -> Result<(Rows, Duration)> {
        let (fixture, pool) = (self.fixture, &self.fixture.pool);
        let listener = TcpListener::bind(self.address)
            .await
            .context("Cannot bind the silent relay")?;
        wait_for(pool, |rows| rows.live_leases() == 1, "a live lease").await?;
        let hold = Relay::hold(listener)?;
        let leased = wait_for(
            pool,
            |rows| rows.live_leases() == 1 && hold.accepted() >= 1,
            "a live lease with a connection accepted by the silent relay",
        )
        .await?;
        let started = Instant::now();
        fixture.reapply_bootstrap().await?;
        let reapply = started.elapsed();
        ensure!(
            Rows::observe(pool).await? == leased,
            "Reapplying the canonical SQL changed live rows or their lease"
        );
        ensure!(
            schema_digest(pool).await? == schema,
            "Reapplying the canonical SQL changed the schema or its grants"
        );
        assert_runtime_grants(pool).await?;
        self.app.healthy().await?;
        self.app.halt().await?;
        hold.stop().await?;
        let stopped = Rows::observe(pool).await?;
        ensure!(
            stopped.pending() == 2
                && stopped.live_leases() == 1
                && stopped.identity() == leased.identity()
                && stopped.payloads() == leased.payloads(),
            "The stopped process lost an original job, payload or its lease"
        );
        Ok((leased, reapply))
    }

    /// Restores the relay address, restarts the same bytes without resubmitting anything and
    /// redeems both original capabilities exactly once.
    async fn restart_and_deliver(
        &self,
        original: (Signup<'_>, &Delivery),
        before: (&str, &Rows),
    ) -> Result<Duration> {
        let (fixture, pool) = (self.fixture, &self.fixture.pool);
        let (signup, original) = original;
        let (binary, leased) = before;
        let relay = Relay::forward(self.address, fixture.mail.smtp_port()).await?;
        self.app.resume(fixture, &self.launch).await?;
        ensure!(
            file_digest(BINARY)? == binary,
            "The candidate bytes changed across the restart"
        );
        let recovered = Instant::now();
        let delivered = wait_for(
            pool,
            |rows| rows.sent() == 3 && rows.pending() == 0,
            "both original jobs sent",
        )
        .await?;
        let recovery = recovered.elapsed();
        ensure!(
            delivered.identity() == leased.identity() && delivered.attempts() > leased.attempts(),
            "Delivery did not use the original jobs after the restart"
        );
        let sent = observe(pool, &self.email_b).await?;
        sent.assert_same(original)?;
        redeem_captured(fixture, signup, (&self.email_b, &sent)).await?;
        reset::redeem(fixture, &self.app, &self.email_a).await?;
        ensure!(
            fixture.mail.messages_to(&self.email_a).await?.len() == 2
                && fixture.mail.messages_to(&self.email_b).await?.len() == 1,
            "Unexpected number of captured letters"
        );
        fixture.mail.wait_for_smtp_accepted_total(3).await?;
        ensure!(
            Rows::observe(pool).await? == delivered,
            "A terminal job changed after its acknowledgement"
        );
        ensure!(
            relay.accepted() >= 1,
            "The restored relay saw no candidate connection"
        );
        self.app.healthy().await?;
        self.app.halt().await?;
        relay.stop().await?;
        Ok(recovery)
    }
}

async fn scenario(fixture: &Fixture) -> Result<String> {
    let fresh = Counts::observe(&fixture.pool).await?;
    ensure!(
        fresh.is_fresh(),
        "The database was not empty before the first candidate"
    );
    ensure!(
        fresh.slots == 40_000,
        "The canonical slot table was not filled"
    );
    assert_runtime_grants(&fixture.pool).await?;
    let schema = schema_digest(&fixture.pool).await?;
    let binary = file_digest(BINARY)?;
    let (case, relay) = Case::start(fixture).await?;
    case.activate_first(relay).await?;
    let (signup, original, outage) = case.accept_during_outage().await?;
    let (leased, reapply) = case.lease_and_reapply(&schema).await?;
    let recovery = case
        .restart_and_deliver((signup, &original), (&binary, &leased))
        .await?;
    Ok(format!(
        "initial_rows=0 initial_slots={} schema_sha256={} grants=least_privilege jobs_at_outage=2 \
         initial_jobs_sha256={} payloads_sha256={} live_leases_at_reapply=1 reapply_rows_unchanged=true \
         reapply_schema_unchanged=true reapply_ms={} restarted_binary_sha256={} recovery_ms={} \
         verify_redeemed=1 reset_redeemed=1 reset_replay=400 captured_a=2 captured_b=1 accepted=3 \
         sent=3 rows_unchanged_after_ack=true",
        fresh.slots,
        &schema[..16],
        &outage.identity()[..16],
        &leased.payloads()[..16],
        reapply.as_millis(),
        &binary[..16],
        recovery.as_millis(),
    ))
}

/// Polls the outbox until `condition` holds; the description names the awaited state on timeout.
async fn wait_for(
    pool: &PgPool,
    condition: impl Fn(&Rows) -> bool,
    awaited: &'static str,
) -> Result<Rows> {
    timeout(Duration::from_secs(300), async {
        let mut ticks = interval(Duration::from_millis(200));
        loop {
            ticks.tick().await;
            let rows = Rows::observe(pool).await?;
            if condition(&rows) {
                return anyhow::Ok(rows);
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Timed out waiting for {awaited}"))?
}

/// Waits for the positive acknowledgement of one account's verification job.
async fn wait_for_sent(pool: &PgPool, email: &str) -> Result<Delivery> {
    timeout(Duration::from_secs(60), async {
        let mut ticks = interval(Duration::from_millis(200));
        loop {
            ticks.tick().await;
            let delivery = observe(pool, email).await?;
            if delivery.sent {
                return anyhow::Ok(delivery);
            }
        }
    })
    .await
    .context("The first verification job was never acknowledged")?
}

/// SHA-256 of an executable, proving the same bytes ran both times.
fn file_digest(path: &str) -> Result<String> {
    Ok(hex(&Sha256::digest(fs::read(path)?)))
}
