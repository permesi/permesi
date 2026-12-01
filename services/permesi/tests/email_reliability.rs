//! Served reliability gates for the durable email outbox.
//!
//! Flow Overview: register once while SMTP is unavailable, let the worker retry
//! the same endpoint and hold its RCPT reply. Check that the exact original job
//! stays live, then acknowledge one actual submission and redeem what it carried.

#[path = "email_reliability/authority.rs"]
mod authority;
#[path = "email_reliability/chromium.rs"]
mod chromium;
#[path = "email_reliability/delivery.rs"]
mod delivery;
#[path = "email_reliability/fixture.rs"]
mod fixture;
#[path = "email_reliability/load.rs"]
mod load;
#[path = "email_reliability/peer.rs"]
mod peer;
#[path = "email_reliability/replicas.rs"]
mod replicas;
#[path = "email_reliability/signup.rs"]
mod signup;

use anyhow::{Context, Result, ensure};
use delivery::{Delivery, observe};
use fixture::{Fixture, SEND_SECONDS, Served, loopback_address};
use peer::Relay;
use sqlx::PgPool;
use std::{io::ErrorKind, net::SocketAddr};
use test_support::mailpit::synthetic_recipient;
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Duration, Instant, interval, sleep_until, timeout, timeout_at},
};

const RCPT_HOLD: Duration = Duration::from_secs(75);
// The worker can cool down for 60s after refusal; allow 20s for scheduling, SQL and SMTP commands through RCPT.
const RESTORED_RCPT_BUDGET: Duration = Duration::from_secs(60 + 20);
// Allow for both outage waits, the send window, then durable acknowledgement and redemption.
const CASE_BUDGET: Duration = Duration::from_secs(320);

/// A long RCPT stall must not time out, declare success early, or replace the signup.
#[tokio::test]
async fn delayed_rcpt_success_preserves_original() -> Result<()> {
    let fixture = timeout(Duration::from_secs(120), Fixture::start())
        .await
        .context("Owned fixture startup exceeded its budget")??;
    let address = loopback_address()?;
    let app = fixture.serve(address).await?;
    let mut browser = if app.browser_ca().is_some() {
        Some(chromium::Browser::start(&app).await?)
    } else {
        None
    };
    let verdict = timeout(CASE_BUDGET, async {
        tokio::select! {
            result = app.monitor_health() => result,
            result = delayed_success(&fixture, &app, (address, browser.as_mut())) => result,
        }
    })
    .await
    .context("Delayed SMTP case exceeded its budget");
    let browser_mode = browser.is_some();
    let browser_stopped = if let Some(browser) = browser {
        browser.stop(matches!(&verdict, Ok(Ok(())))).await
    } else {
        Ok(())
    };
    let stopped = app.stop().await;
    let removed = Box::pin(fixture.close()).await;
    verdict??;
    browser_stopped?;
    stopped?;
    removed?;
    println!(
        "delayed_rcpt_success_preserves_original: selected=1 passed=1 signup=201 smtp_accepted=1 capture=1 rcpt_hold_ge_75s=true unbound=409 original_binding=204 cleanup=true"
    );
    if browser_mode {
        println!(
            "delayed_rcpt_chromium: mode=chromium signup_start=200 signup_finish=201 verify_posts=2 other=409 original=204 blocked_control=1 external=0 cleanup=true"
        );
    }
    Ok(())
}

/// Observes both SMTP gates and verifies durable state before and after the real positive reply.
async fn delayed_success(
    fixture: &Fixture,
    app: &Served,
    scenario: (SocketAddr, Option<&mut chromium::Browser>),
) -> Result<()> {
    let (address, browser) = scenario;
    let email = synthetic_recipient();
    let signup = signup::Signup::register(app, &fixture.admission, (&email, browser)).await?;
    let original = observe(&fixture.pool, &email).await?;
    ensure!(
        original.is_pending(),
        "Signup did not create a pending protected verifier"
    );
    let outage = wait_for_refusal(&fixture.pool, &email, &original).await?;
    let error = TcpStream::connect(address)
        .await
        .err()
        .context("Relay accepted a connection during the outage")?;
    ensure!(
        error.kind() == ErrorKind::ConnectionRefused,
        "Expected an actual refused relay connection"
    );
    app.healthy().await?;
    let listener = Relay::bind(address).await?;
    let mut relay = timeout(RESTORED_RCPT_BUDGET, Relay::await_rcpt(&listener, &email))
        .await
        .context("No observed RCPT on the restored original endpoint")??;
    let release = Instant::now() + RCPT_HOLD;
    let claimed = observe(&fixture.pool, &email).await?;
    let claim = claimed.claim.context("No original live lease at RCPT")?;
    claimed.assert_held(&original, claim)?;
    ensure!(
        claimed.attempts > outage.attempts,
        "RCPT did not come from a retry"
    );
    let deadline = relay.connected_at + Duration::from_secs(SEND_SECONDS);
    hold(
        &mut relay,
        (&listener, release),
        (&fixture.pool, &email, &claimed),
    )
    .await?;
    ensure!(
        fixture.mail.messages_to(&email).await?.is_empty(),
        "Mailpit received DATA before RCPT release"
    );
    let wire = timeout_at(deadline, relay.receive_data())
        .await
        .context("Complete DATA missed the send deadline")??;
    let message_id = wire
        .split_once("\r\n\r\n")
        .context("Captured DATA lacks message headers")?
        .0
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("Message-ID")
                .then_some(value.trim())
        })
        .collect::<Vec<_>>();
    ensure!(
        message_id.as_slice() == [original.message_id.as_str()],
        "Wire Message-ID was not the original"
    );

    // Observe the still-pending claim with fully submitted DATA but no positive SMTP reply.
    hold(
        &mut relay,
        (&listener, Instant::now() + Duration::from_secs(1)),
        (&fixture.pool, &email, &claimed),
    )
    .await?;
    let acknowledged = timeout_at(deadline, relay.acknowledge(fixture.mail.smtp_port(), &wire))
        .await
        .context("Final 250 missed the send deadline")??;
    ensure!(
        acknowledged < deadline,
        "Final 250 was not inside the send window"
    );
    wait_for_acceptance((&fixture.pool, &email, &claimed), &mut relay, &listener).await?;
    signup::redeem_captured(fixture, signup, (&email, &claimed)).await?;
    ensure!(
        fixture.mail.messages_to(&email).await?.len() == 1,
        "Expected exactly one captured submission"
    );
    app.healthy().await
}

/// Requires an actual worker attempt with a cleared claim before the relay is restored.
async fn wait_for_refusal(pool: &PgPool, email: &str, original: &Delivery) -> Result<Delivery> {
    timeout(Duration::from_secs(20), async {
        let mut ticks = interval(Duration::from_millis(50));
        loop {
            ticks.tick().await;
            let current = observe(pool, email).await?;
            current.assert_same(original)?;
            ensure!(
                current.is_pending(),
                "Worker terminalized the job during connection refusal"
            );
            if current.attempts > 0 && current.claim.is_none() {
                return Ok(current);
            }
        }
    })
    .await
    .context("No completed negative worker attempt on the closed relay")?
}

/// Fails on a closed/advanced socket, a second connection, or any change to the live claim.
async fn hold(
    relay: &mut Relay,
    barrier: (&TcpListener, Instant),
    booking: (&PgPool, &str, &Delivery),
) -> Result<()> {
    let (listener, until) = barrier;
    let (pool, email, original) = booking;
    let claim = original.claim.context("Missing claim at SMTP gate")?;
    let mut ticks = interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            biased;
            result = relay.closed_or_advanced() => return result,
            extra = listener.accept() => {
                extra?;
                anyhow::bail!("Another SMTP connection appeared during the original attempt");
            }
            () = sleep_until(until) => break,
            _ = ticks.tick() => {
                let current = observe(pool, email).await?;
                current.assert_held(original, claim)?;
                ensure!(current.attempts == original.attempts, "Worker retried inside the live claim");
            }
        }
    }
    observe(pool, email).await?.assert_held(original, claim)
}

/// Allows either a retained idle session or a normal QUIT, but never a second submission.
async fn wait_for_acceptance(
    booking: (&PgPool, &str, &Delivery),
    relay: &mut Relay,
    listener: &TcpListener,
) -> Result<()> {
    let (pool, email, original) = booking;
    let observed = async {
        let mut ticks = interval(Duration::from_millis(100));
        loop {
            ticks.tick().await;
            let current = observe(pool, email).await?;
            current.assert_same(original)?;
            ensure!(
                current.attempts == original.attempts,
                "Worker sent another attempt after the final 250"
            );
            if current.sent {
                return Ok(());
            }
            current.assert_held(
                original,
                original.claim.context("Missing original ack fence")?,
            )?;
        }
    };
    tokio::pin!(observed);
    let unexpected_session = async {
        listener.accept().await?;
        anyhow::bail!("Another SMTP connection appeared after final 250")
    };
    tokio::pin!(unexpected_session);
    timeout(Duration::from_secs(12), async {
        tokio::select! {
            result = &mut observed => result,
            result = &mut unexpected_session => result,
            result = relay.finish() => {
                // Some adapters QUIT before they return the acceptance to the worker.
                result?;
                tokio::select! {
                    result = observed => result,
                    result = unexpected_session => result,
                }
            }
        }
    })
    .await
    .context("No recorded positive acknowledgement for the original job")?
}
