//! Fresh-deployment gates for the durable email outbox, on empty owned PostgreSQL and OpenBao.
//!
//! Flow Overview: the first case bootstraps the canonical SQL on an empty cluster, serves the
//! candidate with the shipped OpenBao policy, takes a real signup and a real password reset
//! while the relay is gone, reapplies the canonical SQL over the live rows and restarts the same
//! binary, then redeems both original capabilities from the restored relay. The second case
//! requires bad inputs to stop before any listener, an old-shaped schema to be refused without
//! mutation, and a valid but offline relay to leave IAM ready. Neither case is skipped when a
//! dependency is missing: setup failure is a failure.

#[path = "email_fresh_deploy/bootstrap.rs"]
mod bootstrap;
// The browser, evidence and signup modules are the reliability target's own, shared verbatim;
// this target uses only part of their surface.
#[allow(
    dead_code,
    reason = "shared verbatim; the browser witness is unused here"
)]
#[path = "email_reliability/chromium.rs"]
mod chromium;
#[allow(
    dead_code,
    reason = "shared verbatim; lease-hold assertions are unused here"
)]
#[path = "email_reliability/delivery.rs"]
mod delivery;
#[path = "email_fresh_deploy/fixture.rs"]
mod fixture;
#[path = "email_fresh_deploy/invalid.rs"]
mod invalid;
#[path = "email_fresh_deploy/outbox.rs"]
mod outbox;
#[path = "email_fresh_deploy/relay.rs"]
mod relay;
#[path = "email_fresh_deploy/reset.rs"]
mod reset;
#[path = "email_fresh_deploy/restart.rs"]
mod restart;
#[allow(
    dead_code,
    reason = "shared verbatim; the native verify probe is unused here"
)]
#[path = "email_reliability/signup.rs"]
mod signup;

use anyhow::Result;

/// Pending original intents survive an outage, SQL reapplication and a restart of the same bytes.
#[tokio::test]
async fn fresh_deploy_restarts_and_delivers_original() -> Result<()> {
    let evidence = Box::pin(restart::run()).await?;
    println!("fresh_deploy_restarts_and_delivers_original: selected=1 passed=1 {evidence}");
    Ok(())
}

/// Invalid inputs fail before listeners and never mutate; valid offline startup is ready.
#[tokio::test]
async fn fresh_deploy_refuses_invalid_inputs() -> Result<()> {
    let (refusals, layout) =
        tokio::try_join!(invalid::run(), bootstrap::refuses_old_outbox_layout())?;
    println!("fresh_deploy_refuses_invalid_inputs: selected=1 passed=1 {refusals} {layout}");
    Ok(())
}
