//! Matches real Mailpit captures to one durable identity without emitting message contents.
//!
//! Flow Overview: select by stable Message-ID, verify the envelope and digest,
//! and redeem only through the original signup binding.

use super::{Booking, FRONTEND, Fixture, Job, Purpose, Signup};
use anyhow::{Context, Result, ensure};
use sha2::{Digest as _, Sha256};
use test_support::mailpit::CapturedMessage;

/// Selects the exact SMTP Message-ID and a single envelope, even with prior signup mail.
pub(super) async fn capture(
    fixture: &Fixture,
    booking: Booking<'_>,
    original: &Job,
) -> Result<CapturedMessage> {
    let messages = fixture.mail.messages_to(booking.email).await?;
    let mut matched = None;
    for message in &messages {
        let headers = fixture.mail.headers(&message.id).await?;
        if headers
            .iter()
            .filter(|(header, _)| header.eq_ignore_ascii_case("Message-ID"))
            .flat_map(|(_, values)| values)
            .map(String::as_str)
            .eq([original.message_id()])
        {
            ensure!(matched.is_none(), "Original Message-ID was captured twice");
            matched = Some(fixture.mail.message(&message.id).await?);
        }
    }
    let captured = matched.context("Mailpit did not capture the exact original Message-ID")?;
    let count = match booking.purpose {
        Purpose::Signup => 1,
        Purpose::Reset => 2,
    };
    ensure!(
        messages.len() == count && captured.recipients().eq([booking.email]),
        "Capture count or envelope changed"
    );
    Ok(captured)
}

/// Extracts an exact configured mail capability and matches it to the originally issued digest.
pub(super) fn token<'a>(
    message: &'a CapturedMessage,
    purpose: Purpose,
    original: &Job,
) -> Result<&'a str> {
    let prefix = format!("{FRONTEND}{}#token=", purpose.link_path());
    let mut matches = message
        .text
        .lines()
        .filter_map(|line| line.trim().strip_prefix(&prefix));
    let token = matches
        .next()
        .context("No capability at the configured mail-link origin")?;
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    ensure!(
        matches.next().is_none() && digest.as_slice() == original.hash(),
        "Captured capability does not exactly match the original verifier"
    );
    Ok(token)
}

/// Requires wrong-context refusal and exact consumption by the original signup binding.
pub(super) async fn redeem_signup(
    booking: Booking<'_>,
    original: &Job,
    signup: Signup<'_>,
    capture: &CapturedMessage,
) -> Result<()> {
    signup
        .redeem(token(capture, Purpose::Signup, original)?)
        .await?;
    let active = booking.observe().await?;
    active.retired(original, "smtp_accepted")?;
    ensure!(
        active.authority.active && active.authority.consumed && !active.authority.expired,
        "Signup did not consume the original live authority"
    );
    Ok(())
}
