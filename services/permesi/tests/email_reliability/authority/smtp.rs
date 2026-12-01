//! Drives owned loopback SMTP refusal stages independently of candidate classifications.
//!
//! Flow Overview: observe the wire command before replying, forbid transaction
//! advancement, compare the sealed pending authority and meters, then deliver
//! the unchanged submission to Mailpit when the same relay recovers.

#[path = "smtp/tls.rs"]
mod tls;
pub(super) use tls::Tls;

use super::{
    Fixture, Purpose, Relay, Served, Signup, WINDOW, attempt_counts, deliver, negative,
    redeem_signup,
};
use anyhow::{Context, Result, ensure};
use std::{io::ErrorKind, net::SocketAddr};
use test_support::mailpit::synthetic_recipient;
use tokio::{
    io::{
        AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
        BufReader,
    },
    net::TcpListener,
    time::timeout,
};

const REFUSAL: &str = "unknown_scope_rejection";

#[derive(Clone, Copy)]
pub(super) enum Reject {
    Mail550,
    Rcpt550,
    Greeting551,
    EncryptedRcpt551,
    Mail450,
}

impl Reject {
    /// Include meaningless forwarding text; it must never alter the observed or captured recipient.
    const fn reply(self) -> &'static [u8] {
        match self {
            Self::Mail550 | Self::Rcpt550 => b"550 fixture try <do-not-follow@permesi.test>\r\n",
            Self::Greeting551 | Self::EncryptedRcpt551 => {
                b"551 fixture try <do-not-follow@permesi.test>\r\n"
            }
            Self::Mail450 => b"450 fixture retry\r\n",
        }
    }
}

/// Each negative stage gets its own candidate, metrics baseline, and one signup issuance.
pub(super) async fn disposition(
    fixture: &Fixture,
    app: &Served,
    case: (SocketAddr, Reject, Option<&Tls>),
) -> Result<()> {
    let (address, stage, tls) = case;
    let listener = Relay::bind(address).await?;
    let email = synthetic_recipient();
    let signup = Signup::register(app, &fixture.admission, (&email, None)).await?;
    let booking = fixture.booking(&email, Purpose::Signup);
    let original = booking.observe().await?;
    reject(&listener, (stage, tls), &email).await?;
    if matches!(stage, Reject::Rcpt550 | Reject::EncryptedRcpt551) {
        booking
            .until(|job| {
                if job.outcome.is_none() {
                    return Ok(false);
                }
                ensure!(
                    job.attempts == 1,
                    "Repeated permanently rejected submission"
                );
                job.retired(&original, "smtp_rejected")?;
                ensure!(
                    !job.authority.consumed && !job.authority.active,
                    "SMTP changed the account"
                );
                Ok(true)
            })
            .await?;
        attempt_counts(app, Purpose::Signup, "permanent_rejection", 1).await?;
        ensure!(
            fixture.mail.messages_to(&email).await?.is_empty(),
            "Rejected message reached Mailpit"
        );
        ensure!(
            fixture
                .mail
                .messages_to("do-not-follow@permesi.test")
                .await?
                .is_empty(),
            "Forwarded a rejected message"
        );
        return Ok(());
    }
    let idle = negative(booking, &original, 1).await?;
    attempt_counts(app, Purpose::Signup, REFUSAL, 1).await?;
    ensure!(
        fixture.mail.messages_to(&email).await?.is_empty(),
        "Negative attempt reached Mailpit"
    );
    drop(listener);
    let listener = Relay::bind(address).await?;
    booking.make_due(&idle, None).await?;
    let captured = if let Some(tls) = tls {
        tls.deliver(fixture, booking, (&listener, &original))
            .await?
    } else {
        deliver(fixture, booking, (&listener, &original, 2))
            .await?
            .1
    };
    ensure!(
        fixture
            .mail
            .messages_to("do-not-follow@permesi.test")
            .await?
            .is_empty(),
        "Relay reply text was used as a destination"
    );
    redeem_signup(booking, &original, signup, &captured).await
}

/// Keep a real job alive through actual negatives at before and at the two removed limits.
pub(super) async fn retry_limits(
    fixture: &Fixture,
    app: &Served,
    address: SocketAddr,
) -> Result<()> {
    let listener = Relay::bind(address).await?;
    let email = synthetic_recipient();
    let signup = Signup::register(app, &fixture.admission, (&email, None)).await?;
    let booking = fixture.booking(&email, Purpose::Signup);
    let original = booking.observe().await?;
    let mut idle = None;
    for (seed, actual, observed) in [(None, 1, 1), (Some(4), 5, 2), (Some(99), 100, 3)] {
        if let Some(previous) = &idle {
            booking.make_due(previous, seed).await?;
        }
        reject(&listener, (Reject::Mail550, None), &email).await?;
        idle = Some(negative(booking, &original, actual).await?);
        attempt_counts(app, Purpose::Signup, REFUSAL, observed).await?;
    }
    ensure!(
        fixture.mail.messages_to(&email).await?.is_empty(),
        "Negative history reached Mailpit"
    );
    booking
        .make_due(&idle.context("No durable negative at attempt 100")?, None)
        .await?;
    let (_, captured) = deliver(fixture, booking, (&listener, &original, 101)).await?;
    redeem_signup(booking, &original, signup, &captured).await
}

/// Uses the MAIL transient path only to avoid a long relay cooldown before the revocation gate.
pub(super) async fn transient(listener: &TcpListener, email: &str) -> Result<()> {
    reject(listener, (Reject::Mail450, None), email).await
}

/// The peer chooses the stage before the reply; no provider strings infer a candidate disposition.
async fn reject(listener: &TcpListener, target: (Reject, Option<&Tls>), email: &str) -> Result<()> {
    let (stage, tls) = target;
    timeout(WINDOW, async {
        let (socket, _) = listener.accept().await?;
        let mut clear = BufReader::new(socket);
        match stage {
            Reject::Greeting551 => negative_tail(&mut clear, stage.reply()).await,
            Reject::EncryptedRcpt551 => {
                let mut encrypted = tls.context("No SMTP trust fixture")?.upgrade(clear).await?;
                envelope(&mut encrypted, email).await?;
                negative_tail(&mut encrypted, stage.reply()).await
            }
            Reject::Mail550 | Reject::Rcpt550 | Reject::Mail450 => {
                greeting(&mut clear, b"250 fixture\r\n").await?;
                if matches!(stage, Reject::Rcpt550) {
                    envelope(&mut clear, email).await?;
                } else {
                    line(&mut clear, "MAIL FROM:").await?;
                }
                negative_tail(&mut clear, stage.reply()).await
            }
        }
    })
    .await
    .context("Expected negative SMTP exchange was not observed")?
}

/// Accepts only a connection close or polite QUIT after a negative; no RCPT after MAIL and no DATA.
async fn negative_tail(
    stream: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    frame: &[u8],
) -> Result<()> {
    reply(stream, frame).await?;
    let mut tail = String::new();
    match stream.take(64).read_line(&mut tail).await {
        Ok(0) => Ok(()),
        Ok(_) if tail == "QUIT\r\n" => reply(stream, b"221 bye\r\n").await,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(())
        }
        Ok(_) | Err(_) => anyhow::bail!("Candidate advanced after the negative SMTP reply"),
    }
}

/// Echoes the transport's exact SMTP envelope only after checking the authorized recipient.
async fn envelope(
    stream: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    email: &str,
) -> Result<(String, String)> {
    let from = line(stream, "MAIL FROM:").await?;
    reply(stream, b"250 sender\r\n").await?;
    let to = line(stream, "RCPT TO:").await?;
    ensure!(
        to.trim_end()
            .eq_ignore_ascii_case(&format!("RCPT TO:<{email}>")),
        "Candidate addressed an unexpected SMTP recipient"
    );
    Ok((from, to))
}

/// Advertises only the specified fixture capabilities; this never enables PIPELINING.
async fn greeting(
    stream: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    capabilities: &[u8],
) -> Result<()> {
    reply(stream, b"220 fixture ESMTP\r\n").await?;
    line(stream, "EHLO ").await?;
    reply(stream, capabilities).await
}

/// Reads complete bounded wire frames and never includes the input in diagnostics.
async fn line(stream: &mut BufReader<impl AsyncRead + Unpin>, prefix: &str) -> Result<String> {
    let mut frame = String::new();
    stream.take(8193).read_line(&mut frame).await?;
    ensure!(
        frame.len() <= 8192 && frame.ends_with("\r\n") && frame.starts_with(prefix),
        "Unexpected or incomplete SMTP protocol stage"
    );
    Ok(frame)
}

/// Flushes a full SMTP reply through the TLS or plaintext stream.
async fn reply(
    stream: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    frame: &[u8],
) -> Result<()> {
    stream.get_mut().write_all(frame).await?;
    stream.get_mut().flush().await?;
    Ok(())
}
