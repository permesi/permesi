//! Submit one authenticated outbox envelope with command-scoped SMTP replies.
//!
//! Flow Overview: negotiate envelope extensions, confirm the only recipient, wait for
//! 354, then let lettre frame and dot-stuff DATA. After the body starts, losing a
//! reply is ambiguous. Only a final success allows connection reuse or acknowledgement.

use super::RelayFailure;
use lettre::{
    Address, Message,
    transport::smtp::{
        client::AsyncSmtpConnection,
        commands::{Data, Mail, Rcpt},
        extension::{Extension, MailBodyParameter, MailParameter},
        response::Severity,
    },
};

/// Retain lettre's negotiated SMTPUTF8 and 8BITMIME requirements when using individual commands.
fn mail_command(
    connection: &AsyncSmtpConnection,
    message: &Message,
    body: &[u8],
) -> Result<Mail, RelayFailure> {
    let envelope = message.envelope();
    let utf8 = envelope
        .from()
        .into_iter()
        .chain(envelope.to())
        .any(|address| {
            let text: &str = address.as_ref();
            !text.is_ascii()
        });
    let mut options = Vec::new();
    for (needed, extension, parameter) in [
        (utf8, Extension::SmtpUtfEight, MailParameter::SmtpUtfEight),
        (
            !body.is_ascii(),
            Extension::EightBitMime,
            MailParameter::Body(MailBodyParameter::EightBitMime),
        ),
    ] {
        if needed {
            if !connection.server_info().supports_feature(extension) {
                return Err(RelayFailure::Operational);
            }
            options.push(parameter);
        }
    }
    Ok(Mail::new(envelope.from().cloned(), options))
}

/// Start the envelope. A missing MAIL reply or a 421 means an idle connection may have
/// closed between transactions. At this point the worker has sent neither recipient nor body.
pub(super) async fn begin(
    connection: &mut AsyncSmtpConnection,
    message: &Message,
    bytes: &[u8],
) -> Result<bool, RelayFailure> {
    let mail = mail_command(connection, message, bytes)?;
    match connection.command(mail).await {
        Ok(reply)
            if reply.code().severity == Severity::PositiveCompletion && !reply.has_code(221) =>
        {
            Ok(true)
        }
        Ok(_) => Err(RelayFailure::Operational),
        Err(err) if matches!(err.status().map(u16::from), None | Some(421)) => Ok(false),
        Err(err) => Err(RelayFailure::before_body(&err)),
    }
}

/// Complete the sole recipient's envelope after MAIL succeeds. Only an explicit negative
/// reply can establish non-acceptance after DATA starts. No reconnect is possible here.
pub(super) async fn submit(
    connection: &mut AsyncSmtpConnection,
    recipient: &Address,
    bytes: &[u8],
    body_started: &mut bool,
) -> Result<(), RelayFailure> {
    let response = connection
        .command(Rcpt::new(recipient.clone(), vec![]))
        .await
        .map_err(|e| match e.status().map(u16::from) {
            Some(550 | 551 | 553 | 554) => RelayFailure::Permanent,
            _ => RelayFailure::before_body(&e),
        })?;
    if response.code().severity != Severity::PositiveCompletion {
        return Err(RelayFailure::Operational);
    }
    let response = connection.command(Data).await.map_err(|e| {
        if e.status().is_some_and(|c| u16::from(c) == 554) {
            RelayFailure::Permanent
        } else {
            RelayFailure::before_body(&e)
        }
    })?;
    if !response.has_code(354) {
        return Err(RelayFailure::Operational);
    }
    *body_started = true;
    let response = connection.message(bytes).await.map_err(|e| {
        if e.is_permanent() {
            RelayFailure::Permanent
        } else if e.is_transient() {
            RelayFailure::before_body(&e)
        } else {
            RelayFailure::Ambiguous
        }
    })?;
    if response.code().severity == Severity::PositiveCompletion && !response.has_code(221) {
        Ok(())
    } else {
        Err(RelayFailure::Ambiguous)
    }
}
