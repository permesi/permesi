//! Format operational account mail without letting body content select headers or recipients.
//!
//! Flow Overview: The worker authenticates the persisted message and passes its server-built
//! link and configured sender here. Composition preserves the link while encoding it for
//! plain text and an HTML attribute; lettre handles the MIME wire representation.

use super::{
    EmailMessage,
    notice::{Notice, Text},
    payload::Purpose,
};
use anyhow::{Result, anyhow, ensure};
use lettre::{
    Address, Message,
    message::{Mailbox, MultiPart},
};

/// Render both alternatives from the same authenticated, server-built link. A security notice
/// carries its text in front of the link.
///
/// # Errors
///
/// Returns a fixed error for malformed delivery fields or an invalid MIME message.
pub(super) fn render(from: &Mailbox, message: &EmailMessage) -> Result<Message> {
    let recipient: Address = message
        .to_email
        .parse()
        .map_err(|_| anyhow!("invalid recipient"))?;
    ensure!(
        !message.message_id.chars().any(char::is_control),
        "invalid email message ID"
    );
    let (text, link) = match message.purpose {
        Purpose::Verification => (
            Text {
                subject: "Verify your Permesi email address".to_owned(),
                intro: None,
                action: "Verify your email address",
                closing: "If you did not request this account, ignore this email.",
            },
            message.link.as_str(),
        ),
        Purpose::PasswordReset => (
            Text {
                subject: "Reset your Permesi password".to_owned(),
                intro: None,
                action: "Reset your Permesi password",
                closing: "If you did not request this reset, ignore this email.",
            },
            message.link.as_str(),
        ),
        Purpose::SecurityNotice => {
            let (notice, link) = Notice::open(&message.link)?;
            (notice.text(), link)
        }
    };
    ensure!(!link.chars().any(char::is_control), "invalid email link");
    let Text {
        subject,
        intro,
        action,
        closing,
    } = text;
    let (plain, html) = match intro {
        None => (format!("{action} using this link:"), String::new()),
        Some(intro) => (
            format!("{intro}\n\n{action}:"),
            format!("<p>{}</p>", escape(&intro)),
        ),
    };
    let plain = format!("{plain}\n\n{link}\n\n{closing}");
    let href = escape(link);
    let html = format!("{html}<p><a href=\"{href}\">{action}</a></p><p>{closing}</p>");

    Message::builder()
        .from(from.clone())
        .to(Mailbox::new(None, recipient))
        .message_id(Some(message.message_id.clone()))
        .subject(subject)
        .multipart(MultiPart::alternative_plain_html(plain, html))
        .map_err(|_| anyhow!("invalid email message"))
}

/// Makes text safe inside an HTML element or a quoted attribute.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::{EmailMessage, Message, Notice, render};
    use crate::{api::email::payload::Purpose, cli::commands::auth::FrontendUrls};
    use anyhow::{Context, Result, anyhow, ensure};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    const SENDER: &str = "accounts@sender.test";
    const RECIPIENT: &str = "person@recipient.test";
    const MESSAGE_ID: &str = "<00000000-0000-4000-8000-000000000001@original.test>";

    /// Supply persisted job values and a sender from independent fixture domains.
    fn message(purpose: Purpose, link: String) -> EmailMessage {
        EmailMessage {
            purpose,
            link,
            to_email: RECIPIENT.into(),
            message_id: MESSAGE_ID.into(),
        }
    }

    /// Look up and unfold a header in the formatted test message or part.
    fn header(headers: &str, name: &str) -> Option<String> {
        let mut lines = headers.lines();
        let mut value = lines.find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })?;
        for line in lines.take_while(|line| line.starts_with([' ', '\t'])) {
            value.push(' ');
            value.push_str(line.trim());
        }
        Some(value)
    }

    /// Read the two UTF-8 alternatives from the real serialized message.
    fn alternatives(mail: &Message) -> Result<(String, String)> {
        let bytes = mail.formatted();
        let wire = std::str::from_utf8(&bytes)?;
        let (headers, body) = wire.split_once("\r\n\r\n").context("expected MIME body")?;
        let content_type =
            header(headers, "Content-Type").context("expected multipart alternative")?;
        let (media_type, parameters) = content_type
            .split_once(';')
            .context("expected multipart alternative with boundary")?;
        ensure!(
            media_type == "multipart/alternative",
            "expected multipart alternative"
        );
        let boundary = parameters
            .trim()
            .strip_prefix("boundary=")
            .context("expected boundary parameter")?
            .trim_matches('"');
        let delimiter = format!("--{boundary}");
        let mut parts = body.split(&delimiter);
        ensure!(parts.next() == Some(""), "expected first MIME delimiter");
        let plain = decode_part(
            parts.next().context("expected plain text part")?,
            "text/plain",
        )?;
        let html = decode_part(parts.next().context("expected HTML part")?, "text/html")?;
        ensure!(
            parts.next() == Some("--\r\n") && parts.next().is_none(),
            "expected closing MIME delimiter"
        );
        Ok((plain, html))
    }

    /// Decode the transfer encodings lettre selects for a UTF-8 string body.
    fn decode_part(part: &str, media_type: &str) -> Result<String> {
        let part = part.strip_prefix("\r\n").context("expected MIME part")?;
        let (headers, body) = part
            .split_once("\r\n\r\n")
            .context("expected MIME part body")?;
        let body = body
            .strip_suffix("\r\n")
            .context("expected end of MIME part")?;
        let content_type = header(headers, "Content-Type").context("expected part Content-Type")?;
        let (part_media_type, charset) = content_type
            .split_once(';')
            .context("expected MIME part Content-Type and charset")?;
        ensure!(
            part_media_type == media_type && charset.trim().eq_ignore_ascii_case("charset=utf-8"),
            "expected UTF-8 {media_type}"
        );
        let bytes = match header(headers, "Content-Transfer-Encoding").as_deref() {
            Some("7bit") => return Ok(body.to_owned()),
            Some("base64") => STANDARD
                .decode(body.lines().collect::<String>())
                .map_err(|_| anyhow!("expected valid base64 MIME body"))?,
            Some("quoted-printable") => {
                let mut decoded = Vec::new();
                for (index, segment) in body.split('=').enumerate() {
                    match (index, segment.as_bytes()) {
                        (0, plain) | (_, [b'\r', b'\n', plain @ ..]) => {
                            decoded.extend_from_slice(plain);
                        }
                        (_, [first, second, rest @ ..]) => {
                            let mut byte = [0];
                            hex::decode_to_slice([*first, *second], &mut byte)
                                .map_err(|_| anyhow!("expected valid quoted-printable escape"))?;
                            decoded.extend_from_slice(&byte);
                            decoded.extend_from_slice(rest);
                        }
                        _ => return Err(anyhow!("expected valid quoted-printable MIME body")),
                    }
                }
                decoded
            }
            _ => return Err(anyhow!("expected supported MIME transfer encoding")),
        };
        String::from_utf8(bytes).map_err(|_| anyhow!("expected decoded UTF-8 MIME body"))
    }

    #[test]
    fn render_preserves_prefixed_links_and_stable_delivery_headers() -> anyhow::Result<()> {
        let from = SENDER.parse()?;
        let base = FrontendUrls::parse("https://frontend.test/console/accounts".into())?;
        for (purpose, route, subject) in [
            (
                Purpose::Verification,
                "/verify-email",
                "Verify your Permesi email address",
            ),
            (
                Purpose::PasswordReset,
                "/reset-password",
                "Reset your Permesi password",
            ),
        ] {
            let persisted = format!("{}{route}#token=fixture_42", base.mail_base());
            let mail = render(&from, &message(purpose, persisted.clone()))?;

            let (plain, html) = alternatives(&mail)?;
            assert!(
                plain.lines().any(|line| line == persisted),
                "expected exact plain-text link"
            );
            assert!(
                html.contains(&format!("href=\"{persisted}\"")),
                "expected exact HTML link"
            );
            let wire = mail.formatted();
            let headers = std::str::from_utf8(&wire)?
                .split_once("\r\n\r\n")
                .context("expected message headers")?
                .0;
            for (name, value) in [
                ("Subject", subject),
                ("Message-ID", MESSAGE_ID),
                ("From", SENDER),
                ("To", RECIPIENT),
            ] {
                ensure!(
                    header(headers, name).as_deref() == Some(value),
                    "unexpected {name} header"
                );
            }
            ensure!(
                header(headers, "Reply-To").is_none()
                    && header(headers, "List-Unsubscribe").is_none(),
                "unexpected operational email header"
            );
            ensure!(
                mail.envelope().from() == Some(&SENDER.parse()?)
                    && mail.envelope().to() == [RECIPIENT.parse()?],
                "unexpected SMTP envelope"
            );
        }
        Ok(())
    }

    #[test]
    fn render_says_what_changed_before_the_link_of_a_notice() -> anyhow::Result<()> {
        let link = "https://frontend.test/account/security";
        let notice = Notice::ProviderConnected("A & B".into());
        let mail = render(
            &SENDER.parse()?,
            &message(Purpose::SecurityNotice, notice.with_link(link)),
        )?;
        let (plain, html) = alternatives(&mail)?;
        assert!(plain.starts_with("You can now sign in to your Permesi account with A & B."));
        assert!(plain.lines().any(|line| line == link));
        assert!(
            html.starts_with("<p>You can now sign in to your Permesi account with A &amp; B.</p>")
        );
        assert!(html.contains(&format!("href=\"{link}\"")));
        for text in [plain, html] {
            assert!(text.contains("If this was not you"));
        }
        Ok(())
    }

    #[test]
    fn render_preserves_utf8_and_percent_sequences_with_html_attribute_escaping()
    -> anyhow::Result<()> {
        // Synthetic composition fixture: real producers generate ASCII base64url tokens.
        let link = "https://frontend.test/console/verify-email#token=café%2F%25&\"'<>";
        let mail = render(
            &SENDER.parse()?,
            &message(Purpose::Verification, link.into()),
        )?;

        let (plain, html) = alternatives(&mail)?;
        assert!(
            plain.lines().any(|line| line == link),
            "expected UTF-8 plain-text link"
        );
        assert!(
            html.contains("href=\"https://frontend.test/console/verify-email#token=café%2F%25&amp;&quot;&#39;&lt;&gt;\""),
            "expected correctly escaped UTF-8 HTML link"
        );
        Ok(())
    }

    #[test]
    fn render_rejects_line_breaks_without_echoing_message_values() -> anyhow::Result<()> {
        const LINK: &str = "https://frontend.test/console/verify-email#token=fixture";
        let from = SENDER.parse()?;
        let valid = || message(Purpose::Verification, LINK.into());
        let (mut bad_link, mut bad_id, mut bad_recipient) = (valid(), valid(), valid());
        bad_link.link.push_str("\r\n");
        bad_id.message_id.push_str("\r\n");
        bad_recipient.to_email.push_str("\r\n");

        for (message, expected) in [
            (bad_link, "invalid email link"),
            (bad_id, "invalid email message ID"),
            (bad_recipient, "invalid recipient"),
        ] {
            let result = render(&from, &message);
            assert!(
                matches!(result, Err(error) if error.to_string() == expected),
                "malformed field did not return the fixed error: {expected}"
            );
        }
        Ok(())
    }
}
