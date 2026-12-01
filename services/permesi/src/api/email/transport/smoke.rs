//! One-shot operator smoke; no service configuration, outbox job or account is involved.
//!
//! Flow Overview: authorize one address, validate the endpoint with the worker's dispatch
//! rules, prepare its actual Sender, then acquire credentials and submit one synthetic message.
//! The integration executable owns all environment and credential I/O.

use super::{super::DeliveryConfig, Sender};
use crate::api::handlers::auth::registration::parse_domain;
use anyhow::{Context, Result, anyhow, ensure};
use lettre::{
    Address, Message,
    message::Mailbox,
    transport::smtp::{authentication::Credentials, client::Certificate},
};
use rustls::pki_types::{CertificateDer, pem::PemObject as _};

/// Accept only a bare ASCII mailbox, without lists, quoted names, comments or normalization.
fn mailbox(raw: &str) -> Option<Address> {
    let (local, domain) = raw.split_once('@')?;
    if raw.len() > 254
        || local.len() > 64
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        || local.split('.').any(str::is_empty)
        || parse_domain(domain).ok()? != domain
    {
        return None;
    }
    raw.parse().ok()
}

/// Exercise the worker transport, not its storage or retry loop. No arbitrary body or envelope
/// is accepted. Configuration is smoke-scoped and never obtained from the service environment.
///
/// # Errors
/// Refuses before calling `credentials` or networking unless all guards pass. A fixed relay
/// failure after submission is not evidence that it is safe to resend.
pub async fn external_smtp_smoke(
    value: impl Fn(&str) -> Option<String>,
    credentials: impl FnOnce() -> Option<Credentials>,
) -> Result<()> {
    ensure!(
        value("PERMESI_SMTP_EXTERNAL_TEST").as_deref() == Some("1"),
        "set PERMESI_SMTP_EXTERNAL_TEST=1 to opt in"
    );
    let to = value("PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT")
        .as_deref()
        .and_then(mailbox)
        .context("set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT to one bare mailbox")?;
    let from = value("PERMESI_SMTP_EXTERNAL_FROM")
        .filter(|s| mailbox(s).is_some())
        .context("set PERMESI_SMTP_EXTERNAL_FROM to one bare mailbox")?;
    let tls = value("PERMESI_SMTP_EXTERNAL_TLS")
        .filter(|s| matches!(s.as_str(), "implicit" | "starttls"))
        .context("set PERMESI_SMTP_EXTERNAL_TLS to implicit or starttls")?;
    let host = value("PERMESI_SMTP_EXTERNAL_HOST").context("set PERMESI_SMTP_EXTERNAL_HOST")?;
    let port = value("PERMESI_SMTP_EXTERNAL_PORT").context("set PERMESI_SMTP_EXTERNAL_PORT")?;
    let matches = crate::cli::commands::with_registration_args(clap::Command::new("smoke"))
        .mut_args(|arg| arg.env(None::<&str>))
        .try_get_matches_from([
            "smoke",
            "--smtp-host",
            &host,
            "--smtp-port",
            &port,
            "--smtp-tls",
            &tls,
            "--smtp-from",
            &from,
        ])
        .map_err(|_| anyhow!("invalid smoke SMTP endpoint"))?;
    let mut settings = DeliveryConfig::from_matches(&matches)
        .map_err(|_| anyhow!("invalid smoke SMTP endpoint"))?
        .smtp;
    if let Some(pem) = value("PERMESI_SMTP_EXTERNAL_CA_PEM") {
        let der = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| anyhow!("invalid smoke CA"))?;
        settings.ca =
            Some(Certificate::from_der(der.to_vec()).map_err(|_| anyhow!("invalid smoke CA"))?);
    }
    let mail = Message::builder()
        .from(settings.from.clone())
        .to(Mailbox::new(None, to.clone()))
        .subject("Permesi SMTP smoke test")
        .body("Synthetic transport check. No account action is required.".to_owned())
        .map_err(|_| anyhow!("invalid smoke message"))?;
    ensure!(mail.envelope().to() == [to], "unexpected smoke envelope");
    let mut sender = Sender::new(settings)?;
    sender.settings.credentials = Some(
        credentials()
            .context("provide valid smoke SMTP credentials")?
            .into(),
    );
    sender.send(mail).await?;
    Ok(())
}
