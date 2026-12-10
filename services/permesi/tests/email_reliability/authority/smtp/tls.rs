//! Loopback STARTTLS peer with an in-memory leaf key and disposable public trust root.
//!
//! Flow Overview: negotiate a genuine upgrade and encrypted EHLO, then prove
//! positive recovery at the same verified endpoint with unmodified DATA.

use super::{
    super::{Booking, Fixture, Job, WINDOW, accepted, capture},
    envelope, greeting, line, reply,
};
use anyhow::{Context, Result, ensure};
use rustls::{ServerConfig, crypto::aws_lc_rs::default_provider, pki_types::PrivatePkcs8KeyDer};
use std::{fs, net::Ipv4Addr, os::unix::fs::DirBuilderExt as _, path::PathBuf, sync::Arc};
use test_support::mailpit::CapturedMessage;
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use uuid::Uuid;

pub(in super::super) struct Tls {
    dir: Scratch,
    pub(in super::super) ca_pem: PathBuf,
    acceptor: TlsAcceptor,
}

impl Tls {
    /// Creates a CA and a separately signed leaf for the candidate's literal loopback SMTP host.
    pub(in super::super) fn new() -> Result<Self> {
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_key = rcgen::KeyPair::generate()?;
        let ca_cert = ca.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let leaf_key = rcgen::KeyPair::generate()?;
        let leaf = rcgen::CertificateParams::new(vec![Ipv4Addr::LOCALHOST.to_string()])?
            .signed_by(&leaf_key, &issuer)?;
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            )?;
        let dir = std::env::temp_dir().join(format!("smtp-ca-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let dir = Scratch(dir);
        let ca_pem = dir.0.join("ca.pem");
        fs::write(&ca_pem, ca_cert.pem())?;
        Ok(Self {
            dir,
            ca_pem,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        })
    }

    /// Verifies that only STARTTLS, not an envelope command, follows cleartext EHLO.
    pub(super) async fn upgrade(
        &self,
        mut clear: BufReader<TcpStream>,
    ) -> Result<BufReader<TlsStream<TcpStream>>> {
        greeting(&mut clear, b"250-fixture\r\n250 STARTTLS\r\n").await?;
        line(&mut clear, "STARTTLS\r\n").await?;
        ensure!(
            clear.buffer().is_empty(),
            "Candidate advanced before verified STARTTLS"
        );
        reply(&mut clear, b"220 upgrade\r\n").await?;
        let stream = self
            .acceptor
            .accept(clear.into_inner())
            .await
            .context("Candidate did not negotiate the expected verified TLS")?;
        let mut stream = BufReader::new(stream);
        line(&mut stream, "EHLO ").await?;
        reply(&mut stream, b"250 fixture\r\n").await?;
        Ok(stream)
    }

    /// Relays one exact encrypted transaction to the owned sink with no provider-directed routing.
    pub(super) async fn deliver(
        &self,
        fixture: &Fixture,
        booking: Booking<'_>,
        shipment: (&TcpListener, &Job),
    ) -> Result<CapturedMessage> {
        let (listener, original) = shipment;
        timeout(WINDOW, async {
            let (socket, _) = listener.accept().await?;
            let mut candidate = self.upgrade(BufReader::new(socket)).await?;
            let (from, to) = envelope(&mut candidate, booking.email).await?;
            let held = booking.observe().await?;
            held.pending_same(original)?;
            ensure!(
                held.claim.is_some() && held.attempts == 2,
                "Wrong retry at TLS RCPT"
            );
            reply(&mut candidate, b"250 recipient\r\n").await?;
            line(&mut candidate, "DATA\r\n").await?;
            let mut sink = BufReader::new(
                TcpStream::connect((Ipv4Addr::LOCALHOST, fixture.mail.smtp_port())).await?,
            );
            line(&mut sink, "220 ").await?;
            for (command, expected) in [
                ("EHLO fixture\r\n", "250"),
                (from.as_str(), "250"),
                (to.as_str(), "250"),
                ("DATA\r\n", "354"),
            ] {
                reply(&mut sink, command.as_bytes()).await?;
                loop {
                    let frame = line(&mut sink, expected).await?;
                    match frame.as_bytes().get(3) {
                        Some(b'-') => (),
                        Some(b' ') => break,
                        Some(_) | None => anyhow::bail!("Unexpected owned sink reply"),
                    }
                }
            }
            reply(&mut candidate, b"354 data\r\n").await?;
            let mut bytes = 0;
            loop {
                let frame = line(&mut candidate, "").await?;
                bytes += frame.len();
                ensure!(bytes <= 32_768, "Unexpected TLS message size");
                reply(&mut sink, frame.as_bytes()).await?;
                if frame == ".\r\n" {
                    break;
                }
            }
            line(&mut sink, "250 ").await?;
            reply(&mut candidate, b"250 queued\r\n").await?;
            accepted(booking, original, 2).await?;
            capture(fixture, booking, original).await
        })
        .await
        .context("Verified original STARTTLS relay did not recover")?
    }

    /// Explicit teardown backs the drop fallback and is included in the success marker.
    pub(in super::super) fn close(self) -> Result<()> {
        fs::remove_dir_all(&self.dir.0).context("Cannot remove owned SMTP trust fixture")
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("Cannot remove owned SMTP trust fixture");
        }
    }
}
