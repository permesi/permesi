//! Local TLS SMTP peer exercises real transport, certificate validation and bounded failure.
use super::*;
use lettre::transport::smtp::client::Certificate;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
mod auth;
mod policy;
mod reuse;
mod wire;
mod worker;

fn fixture_message() -> Result<lettre::Message> {
    compose::render(
        &"sender@permesi.test".parse()?,
        &EmailMessage {
            purpose: payload::Purpose::Verification,
            to_email: "recipient@example.test".into(),
            message_id: "<fixture@permesi.test>".into(),
            link: "https://permesi.test/#token=private-test-capability".into(),
        },
    )
}

async fn expect_command(
    stream: &mut BufReader<impl tokio::io::AsyncRead + Unpin>,
    prefix: &str,
) -> Result<()> {
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    anyhow::ensure!(line.starts_with(prefix), "expected SMTP {prefix}");
    Ok(())
}

async fn reply(
    stream: &mut BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    response: &[u8],
) -> Result<()> {
    stream.get_mut().write_all(response).await?;
    stream.get_mut().flush().await?;
    Ok(())
}

async fn greeting(
    stream: &mut BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
) -> Result<()> {
    reply(stream, b"220 localhost ESMTP\r\n").await?;
    expect_command(stream, "EHLO ").await?;
    reply(stream, b"250 localhost\r\n").await
}

/// Returns only whether the expected stable identity arrived, never the message or token.
async fn read_data(
    stream: &mut BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
) -> Result<bool> {
    expect_command(stream, "MAIL FROM:").await?;
    read_after_mail(stream, "Message-ID: <fixture@permesi.test>\r\n").await
}

async fn read_after_mail(
    stream: &mut BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    stable_header: &str,
) -> Result<bool> {
    reply(stream, b"250 sender\r\n").await?;
    expect_command(stream, "RCPT TO:").await?;
    reply(stream, b"250 recipient\r\n").await?;
    expect_command(stream, "DATA\r\n").await?;
    reply(stream, b"354 message\r\n").await?;
    let mut stable = false;
    loop {
        let mut line = String::new();
        anyhow::ensure!(stream.read_line(&mut line).await? != 0, "incomplete DATA");
        if line == ".\r\n" {
            return Ok(stable);
        }
        stable |= line == stable_header;
    }
}

/// Measure close from the caller observing timeout or cancelling, not from the send start.
async fn observe_close(stream: &mut BufReader<impl tokio::io::AsyncRead + Unpin>) -> Result<()> {
    match tokio::time::timeout(Duration::from_secs(1), stream.read_u8()).await? {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        _ => anyhow::bail!("peer did not observe immediate EOF/reset without QUIT"),
    }
}

/// The real relay peer sees closure before the next attempt and cannot acknowledge it with a late reply.
#[tokio::test]
async fn smtp_closes_stalled_connections() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut settings = fixtures::delivery(listener.local_addr()?.port())?.smtp;
    settings.timeout = Duration::from_millis(300);
    let mut sender = transport::Sender::new(settings.clone())?;
    for late_reply in [false, true] {
        let (expired, done) = tokio::sync::oneshot::channel();
        let mail = fixture_message()?;
        let send = async {
            let result = sender.send(mail).await;
            assert_eq!(result, Err(transport::RelayFailure::Ambiguous));
            expired
                .send(())
                .map_err(|()| anyhow::anyhow!("peer closed"))
        };
        let peer = async {
            let (socket, _) = listener.accept().await?;
            let mut stream = BufReader::new(socket);
            greeting(&mut stream).await?;
            assert!(read_data(&mut stream).await?);
            done.await?;
            observe_close(&mut stream).await?;
            if late_reply {
                match reply(&mut stream, b"250 late\r\n").await {
                    Ok(()) => {}
                    Err(error) => assert!(error.downcast_ref::<std::io::Error>().is_some()),
                }
            }
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(send, peer)
        })
        .await??;
    }

    let data = || async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        greeting(&mut stream).await?;
        assert!(read_data(&mut stream).await?);
        anyhow::Ok(stream)
    };
    let mut peer = {
        let mail = fixture_message()?;
        let mut send = std::pin::pin!(sender.send(mail));
        let mut peer = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                _ = &mut send => anyhow::bail!("delivery finished before peer completed DATA"),
                result = data() => result,
            }
        })
        .await??;
        tokio::select! {
            biased;
            _ = &mut send => anyhow::bail!("late reply affected the new SMTP session"),
            () = std::future::ready(()) => {}
        }
        reply(&mut peer, b"250 queued\r\n").await?;
        send.await?;
        peer
    };
    drop(sender);
    observe_close(&mut peer).await?;

    settings.timeout = Duration::from_secs(120);
    let mut busy = transport::Sender::new(settings)?;
    let mut socket = tokio::time::timeout(Duration::from_secs(3), async {
        let mail = fixture_message()?;
        tokio::select! {
            _ = busy.send(mail) => anyhow::bail!("busy delivery completed before cancellation"),
            result = data() => result,
        }
    })
    .await??;
    observe_close(&mut socket).await?;
    Ok(())
}

/// Validated test configuration uses normal dispatch parsing rather than disabling TLS.
fn settings(port: u16, tls: &str) -> Result<DeliveryConfig> {
    settings_with_options(port, tls, &[])
}

fn settings_with_options(port: u16, tls: &str, extra: &[&str]) -> Result<DeliveryConfig> {
    let matches = crate::cli::commands::with_registration_args(clap::Command::new("test"))
        .mut_args(|arg| arg.env(None::<&str>))
        .try_get_matches_from(
            [
                "test",
                "--smtp-host",
                "localhost",
                "--smtp-from",
                "Permesi <accounts@permesi.test>",
                "--smtp-port",
                &port.to_string(),
                "--smtp-tls",
                tls,
                "--signup-development-domain",
                "example.test",
                "--smtp-timeout-seconds",
                "1",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )?;
    DeliveryConfig::from_matches(&matches)
}

/// Issues an owned short-lived identity; the peer binds only to IPv4 loopback.
fn tls_fixture(hostname: &str) -> Result<(tokio_rustls::TlsAcceptor, Vec<u8>)> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certificate = rcgen::generate_simple_self_signed(vec![hostname.into()])?;
    let der = certificate.cert.der().to_vec();
    let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(certificate.signing_key.serialize_der().into()),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    Ok((acceptor, der))
}
