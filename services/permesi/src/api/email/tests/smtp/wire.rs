//! SMTP outcomes are decided by verified TLS and real wire replies, not provider text.
use super::*;
use tokio::net::TcpListener;
use transport::RelayFailure as Failure;

/// Production TLS construction rejects the untrusted fixture instead of sending its capability.
#[tokio::test]
async fn smtp_rejects_untrusted_certificate_without_exposing_payload() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (acceptor, _) = tls_fixture("localhost")?;
    let delivery = settings(listener.local_addr()?.port(), "implicit")?;
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let mail = fixture_message()?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        assert!(acceptor.accept(socket).await.is_err());
        anyhow::Ok(())
    };
    let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send(mail), peer)
    })
    .await?;
    peer?;
    assert_eq!(
        outcome
            .err()
            .context("sent without verified TLS")?
            .to_string(),
        "smtp_tls_failure"
    );
    Ok(())
}

/// A stalled SMTP connection is bounded independently of database lock/statement timeouts.
#[tokio::test]
async fn smtp_stalled_connection_times_out_and_keeps_mail_unsent() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let delivery = settings(listener.local_addr()?.port(), "implicit")?;
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let started = std::time::Instant::now();
    let result = sender.send(fixture_message()?).await;
    assert_eq!(result, Err(Failure::Operational));
    assert!(started.elapsed() < Duration::from_secs(3));
    Ok(())
}

/// STARTTLS is mandatory: a plaintext peer cannot receive the recipient, credentials or message.
#[tokio::test]
async fn smtp_starttls_refuses_plaintext_downgrade() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let delivery = settings(listener.local_addr()?.port(), "starttls")?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        greeting(&mut stream).await?;
        observe_close(&mut stream).await
    };
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let mail = fixture_message()?;
    let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send(mail), peer)
    })
    .await?;
    peer?;
    assert_eq!(
        outcome
            .err()
            .context("sent without verified TLS")?
            .to_string(),
        "smtp_tls_failure"
    );
    Ok(())
}

/// Accept the mandatory upgrade and require a distinct encrypted EHLO before SMTP mail commands.
pub(super) async fn starttls_peer(
    listener: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    encrypted_greeting: &[u8],
) -> Result<BufReader<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>> {
    let (socket, _) = listener.accept().await?;
    let mut clear = BufReader::new(socket);
    reply(&mut clear, b"220 localhost ESMTP\r\n").await?;
    expect_command(&mut clear, "EHLO ").await?;
    reply(&mut clear, b"250-localhost\r\n250 STARTTLS\r\n").await?;
    expect_command(&mut clear, "STARTTLS\r\n").await?;
    reply(&mut clear, b"220 upgrade\r\n").await?;
    anyhow::ensure!(clear.buffer().is_empty(), "command sent before TLS upgrade");
    let mut encrypted = BufReader::new(acceptor.accept(clear.into_inner()).await?);
    expect_command(&mut encrypted, "EHLO ").await?;
    reply(&mut encrypted, encrypted_greeting).await?;
    Ok(encrypted)
}

#[tokio::test]
async fn smtp_starttls_uses_encrypted_ehlo_before_mail() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut delivery = settings(listener.local_addr()?.port(), "starttls")?;
    let (acceptor, cert) = tls_fixture("localhost")?;
    delivery.smtp.ca = Some(Certificate::from_der(cert)?);
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let mail = fixture_message()?;
    let peer = async {
        let mut socket = starttls_peer(&listener, &acceptor, b"250 localhost\r\n").await?;
        assert!(read_data(&mut socket).await?);
        reply(&mut socket, b"250 queued\r\n").await?;
        anyhow::Ok(socket)
    };
    let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send(mail), peer)
    })
    .await?;
    let _peer = peer?;
    assert_eq!(outcome, Ok(()));
    Ok(())
}

#[tokio::test]
async fn smtp_rejects_wrong_hostname_even_with_trusted_certificate() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut delivery = settings(listener.local_addr()?.port(), "implicit")?;
    let (acceptor, cert) = tls_fixture("different.example.test")?;
    delivery.smtp.ca = Some(Certificate::from_der(cert)?);
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let mail = fixture_message()?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        assert!(acceptor.accept(socket).await.is_err());
        anyhow::Ok(())
    };
    let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send(mail), peer)
    })
    .await?;
    peer?;
    assert_eq!(
        outcome
            .err()
            .context("sent without verified TLS")?
            .to_string(),
        "smtp_tls_failure"
    );
    Ok(())
}

/// No message command may follow the refusal; lettre may finish its inline QUIT.
async fn reject(
    socket: &mut BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
    response: &[u8],
) -> Result<()> {
    reply(socket, response).await?;
    let mut line = String::new();
    match socket.read_line(&mut line).await {
        Ok(0) => {}
        Ok(_) if line == "QUIT\r\n" => reply(socket, b"221 bye\r\n").await?,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        _ => anyhow::bail!("SMTP continued the transaction after a negative reply"),
    }
    Ok(())
}

#[tokio::test]
async fn smtp_classifies_negative_replies_by_command() -> Result<()> {
    enum RejectAt {
        Greeting,
        MailFrom,
        PlainRcpt,
        EncryptedRcpt,
    }
    let (acceptor, cert) = tls_fixture("localhost")?;
    let cert = Certificate::from_der(cert)?;
    for (stage, response, expected) in [
        (
            RejectAt::MailFrom,
            &b"550 rejected\r\n"[..],
            Failure::Refused,
        ),
        (
            RejectAt::PlainRcpt,
            &b"550 rejected\r\n"[..],
            Failure::Permanent,
        ),
        (
            RejectAt::Greeting,
            &b"551 rejected\r\n"[..],
            Failure::Refused,
        ),
        (
            RejectAt::EncryptedRcpt,
            &b"551 rejected\r\n"[..],
            Failure::Permanent,
        ),
        (
            RejectAt::PlainRcpt,
            &b"450 retry\r\n"[..],
            Failure::Transient,
        ),
        (
            RejectAt::EncryptedRcpt,
            &b"530 policy\r\n"[..],
            Failure::Authentication,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let mut delivery = match stage {
            RejectAt::Greeting | RejectAt::EncryptedRcpt => settings(port, "starttls")?,
            RejectAt::MailFrom | RejectAt::PlainRcpt => fixtures::delivery(port)?,
        };
        if matches!(stage, RejectAt::EncryptedRcpt) {
            delivery.smtp.ca = Some(cert.clone());
        }
        let mut sender = transport::Sender::new(delivery.smtp)?;
        let mail = fixture_message()?;
        let peer = async {
            match stage {
                RejectAt::EncryptedRcpt => {
                    let mut socket =
                        starttls_peer(&listener, &acceptor, b"250 localhost\r\n").await?;
                    expect_rcpt(&mut socket).await?;
                    reject(&mut socket, response).await
                }
                RejectAt::Greeting | RejectAt::MailFrom | RejectAt::PlainRcpt => {
                    let (socket, _) = listener.accept().await?;
                    let mut socket = BufReader::new(socket);
                    match stage {
                        RejectAt::Greeting => {}
                        RejectAt::MailFrom => {
                            greeting(&mut socket).await?;
                            expect_command(&mut socket, "MAIL FROM:").await?;
                        }
                        RejectAt::PlainRcpt => {
                            greeting(&mut socket).await?;
                            expect_rcpt(&mut socket).await?;
                        }
                        RejectAt::EncryptedRcpt => unreachable!(),
                    }
                    reject(&mut socket, response).await
                }
            }
        };
        let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(sender.send(mail), peer)
        })
        .await?;
        peer?;
        assert_eq!(outcome, Err(expected));
    }
    Ok(())
}

async fn expect_rcpt(
    socket: &mut BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>,
) -> Result<()> {
    expect_command(socket, "MAIL FROM:").await?;
    reply(socket, b"250 sender\r\n").await?;
    expect_command(socket, "RCPT TO:").await
}

#[tokio::test]
async fn smtp_distinguishes_connect_refusal_from_lost_final_reply() -> Result<()> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind("127.0.0.1:0".parse()?)?;
    let delivery = fixtures::delivery(socket.local_addr()?.port())?;
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let result = sender.send(fixture_message()?).await;
    assert_eq!(result, Err(Failure::Operational));

    let listener = socket.listen(1)?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        greeting(&mut stream).await?;
        assert!(read_data(&mut stream).await?);
        // Close without the positive final reply, despite greeting, envelope, and DATA.
        anyhow::Ok(())
    };
    let mail = fixture_message()?;
    let (result, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send(mail), peer)
    })
    .await?;
    peer?;
    assert_eq!(result, Err(Failure::Ambiguous));
    Ok(())
}

/// A permanent end-of-DATA refusal applies to this message. A 3xx is never acceptance.
#[tokio::test]
async fn smtp_requires_final_acceptance_and_scopes_message_rejection() -> Result<()> {
    for (response, expected) in [
        (
            b"550 rejected by policy\r\n".as_slice(),
            "smtp_permanent_rejection",
        ),
        (b"354 continue\r\n".as_slice(), "smtp_ambiguous"),
        (b"221 closing\r\n".as_slice(), "smtp_ambiguous"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut sender =
            transport::Sender::new(fixtures::delivery(listener.local_addr()?.port())?.smtp)?;
        let mail = fixture_message()?;
        let peer = async {
            let (socket, _) = listener.accept().await?;
            let mut peer = BufReader::new(socket);
            greeting(&mut peer).await?;
            assert!(read_data(&mut peer).await?);
            reject(&mut peer, response).await
        };
        let (result, peer) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(sender.send(mail), peer)
        })
        .await?;
        peer?;
        assert_eq!(
            result
                .err()
                .context("unexpected SMTP acceptance")?
                .to_string(),
            expected
        );
    }
    Ok(())
}
