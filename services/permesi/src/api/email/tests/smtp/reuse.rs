//! Positive final DATA replies permit immediate success and reuse of the same socket.
use super::*;

#[tokio::test]
async fn smtp_final_data_success_does_not_wait_for_quit() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut delivery = fixtures::delivery(listener.local_addr()?.port())?;
    delivery.smtp.timeout = Duration::from_millis(300);
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let mail = fixture_message()?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        greeting(&mut stream).await?;
        assert!(read_data(&mut stream).await?);
        reply(&mut stream, b"250 queued\r\n").await?;
        anyhow::Ok(stream)
    };
    let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send(mail), peer)
    })
    .await?;
    let _peer_without_quit_reply = peer?;
    assert_eq!(outcome, Ok(()), "final DATA alone must report success");
    Ok(())
}

#[tokio::test]
async fn smtp_reuses_one_session_for_two_successful_deliveries() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut delivery = fixtures::delivery(listener.local_addr()?.port())?;
    delivery.smtp.timeout = Duration::from_millis(300);
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let report = async {
        for _ in 0..2 {
            sender.send(fixture_message()?).await?;
        }
        anyhow::Ok(())
    };
    let peer = async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        greeting(&mut stream).await?;
        assert!(read_data(&mut stream).await?);
        reply(&mut stream, b"250 queued\r\n").await?;
        let mut command = String::new();
        stream.read_line(&mut command).await?;
        if command == "QUIT\r\n" {
            reply(&mut stream, b"221 bye\r\n").await?;
            anyhow::bail!("first delivery closed the reusable session");
        }
        assert!(
            command.starts_with("MAIL FROM:"),
            "expected a second transaction"
        );
        assert!(read_after_mail(&mut stream, "Message-ID: <fixture@permesi.test>\r\n").await?);
        reply(&mut stream, b"250 queued\r\n").await?;
        anyhow::Ok(stream)
    };
    let (sent, connected) =
        tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(report, peer) }).await?;
    let mut peer = connected?;
    sent?;
    tokio::select! {
        biased;
        _ = listener.accept() => anyhow::bail!("delivery opened a second session"),
        () = std::future::ready(()) => {}
    }
    // No QUIT reply: only the owner's drop can complete the close.
    drop(sender);
    observe_close(&mut peer).await?;
    Ok(())
}

/// An idle session may close silently or queue a 421 before the next submission.
#[tokio::test]
async fn smtp_reopens_closed_idle_session_before_submitting_data() -> Result<()> {
    for notify in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut sender =
            transport::Sender::new(fixtures::delivery(listener.local_addr()?.port())?.smtp)?;
        let (closed, wait_closed) = tokio::sync::oneshot::channel();
        let send = async {
            sender.send(fixture_message()?).await?;
            wait_closed.await?;
            sender.send(fixture_message()?).await?;
            anyhow::Ok(())
        };
        let peer = async {
            let (first, _) = listener.accept().await?;
            let mut first = BufReader::new(first);
            greeting(&mut first).await?;
            assert!(read_data(&mut first).await?);
            reply(&mut first, b"250 accepted\r\n").await?;
            if notify {
                reply(&mut first, b"421 closing\r\n").await?;
            }
            drop(first);
            closed
                .send(())
                .map_err(|()| anyhow::anyhow!("sender exited"))?;
            let (second, _) = listener.accept().await?;
            let mut second = BufReader::new(second);
            greeting(&mut second).await?;
            assert!(read_data(&mut second).await?);
            reply(&mut second, b"250 accepted\r\n").await
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(send, peer)
        })
        .await??;
    }
    Ok(())
}

/// Once DATA may have arrived, losing even the TLS transport leaves acknowledgement ambiguous.
#[tokio::test]
async fn smtp_reused_tls_session_losing_final_reply_never_reconnects() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (acceptor, ca) = tls_fixture("localhost")?;
    let mut delivery = settings(listener.local_addr()?.port(), "implicit")?;
    delivery.smtp.ca = Some(Certificate::from_der(ca)?);
    let mut sender = transport::Sender::new(delivery.smtp)?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(acceptor.accept(socket).await?);
        greeting(&mut stream).await?;
        assert!(read_data(&mut stream).await?);
        reply(&mut stream, b"250 accepted\r\n").await?;
        assert!(read_data(&mut stream).await?);
        // Drop TLS without close_notify after reading the complete second submission.
        anyhow::Ok(())
    };
    let send = async {
        sender.send(fixture_message()?).await?;
        let result = sender.send(fixture_message()?).await;
        assert_eq!(result, Err(transport::RelayFailure::Ambiguous));
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(send, peer)
    })
    .await??;
    tokio::select! {
        biased;
        _ = listener.accept() => anyhow::bail!("unexpected reconnect after DATA"),
        () = std::future::ready(()) => {}
    }
    Ok(())
}

/// A definitive MAIL refusal on a reused session reaches durable settlement without reconnecting.
#[tokio::test]
async fn smtp_reused_session_preserves_explicit_sender_refusal() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut sender =
        transport::Sender::new(fixtures::delivery(listener.local_addr()?.port())?.smtp)?;
    let peer = async {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        greeting(&mut stream).await?;
        assert!(read_data(&mut stream).await?);
        reply(&mut stream, b"250 accepted\r\n").await?;
        expect_command(&mut stream, "MAIL FROM:").await?;
        reply(&mut stream, b"550 sender refused\r\n").await?;
        observe_close(&mut stream).await
    };
    let send = async {
        sender.send(fixture_message()?).await?;
        assert_eq!(
            sender.send(fixture_message()?).await,
            Err(transport::RelayFailure::Refused)
        );
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(send, peer)
    })
    .await??;
    tokio::select! {
        biased;
        _ = listener.accept() => anyhow::bail!("unexpected reconnect after definitive MAIL refusal"),
        () = std::future::ready(()) => {}
    }
    Ok(())
}
