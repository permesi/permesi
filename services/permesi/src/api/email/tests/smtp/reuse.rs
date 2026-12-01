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
