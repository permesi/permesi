//! TLS delivery through the real PostgreSQL outbox worker.
use super::*;
use tracing::instrument::WithSubscriber as _;
use tracing_subscriber::layer::SubscriberExt as _;

/// Pauses real SMTP after DATA so the test probes database locks during active network work.
async fn smtp_peer_with_gate(
    ready: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
) -> Result<(u16, Vec<u8>, tokio::task::JoinHandle<Result<String>>)> {
    let (acceptor, der) = tls_fixture("localhost")?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let tls = acceptor.accept(socket).await?;
        let mut stream = BufReader::new(tls);
        let mut message = String::new();
        greeting(&mut stream).await?;
        expect_command(&mut stream, "MAIL FROM:").await?;
        reply(&mut stream, b"250 sender\r\n").await?;
        expect_command(&mut stream, "RCPT TO:").await?;
        reply(&mut stream, b"250 recipient\r\n").await?;
        expect_command(&mut stream, "DATA\r\n").await?;
        reply(&mut stream, b"354 message\r\n").await?;
        ready
            .send(())
            .map_err(|()| anyhow::anyhow!("probe closed"))?;
        release.await?;
        loop {
            let mut line = String::new();
            anyhow::ensure!(stream.read_line(&mut line).await? > 0, "incomplete DATA");
            if line == ".\r\n" {
                break;
            }
            message.push_str(&line);
        }
        reply(&mut stream, b"250 queued\r\n").await?;
        Ok(message)
    });
    Ok((port, der, task))
}

/// Real TLS delivery succeeds only when the fixture's CA is explicitly trusted.
#[tokio::test]
async fn smtp_tls_delivery_sends_verification_without_database_lock() -> Result<()> {
    let (_postgres, pool) = database().await?;
    enqueue(&pool).await?;
    let (ready, arrived) = tokio::sync::oneshot::channel();
    let (release, resume) = tokio::sync::oneshot::channel();
    let (port, root, peer) = smtp_peer_with_gate(ready, resume).await?;
    let delivery = settings(port, "implicit")?;
    let config = EmailWorkerConfig::new();
    let mut settings = delivery.smtp.clone();
    settings.ca = Some(Certificate::from_der(root)?);
    let mut sender = transport::Sender::new(settings)?;
    let probe = async {
        arrived.await?;
        let mut independent = pool.begin().await?;
        sqlx::query("SELECT id FROM email_outbox FOR UPDATE NOWAIT")
            .execute(&mut *independent)
            .await?;
        independent.rollback().await?;
        let _ = release.send(());
        anyhow::Ok(())
    };
    let cancel = CancellationToken::new();
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = TraceSink(output.clone());
    // A concurrent worker without a subscriber can register the first callsite.
    // Keep two dispatchers alive so tracing computes global callsite interest from
    // every registered dispatcher, even on a different test thread.
    let _other_dispatch = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let json_sink = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish()
        .with(service_utils::logging::fmt_layer(
            service_utils::logging::LogFormat::Json,
            move || json_sink.clone(),
        ));
    let batch = Batch {
        pool: &pool,
        delivery: &delivery,
        keys: &payload::KeyRing::fixture(),
        config: &config,
        metrics: &EmailMetrics::default(),
        cancel: &cancel,
    };
    let delivery_work = Box::pin(
        batch
            .process(&mut sender, payload::Purpose::Verification)
            .with_subscriber(subscriber),
    );
    let (sent, unlocked) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(delivery_work, probe)
    })
    .await?;
    sent?;
    unlocked?;
    drop(sender);
    let row: (String, i64, bool) =
        sqlx::query_as("SELECT status::text,attempts,claim_id IS NULL FROM email_outbox")
            .fetch_one(&pool)
            .await?;
    assert_eq!(row, ("sent".into(), 1, true));
    let body = tokio::time::timeout(Duration::from_secs(3), peer).await???;
    assert!(body.contains("Verify your Permesi email address"));
    assert!(body.contains("private-test-capability"));
    let logs = String::from_utf8(
        output
            .lock()
            .map_err(|_| anyhow::anyhow!("capture poisoned"))?
            .clone(),
    )?;
    assert!(logs.contains("email delivery attempt"));
    assert!(
        logs.contains(r#""fields":{"#),
        "JSON output is captured too"
    );
    for secret in [
        "recipient@example.test",
        "private-test-capability",
        "verify_url",
        "payload_json",
    ] {
        assert!(!logs.contains(secret));
    }
    Ok(())
}

/// Stopping during final DATA releases the active socket and leaves the original lease
/// recoverable. Stopping after a committed acceptance releases the healthy idle socket.
#[tokio::test]
async fn smtp_worker_stops_during_active_and_idle_sessions() -> Result<()> {
    let (_postgres, pool) = database().await?;
    enqueue(&pool).await?;
    sqlx::query("UPDATE email_outbox SET created_at=clock_timestamp()-interval '2 minutes'")
        .execute(&pool)
        .await?;
    let identity: (String, Vec<u8>, Uuid) =
        sqlx::query_as("SELECT message_id,sealed_payload,verification_id FROM email_outbox")
            .fetch_one(&pool)
            .await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut delivery = fixtures::delivery(listener.local_addr()?.port())?;
    delivery.smtp.timeout = Duration::from_secs(120);
    delivery.lease_seconds = 150;
    let metrics = Arc::new(EmailMetrics::default());
    let stable_header = format!("Message-ID: {}\r\n", identity.0);
    for accept_final in [false, true] {
        let stop = CancellationToken::new();
        let _stop_on_failure = stop.clone().drop_guard();
        let mut task = spawn_outbox_worker(
            pool.clone(),
            delivery.clone(),
            EmailWorkerConfig::new(),
            std::sync::Arc::new(payload::KeyRing::fixture()),
            Arc::clone(&metrics),
            stop.clone(),
        )?;
        let mut peer = tokio::time::timeout(Duration::from_secs(5), async {
            let (socket, _) = listener.accept().await?;
            let mut peer = BufReader::new(socket);
            greeting(&mut peer).await?;
            expect_command(&mut peer, "MAIL FROM:").await?;
            assert!(read_after_mail(&mut peer, &stable_header).await?);
            anyhow::Ok(peer)
        })
        .await??;
        if accept_final {
            reply(&mut peer, b"250 queued\r\n").await?;
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut sample = tokio::time::interval(Duration::from_millis(10));
                loop {
                    sample.tick().await;
                    let committed: bool = sqlx::query_scalar(
                        "SELECT status='sent' AND outcome='smtp_accepted' FROM email_outbox",
                    )
                    .fetch_one(&pool)
                    .await?;
                    // The worker counts the acceptance after its commit becomes visible here.
                    let counted = metric_sample(
                        &metric_samples(&metrics).await?,
                        r#"permesi_email_events_total{purpose="verify_email",event="durable_accepted"}"#,
                    )? == "1";
                    if committed && counted {
                        break anyhow::Ok(());
                    }
                }
            })
            .await??;
        }
        stop.cancel();
        let (stopped, closed) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(1), &mut task),
            observe_close(&mut peer),
        );
        stopped??;
        closed?;
        assert_stop_metrics(&metrics, accept_final).await?;
        if !accept_final {
            let intact: (String, Vec<u8>, Uuid) = sqlx::query_as(
                "SELECT message_id,sealed_payload,verification_id FROM email_outbox
                 WHERE status='pending' AND attempts=1 AND claim_id IS NOT NULL",
            )
            .fetch_one(&pool)
            .await?;
            assert!(
                intact == identity,
                "cancelled delivery altered retry authority"
            );
            sqlx::query(
                "UPDATE email_outbox SET claim_expires_at=clock_timestamp()-interval '1 second'",
            )
            .execute(&pool)
            .await?;
        }
    }
    Ok(())
}

/// Anyone can cause verification mail. A backlog of it on a relay that hangs must not keep the
/// password reset of somebody else waiting.
#[tokio::test]
async fn verification_backlog_does_not_delay_a_password_reset() -> Result<()> {
    let (_postgres, pool) = database().await?;
    for n in 0..3 {
        enqueue_for(&pool, &format!("flood{n}@example.test")).await?;
    }
    let owner: Uuid = sqlx::query_scalar(
        "INSERT INTO users(email,opaque_registration_record,status,email_verified_at)
         VALUES('owner@example.test','a'::bytea,'active',now()) RETURNING id",
    )
    .fetch_one(&pool)
    .await?;
    fixtures::pending_reset(&pool, owner).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut delivery = fixtures::delivery(listener.local_addr()?.port())?;
    delivery.smtp.timeout = Duration::from_secs(120);
    delivery.lease_seconds = 150;
    let stop = CancellationToken::new();
    let _stop_on_failure = stop.clone().drop_guard();
    let task = spawn_outbox_worker(
        pool.clone(),
        delivery,
        EmailWorkerConfig::new(),
        Arc::new(payload::KeyRing::fixture()),
        Arc::new(EmailMetrics::default()),
        stop.clone(),
    )?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut hanging = Vec::new();
        loop {
            let (socket, _) = listener.accept().await?;
            let mut peer = BufReader::new(socket);
            greeting(&mut peer).await?;
            expect_command(&mut peer, "MAIL FROM:").await?;
            reply(&mut peer, b"250 sender\r\n").await?;
            let mut recipient = String::new();
            peer.read_line(&mut recipient).await?;
            if recipient.contains("owner@example.test") {
                return anyhow::Ok(());
            }
            hanging.push(peer);
        }
    })
    .await
    .context("the reset waited behind verification mail")??;
    stop.cancel();
    task.await?;
    Ok(())
}

/// Verify that interrupted SMTP, observed acceptance, and the durable CAS remain distinct.
async fn assert_stop_metrics(metrics: &Arc<EmailMetrics>, accept_final: bool) -> Result<()> {
    let samples = metric_samples(metrics).await?;
    let accepted = if accept_final { "1" } else { "0" };
    for (name, expected) in [
        (
            r#"permesi_email_attempts_total{purpose="verify_email",outcome="interrupted"}"#,
            "1",
        ),
        (
            r#"permesi_email_attempts_total{purpose="verify_email",outcome="accepted"}"#,
            accepted,
        ),
        (
            r#"permesi_email_events_total{purpose="verify_email",event="durable_accepted"}"#,
            accepted,
        ),
        (
            r#"permesi_email_events_total{purpose="verify_email",event="lease_recovered"}"#,
            accepted,
        ),
        (r#"permesi_email_relay_state{state="healthy"}"#, accepted),
    ] {
        assert_eq!(metric_sample(&samples, name)?, expected);
    }
    let wait = metric_sample(
        &samples,
        r#"permesi_email_queue_wait_seconds_sum{purpose="verify_email"}"#,
    )?;
    assert!(wait.parse::<f64>()? >= if accept_final { 240.0 } else { 120.0 });
    let heartbeat = metric_sample(&samples, "permesi_email_worker_heartbeat_timestamp_seconds")?;
    assert!(heartbeat.parse::<u64>()? > 0, "both senders have ticked");
    Ok(())
}

/// A refused recipient releases its slot without delaying the next valid job in the same batch.
#[tokio::test]
async fn smtp_permanent_recipient_failure_does_not_pause_other_jobs() -> Result<()> {
    let (_postgres, pool) = database().await?;
    enqueue_for(&pool, "first@example.test").await?;
    enqueue_for(&pool, "second@example.test").await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let delivery = fixtures::delivery(listener.local_addr()?.port())?;
    let mut sender = transport::Sender::new(delivery.smtp.clone())?;
    let batch = Batch {
        pool: &pool,
        delivery: &delivery,
        keys: &payload::KeyRing::fixture(),
        config: &EmailWorkerConfig::new(),
        metrics: &EmailMetrics::default(),
        cancel: &CancellationToken::new(),
    };
    let process = async {
        anyhow::ensure!(
            batch
                .process(&mut sender, payload::Purpose::Verification)
                .await?
                .is_none(),
            "Permanent rejection paused the worker"
        );
        anyhow::Ok(())
    };
    let peer = async {
        let (first, _) = listener.accept().await?;
        let mut first = BufReader::new(first);
        greeting(&mut first).await?;
        expect_command(&mut first, "MAIL FROM:").await?;
        reply(&mut first, b"250 sender\r\n").await?;
        expect_command(&mut first, "RCPT TO:<first@example.test>").await?;
        reply(&mut first, b"550 rejected\r\n").await?;
        observe_close(&mut first).await?;
        let (second, _) = listener.accept().await?;
        let mut second = BufReader::new(second);
        greeting(&mut second).await?;
        read_data(&mut second).await?;
        reply(&mut second, b"250 accepted\r\n").await
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(process, peer)
    })
    .await??;
    let rows: Vec<(String,String,bool)> = sqlx::query_as(
        "SELECT to_email::text, outcome, sealed_payload IS NULL AND key_id IS NULL AND verification_id IS NULL
         AND claim_id IS NULL AND NOT EXISTS(SELECT FROM email_outbox_slot WHERE kind='pending' AND holder=e.id)
         FROM email_outbox e ORDER BY to_email",
    ).fetch_all(&pool).await?;
    assert_eq!(
        rows,
        [
            (
                "first@example.test".to_owned(),
                "smtp_rejected".to_owned(),
                true
            ),
            (
                "second@example.test".to_owned(),
                "smtp_accepted".to_owned(),
                true
            ),
        ]
    );
    Ok(())
}
