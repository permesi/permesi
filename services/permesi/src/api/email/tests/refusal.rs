//! A relay rejection is never a command. A cryptographic rejection must never contact a relay.
use super::*;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

/// An initial 550 or 551 proves no recipient-specific disposition. Retain the same live job
/// beyond previous limits and don't follow provider-controlled text.
#[tokio::test]
async fn rejected_greetings_leave_the_same_sealed_verifier_retryable() -> Result<()> {
    let (_db, pool) = database().await?;
    enqueue(&pool).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let config = fixtures::delivery(listener.local_addr()?.port())?;
    let mut sender = transport::Sender::new(config.smtp.clone())?;
    let metrics = Arc::new(EmailMetrics::default());
    let batch = Batch {
        pool: &pool,
        delivery: &config,
        config: &EmailWorkerConfig::new(),
        keys: &payload::KeyRing::fixture(),
        cancel: &CancellationToken::new(),
        metrics: &metrics,
    };
    let before: (Uuid, String, Vec<u8>) =
        sqlx::query_as("SELECT verification_id,message_id,sealed_payload FROM email_outbox")
            .fetch_one(&pool)
            .await?;
    for code in [550, 551] {
        sqlx::query("UPDATE email_outbox SET next_attempt_at=now(),attempts=100")
            .execute(&pool)
            .await?;
        let peer = async {
            let (mut socket, _) = listener.accept().await?;
            socket
                .write_all(format!("{code} fixture-text-only\r\n").as_bytes())
                .await?;
            anyhow::Ok(())
        };
        let (peer, work) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                peer,
                batch.process(&mut sender, payload::Purpose::Verification)
            )
        })
        .await?;
        peer?;
        work?;
        let intact:(Uuid,String,Vec<u8>)=sqlx::query_as("SELECT verification_id,message_id,sealed_payload FROM email_outbox WHERE status='pending' AND attempts=101 AND claim_id IS NULL AND next_attempt_at>clock_timestamp()").fetch_one(&pool).await?;
        assert!(intact == before, "refusal changed sealed authority");
    }
    let samples = metric_samples(&metrics).await?;
    for name in [
        r#"permesi_email_attempts_total{purpose="verify_email",outcome="unknown_scope_rejection"}"#,
        r#"permesi_email_events_total{purpose="verify_email",event="retry_scheduled"}"#,
    ] {
        assert_eq!(metric_sample(&samples, name)?, "2");
    }
    Ok(())
}
/// Unknown readers and failed authentication retain ciphertext without opening a socket.
#[tokio::test]
async fn unknown_key_and_tampering_never_contact_the_configured_relay() -> Result<()> {
    let (_db, pool) = database().await?;
    enqueue(&pool).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = fixtures::delivery(listener.local_addr()?.port())?;
    let mut sender = transport::Sender::new(cfg.smtp.clone())?;
    let metrics = Arc::new(EmailMetrics::default());
    let batch = Batch {
        pool: &pool,
        delivery: &cfg,
        config: &EmailWorkerConfig::new(),
        keys: &payload::KeyRing::fixture(),
        cancel: &CancellationToken::new(),
        metrics: &metrics,
    };
    for mutate in [
        "UPDATE email_outbox SET key_id='missing'",
        "UPDATE email_outbox SET key_id='fixture',message_id='<changed@permesi.test>',next_attempt_at=now()",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(mutate))
            .execute(&pool)
            .await?;
        tokio::select! { conn=listener.accept()=>{conn?;anyhow::bail!("opened socket for unreadable envelope");},r=batch.process(&mut sender, payload::Purpose::Verification)=>{r?;} }
        let intact:bool=sqlx::query_scalar("SELECT status='pending' AND sealed_payload IS NOT NULL AND verification_id IS NOT NULL AND next_attempt_at>now() FROM email_outbox").fetch_one(&pool).await?;
        assert!(intact);
    }
    let quarantined: bool =
        sqlx::query_scalar("SELECT next_attempt_at>=deliver_by FROM email_outbox")
            .fetch_one(&pool)
            .await?;
    assert!(
        quarantined,
        "a present key with failed authentication must not be retried before expiry"
    );
    let samples = metric_samples(&metrics).await?;
    for (name, expected) in [
        (
            r#"permesi_email_events_total{purpose="verify_email",event="local_failure"}"#,
            "2",
        ),
        (
            r#"permesi_email_events_total{purpose="verify_email",event="retry_scheduled"}"#,
            "1",
        ),
        (
            r#"permesi_email_attempt_seconds_count{purpose="verify_email"}"#,
            "0",
        ),
    ] {
        assert_eq!(metric_sample(&samples, name)?, expected);
    }
    Ok(())
}
