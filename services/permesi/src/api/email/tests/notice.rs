//! A security notice goes from the change to the relay through the real queue and worker.
use super::*;
use crate::api::{
    email::notice::Notice,
    handlers::auth::{AuthConfig, registration::Policy, security_notice},
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;

/// Accepts one mail and returns what the relay received after `DATA`.
async fn receive(listener: &TcpListener) -> Result<String> {
    let (socket, _) = listener.accept().await?;
    let mut stream = BufReader::new(socket);
    stream
        .get_mut()
        .write_all(b"220 localhost ESMTP\r\n")
        .await?;
    let mut mail = String::new();
    let mut data = false;
    loop {
        let mut line = String::new();
        anyhow::ensure!(
            stream.read_line(&mut line).await? != 0,
            "relay closed early"
        );
        let answer: &[u8] = match (data, line.as_str()) {
            (true, ".\r\n") => {
                stream.get_mut().write_all(b"250 queued\r\n").await?;
                return Ok(mail);
            }
            (true, _) => {
                mail.push_str(&line);
                continue;
            }
            (false, "DATA\r\n") => {
                data = true;
                b"354 message\r\n"
            }
            (false, _) => b"250 fine\r\n",
        };
        stream.get_mut().write_all(answer).await?;
    }
}

/// Neither ending all sessions nor a suspension stops it, but it never goes to another address.
#[tokio::test]
async fn security_notice_reaches_the_relay_after_the_change() -> Result<()> {
    let (_db, pool) = database().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let delivery = fixtures::delivery(listener.local_addr()?.port())?;
    let mut sender = transport::Sender::new(delivery.smtp.clone())?;
    let metrics = Arc::new(EmailMetrics::default());
    let batch = Batch {
        pool: &pool,
        delivery: &delivery,
        config: &EmailWorkerConfig::new(),
        keys: &payload::KeyRing::fixture(),
        cancel: &CancellationToken::new(),
        metrics: &metrics,
    };
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users(email,opaque_registration_record,status,email_verified_at)
         VALUES('alice@example.test','a'::bytea,'active',NOW()) RETURNING id",
    )
    .fetch_one(&pool)
    .await?;
    let mut config =
        AuthConfig::new("https://permesi.dev".to_owned()).with_registration(Policy::development());
    config.mail_writer = Some(fixtures::writer());
    let queue = async || {
        let mut transaction = pool.begin().await?;
        let notice = Notice::PasskeyTrusted;
        let queued = security_notice::queue(&mut transaction, &config, user, &notice).await?;
        transaction.commit().await?;
        queued.committed(&config);
        anyhow::Ok(())
    };

    queue().await?;
    sqlx::query("UPDATE users SET authorization_revision=uuidv4(),status='disabled'")
        .execute(&pool)
        .await?;
    let (mail, work) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            receive(&listener),
            batch.process(&mut sender, payload::Purpose::SecurityNotice)
        )
    })
    .await?;
    work?;
    let mail = mail?;
    assert!(mail.contains("To: alice@example.test"));
    assert!(mail.contains("Subject: ") && mail.contains("passkey"));
    // The body is wrapped for transport, so only the start of the link is on one line.
    assert!(mail.contains("https://permesi.dev/account"));
    let sent = "SELECT outcome FROM email_outbox WHERE status='sent'";
    let outcome: String = sqlx::query_scalar(sent).fetch_one(&pool).await?;
    assert_eq!(outcome, "smtp_accepted");

    queue().await?;
    sqlx::query("UPDATE users SET email='somebody-else@example.test'")
        .execute(&pool)
        .await?;
    tokio::select! {
        connection = listener.accept() => {
            connection?;
            anyhow::bail!("mail for another address");
        }
        work = batch.process(&mut sender, payload::Purpose::SecurityNotice) => drop(work?),
    }
    let left = "SELECT count(*) FROM email_outbox WHERE status='pending'";
    let left: i64 = sqlx::query_scalar(left).fetch_one(&pool).await?;
    assert_eq!(left, 0);
    Ok(())
}
