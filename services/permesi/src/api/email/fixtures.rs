//! Unit fixtures use a known non-production ring. Capture goes through the real SMTP worker.
use super::{DeliveryConfig, EmailWorkerConfig, payload::KeyRing, producer::MailWriter};
use anyhow::{Context, Result};
use sqlx::PgPool;
use std::sync::Arc;
use test_support::mailpit::MailpitContainer;
use tokio_util::sync::CancellationToken;

pub(crate) fn writer() -> MailWriter {
    MailWriter {
        keys: Arc::new(KeyRing::fixture()),
        domain: "permesi.test".into(),
    }
}
pub(crate) fn delivery(port: u16) -> Result<DeliveryConfig> {
    let args = crate::cli::commands::with_registration_args(clap::Command::new("fixture"))
        .mut_args(|arg| arg.env(None::<&str>))
        .try_get_matches_from([
            "fixture",
            "--smtp-host",
            "127.0.0.1",
            "--smtp-port",
            &port.to_string(),
            "--smtp-from",
            "sender@permesi.test",
            "--smtp-tls",
            "none",
            "--smtp-allow-local-plaintext",
            "true",
            "--signup-development-domain",
            "example.com,example.test,test.example,permesi.test",
        ])?;
    DeliveryConfig::from_matches(&args)
}
pub(crate) async fn initialize(pool: &PgPool) -> Result<()> {
    sqlx::query("INSERT INTO email_outbox_policy(pending_cap,retained_cap) VALUES(10000,20000) ON CONFLICT DO NOTHING").execute(pool).await?;
    Ok(())
}

/// Seed an exact reset verifier and its pending job for lifecycle tests that never deliver mail.
pub(crate) async fn pending_reset(
    pool: &PgPool,
    user: uuid::Uuid,
) -> Result<(uuid::Uuid, uuid::Uuid)> {
    use super::{
        payload::Purpose,
        producer::{Capability, Slots},
    };
    initialize(pool).await?;
    let mut tx = pool.begin().await?;
    let slots = Slots::reserve(&mut tx, Purpose::Verification).await?;
    let (id, revision, deadline, recipient) = sqlx::query_as::<_, (_, _, _, String)>(
        "INSERT INTO password_reset_tokens(user_id,user_revision,token_hash,expires_at)
         SELECT id,authorization_revision,sha256(uuidv4()::text::bytea),now()+interval '15 minutes'
         FROM users WHERE id=$1 RETURNING id,user_revision,expires_at,(SELECT email::text FROM users WHERE id=$1)",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    slots
        .enqueue(
            &mut tx,
            &writer(),
            Capability {
                purpose: Purpose::PasswordReset,
                user,
                verifier: Some(id),
                revision,
                deadline,
                recipient: &recipient,
                link: "https://permesi.test/reset-password#token=fixture",
            },
        )
        .await?;
    let job = sqlx::query_scalar("SELECT id FROM email_outbox WHERE reset_id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((id, job))
}

/// Require consumption and terminal erasure of the exact job, including its pending slot.
pub(crate) async fn assert_reset_retired(
    pool: &PgPool,
    binding: (uuid::Uuid, uuid::Uuid),
) -> Result<()> {
    let retired: bool = sqlx::query_scalar(
        "SELECT t.consumed_at IS NOT NULL AND e.status='failed' AND e.outcome='cancelled'
             AND e.reset_id IS NULL AND e.key_id IS NULL AND e.sealed_payload IS NULL
             AND NOT EXISTS(SELECT FROM email_outbox_slot WHERE kind='pending' AND holder=e.id)
         FROM password_reset_tokens t JOIN email_outbox e ON e.user_id=t.user_id
         WHERE t.id=$1 AND e.id=$2",
    )
    .bind(binding.0)
    .bind(binding.1)
    .fetch_one(pool)
    .await?;
    assert!(retired);
    Ok(())
}
/// Reads the real captured mailbox, not a SQL capability or a synthetic transport result.
pub(crate) async fn captured_token(pool: &PgPool, email: &str) -> Result<String> {
    captured_link(pool, email, None).await
}
/// Reset coverage also checks the committed, stable Message-ID at SMTP and the token-only fragment.
pub(crate) async fn captured_link(
    pool: &PgPool,
    email: &str,
    expected_reset: Option<&str>,
) -> Result<String> {
    let sink = MailpitContainer::start().await?;
    let d = delivery(sink.smtp_port())?;
    let mut tx = super::transport::Sender::new(d.smtp.clone())?;
    let purpose = if expected_reset.is_some() {
        super::payload::Purpose::PasswordReset
    } else {
        super::payload::Purpose::Verification
    };
    super::Batch {
        pool,
        delivery: &d,
        keys: &KeyRing::fixture(),
        config: &EmailWorkerConfig::new(),
        metrics: &super::metrics::EmailMetrics::default(),
        cancel: &CancellationToken::new(),
    }
    .process(&mut tx, purpose)
    .await?;
    let msg = sink
        .messages_to(email)
        .await?
        .into_iter()
        .next()
        .context("no matching captured message")?;
    let detail = sink.message(&msg.id).await?;
    if let Some(expected) = expected_reset {
        anyhow::ensure!(
            detail.subject == "Reset your Permesi password" && detail.recipients().eq([email]),
            "reset envelope mismatch"
        );
        let headers = sink.headers(&msg.id).await?;
        anyhow::ensure!(
            headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("message-id")
                    && v.iter().map(String::as_str).eq([expected])),
            "reset Message-ID mismatch"
        );
        anyhow::ensure!(
            detail
                .text
                .lines()
                .any(|l| l.starts_with("https://permesi.dev/reset-password#token="))
                && !detail.text.contains(email),
            "reset link mismatch"
        );
    }
    let body = detail.text;
    let token = body
        .lines()
        .find_map(|line| line.trim().split_once("#token=").map(|(_, t)| t.to_owned()))
        .context("no verification capability in captured mail")?;
    sink.remove().await?;
    Ok(token)
}
