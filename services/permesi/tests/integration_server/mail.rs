//! Drive an ordinary verification request across process restart using only disposable IAM and SMTP fixtures.
use super::{
    API_HOST, OIDC_SIGNING_KEY, TestContext, prepare_tls_assets, spawn_permesi, test_https_client,
    wait_for_ready,
};
use anyhow::{Context, Result, ensure};
use reqwest::StatusCode;
use sqlx::{Connection as _, PgConnection};
use std::{process::Stdio, time::Duration};
use test_support::mailpit::{MailpitContainer, synthetic_recipient};
use uuid::Uuid;

/// This synthetic issuer belongs only to this fixture; its public half is provisioned in its private KV.
pub(super) fn admission_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[72u8; 32])
}
pub(super) fn issue_zero_token(
    signing_key: &ed25519_dalek::SigningKey,
    kid: &str,
    purpose: admission_token::AdmissionPurpose,
) -> Result<String> {
    use admission_token::{
        AdmissionTokenClaims, AdmissionTokenFooter, build_token, encode_signing_input,
        rfc3339_from_unix,
    };
    use ed25519_dalek::Signer;

    let now_unix = jiff::Timestamp::now().as_second();
    let claims = AdmissionTokenClaims {
        iss: "https://genesis.test".to_string(),
        aud: "permesi".to_string(),
        iat: rfc3339_from_unix(now_unix)?,
        exp: rfc3339_from_unix(now_unix + 120)?,
        jti: Uuid::new_v4().to_string(),
        sub: None,
        purpose: Some(purpose),
        action: "admission".to_string(),
    };
    let footer = AdmissionTokenFooter {
        kid: kid.to_string(),
    };
    let signing_input = encode_signing_input(&claims, &footer)?;
    let signature = signing_key.sign(&signing_input.pre_auth);
    Ok(build_token(
        &signing_input.payload,
        &signing_input.footer,
        &signature.to_bytes(),
    ))
}
/// Stop the binary while its owned connection is waiting for a greeting. The socket must close
/// and the committed claim must remain recoverable; advance only this fixture's lease clock.
async fn interrupt_claim(ctx: &mut TestContext, admin: &mut PgConnection, id: Uuid) -> Result<()> {
    use tokio::io::AsyncReadExt as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    ctx.smtp_port = listener.local_addr()?.port();
    let process = spawn_permesi(ctx, OIDC_SIGNING_KEY, "warn", Stdio::null())?;
    let (mut socket, _) =
        tokio::time::timeout(Duration::from_secs(15), listener.accept()).await??;
    let leased:bool=sqlx::query_scalar("SELECT status='pending' AND claim_id IS NOT NULL AND claim_expires_at>clock_timestamp() FROM email_outbox WHERE id=$1").bind(id).fetch_one(&mut *admin).await?;
    ensure!(
        leased,
        "connect did not correspond to a committed live lease"
    );
    drop(process);
    let mut marker = [0u8; 1];
    let eof = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut marker)).await??;
    ensure!(eof == 0, "interrupted SMTP connection remained open");
    let released=sqlx::query("UPDATE email_outbox SET claim_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1 AND status='pending' AND claim_id IS NOT NULL AND sealed_payload IS NOT NULL").bind(id).execute(admin).await?;
    ensure!(
        released.rows_affected() == 1,
        "interrupted send lost its recoverable lease"
    );
    Ok(())
}

/// HTTP is ready while its loopback SMTP endpoint is closed. A later process with the same
/// database and OpenBao material sends the original committed verifier to the owned sink.
#[tokio::test]
async fn committed_verification_survives_unavailable_relay_and_restart() -> Result<()> {
    let mut ctx = TestContext::new(prepare_tls_assets()?, true).await?;
    let sink = MailpitContainer::start().await?;
    let client = test_https_client(&ctx.tls.ca, API_HOST, ctx.port.number())?;
    let base = format!("https://{API_HOST}:{}", ctx.port.number());
    let mut admin = PgConnection::connect(&ctx.postgres.admin_dsn_for_db("permesi")).await?;
    let recipient = synthetic_recipient();
    sqlx::query("INSERT INTO users(email,opaque_registration_record) VALUES($1,$2)")
        .bind(&recipient)
        .bind(vec![1u8])
        .execute(&mut admin)
        .await?;
    let child = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "warn", Stdio::null())?;
    wait_for_ready(&client, &base).await?;
    ensure!(
        client.get(format!("{base}/health")).send().await?.status() == StatusCode::OK,
        "IAM not ready during relay outage"
    );
    let key = admission_key();
    let kid =
        admission_token::PaserkKey::from_ed25519_public_key_bytes(&key.verifying_key().to_bytes())?
            .kid;
    let resp = client
        .post(format!("{base}/v1/auth/resend-verification"))
        .header(
            "X-Permesi-Zero-Token",
            issue_zero_token(&key, &kid, admission_token::AdmissionPurpose::Signup)?,
        )
        .json(&serde_json::json!({"email":recipient}))
        .send()
        .await?;
    ensure!(
        resp.status() == StatusCode::NO_CONTENT,
        "resend was not accepted"
    );
    let (id,verification):(Uuid,Uuid)=sqlx::query_as("SELECT id,verification_id FROM email_outbox WHERE status='pending' AND sealed_payload IS NOT NULL").fetch_one(&mut admin).await?;
    tokio::time::timeout(Duration::from_secs(10),async {loop {let failed:bool=sqlx::query_scalar("SELECT attempts>0 AND claim_id IS NULL AND status='pending' FROM email_outbox WHERE id=$1").bind(id).fetch_one(&mut admin).await?;if failed{return anyhow::Ok(())}tokio::time::sleep(Duration::from_millis(100)).await;}}).await??;
    drop(child);
    interrupt_claim(&mut ctx, &mut admin, id).await?;
    ctx.smtp_port = sink.smtp_port();
    let _restored = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "warn", Stdio::null())?;
    wait_for_ready(&client, &base).await?;
    tokio::time::timeout(Duration::from_secs(20),async {loop {let sent:bool=sqlx::query_scalar("SELECT outcome IS NOT DISTINCT FROM 'smtp_accepted' AND key_id IS NULL AND verification_id IS NULL AND sealed_payload IS NULL FROM email_outbox WHERE id=$1").bind(id).fetch_one(&mut admin).await?;if sent{return anyhow::Ok(())}tokio::time::sleep(Duration::from_millis(100)).await;}}).await??;
    let messages = sink.messages_to(&recipient).await?;
    ensure!(
        messages.len() == 1,
        "expected one message for fixture recipient"
    );
    let message = sink
        .message(&messages.first().context("captured message")?.id)
        .await?;
    let token = message
        .text
        .lines()
        .find_map(|s| {
            s.trim()
                .strip_prefix("https://permesi.localhost/verify-email#token=")
        })
        .context("captured mail did not contain expected verification link")?;
    let matches: bool = sqlx::query_scalar(
        "SELECT token_hash=$2 FROM email_verification_tokens WHERE id=$1 AND consumed_at IS NULL",
    )
    .bind(verification)
    .bind(<sha2::Sha256 as sha2::Digest>::digest(token.as_bytes()).to_vec())
    .fetch_one(&mut admin)
    .await?;
    ensure!(matches, "capture did not match original verifier");
    sink.remove().await?;
    Ok(())
}
