//! Mailbox recovery transactions. Request reserves global capacity before resolving an identity.
//! Finish serializes with other lifecycle writers by locking the user before its verifier.
use crate::api::handlers::auth::Client;
use crate::api::{
    email::{
        payload::Purpose,
        producer::{Capability, EnqueueReceipt, Slots, record_committed, retire_reset},
    },
    handlers::auth::{
        AuthConfig, ResetWindow, activity, operations,
        registration::bounded,
        storage::rotate_password_and_clear_sessions_on,
        utils::{generate_verification_token, hash_verification_token},
        zero_token::Admission,
    },
};
use anyhow::{Context, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// Queue at most one current token. All eligible and ineligible requests use the same capacity gate.
/// It answers `false`, and changes nothing, when another request used the admission token.
/// Anyone can ask for anybody's address, so a request never replaces a link that was mailed, or is
/// about to be, and still works: otherwise strangers could keep an owner from using theirs.
pub(super) async fn request(
    pool: &PgPool,
    email: &str,
    config: &AuthConfig,
    window: ResetWindow,
    admission: Admission,
) -> Result<bool> {
    let timeout = config.registration().timeout_ms;
    bounded(timeout, async {
        let mut tx = operations::begin(pool, timeout).await?;
        if !admission.spend(&mut tx).await? {
            return Ok(false);
        }
        let slots = Slots::reserve(&mut tx, Purpose::PasswordReset).await?;
        // NULL cannot match a user. Keep the same indexed lookup for malformed subjects,
        // including a JSON NUL that PostgreSQL cannot represent in a text parameter.
        let lookup = config.registration().delivery_domain(email).map(|_| email);
        let account: Option<(Uuid, String, Uuid)> = sqlx::query_as(
            "SELECT id,email::text,authorization_revision FROM users WHERE email=$1 AND status='active'
             AND email_verified_at IS NOT NULL AND own_sign_in_allowed(id) FOR NO KEY UPDATE")
            .bind(lookup).fetch_optional(&mut *tx).await?;
        let mut enqueued = None;
        if let Some((user, recipient, revision)) = account
            && config.registration().delivery_domain(&recipient).is_some()
            && !sqlx::query_scalar::<_,bool>(
                // Each branch matches one per-user index: the queue can hold thousands of other
                // people's signup mails. A refusal after an earlier attempt proves nothing, because
                // the relay may have delivered that one and lost its answer.
                "SELECT EXISTS(SELECT FROM password_reset_tokens t WHERE t.user_id=$1
                 AND (t.created_at>clock_timestamp()-$2*INTERVAL '1 second'
                      OR (t.consumed_at IS NULL AND t.user_revision=$3 AND t.expires_at>clock_timestamp()
                          AND (EXISTS(SELECT FROM email_outbox m WHERE m.user_id=$1 AND m.status='pending'
                                   AND m.purpose='password_reset' AND m.deliver_by=t.expires_at)
                               OR EXISTS(SELECT FROM email_outbox m WHERE m.user_id=$1 AND m.terminal_at IS NOT NULL
                                   AND m.purpose='password_reset' AND m.deliver_by=t.expires_at
                                   AND (m.outcome='smtp_accepted'
                                        OR (m.outcome='smtp_rejected' AND m.attempts>1)))))))")
                .bind(user).bind(window.cooldown).bind(revision).fetch_one(&mut *tx).await?
        {
            let retired = retire_reset(&mut tx,user).await?;
            let token = generate_verification_token()?;
            let (id,deadline) = sqlx::query_as("INSERT INTO password_reset_tokens(user_id,user_revision,token_hash,expires_at)
                VALUES($1,$2,$3,clock_timestamp()+$4*INTERVAL '1 second') RETURNING id,expires_at")
                .bind(user).bind(revision).bind(hash_verification_token(&token)).bind(window.ttl).fetch_one(&mut *tx).await?;
            let link = format!("{}/reset-password#token={token}", config.mail_base_url());
            let job_id = slots.enqueue(&mut tx, config.mail_writer.as_ref().context("email writer unavailable")?,
                Capability { purpose:Purpose::PasswordReset, user, verifier: Some(id), revision, deadline, recipient:&recipient, link:&link }).await?;
            enqueued = Some(EnqueueReceipt { job_id, purpose: Purpose::PasswordReset, cancelled: retired });
        }
        tx.commit().await?;
        if let Some(receipt) = enqueued {
            record_committed(config.email_metrics.as_ref(), receipt);
        }
        Ok(true)
    }).await
}

/// Resolve a current verifier to the canonical OPRF identity; no cookie or email input is trusted.
pub(super) async fn identifier(pool: &PgPool, hash: &[u8]) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT u.email::text FROM password_reset_tokens t JOIN users u
        ON u.id=t.user_id AND u.authorization_revision=t.user_revision
        WHERE t.token_hash=$1 AND u.status='active' AND u.email_verified_at IS NOT NULL
        AND own_sign_in_allowed(u.id)
        AND t.consumed_at IS NULL AND t.expires_at>clock_timestamp()",
    )
    .bind(hash)
    .fetch_optional(pool)
    .await?)
}

/// Lock user then verifier, recheck the wall clock after lock waits, and revoke using the
/// authenticated change-password writer on this same transaction. Never issue a session.
pub(super) async fn finish(
    pool: &PgPool,
    hash: &[u8],
    record: &[u8],
    config: &AuthConfig,
    client: &Client,
) -> Result<bool> {
    let timeout = config.registration().timeout_ms;
    bounded(timeout, async {
        let mut tx = operations::begin(pool, timeout).await?;
        let account: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT u.id,u.authorization_revision FROM users u
            WHERE u.id=(SELECT user_id FROM password_reset_tokens WHERE token_hash=$1)
            AND u.status='active' AND u.email_verified_at IS NOT NULL
            AND own_sign_in_allowed(u.id) FOR NO KEY UPDATE",
        )
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((user, revision)) = account else {
            return Ok(false);
        };
        let token: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM password_reset_tokens WHERE token_hash=$1
            AND user_id=$2 AND user_revision=$3 AND consumed_at IS NULL FOR UPDATE",
        )
        .bind(hash)
        .bind(user)
        .bind(revision)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = token else { return Ok(false) };
        if sqlx::query(
            "UPDATE password_reset_tokens SET consumed_at=clock_timestamp()
            WHERE id=$1 AND expires_at>clock_timestamp() AND consumed_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            != 1
        {
            return Ok(false);
        }
        let cancelled = rotate_password_and_clear_sessions_on(&mut tx, user, record, client)
            .await?
            .context("reset identity unavailable")?;
        activity::password_reset(&mut tx, user, client).await;
        tx.commit().await?;
        config.record_cancelled(Purpose::PasswordReset, cancelled);
        Ok(true)
    })
    .await
}
