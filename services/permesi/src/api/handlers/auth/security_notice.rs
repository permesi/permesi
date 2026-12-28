//! Telling the owner of an account by mail that its security changed.
//!
//! The mail is queued in the transaction of the change. A change that adds a way in is refused when
//! the mail cannot be queued, so nobody can make one without the owner hearing about it: [`queue`].
//! Taking something away must always work, also while the queue is full: [`queue_if_possible`]. An
//! account without a confirmed address, or with one this instance does not deliver to, gets none.

use super::AuthConfig;
use crate::api::email::{
    notice::Notice,
    payload::Purpose,
    producer::{Capability, EnqueueReceipt, Slots, record_committed},
};
use anyhow::{Context, Result};
use sqlx::{Connection as _, PgConnection};
use tracing::error;
use uuid::Uuid;

/// The mail that waits for the commit of its change.
#[must_use = "call `committed` after the commit"]
pub(crate) struct Queued(Option<EnqueueReceipt>);

impl Queued {
    /// Counts the mail. Call it only after the transaction was committed.
    pub(crate) fn committed(self, config: &AuthConfig) {
        if let Some(receipt) = self.0 {
            record_committed(config.email_metrics.as_ref(), receipt);
        }
    }
}

/// Queues the notice on the caller's transaction, which holds the lock of the account.
///
/// # Errors
/// Returns an error when the mail cannot be queued. The caller must then refuse the change.
pub(crate) async fn queue(
    connection: &mut PgConnection,
    config: &AuthConfig,
    user: Uuid,
    notice: &Notice,
) -> Result<Queued> {
    let account: Option<(String, Uuid, jiff_sqlx::Timestamp)> = sqlx::query_as(
        "SELECT email::text,authorization_revision,clock_timestamp()+INTERVAL '1 day'
         FROM users WHERE id=$1 AND email_verified_at IS NOT NULL",
    )
    .bind(user)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((recipient, revision, deadline)) = account else {
        return Ok(Queued(None));
    };
    if config.registration().delivery_domain(&recipient).is_none() {
        return Ok(Queued(None));
    }
    let writer = config
        .mail_writer
        .as_ref()
        .context("email writer unavailable")?;
    let purpose = Purpose::SecurityNotice;
    let slots = Slots::reserve(connection, purpose).await?;
    let link = notice.with_link(&format!("{}/account/security", config.frontend_origin()));
    let job_id = slots
        .enqueue(
            connection,
            writer,
            Capability {
                purpose,
                user,
                revision,
                recipient: &recipient,
                deadline,
                verifier: None,
                link: &link,
            },
        )
        .await?;
    Ok(Queued(Some(EnqueueReceipt {
        job_id,
        purpose,
        cancelled: 0,
    })))
}

/// As [`queue`], for a change that takes something away: when the mail cannot be queued, that is
/// logged and the change goes on. A savepoint keeps the caller's transaction usable.
///
/// # Errors
/// Returns an error only when the caller's transaction itself is lost.
pub(crate) async fn queue_if_possible(
    connection: &mut PgConnection,
    config: &AuthConfig,
    user: Uuid,
    notice: &Notice,
) -> Result<Queued, sqlx::Error> {
    let mut savepoint = connection.begin().await?;
    match queue(&mut savepoint, config, user, notice).await {
        Ok(queued) => {
            savepoint.commit().await?;
            Ok(queued)
        }
        Err(err) => {
            error!("Failed to queue the notice of a security change: {err}");
            savepoint.rollback().await?;
            Ok(Queued(None))
        }
    }
}
