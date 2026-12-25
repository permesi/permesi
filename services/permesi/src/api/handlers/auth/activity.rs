//! Sign-in activity: who signed in, how, from where, and with what result.
//!
//! Flow Overview:
//! - A completed login writes its record on the connection that issues the session, so a
//!   login whose record cannot be stored is refused.
//! - A password attempt is counted as `incomplete` when it starts and cleared once the
//!   password is proven. OPAQUE lets the browser discover a wrong password by itself, and it
//!   then never sends the final message, so waiting for a refusal would miss most of them.
//! - Refused attempts are counted per hour. Attempts on unknown accounts share a fixed number
//!   of hourly slots, which bounds the table however many addresses take part.
//! - Expired records are deleted by an always-running worker through a database function that
//!   refuses to touch recent ones.
//!
//! Known and unknown accounts run the same statement, so recording does not reveal whether an
//! account exists. Records hold no email address, password, token, code or link.

use anyhow::{Context, Result};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use uuid::Uuid;

const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
const PURGE_BATCH: i32 = 5000;

/// Days an activity record, with its IP address, is kept after it was last updated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention(i32);

impl Retention {
    /// Accepts 30 to 365 days, the limits the database function enforces as well.
    ///
    /// # Errors
    /// Returns an error outside that range.
    pub fn from_days(days: i32) -> Result<Self> {
        anyhow::ensure!(
            (30..=365).contains(&days),
            "sign-in activity retention must be between 30 and 365 days"
        );
        Ok(Self(days))
    }
}

/// How an account was proven. Names are stored and must match the database constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Password,
    Passkey,
    Totp,
    SecurityKey,
    RecoveryCode,
}

impl Method {
    /// Stable database value.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::SecurityKey => "security_key",
            Self::RecoveryCode => "recovery_code",
        }
    }
}

/// An attempt that did not end in a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unsuccessful {
    /// The server refused the proof.
    Failed,
    /// The attempt was started; [`password_proven`] clears it.
    Incomplete,
}

/// The method and the trusted client address of one attempt.
#[derive(Clone, Copy)]
pub(crate) struct Attempt<'a> {
    method: Method,
    client_ip: Option<&'a str>,
}

impl<'a> Attempt<'a> {
    /// `client_ip` must be the address installed by the trusted transport middleware.
    pub(crate) const fn new(method: Method, client_ip: Option<&'a str>) -> Self {
        Self { method, client_ip }
    }
}

/// Records a completed login. Call only on the transaction that issues the session.
pub(crate) async fn login_succeeded(
    connection: &mut PgConnection,
    user: Uuid,
    attempt: Attempt<'_>,
) -> Result<(), sqlx::Error> {
    insert_login(connection, user, attempt, "success").await
}

/// Records a proven first factor that still needs a second one: the password or passkey was
/// right, which matters to the owner even when the login goes no further.
pub(crate) async fn second_factor_required(
    connection: &mut PgConnection,
    user: Uuid,
    attempt: Attempt<'_>,
) -> Result<(), sqlx::Error> {
    insert_login(connection, user, attempt, "second_factor_required").await
}

async fn insert_login(
    connection: &mut PgConnection,
    user: Uuid,
    attempt: Attempt<'_>,
    outcome: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sign_in_activity (kind,outcome,method,user_id,ip_address)
         VALUES ('login',$1,$2,$3,$4::inet)",
    )
    .bind(outcome)
    .bind(attempt.method.name())
    .bind(user)
    .bind(attempt.client_ip)
    .execute(connection)
    .await?;
    Ok(())
}

/// Counts one unsuccessful login attempt and returns the record that counted it.
///
/// `user` must come from a stored identity, never from the request. `None` means the account
/// is unknown; it runs the same statement and stores nothing the caller submitted.
pub(crate) async fn count_unsuccessful(
    connection: &mut PgConnection,
    user: Option<Uuid>,
    attempt: Attempt<'_>,
    outcome: Unsuccessful,
) -> Result<Uuid, sqlx::Error> {
    let outcome = match outcome {
        Unsuccessful::Failed => "failed",
        Unsuccessful::Incomplete => "incomplete",
    };
    sqlx::query_scalar(
        "INSERT INTO sign_in_activity
            (kind,outcome,method,user_id,ip_address,bucket_start,bucket_key)
         VALUES ('login',$1,$2,$3,$4::inet,date_trunc('hour',clock_timestamp()),
            CASE WHEN $3::uuid IS NULL
                THEN 'slot:' || (hashtext(COALESCE($4,'')) & 255)
                ELSE COALESCE($4,'') END)
         ON CONFLICT (bucket_start,kind,outcome,method,user_id,bucket_key)
            WHERE bucket_start IS NOT NULL
         DO UPDATE SET attempts=sign_in_activity.attempts+1,
            last_at=clock_timestamp(),
            ip_address=CASE WHEN sign_in_activity.ip_address=EXCLUDED.ip_address
                THEN sign_in_activity.ip_address END
         RETURNING id",
    )
    .bind(outcome)
    .bind(attempt.method.name())
    .bind(user)
    .bind(attempt.client_ip)
    .fetch_one(connection)
    .await
}

/// Clears one started attempt after its password was proven. Readers skip a count of zero.
pub(crate) async fn password_proven(
    connection: &mut PgConnection,
    activity: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sign_in_activity SET attempts=attempts-1
         WHERE id=$1 AND outcome='incomplete' AND attempts>0",
    )
    .bind(activity)
    .execute(connection)
    .await?;
    Ok(())
}

/// Refuses to start on a schema that could not record logins.
pub(crate) async fn verify_schema(pool: &PgPool) -> Result<()> {
    let ready: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.sign_in_activity') IS NOT NULL
            AND to_regprocedure('public.purge_sign_in_activity(integer,integer)') IS NOT NULL
            AND EXISTS (SELECT 1 FROM pg_attribute
                WHERE attrelid=to_regclass('public.opaque_exchanges')
                    AND attname='activity_id' AND NOT attisdropped)
            AND COALESCE(has_table_privilege(to_regclass('public.sign_in_activity'),'SELECT'),FALSE)
            AND COALESCE(has_table_privilege(to_regclass('public.sign_in_activity'),'INSERT'),FALSE)
            AND COALESCE(has_column_privilege(to_regclass('public.sign_in_activity'),
                (SELECT attnum FROM pg_attribute WHERE attrelid=to_regclass('public.sign_in_activity')
                    AND attname='attempts'),'UPDATE'),FALSE)
            AND COALESCE(has_function_privilege(
                to_regprocedure('public.purge_sign_in_activity(integer,integer)'),'EXECUTE'),FALSE)",
    )
    .fetch_one(pool)
    .await
    .context("Cannot inspect the sign-in activity schema")?;
    anyhow::ensure!(
        ready,
        "The sign-in activity table or its privileges are missing. Reapply db/sql/02_permesi.sql as openbao_permesi before starting permesi."
    );
    Ok(())
}

/// Deletes expired records in batches and returns how many were removed.
/// Several replicas may run this together; each skips rows another is deleting.
pub(crate) async fn purge_expired(pool: &PgPool, retention: Retention) -> Result<i64> {
    let mut total = 0;
    loop {
        let removed: i64 = sqlx::query_scalar("SELECT purge_sign_in_activity($1,$2)")
            .bind(retention.0)
            .bind(PURGE_BATCH)
            .fetch_one(pool)
            .await?;
        total += removed;
        if removed < i64::from(PURGE_BATCH) {
            return Ok(total);
        }
    }
}

/// Starts the hourly deletion of expired records. It runs in every deployment, whatever
/// optional features are configured, because the retention period is a promise to users.
pub(crate) fn spawn_purge_worker(
    pool: PgPool,
    retention: Retention,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PURGE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = interval.tick() => {}
            }
            tokio::select! {
                () = cancel.cancelled() => break,
                result = purge_expired(&pool, retention) => match result {
                    Ok(0) => {}
                    Ok(removed) => info!(removed, "Deleted expired sign-in activity"),
                    Err(_) => error!("Could not delete expired sign-in activity"),
                },
            }
        }
    })
}
