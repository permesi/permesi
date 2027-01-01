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
//! - Ending a session or revoking access is recorded when possible and never blocked by it. A sign-in
//!   that ends a session of somebody else writes the record after its commit if that account is busy.
//! - Expired records are deleted by an always-running worker through a database function that
//!   refuses to touch recent ones.
//!
//! Known and unknown accounts run the same statement, so recording does not reveal whether an
//! account exists. Records hold no email address, password, token, code or link.

use super::utils::Client;
use anyhow::{Context, Result};
use service_utils::counters::{Series, TASKS};
use sqlx::{Connection as _, PgConnection, PgPool, Postgres, Transaction};
use std::{borrow::Cow, time::Duration};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use uuid::Uuid;

/// Sign-ins by method and result. `started` counts every password that was entered: only the
/// browser knows whether it was wrong, so those without a result were wrong or given up.
pub(crate) static SIGN_INS: Series<2> = Series::counter("sign_ins_total", ["method", "result"]);

const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
const PURGE_BATCH: i32 = 5000;
/// Accounts recorded together, so one that cannot be recorded affects only its batch.
const EVENT_BATCH: usize = 500;
const EVENT_BUDGET: Duration = Duration::from_secs(1);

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

/// Marks a stored method as a provider.
const PROVIDER_PREFIX: &str = "provider:";

/// The name people know of the provider in a stored method. `entered` is the one that operators gave
/// an added server. A provider that does not exist anymore keeps its identifier.
pub(crate) fn provider_name<'a>(method: &'a str, entered: Option<&'a str>) -> Option<&'a str> {
    let id = method.strip_prefix(PROVIDER_PREFIX)?;
    let known =
        super::providers::Provider::find(id).and_then(super::providers::Provider::catalog_name);
    Some(known.or(entered).unwrap_or(id))
}

/// How an account was proven. Names are stored and must match the database constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Password,
    Passkey,
    Totp,
    SecurityKey,
    RecoveryCode,
    /// An outside provider confirmed the first factor.
    Provider(super::providers::Provider),
}

impl Method {
    /// The name in the metrics.
    const fn label(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::SecurityKey => "security_key",
            Self::RecoveryCode => "recovery_code",
            Self::Provider(provider) => provider.label(),
        }
    }

    /// Stable database value. A provider adds its own name behind `provider:`.
    pub(crate) fn name(self) -> Cow<'static, str> {
        match self {
            Self::Provider(provider) => Cow::Owned(format!("{PROVIDER_PREFIX}{}", provider.id())),
            other => Cow::Borrowed(other.label()),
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
    client: &'a Client,
}

impl<'a> Attempt<'a> {
    pub(crate) const fn new(method: Method, client: &'a Client) -> Self {
        Self { method, client }
    }

    pub(super) const fn client(self) -> &'a Client {
        self.client
    }

    fn count(self, result: &'static str) {
        SIGN_INS.count([self.method.label(), result]);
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
    outcome: &'static str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sign_in_activity (kind,outcome,method,user_id,ip_address,country)
         VALUES ('login',$1,$2,$3,$4::inet,$5)",
    )
    .bind(outcome)
    .bind(attempt.method.name())
    .bind(user)
    .bind(attempt.client.ip())
    .bind(attempt.client.country())
    .execute(connection)
    .await?;
    // Only the commit follows; a login whose record failed did not happen.
    attempt.count(outcome);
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
    let (outcome, counted) = match outcome {
        Unsuccessful::Failed => ("failed", "failed"),
        Unsuccessful::Incomplete => ("incomplete", "started"),
    };
    attempt.count(counted);
    sqlx::query_scalar(
        "INSERT INTO sign_in_activity
            (kind,outcome,method,user_id,ip_address,bucket_start,bucket_key,country)
         VALUES ('login',$1,$2,$3,$4::inet,date_trunc('hour',clock_timestamp()),
            CASE WHEN $3::uuid IS NULL
                THEN 'slot:' || (hashtext(COALESCE($4,'')) & 255)
                ELSE COALESCE($4,'') END,$5)
         ON CONFLICT (bucket_start,kind,outcome,method,user_id,bucket_key)
            WHERE bucket_start IS NOT NULL
         DO UPDATE SET attempts=sign_in_activity.attempts+1,
            last_at=GREATEST(sign_in_activity.last_at,clock_timestamp()),
            ip_address=CASE WHEN sign_in_activity.ip_address=EXCLUDED.ip_address
                THEN sign_in_activity.ip_address END,
            country=CASE WHEN sign_in_activity.country=EXCLUDED.country
                THEN sign_in_activity.country END
         RETURNING id",
    )
    .bind(outcome)
    .bind(attempt.method.name())
    .bind(user)
    .bind(attempt.client.ip())
    .bind(attempt.client.country())
    .fetch_one(connection)
    .await
}

/// Counts a refused proof on the transaction that spends one of its allowed attempts. The
/// savepoint keeps a failed count from giving that attempt back.
pub(crate) async fn refused(connection: &mut PgConnection, user: Uuid, attempt: Attempt<'_>) {
    let counted = async {
        let mut savepoint = connection.begin().await?;
        count_unsuccessful(&mut savepoint, Some(user), attempt, Unsuccessful::Failed).await?;
        savepoint.commit().await
    };
    if counted.await.is_err() {
        error!("Could not record a refused login");
    }
}

/// Clears one started attempt after its password was proven. Readers skip a count of zero.
/// Call it last before the commit: it holds a row that other starts from the same address
/// need, and they wait for it while holding the lock that serializes every start.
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

/// Who or what ended a session or an application's access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    User,
    Operator,
    Application,
    PasswordChange,
    RecoveryCode,
    /// A security rule, such as a refresh token used twice.
    System,
}

impl Cause {
    const fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Operator => "operator",
            Self::Application => "application",
            Self::PasswordChange => "password_change",
            Self::RecoveryCode => "recovery_code",
            Self::System => "system",
        }
    }
}

/// Records a sign-in to an application on the transaction that issues its authorization code.
/// Like a login, it is refused when the record cannot be stored. `request` tells a session
/// that already existed from one created for this sign-in.
pub(crate) async fn app_signed_in(
    connection: &mut PgConnection,
    user: Uuid,
    application: Uuid,
    request: Uuid,
    auth_time: jiff_sqlx::Timestamp,
    client: &Client,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sign_in_activity
            (kind,outcome,method,user_id,application_id,ip_address,country)
         SELECT 'app_sign_in','success',
            CASE WHEN $4<created_at THEN 'existing_session' ELSE 'new_session' END,
            $1,$2,$5::inet,$6
         FROM oauth_authorization_requests WHERE id=$3",
    )
    .bind(user)
    .bind(application)
    .bind(request)
    .bind(auth_time)
    .bind(client.ip())
    .bind(client.country())
    .execute(connection)
    .await
    .and_then(|result| match result.rows_affected() {
        1 => Ok(()),
        _ => Err(sqlx::Error::RowNotFound),
    })
}

/// Whether an account at an outside provider can be used to sign in from now on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderChange {
    Connected,
    Disconnected,
}

/// Records a changed way to sign in on the transaction that changes it. Like a login, the change
/// is refused when the record cannot be stored: its owner has to be able to see it.
pub(crate) async fn provider_changed(
    connection: &mut PgConnection,
    user: Uuid,
    change: ProviderChange,
    attempt: Attempt<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sign_in_activity (kind,outcome,method,user_id,ip_address,country)
         VALUES ($1,'success',$2,$3,$4::inet,$5)",
    )
    .bind(match change {
        ProviderChange::Connected => "provider_connected",
        ProviderChange::Disconnected => "provider_disconnected",
    })
    .bind(attempt.method.name())
    .bind(user)
    .bind(attempt.client.ip())
    .bind(attempt.client.country())
    .execute(connection)
    .await?;
    Ok(())
}

/// Records a completed password reset.
pub(crate) async fn password_reset(connection: &mut PgConnection, user: Uuid, client: &Client) {
    best_effort(
        connection,
        "password_reset",
        "email_link",
        user,
        None,
        client,
    )
    .await;
}

/// Records that sessions were ended: one record for each action, however many it ended.
pub(crate) async fn sessions_ended(
    connection: &mut PgConnection,
    user: Uuid,
    cause: Cause,
    ended: u64,
    client: &Client,
) {
    if ended > 0 {
        best_effort(
            connection,
            "session_ended",
            cause.name(),
            user,
            None,
            client,
        )
        .await;
    }
}

/// How long the record of an ended session may wait for its account after the sign-in, in milliseconds.
const OWED_RECORD_WAIT_MS: i64 = 10_000;

/// How many of these records wait at once. Each holds a connection that requests need too.
static OWED_RECORDS: Semaphore = Semaphore::const_new(4);

/// What a sign-in still owes the history of somebody else whose session it ended: that account was busy.
/// Whoever shows the session could keep it busy on purpose, so the record isn't given up.
#[derive(Default)]
#[must_use = "commit the sign-in with it, or the record is lost"]
pub(crate) struct Owed(Option<(Uuid, Client)>);

impl Owed {
    /// Commits the sign-in and then writes the record, if one is owed. Nobody waits for that. Both run
    /// apart from the request, so a browser that goes away can't separate them.
    pub(crate) async fn commit(
        self,
        transaction: Transaction<'static, Postgres>,
        pool: &PgPool,
    ) -> Result<(), sqlx::Error> {
        let Some((owner, client)) = self.0 else {
            return transaction.commit().await;
        };
        let pool = pool.clone();
        tokio::spawn(async move {
            transaction.commit().await?;
            record_later(&OWED_RECORDS, pool, owner, client);
            Ok(())
        })
        .await
        .unwrap_or(Err(sqlx::Error::WorkerCrashed))
    }
}

/// Starts the record if fewer than the allowed number wait, and says whether it did. Otherwise the
/// event is only logged.
pub(super) fn record_later(
    places: &'static Semaphore,
    pool: PgPool,
    owner: Uuid,
    client: Client,
) -> bool {
    let Ok(place) = places.try_acquire() else {
        error!(user_id = %owner, "Could not record that a session was replaced: too many wait");
        return false;
    };
    tokio::spawn(async move {
        if let Err(error) = record_owed(&pool, owner, &client).await {
            error!(user_id = %owner, "Could not record that a session was replaced: {error:#}");
        }
        drop(place);
    });
    true
}

/// Waits for the account first, because [`record_event`] itself gives up after a moment.
async fn record_owed(pool: &PgPool, owner: Uuid, client: &Client) -> Result<()> {
    let mut tx = super::operations::begin(pool, OWED_RECORD_WAIT_MS).await?;
    let account = sqlx::query("SELECT FROM users WHERE id=$1 FOR KEY SHARE")
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await?;
    // A deleted account has no history.
    if account.is_some() {
        let method = Cause::System.name();
        record_event(&mut tx, "session_ended", method, &[owner], None, client).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Records that a sign-in ended the session its browser had before, or says that this is still owed.
pub(crate) async fn session_replaced(
    connection: &mut PgConnection,
    owner: Uuid,
    client: &Client,
) -> Owed {
    let method = Cause::System.name();
    let recorded = record_event(connection, "session_ended", method, &[owner], None, client).await;
    Owed(recorded.is_err().then(|| (owner, client.clone())))
}

/// Records that application access was revoked. `application` is `None` when one action
/// revoked everything the account had granted.
pub(crate) async fn app_access_revoked(
    connection: &mut PgConnection,
    user: Uuid,
    cause: Cause,
    application: Option<Uuid>,
    client: &Client,
) {
    let kind = "app_access_revoked";
    best_effort(connection, kind, cause.name(), user, application, client).await;
}

/// Records, for each affected account, that an operator's change to an application or its client
/// ended the access they had granted.
pub(crate) async fn client_access_revoked(
    connection: &mut PgConnection,
    users: &[Uuid],
    application: Uuid,
) {
    if !users.is_empty() {
        let started = std::time::Instant::now();
        for batch in users.chunks(EVENT_BATCH) {
            // The revocation itself matters more than a complete history of it. The batch
            // under way when the time runs out still finishes.
            if started.elapsed() > EVENT_BUDGET {
                error!("Could not record revoked access for every account in time");
                break;
            }
            let cause = Cause::Operator.name();
            let kind = "app_access_revoked";
            best_effort_all(
                connection,
                kind,
                cause,
                batch,
                Some(application),
                &Client::default(),
            )
            .await;
        }
    }
}

async fn best_effort(
    connection: &mut PgConnection,
    kind: &str,
    method: &str,
    user: Uuid,
    application: Option<Uuid>,
    client: &Client,
) {
    best_effort_all(connection, kind, method, &[user], application, client).await;
}

/// Writes records that must never stop the action they describe: refusing to end a session
/// because its history is unavailable would leave access open.
async fn best_effort_all(
    connection: &mut PgConnection,
    kind: &str,
    method: &str,
    users: &[Uuid],
    application: Option<Uuid>,
    client: &Client,
) {
    let recorded = record_event(connection, kind, method, users, application, client).await;
    if recorded.is_err() {
        error!(kind, "Could not record sign-in activity");
    }
}

/// The savepoint keeps a failed insert from aborting the caller's transaction, and the database
/// function gives up on a lock well before the caller's own deadline or deadlock detection.
async fn record_event(
    connection: &mut PgConnection,
    kind: &str,
    method: &str,
    users: &[Uuid],
    application: Option<Uuid>,
    client: &Client,
) -> Result<(), sqlx::Error> {
    let mut savepoint = connection.begin().await?;
    sqlx::query("SELECT record_sign_in_event($1,$2,$3,$4,$5::inet,$6)")
        .bind(kind)
        .bind(method)
        .bind(users)
        .bind(application)
        .bind(client.ip())
        .bind(client.country())
        .execute(&mut *savepoint)
        .await?;
    savepoint.commit().await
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
            AND (SELECT COUNT(*) FILTER (WHERE has_column_privilege(attrelid,attnum,'UPDATE'))=4
                FROM pg_attribute WHERE attrelid=to_regclass('public.sign_in_activity')
                    AND attname IN ('attempts','last_at','ip_address','country'))
            AND EXISTS (SELECT 1 FROM pg_index
                WHERE indexrelid=to_regclass('public.sign_in_activity_bucket_idx')
                    AND indrelid=to_regclass('public.sign_in_activity') AND indisvalid
                    AND indisunique AND indnullsnotdistinct AND indpred IS NOT NULL)
            AND EXISTS (SELECT 1 FROM pg_trigger
                WHERE tgrelid=to_regclass('public.sign_in_activity')
                    AND tgname='protect_sign_in_activity' AND tgenabled IN ('O','A'))
            AND COALESCE(has_function_privilege(to_regprocedure(
                'public.record_sign_in_event(text,text,uuid[],uuid,inet,text)'),'EXECUTE'),FALSE)
            AND COALESCE(has_function_privilege(
                to_regprocedure('public.purge_sign_in_activity(integer,integer)'),'EXECUTE'),FALSE)",
    )
    .fetch_one(pool)
    .await
    .context("Cannot inspect the sign-in activity schema")?;
    anyhow::ensure!(
        ready,
        "The sign-in activity table or its privileges are missing. Stop permesi and apply db/sql/upgrade_permesi.sql as openbao_permesi."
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

/// Starts the hourly deletion of expired records, and of admission tokens that were used and expired. It runs in every deployment, whatever
/// optional features are configured, because the retention period is a promise to users.
pub(crate) fn spawn_purge_worker(
    pool: PgPool,
    retention: Retention,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    TASKS.started("sign_in_activity_cleanup");
    TASKS.started("used_admissions_cleanup");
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
                result = purge_expired(&pool, retention) => if let Ok(removed) = result {
                    TASKS.succeeded("sign_in_activity_cleanup");
                    if removed > 0 {
                        info!(removed, "Deleted expired sign-in activity");
                    }
                } else {
                    error!("Could not delete expired sign-in activity");
                },
            }
            tokio::select! {
                () = cancel.cancelled() => break,
                result = super::zero_token::forget_expired(&pool) => if result.is_ok() {
                    TASKS.succeeded("used_admissions_cleanup");
                } else {
                    error!("Could not delete used admission tokens");
                },
            }
        }
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::{Context as _, PgPool, Result, Uuid};

    /// Everything recorded about one account, sorted, as `outcome method xCOUNT address`, plus
    /// ` app` when an application is named.
    /// Attempts that were cleared are left out, as readers do.
    pub(crate) async fn recorded(pool: &PgPool, user: Uuid, kind: &str) -> Result<Vec<String>> {
        sqlx::query_scalar(
            "SELECT format('%s %s x%s %s%s',outcome,method,attempts,
                COALESCE(host(ip_address),'-'),
                CASE WHEN application_id IS NULL THEN ''
                    ELSE ' app' END)
             FROM sign_in_activity s WHERE user_id=$1 AND kind=$2 AND attempts>0 ORDER BY 1",
        )
        .bind(user)
        .bind(kind)
        .fetch_all(pool)
        .await
        .context("Cannot read recorded activity")
    }
}
