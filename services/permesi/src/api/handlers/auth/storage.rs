//! Database helpers for auth and verification state.
//!
//! Password flows hold identity/credential checks and session writes in one
//! transaction using the connection-level insertion helpers. Pool wrappers serve
//! existing independent session flows. Session tokens remain random, hash-only
//! capabilities; callers disclose them only after their transaction commits.
//! Registration applies server-owned admission before a bounded transaction. User-first
//! activation/resend locks coordinate all replicas without holding a network operation;
//! only pending identities activate, and sibling mailbox capabilities retire together.
//! Completed interactive logins additionally update monotonic database-clock history
//! within that transaction. Limited MFA authority, full-session reauthentication,
//! OAuth authorization and refresh issuance never record an interactive login.

use crate::{api::handlers::auth::Client, oauth::tokens::UserRevocation};
use anyhow::{Context, Result, anyhow};
use jiff_sqlx::Timestamp;
use service_utils::database::safe_error_summary;
use sqlx::{Connection, PgConnection, PgPool, Row};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tracing::{Instrument, warn};
use uuid::Uuid;

use super::{
    session_kind::{MFA_BOOTSTRAP_PREFIX, MFA_CHALLENGE_PREFIX, SessionKind},
    state::AuthConfig,
    utils::{
        build_verify_url, generate_session_token, generate_verification_token, hash_session_token,
        hash_verification_token,
    },
    zero_token::Admission,
};

/// Outcome when attempting to create a new user + verification record.
#[derive(Debug)]
pub(super) enum SignupOutcome {
    /// A pending account now holds the submitted record, either newly created or
    /// replacing an earlier unverified signup. Carries the account for the browser binding.
    Pending(Uuid),
    /// The email belongs to an account that is no longer pending; nothing changed.
    Conflict,
    Rejected,
    /// Another request used the admission token; nothing changed.
    AdmissionUsed,
}

/// Outcome of presenting a verification link.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum VerificationOutcome {
    /// Number of pending verification messages retired by the activation.
    Activated(u64),
    /// Unknown, expired, consumed or retired link, or an account that is not pending.
    Invalid,
    /// A live link presented without the binding of the browser that registered the
    /// pending record. Nothing is consumed, so the right browser can still use it.
    UnboundBrowser,
}

/// Outcome for a resend request (always 204 to avoid account probing).
#[derive(Debug)]
pub(super) enum ResendOutcome {
    Queued,
    Cooldown,
    Noop,
    /// Another request used the admission token; nothing changed.
    AdmissionUsed,
}

/// Minimal fields needed to start OPAQUE login.
pub(super) struct LoginRecord {
    pub(super) user_id: Uuid,
    pub(super) status: String,
    /// Missing for somebody who only ever signed in with a provider.
    pub(super) opaque_record: Option<Vec<u8>>,
}

/// Who confirmed the first factor of a sign-in. Limited sessions carry it to the full one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FirstFactor {
    /// A password or passkey of this account.
    Local,
    /// An outside provider. It never counts as a recent sign-in, not even after a second factor.
    External,
    /// The same, by the provider that the account came from. Only such a sign-in may give an account
    /// its first own credential.
    Origin,
}

impl FirstFactor {
    /// Reads the markers of a bootstrap or challenge session.
    pub(super) const fn from_markers(local: bool, origin: bool) -> Self {
        match (local, origin) {
            (true, _) => Self::Local,
            (false, true) => Self::Origin,
            (false, false) => Self::External,
        }
    }

    const fn is_origin(self) -> bool {
        matches!(self, Self::Origin)
    }

    const fn is_local(self) -> bool {
        matches!(self, Self::Local)
    }
}

/// The `proved_at` of a session: the first password, passkey, code, security key or recovery code that
/// was accepted in this sign-in and that the account had before. Applications learn it as the time of
/// the sign-in, so it may be too old but never too new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProvedAt {
    /// The surrounding transaction checked it, so its beginning is no later than the proof.
    Now,
    /// Something before this transaction did: an earlier step of the sign-in, or a check that ended
    /// before it began. The time is from the clock of the database, from before that check.
    Earlier(Timestamp),
    /// Nothing was proved here, or nobody knows when.
    Never,
}

impl ProvedAt {
    const fn is_now(self) -> bool {
        matches!(self, Self::Now)
    }

    const fn earlier(self) -> Option<Timestamp> {
        match self {
            Self::Earlier(at) => Some(at),
            Self::Now | Self::Never => None,
        }
    }
}

/// What a sign-in has shown so far. Every issuer of a session has to say it, so that neither a second
/// factor nor a replacement can turn an old proof into a new one.
#[derive(Clone, Debug)]
pub(super) struct SignIn {
    first: FirstFactor,
    proved_at: ProvedAt,
    replaces: Replaced,
}

impl SignIn {
    /// A sign-in whose first factor the surrounding transaction accepts. A provider proves nothing here.
    pub(super) const fn begun(first: FirstFactor) -> Self {
        let proved_at = match first {
            FirstFactor::Local => ProvedAt::Now,
            FirstFactor::External | FirstFactor::Origin => ProvedAt::Never,
        };
        Self {
            first,
            proved_at,
            replaces: Replaced::by_hash(None),
        }
    }

    /// A sign-in with a password that was checked before the surrounding transaction began.
    /// `before` is a time of the database from before that check, so a demand that arrives between the
    /// two isn't met by this password.
    pub(super) const fn with_password(before: Timestamp) -> Self {
        Self::continued(FirstFactor::Local, ProvedAt::Earlier(before), None)
    }

    /// The sign-in of a limited session, with what that session knew.
    pub(super) const fn continued(
        first: FirstFactor,
        proved_at: ProvedAt,
        replaces: Option<Vec<u8>>,
    ) -> Self {
        Self {
            first,
            proved_at,
            replaces: Replaced::by_hash(replaces),
        }
    }

    /// Remembers the full session that [`Replaced::read`] finds, so that it ends with this sign-in.
    pub(super) async fn replacing(
        self,
        connection: &mut PgConnection,
        headers: &axum::http::HeaderMap,
    ) -> Result<Self, sqlx::Error> {
        let replaces = Replaced::read(connection, headers).await?;
        Ok(self.ending(replaces))
    }

    /// The same sign-in, which ends `replaces` when it is complete.
    pub(super) fn ending(mut self, replaces: Replaced) -> Self {
        self.replaces = replaces;
        self
    }
}

/// How long a sign-in waits for the session it replaces, in milliseconds, all its locks together.
const REPLACED_SESSION_WAIT_MS: u64 = 500;

/// The full session that a browser had before, and how long the sign-in may still wait for it. Somebody
/// else may use that session or, with an old cookie, keep it busy, and a sign-in must not hold its
/// connection and locks for that.
#[derive(Clone, Debug)]
pub(super) struct Replaced {
    hash: Option<Vec<u8>>,
    patience: Duration,
}

impl Replaced {
    const fn by_hash(hash: Option<Vec<u8>>) -> Self {
        Self {
            hash,
            patience: Duration::from_millis(REPLACED_SESSION_WAIT_MS),
        }
    }

    /// Reads which full session this browser's cookie stands for, whoever it belongs to. Nobody can
    /// use it any more once the cookie is overwritten, so it ends when the sign-in is complete. A
    /// browser that shows an unfinished sign-in instead passes on what that one remembered, if it could
    /// still be completed. An expired or used-up one gives no right to end anything.
    ///
    /// Its lock makes a wrong code that is counted right now visible. It is given back at once: whoever
    /// ends all sessions of an account takes the limited ones last, so nobody may hold one of them while
    /// waiting for a full one.
    async fn read(
        connection: &mut PgConnection,
        headers: &axum::http::HeaderMap,
    ) -> Result<Self, sqlx::Error> {
        let mut replaced = Self::by_hash(None);
        let Some(token) = super::session::extract_session_token(headers) else {
            return Ok(replaced);
        };
        let hash = hash_session_token(&token);
        // The conditions belong into a second statement: PostgreSQL checks those of the locking one
        // before it waits.
        let (lock, usable) = match SessionKind::from_token(&token) {
            SessionKind::Full => {
                replaced.hash = Some(hash);
                return Ok(replaced);
            }
            SessionKind::MfaBootstrap => (
                "SELECT FROM user_mfa_bootstrap_sessions WHERE session_hash=$1 FOR UPDATE",
                "SELECT replaces_hash FROM user_mfa_bootstrap_sessions WHERE session_hash=$1
                     AND expires_at>clock_timestamp() AND session_allowed(user_id)",
            ),
            SessionKind::MfaChallenge => (
                "SELECT FROM user_mfa_challenge_sessions WHERE session_hash=$1 FOR UPDATE",
                "SELECT replaces_hash FROM user_mfa_challenge_sessions WHERE session_hash=$1
                     AND expires_at>clock_timestamp() AND failed_attempts<max_attempts
                     AND session_allowed(user_id)",
            ),
        };
        let mut savepoint = connection.begin().await?;
        replaced
            .wait_for(&mut savepoint, sqlx::query(lock).bind(&hash))
            .await?;
        replaced.hash = sqlx::query_scalar(usable)
            .bind(&hash)
            .fetch_optional(&mut *savepoint)
            .await?
            .flatten();
        savepoint.rollback().await?;
        Ok(replaced)
    }

    /// Reads the session and locks it already. For a sign-in that locks something which comes after
    /// sessions in the order of [`super::authority_guard`], before it does so.
    pub(super) async fn held(
        connection: &mut PgConnection,
        headers: &axum::http::HeaderMap,
    ) -> Result<Self, sqlx::Error> {
        let mut replaced = Self::read(connection, headers).await?;
        replaced.lock(connection).await?;
        Ok(replaced)
    }

    /// Locks the session and says whose it is, unless it is over.
    ///
    /// Its owner may be somebody else. The order is the one of [`super::authority_guard`], account
    /// before session. The lock on that account only keeps it from being deleted, which no other sign-in
    /// or change holds up, so two sign-ins that replace each other's accounts can't block each other. For
    /// the same account the caller's lock already keeps new requests away. The wait is short; when it
    /// ends, the sign-in fails and both sessions are as before.
    ///
    /// A session that expired is left to the cleanup, which may be deleting it, and then the limited ones.
    async fn lock(&mut self, connection: &mut PgConnection) -> Result<Option<Uuid>, sqlx::Error> {
        let Some(hash) = self.hash.clone() else {
            return Ok(None);
        };
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM user_sessions WHERE session_hash=$1 AND expires_at>clock_timestamp()",
        )
        .bind(&hash)
        .fetch_optional(&mut *connection)
        .await?;
        let Some(owner) = owner else {
            return Ok(None);
        };
        let account = sqlx::query("SELECT FROM users WHERE id=$1 FOR KEY SHARE").bind(owner);
        self.wait_for(connection, account).await?;
        let session = sqlx::query("SELECT FROM user_sessions WHERE session_hash=$1 FOR UPDATE");
        self.wait_for(connection, session.bind(&hash)).await?;
        Ok(Some(owner))
    }

    /// Runs a statement that only takes a lock. It waits for what is left of the time, or as long as the
    /// transaction usually does if that is shorter. Afterwards the usual limit applies again.
    async fn wait_for(
        &mut self,
        connection: &mut PgConnection,
        lock: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
    ) -> Result<(), sqlx::Error> {
        let usual: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
            .fetch_one(&mut *connection)
            .await?;
        // Zero would mean no limit.
        let left = i64::try_from(self.patience.as_millis()).map_or(i64::MAX, |left| left.max(1));
        sqlx::query(
            "SELECT set_config('lock_timeout',LEAST($1,NULLIF(setting::bigint,0))::text||'ms',true)
             FROM pg_settings WHERE name='lock_timeout'",
        )
        .bind(left)
        .execute(&mut *connection)
        .await?;
        let started = Instant::now();
        lock.execute(&mut *connection).await?;
        self.patience = self.patience.saturating_sub(started.elapsed());
        sqlx::query("SELECT set_config('lock_timeout',$1,true)")
            .bind(usual)
            .execute(connection)
            .await?;
        Ok(())
    }
}

/// The clock of the database, which dates every proof. Read it before a check that happens outside the
/// transaction that issues the session.
pub(crate) async fn clock(pool: &PgPool) -> Result<Timestamp, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
}

/// Minimal data returned for a valid session cookie.
pub(crate) struct SessionRecord {
    pub(crate) session_id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) email: String,
    /// Last proof of a password or passkey of the account. Limited sessions have none.
    pub(crate) local_auth_unix: Option<i64>,
    pub(crate) kind: SessionKind,
}

/// Look up login data by email (used by OPAQUE login start).
pub(super) async fn lookup_login_record(pool: &PgPool, email: &str) -> Result<Option<LoginRecord>> {
    let query =
        "SELECT id, status::text AS status, opaque_registration_record FROM users WHERE email = $1";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(email)
        .fetch_optional(pool)
        .instrument(span)
        .await
        .context("failed to lookup login record")?;

    Ok(row.map(|row| LoginRecord {
        user_id: row.get("id"),
        status: row.get("status"),
        opaque_record: row.get("opaque_registration_record"),
    }))
}

/// Applies signup policy and commits the pending account, hashed verifier and outbox atomically.
///
/// A signup for an email whose account is still unverified replaces that account's
/// registration record, retires its outstanding links and queued mail, and issues a fresh
/// link. If the last mail already left within the resend cooldown, its link stays live instead
/// and no new mail is queued; it then activates only in the browser of the latest signup. A
/// mail still queued is bound to the old record, so it is cancelled and queued anew. Nobody
/// has proven control of the mailbox yet, so the earlier record carries no authority, and
/// keeping it would let whoever registered first choose the password the mailbox owner later
/// activates. An account that left the pending state is never touched.
pub(super) async fn insert_user_and_verification(
    pool: &PgPool,
    email: &str,
    opaque_record: &[u8],
    config: &AuthConfig,
    admission: Admission,
) -> Result<SignupOutcome> {
    if !config.registration().permits(email) {
        return Ok(SignupOutcome::Rejected);
    }
    super::registration::bounded(config.registration().timeout_ms, async {
        // Transaction ensures user creation, verification token, and email outbox row
        // stay consistent even if something fails.
        let mut tx = super::operations::begin(pool, config.registration().timeout_ms)
            .await
            .context("begin signup transaction")?;
        if !admission.spend(&mut tx).await? {
            return Ok(SignupOutcome::AdmissionUsed);
        }
        if !super::email_registration::enabled_until_commit(&mut tx).await? {
            return Ok(SignupOutcome::Rejected);
        }

        let slots = crate::api::email::producer::Slots::reserve(
            &mut tx,
            crate::api::email::payload::Purpose::Verification,
        )
        .await?;
        let query = r"
        INSERT INTO users
            (email, opaque_registration_record)
        VALUES ($1, $2)
        ON CONFLICT (email) DO NOTHING
        RETURNING id
    ";
        let span = tracing::info_span!(
            "db.query",
            db.system = "postgresql",
            db.operation = "INSERT",
            db.statement = query
        );
        // DO NOTHING keeps the transaction usable when the email is taken. The account in the
        // way can be deleted before it is locked, and then the insert is tried again.
        let mut account = Existing::Gone;
        for _ in 0..3 {
            let created: Option<Uuid> = sqlx::query_scalar(query)
                .bind(email)
                .bind(opaque_record)
                .fetch_optional(&mut *tx)
                .instrument(span.clone())
                .await
                .context("failed to insert user")?;
            account = if let Some(user_id) = created {
                Existing::Pending(user_id, 0)
            } else {
                let cooldown = config.resend_cooldown_seconds();
                replace_pending_registration(&mut tx, email, opaque_record, cooldown).await?
            };
            if !matches!(account, Existing::Gone) {
                break;
            }
        }
        let (user_id, cancelled) = match account {
            Existing::Pending(user_id, cancelled) => (user_id, cancelled),
            Existing::Mailed(user_id) => {
                tx.commit().await.context("commit repeated signup")?;
                return Ok(SignupOutcome::Pending(user_id));
            }
            Existing::Taken => {
                tx.commit().await.context("commit signup conflict")?;
                return Ok(SignupOutcome::Conflict);
            }
            Existing::Gone => anyhow::bail!("signup account kept disappearing"),
        };

        let (_, job_id) =
            insert_verification_records(&mut tx, user_id, email, config, slots).await?;

        tx.commit().await.context("commit signup transaction")?;
        crate::api::email::producer::record_committed(
            config.email_metrics.as_ref(),
            crate::api::email::producer::EnqueueReceipt {
                job_id,
                purpose: crate::api::email::payload::Purpose::Verification,
                cancelled,
            },
        );

        Ok(SignupOutcome::Pending(user_id))
    })
    .await
}

/// The account that holds an email a signup asked for.
enum Existing {
    /// Its registration now belongs to this signup. The count is of queued jobs cancelled, to
    /// be recorded only after commit.
    Pending(Uuid, u64),
    /// As `Pending`, but a mail that left moments ago still carries a live link.
    Mailed(Uuid),
    /// Active or disabled, so never touched.
    Taken,
    /// Deleted before it could be locked.
    Gone,
}

/// Replaces the record of a still-pending account under the user-first lock shared with
/// activation and resend, and retires every link and queued mail issued for the old record.
async fn replace_pending_registration(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    email: &str,
    opaque_record: &[u8],
    cooldown_seconds: i64,
) -> Result<Existing> {
    let row = sqlx::query(
        "SELECT id, status::text AS status FROM users WHERE email=$1 FOR NO KEY UPDATE",
    )
    .bind(email)
    .fetch_optional(&mut **tx)
    .await
    .context("failed to lock user for signup")?;
    let Some(row) = row else {
        return Ok(Existing::Gone);
    };
    let status: String = row.get("status");
    if status != "pending_verification" {
        return Ok(Existing::Taken);
    }
    let user_id: Uuid = row.get("id");
    sqlx::query(
        "UPDATE users SET opaque_registration_record=$2 WHERE id=$1 AND status='pending_verification'",
    )
    .bind(user_id)
    .bind(opaque_record)
    .execute(&mut **tx)
    .await
    .context("failed to replace pending registration record")?;
    // Only a link that really left counts: one whose mail was refused or cancelled reached nobody.
    let mailed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM email_verification_tokens t WHERE user_id=$1 AND consumed_at IS NULL
         AND expires_at>clock_timestamp()
         AND created_at>clock_timestamp()-$2*INTERVAL '1 second'
         AND EXISTS(SELECT FROM email_outbox m WHERE m.user_id=t.user_id AND m.purpose='verify_email'
                    AND m.terminal_at IS NOT NULL AND m.status='sent' AND m.created_at>=t.created_at))",
    )
    .bind(user_id)
    .bind(cooldown_seconds)
    .fetch_one(&mut **tx)
    .await
    .context("failed to check signup cooldown")?;
    if mailed {
        return Ok(Existing::Mailed(user_id));
    }
    let cancelled = crate::api::email::producer::retire_verification(tx, user_id)
        .await
        .context("failed to retire verification authority")?;
    Ok(Existing::Pending(user_id, cancelled))
}

/// Queue mail for a new verifier, returning the test-used raw token and the inserted job ID.
pub(super) async fn insert_verification_records(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    email: &str,
    config: &AuthConfig,
    slots: crate::api::email::producer::Slots,
) -> Result<(String, Uuid)> {
    // Generate a raw token for the email link and store only its hash.
    let token = generate_verification_token()?;
    let token_hash = hash_verification_token(&token);

    let (id,deadline,revision)=sqlx::query_as("INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES($1,$2,clock_timestamp()+$3*INTERVAL '1 second') RETURNING id,expires_at,(SELECT authorization_revision FROM users WHERE id=$1)").bind(user_id).bind(token_hash).bind(config.email_token_ttl_seconds()).fetch_one(&mut **tx).await?;
    let link = build_verify_url(config, &token);
    let writer = config
        .mail_writer
        .as_ref()
        .context("email writer unavailable")?;
    let job_id = slots
        .enqueue(
            tx,
            writer,
            crate::api::email::producer::Capability {
                purpose: crate::api::email::payload::Purpose::Verification,
                user: user_id,
                verifier: Some(id),
                revision,
                recipient: email,
                deadline,
                link: &link,
            },
        )
        .await?;
    Ok((token, job_id))
}

/// Create a random hash-only session using a pool connection.
#[cfg(test)]
pub(super) async fn insert_session(
    pool: &PgPool,
    user_id: Uuid,
    ttl_seconds: i64,
) -> Result<String> {
    let mut connection = pool.acquire().await?;
    insert_session_on(
        &mut connection,
        user_id,
        ttl_seconds,
        &SignIn::begun(FirstFactor::Local),
    )
    .await
}

/// Issues a completed interactive login and records it, with its database-clock time, atomically.
/// A login whose activity record cannot be written is not issued.
/// The session that this browser had before ends, and so does its elevation. Other browsers keep theirs.
/// An account over its number of sessions loses the ones unused for longest, not the new one.
/// Call only after all required factors succeed, within the issuance transaction.
pub(super) async fn insert_login_session_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    config: &super::AuthConfig,
    attempt: super::activity::Attempt<'_>,
    sign_in: SignIn,
) -> Result<String> {
    let ttl = config.session_ttl_seconds();
    let token = insert_session_on(connection, user_id, ttl, &sign_in).await?;
    end_replaced_session(connection, sign_in.replaces, attempt).await?;
    end_surplus_sessions(connection, user_id, &token, config.max_sessions(), attempt).await?;
    super::activity::login_succeeded(connection, user_id, attempt)
        .await
        .context("failed to record sign-in activity")?;
    sqlx::query(
        "UPDATE users SET last_login_at=GREATEST(COALESCE(last_login_at, '-infinity'::timestamptz), NOW()) WHERE id=$1",
    )
    .bind(user_id)
    .execute(connection)
    .await?;
    Ok(token)
}

/// Ends the session that the browser of a new one had before, and waits for a request that is using it.
/// Leaving it instead would keep a session that nobody can see, with the admin pages open.
async fn end_replaced_session(
    connection: &mut PgConnection,
    mut replaced: Replaced,
    attempt: super::activity::Attempt<'_>,
) -> Result<()> {
    let owner = replaced
        .lock(connection)
        .await
        .context("failed to lock the replaced session")?;
    let Some(owner) = owner else {
        return Ok(());
    };
    let ended = sqlx::query(
        "DELETE FROM user_sessions WHERE session_hash=$1 AND expires_at>clock_timestamp()",
    )
    .bind(&replaced.hash)
    .execute(&mut *connection)
    .await
    .context("failed to end the replaced session")?
    .rows_affected();
    let cause = super::activity::Cause::System;
    super::activity::sessions_ended(connection, owner, cause, ended, attempt.client()).await;
    Ok(())
}

/// Ends the sessions beyond `most` that were unused for longest, never the one of `token`.
/// Refusing the sign-in instead would let whoever fills up the account lock its owner out. A
/// session that a request is using right now is left for the next sign-in, which must not wait.
async fn end_surplus_sessions(
    connection: &mut PgConnection,
    user_id: Uuid,
    token: &str,
    most: i64,
    attempt: super::activity::Attempt<'_>,
) -> Result<()> {
    let ended = sqlx::query(
        "DELETE FROM user_sessions WHERE id IN (
             SELECT id FROM user_sessions WHERE id = ANY(ARRAY(
                 SELECT id FROM user_sessions
                 WHERE user_id = $1 AND session_hash <> $2 AND expires_at > NOW()
                 ORDER BY COALESCE(last_seen_at, created_at) DESC, id DESC OFFSET $3
             )) FOR UPDATE SKIP LOCKED
         )",
    )
    .bind(user_id)
    .bind(hash_session_token(token))
    .bind(most.saturating_sub(1))
    .execute(&mut *connection)
    .await
    .context("failed to end surplus sessions")?
    .rows_affected();
    let cause = super::activity::Cause::System;
    super::activity::sessions_ended(connection, user_id, cause, ended, attempt.client()).await;
    Ok(())
}

/// Insert through the caller's connection so verified identity locks cover issuance.
/// Random-token collisions are retried without aborting a surrounding transaction.
/// `sign_in` decides whether the session may change something sensitive, and what applications learn.
pub(super) async fn insert_session_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    ttl_seconds: i64,
    sign_in: &SignIn,
) -> Result<String> {
    // Generate a random token, store only its hash, and return the raw value
    // so the caller can set the session cookie.
    let query = r"
        INSERT INTO user_sessions (user_id, session_hash, expires_at, local_auth_at, from_origin, proved_at)
        VALUES ($1, $2, clock_timestamp() + ($3 * INTERVAL '1 second'),
                CASE WHEN $4 THEN NOW() END, $5,
                CASE WHEN $6 OR $7 > NOW() THEN NOW() ELSE $7 END)
        ON CONFLICT (session_hash) DO NOTHING
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "INSERT",
        db.statement = query
    );

    for _ in 0..3 {
        let token = generate_session_token()?;
        let token_hash = hash_session_token(&token);
        let result = sqlx::query(query)
            .bind(user_id)
            .bind(token_hash)
            .bind(ttl_seconds)
            .bind(sign_in.first.is_local())
            .bind(sign_in.first.is_origin())
            .bind(sign_in.proved_at.is_now())
            .bind(sign_in.proved_at.earlier())
            .execute(&mut *connection)
            .instrument(span.clone())
            .await;

        match result {
            Ok(result) if result.rows_affected() == 1 => return Ok(token),
            Ok(_) => {}
            Err(err) => return Err(err).context("failed to insert session"),
        }
    }

    Err(anyhow!("failed to generate unique session token"))
}

/// Replaces a locked full session by one with another token and the same life: its beginning, its end
/// and every time in it stay, because nobody signed in. Returns the token and the seconds left. The
/// caller deletes the old one in the same transaction.
pub(super) async fn renew_session_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    replaced: &[u8],
) -> Result<(String, i64)> {
    let token = generate_session_token()?;
    let left = sqlx::query_scalar(
        "INSERT INTO user_sessions (user_id, session_hash, created_at, auth_time, local_auth_at,
             proved_at, from_origin, expires_at, last_seen_at)
         SELECT user_id, $3, created_at, auth_time, local_auth_at,
             proved_at, from_origin, expires_at, GREATEST(created_at, NOW())
         FROM user_sessions WHERE user_id = $1 AND session_hash = $2 AND expires_at > clock_timestamp()
         RETURNING GREATEST(1, FLOOR(EXTRACT(EPOCH FROM expires_at - clock_timestamp())))::bigint",
    )
    .bind(user_id)
    .bind(replaced)
    .bind(hash_session_token(&token))
    .fetch_one(connection)
    .await
    .context("failed to renew session")?;
    Ok((token, left))
}

/// Finds the unexpired full session of an active account. This decision reads the database
/// every time, so a logout or suspension applies to the next request. Only the activity
/// time, which no decision uses, is written at most once a minute per session. If that fails, the
/// session is still valid.
pub(super) async fn lookup_full_session(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<SessionRecord>> {
    // Only accept active users and unexpired sessions.
    let query = r"
        SELECT user_sessions.id AS session_id,
               users.id,
               users.email,
               EXTRACT(EPOCH FROM user_sessions.local_auth_at)::bigint AS local_auth_unix,
               (user_sessions.last_seen_at IS NULL
                OR user_sessions.last_seen_at < NOW() - INTERVAL '1 minute') AS activity_due
        FROM user_sessions
        JOIN users ON users.id = user_sessions.user_id
        WHERE user_sessions.session_hash = $1
          AND user_sessions.expires_at > NOW()
          AND users.status = 'active'
          AND session_allowed(users.id)
        LIMIT 1
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(token_hash)
        .fetch_optional(pool)
        .instrument(span)
        .await
        .context("failed to lookup session")?;

    let Some(row) = row else {
        return Ok(None);
    };
    let record = SessionRecord {
        session_id: row.get("session_id"),
        user_id: row.get("id"),
        email: row.get("email"),
        local_auth_unix: row.get("local_auth_unix"),
        kind: SessionKind::Full,
    };
    if !row.get::<bool, _>("activity_due") {
        return Ok(Some(record));
    }

    // Record activity for visibility without extending the session TTL. The condition is
    // repeated so that of several requests arriving together only the first one writes.
    let query = r"
        UPDATE user_sessions
        SET last_seen_at = NOW()
        WHERE session_hash = $1
          AND (last_seen_at IS NULL OR last_seen_at < NOW() - INTERVAL '1 minute')
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "UPDATE",
        db.statement = query
    );
    if let Err(err) = sqlx::query(query)
        .bind(token_hash)
        .execute(pool)
        .instrument(span)
        .await
    {
        warn!(
            "Failed to record session activity: {}",
            safe_error_summary(&err)
        );
    }

    Ok(Some(record))
}

/// Create a random hash-only session using a pool connection.
#[cfg(test)]
pub(super) async fn insert_mfa_bootstrap_session(
    pool: &PgPool,
    user_id: Uuid,
    ttl_seconds: i64,
) -> Result<String> {
    let mut connection = pool.acquire().await?;
    insert_mfa_bootstrap_session_on(
        &mut connection,
        user_id,
        ttl_seconds,
        &SignIn::begun(FirstFactor::Local),
    )
    .await
}

/// Insert through the caller's connection so verified identity locks cover issuance.
/// Random-token collisions are retried without aborting a surrounding transaction.
pub(super) async fn insert_mfa_bootstrap_session_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    ttl_seconds: i64,
    sign_in: &SignIn,
) -> Result<String> {
    // TODO: Draft-only table `user_mfa_bootstrap_sessions` pending migrations.
    let query = r"
        INSERT INTO user_mfa_bootstrap_sessions (user_id, session_hash, expires_at, local_auth, from_origin, proved_at, replaces_hash)
        VALUES ($1, $2, clock_timestamp() + ($3 * INTERVAL '1 second'), $4, $5,
                CASE WHEN $6 OR $7 > NOW() THEN NOW() ELSE $7 END, $8)
        ON CONFLICT (session_hash) DO NOTHING
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "INSERT",
        db.statement = query
    );

    for _ in 0..3 {
        let token = format!("{MFA_BOOTSTRAP_PREFIX}{}", generate_session_token()?);
        let token_hash = hash_session_token(&token);
        let result = sqlx::query(query)
            .bind(user_id)
            .bind(token_hash)
            .bind(ttl_seconds)
            .bind(sign_in.first.is_local())
            .bind(sign_in.first.is_origin())
            .bind(sign_in.proved_at.is_now())
            .bind(sign_in.proved_at.earlier())
            .bind(&sign_in.replaces.hash)
            .execute(&mut *connection)
            .instrument(span.clone())
            .await;

        match result {
            Ok(result) if result.rows_affected() == 1 => return Ok(token),
            Ok(_) => {}
            Err(err) => return Err(err).context("failed to insert MFA bootstrap session"),
        }
    }

    Err(anyhow!(
        "failed to generate unique MFA bootstrap session token"
    ))
}

/// Create a random hash-only session using a pool connection.
#[cfg(test)]
pub(super) async fn insert_mfa_challenge_session(
    pool: &PgPool,
    user_id: Uuid,
    ttl_seconds: i64,
) -> Result<String> {
    let mut connection = pool.acquire().await?;
    insert_mfa_challenge_session_on(
        &mut connection,
        user_id,
        ttl_seconds,
        crate::cli::commands::DEFAULT_MFA_CHALLENGE_MAX_ATTEMPTS,
        &SignIn::begun(FirstFactor::Local),
    )
    .await
}

/// Insert through the caller's connection so verified identity locks cover issuance.
/// Random-token collisions are retried without aborting a surrounding transaction.
pub(super) async fn insert_mfa_challenge_session_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    ttl_seconds: i64,
    max_attempts: i32,
    sign_in: &SignIn,
) -> Result<String> {
    // TODO: Draft-only table `user_mfa_challenge_sessions` pending migrations.
    let query = r"
        INSERT INTO user_mfa_challenge_sessions
            (user_id, session_hash, expires_at, max_attempts, local_auth, from_origin, proved_at,
             replaces_hash)
        VALUES ($1, $2, clock_timestamp() + ($3 * INTERVAL '1 second'), $4, $5, $6,
                CASE WHEN $7 OR $8 > NOW() THEN NOW() ELSE $8 END, $9)
        ON CONFLICT (session_hash) DO NOTHING
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "INSERT",
        db.statement = query
    );

    for _ in 0..3 {
        let token = format!("{MFA_CHALLENGE_PREFIX}{}", generate_session_token()?);
        let token_hash = hash_session_token(&token);
        let result = sqlx::query(query)
            .bind(user_id)
            .bind(token_hash)
            .bind(ttl_seconds)
            .bind(max_attempts)
            .bind(sign_in.first.is_local())
            .bind(sign_in.first.is_origin())
            .bind(sign_in.proved_at.is_now())
            .bind(sign_in.proved_at.earlier())
            .bind(&sign_in.replaces.hash)
            .execute(&mut *connection)
            .instrument(span.clone())
            .await;

        match result {
            Ok(result) if result.rows_affected() == 1 => return Ok(token),
            Ok(_) => {}
            Err(err) => return Err(err).context("failed to insert MFA challenge session"),
        }
    }

    Err(anyhow!(
        "failed to generate unique MFA challenge session token"
    ))
}

pub(super) async fn lookup_mfa_bootstrap_session(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<SessionRecord>> {
    let query = r"
        SELECT user_mfa_bootstrap_sessions.id AS session_id,
               users.id,
               users.email
        FROM user_mfa_bootstrap_sessions
        JOIN users ON users.id = user_mfa_bootstrap_sessions.user_id
        WHERE user_mfa_bootstrap_sessions.session_hash = $1
          AND user_mfa_bootstrap_sessions.expires_at > NOW()
          AND users.status = 'active'
          AND session_allowed(users.id)
        LIMIT 1
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(token_hash)
        .fetch_optional(pool)
        .instrument(span)
        .await
        .context("failed to lookup MFA bootstrap session")?;

    Ok(row.map(|row| SessionRecord {
        session_id: row.get("session_id"),
        user_id: row.get("id"),
        email: row.get("email"),
        local_auth_unix: None,
        kind: SessionKind::MfaBootstrap,
    }))
}

pub(super) async fn lookup_mfa_challenge_session(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<SessionRecord>> {
    let query = r"
        SELECT user_mfa_challenge_sessions.id AS session_id,
               users.id,
               users.email
        FROM user_mfa_challenge_sessions
        JOIN users ON users.id = user_mfa_challenge_sessions.user_id
        WHERE user_mfa_challenge_sessions.session_hash = $1
          AND user_mfa_challenge_sessions.expires_at > NOW()
          AND user_mfa_challenge_sessions.failed_attempts < user_mfa_challenge_sessions.max_attempts
          AND users.status = 'active'
          AND session_allowed(users.id)
        LIMIT 1
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(token_hash)
        .fetch_optional(pool)
        .instrument(span)
        .await
        .context("failed to lookup MFA challenge session")?;

    Ok(row.map(|row| SessionRecord {
        session_id: row.get("session_id"),
        user_id: row.get("id"),
        email: row.get("email"),
        local_auth_unix: None,
        kind: SessionKind::MfaChallenge,
    }))
}

/// Records a password or passkey that was just verified as local proof of this session. It only
/// confirms the person inside Permesi: for applications nobody signed in, so their times stay.
pub(super) async fn confirm_local_proof<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &[u8],
) -> Result<bool> {
    let query = r"
        UPDATE user_sessions
        SET local_auth_at = NOW()
        WHERE user_id = $1
          AND session_hash = $2
          AND expires_at > NOW()
        RETURNING id
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "UPDATE",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(user_id)
        .bind(token_hash)
        .fetch_optional(executor)
        .instrument(span)
        .await
        .context("failed to record the local proof")?;
    Ok(row.is_some())
}

/// Exercises the lifecycle writer independently of HTTP session authorization in database tests.
#[cfg(test)]
pub(super) async fn rotate_password_and_clear_sessions(
    pool: &PgPool,
    user_id: Uuid,
    opaque_record: &[u8],
) -> Result<bool> {
    let mut tx = pool
        .begin()
        .await
        .context("begin password rotation transaction")?;
    let changed = rotate_password_and_clear_sessions_on(
        &mut tx,
        user_id,
        opaque_record,
        &crate::api::handlers::auth::Client::default(),
    )
    .await?;
    tx.commit()
        .await
        .context("commit password rotation transaction")?;
    Ok(changed.is_some())
}

/// Replaces the password and revokes sessions/proofs/refresh families on the caller's transaction.
/// The caller holds the user lock and either recent full-session or live reset authority until commit.
/// A changed account returns its pending reset cancellation count, including zero.
pub(super) async fn rotate_password_and_clear_sessions_on(
    connection: &mut PgConnection,
    user_id: Uuid,
    opaque_record: &[u8],
    client: &Client,
) -> Result<Option<u64>> {
    let query = "UPDATE users SET opaque_registration_record = $1, authorization_revision = uuidv4() WHERE id = $2 RETURNING OLD.authorization_revision";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "UPDATE",
        db.statement = query
    );
    let replaced: Option<Uuid> = sqlx::query_scalar(query)
        .bind(opaque_record)
        .bind(user_id)
        .fetch_optional(&mut *connection)
        .instrument(span)
        .await
        .context("failed to update registration record")?;
    let Some(replaced) = replaced else {
        return Ok(None);
    };

    let cancelled = end_all_authority(
        connection,
        user_id,
        UserRevocation::Password(replaced),
        super::activity::Cause::PasswordChange,
        client,
    )
    .await?;
    Ok(Some(cancelled))
}

/// Ends every session of the caller's account, everything an application may do for it and every
/// sign-in that has begun. The account keeps its password, factors and connected applications.
/// `by` is the person or an operator. Returns the pending reset emails cancelled, to be counted
/// after the commit.
pub(crate) async fn sign_out_everywhere(
    connection: &mut PgConnection,
    user_id: Uuid,
    by: super::activity::Cause,
    client: &Client,
) -> Result<u64> {
    let replaced: Uuid = sqlx::query_scalar(
        "UPDATE users SET authorization_revision=uuidv4() WHERE id=$1
         RETURNING OLD.authorization_revision",
    )
    .bind(user_id)
    .fetch_one(&mut *connection)
    .await
    .context("failed to end delegated authority")?;
    end_all_authority(
        connection,
        user_id,
        UserRevocation::SignOut(replaced, by),
        by,
        client,
    )
    .await
}

/// The part that a new password and signing out everywhere share. The caller has replaced the
/// authorization revision, holds the user lock and commits.
async fn end_all_authority(
    connection: &mut PgConnection,
    user_id: Uuid,
    revocation: UserRevocation,
    cause: super::activity::Cause,
    client: &Client,
) -> Result<u64> {
    let cancelled =
        crate::oauth::tokens::revoke_user_authority(&mut *connection, user_id, revocation, client)
            .await?;

    let query = "DELETE FROM user_sessions WHERE user_id = $1";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "DELETE",
        db.statement = query
    );
    let ended = sqlx::query(query)
        .bind(user_id)
        .execute(&mut *connection)
        .instrument(span)
        .await
        .context("failed to delete user sessions")?
        .rows_affected();
    super::activity::sessions_ended(&mut *connection, user_id, cause, ended, client).await;

    for query in [
        "DELETE FROM user_mfa_bootstrap_sessions WHERE user_id=$1",
        "DELETE FROM user_mfa_challenge_sessions WHERE user_id=$1",
        "DELETE FROM opaque_exchanges WHERE user_id=$1",
        "DELETE FROM webauthn_exchanges WHERE user_id=$1",
        "DELETE FROM totp_credentials WHERE user_id=$1 AND confirmed_at IS NULL",
    ] {
        sqlx::query(query)
            .bind(user_id)
            .execute(&mut *connection)
            .await
            .context("failed to revoke pending authentication authority")?;
    }

    Ok(cancelled)
}

/// Ends the presented session and records it when possible.
pub(super) async fn delete_full_session(
    pool: &PgPool,
    token_hash: &[u8],
    client: &Client,
) -> Result<()> {
    // Logout is idempotent; it's fine if no rows are deleted.
    let query = "DELETE FROM user_sessions WHERE session_hash = $1 RETURNING user_id";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "DELETE",
        db.statement = query
    );
    let mut tx = pool.begin().await.context("failed to delete session")?;
    let user: Option<Uuid> = sqlx::query_scalar(query)
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .instrument(span)
        .await
        .context("failed to delete session")?;
    if let Some(user) = user {
        super::activity::sessions_ended(&mut tx, user, super::activity::Cause::User, 1, client)
            .await;
    }
    tx.commit().await.context("failed to delete session")
}

pub(super) async fn delete_mfa_bootstrap_session(pool: &PgPool, token_hash: &[u8]) -> Result<()> {
    let query = "DELETE FROM user_mfa_bootstrap_sessions WHERE session_hash = $1";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "DELETE",
        db.statement = query
    );
    sqlx::query(query)
        .bind(token_hash)
        .execute(pool)
        .instrument(span)
        .await
        .context("failed to delete MFA bootstrap session")?;
    Ok(())
}

pub(super) async fn delete_mfa_challenge_session(pool: &PgPool, token_hash: &[u8]) -> Result<()> {
    let query = "DELETE FROM user_mfa_challenge_sessions WHERE session_hash = $1";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "DELETE",
        db.statement = query
    );
    sqlx::query(query)
        .bind(token_hash)
        .execute(pool)
        .instrument(span)
        .await
        .context("failed to delete MFA challenge session")?;
    Ok(())
}

/// Activates only a pending account under identity-first locking; a token cannot undo suspension.
/// Expiry is checked after lock acquisition; sibling verifiers and their pending mail retire atomically.
///
/// Mailbox control alone does not activate: `presented` must equal the signup binding of
/// the pending account's current registration record, which only the browser that
/// registered that record holds. A mismatch changes nothing and consumes nothing.
pub(super) async fn consume_verification_token(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    token_hash: &[u8],
    opaque: &super::state::OpaqueState,
    presented: Option<&[u8]>,
) -> Result<VerificationOutcome> {
    let user: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM email_verification_tokens WHERE token_hash=$1")
            .bind(token_hash)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(user) = user else {
        return Ok(VerificationOutcome::Invalid);
    };
    let row = sqlx::query(
        "SELECT status::text AS status, opaque_registration_record FROM users WHERE id=$1 FOR NO KEY UPDATE",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(VerificationOutcome::Invalid);
    };
    let status: String = row.get("status");
    if status != "pending_verification" {
        return Ok(VerificationOutcome::Invalid);
    }
    let live: Option<i32> = sqlx::query_scalar("SELECT 1 FROM email_verification_tokens WHERE token_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()")
        .bind(token_hash).bind(user).fetch_optional(&mut **tx).await?;
    if live.is_none() {
        return Ok(VerificationOutcome::Invalid);
    }
    // Every signup leaves a record. Without one there is no browser to compare with.
    let Some(record) = row.get::<Option<Vec<u8>>, _>("opaque_registration_record") else {
        return Ok(VerificationOutcome::Invalid);
    };
    let expected = opaque.signup_binding(user, &record)?;
    let bound = presented.is_some_and(|value| bool::from(value.ct_eq(&expected)));
    if !bound {
        return Ok(VerificationOutcome::UnboundBrowser);
    }
    let consumed = sqlx::query("UPDATE email_verification_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()")
        .bind(token_hash).bind(user).execute(&mut **tx).await?;
    if consumed.rows_affected() != 1 {
        return Ok(VerificationOutcome::Invalid);
    }
    sqlx::query("UPDATE users SET email_verified_at=clock_timestamp(),status='active' WHERE id=$1 AND status='pending_verification'")
        .bind(user).execute(&mut **tx).await?;
    let cancelled = crate::api::email::producer::retire_verification(tx, user).await?;
    Ok(VerificationOutcome::Activated(cancelled))
}

/// Resolves only the rate-limit bucket before a transaction; activation revalidates identity under lock.
pub(super) async fn lookup_email_by_token_hash(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<String>> {
    // Used for per-email rate limiting during verification.
    let query = r"
        SELECT users.email
        FROM email_verification_tokens
        JOIN users ON users.id = email_verification_tokens.user_id
        WHERE email_verification_tokens.token_hash = $1
        LIMIT 1
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(token_hash)
        .fetch_optional(pool)
        .instrument(span)
        .await
        .context("failed to lookup email for token")?;
    Ok(row.map(|row| row.get("email")))
}

/// Queues only pending-account mail, serializing cooldown and enqueue against activation.
pub(super) async fn enqueue_resend_verification(
    pool: &PgPool,
    email: &str,
    config: &AuthConfig,
    admission: Admission,
) -> Result<ResendOutcome> {
    super::registration::bounded(config.registration().timeout_ms, async {
        // Resend is intentionally opaque: callers always get 204 to avoid account probing.
        let mut tx = super::operations::begin(pool, config.registration().timeout_ms)
            .await
            .context("begin resend transaction")?;
        if !admission.spend(&mut tx).await? {
            return Ok(ResendOutcome::AdmissionUsed);
        }
        // A pending account is a registration that has not finished, so the signup policy applies.
        if !config.registration().permits(email)
            || !super::email_registration::enabled_until_commit(&mut tx).await?
        {
            return Ok(ResendOutcome::Noop);
        }
        let slots = crate::api::email::producer::Slots::reserve(
            &mut tx,
            crate::api::email::payload::Purpose::Verification,
        )
        .await?;

        let query = r"
        SELECT id, email, status::text AS status
        FROM users
        WHERE email = $1
        FOR NO KEY UPDATE
    ";
        let span = tracing::info_span!(
            "db.query",
            db.system = "postgresql",
            db.operation = "SELECT",
            db.statement = query
        );
        let row = sqlx::query(query)
            .bind(email)
            .fetch_optional(&mut *tx)
            .instrument(span)
            .await
            .context("failed to lookup user for resend")?;

        let Some(row) = row else {
            tx.commit().await.context("commit resend noop")?;
            return Ok(ResendOutcome::Noop);
        };

        let status: String = row.get("status");
        if status != "pending_verification" {
            tx.commit().await.context("commit resend noop")?;
            return Ok(ResendOutcome::Noop);
        }

        let user_id: Uuid = row.get("id");
        if resend_cooldown_active(&mut tx, user_id, config.resend_cooldown_seconds()).await? {
            tx.commit().await.context("commit resend cooldown")?;
            return Ok(ResendOutcome::Cooldown);
        }

        let email: String = row.get("email");
        let (_, job_id) =
            insert_verification_records(&mut tx, user_id, &email, config, slots).await?;
        tx.commit().await.context("commit resend enqueue")?;
        crate::api::email::producer::record_committed(
            config.email_metrics.as_ref(),
            crate::api::email::producer::EnqueueReceipt {
                job_id,
                purpose: crate::api::email::payload::Purpose::Verification,
                cancelled: 0,
            },
        );
        Ok(ResendOutcome::Queued)
    })
    .await
}

async fn resend_cooldown_active(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    cooldown_seconds: i64,
) -> Result<bool> {
    // Cooldown prevents repeated resend requests from spamming the outbox.
    let query = r"
        SELECT 1
        FROM email_verification_tokens
        WHERE user_id = $1
          AND created_at > clock_timestamp() - ($2 * INTERVAL '1 second')
        LIMIT 1
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let row = sqlx::query(query)
        .bind(user_id)
        .bind(cooldown_seconds)
        .fetch_optional(&mut **tx)
        .instrument(span)
        .await
        .context("failed to check resend cooldown")?;
    Ok(row.is_some())
}

#[cfg(test)]
mod tests {
    use super::{LoginRecord, ResendOutcome, SignupOutcome};
    use uuid::Uuid;

    #[test]
    fn signup_outcome_debug_names() {
        assert_eq!(
            format!("{:?}", SignupOutcome::Pending(Uuid::nil())),
            format!("Pending({:?})", Uuid::nil())
        );
        assert_eq!(format!("{:?}", SignupOutcome::Conflict), "Conflict");
    }

    #[test]
    fn resend_outcome_debug_names() {
        assert_eq!(format!("{:?}", ResendOutcome::Queued), "Queued");
        assert_eq!(format!("{:?}", ResendOutcome::Cooldown), "Cooldown");
        assert_eq!(format!("{:?}", ResendOutcome::Noop), "Noop");
    }

    #[test]
    fn login_record_holds_values() {
        let record = LoginRecord {
            user_id: Uuid::nil(),
            status: "active".to_string(),
            opaque_record: Some(vec![1, 2, 3]),
        };
        assert_eq!(record.user_id, Uuid::nil());
        assert_eq!(record.status, "active");
        assert_eq!(record.opaque_record, Some(vec![1, 2, 3]));
    }
}
