//! Transactional session authority for password/MFA lifecycle and operator containment.
//!
//! Flow Overview: after ordinary principal authentication, lock the current user
//! and exact original session again, verify the factor, mutate MFA state and issue
//! replacement authority on this transaction. Password rotation takes the same user
//! lock before revoking sessions, so either elevation commits first and is revoked,
//! or rotation wins and the old session cannot elevate. No browser field supplies
//! the session kind, identity or authorization decision. Cross-account mutations
//! lock both identities in UUID order before the exact actor session. Callers
//! separately recheck their operation-specific privileged authority.
//!
//! Lock order, for everything that signs in, ends sessions or deletes an account:
//! 1. Accounts, in the order of their IDs, and as strongly as the transaction will ever need. A new
//!    sign-in locks only its own one. It ends at most one session of somebody else, without their
//!    account: it waits for nobody after it, except a moment for the record of that in their history,
//!    which is written after the commit if that account is busy. A new address at the provider can also
//!    delete the unconfirmed signup that has it; an account that stays is only read.
//! 2. Full sessions. A deletion locks all of its account right after the account, before anything that
//!    is deleted with them.
//! 3. Limited sessions, those for an enrollment first.
//! 4. The settings of a provider (`identity_providers`), which adding a connection of an account locks
//!    too. A sign-in with a provider holds them to the end, so it locks the session it ends before. One
//!    that still needs the second factor ends none and locks none.
//!    A change of an application's entry rules locks that application before all of these.
//!
//! Completing a limited session is the exception: it holds that one and then ends the full session
//! that it replaces. Whoever needs both needs its account first, another sign-in of the browser doesn't
//! keep a limited session locked, and a sign-in leaves full sessions alone that expired. Ending a single
//! session locks no account; its activity record gives up after a moment. The cleanup locks no account
//! for the sessions and exchanges that expired, so it skips those that somebody holds.

use super::{
    activity::Owed,
    providers::entry,
    session::extract_session_token,
    session_kind::SessionKind,
    storage::{FirstFactor, ProvedAt, SignIn, insert_login_session_on, renew_session_on},
    utils::hash_session_token,
};
use axum::http::{HeaderMap, StatusCode};
use jiff_sqlx::Timestamp;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Maximum age of a full session when changing a registered authentication factor.
pub(crate) const FACTOR_RECENT_AUTH_SECONDS: i64 = 10 * 60;

/// Server-selected routes' session capabilities, checked again under lifecycle locks.
#[derive(Clone, Copy)]
pub(crate) enum Policy {
    Full,
    Enrollment,
    Challenge,
}

/// Holds current identity and session locks until all new authority is committed.
pub(crate) struct AuthorityGuard {
    pool: PgPool,
    transaction: Transaction<'static, Postgres>,
    user: Uuid,
    hash: Vec<u8>,
    kind: SessionKind,
}

impl AuthorityGuard {
    /// Authorizes a fresh full session under the same identity/session locks used for mutation.
    pub(crate) async fn acquire_recent_full(
        pool: &PgPool,
        headers: &HeaderMap,
        user: Uuid,
        timeout_ms: i64,
        max_age_seconds: i64,
    ) -> Result<Self, StatusCode> {
        let mut guard = Self::acquire(pool, headers, user, Policy::Full, timeout_ms).await?;
        guard.require_recent_auth(max_age_seconds).await?;
        Ok(guard)
    }

    /// Authorizes an active user with an unexpired exact session of the route's allowed kind.
    /// Lock order is identity then session; dependency failure yields only a generic 503.
    pub(crate) async fn acquire(
        pool: &PgPool,
        headers: &HeaderMap,
        user: Uuid,
        policy: Policy,
        timeout_ms: i64,
    ) -> Result<Self, StatusCode> {
        Self::acquire_with_target(pool, headers, user, policy, timeout_ms, None).await
    }

    /// Locks actor and target identities in UUID order before exact recent session validation.
    /// The target lock alone grants no authority; callers must recheck operator privileges. Whoever
    /// deletes their own account passes it as the target as well, see [`Self::acquire_with_target`].
    pub(crate) async fn acquire_for_target(
        pool: &PgPool,
        headers: &HeaderMap,
        user: Uuid,
        target: Uuid,
        timeout_ms: i64,
    ) -> Result<Self, StatusCode> {
        let mut guard =
            Self::acquire_with_target(pool, headers, user, Policy::Full, timeout_ms, Some(target))
                .await?;
        guard
            .require_recent_auth(FACTOR_RECENT_AUTH_SECONDS)
            .await?;
        Ok(guard)
    }

    /// Locks every active account in UUID order, then the exact full session of `user`. No sign-in
    /// or other change to an account can finish before the transaction ends. The locks grant
    /// nothing: callers check the right and the recent proof afterwards, and beforehand too, so
    /// that nobody else can make everybody wait.
    pub(crate) async fn acquire_for_everybody(
        pool: &PgPool,
        headers: &HeaderMap,
        user: Uuid,
    ) -> Result<Self, StatusCode> {
        let hash = allowed_session(headers, Policy::Full)?.1;
        let mut transaction = service_utils::database::begin(pool)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        // It waits for one other change at a time, but may take minutes for very many accounts.
        sqlx::query(
            "SELECT set_config('lock_timeout','10s',true),set_config('statement_timeout','5min',true)",
        )
        .execute(&mut *transaction)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let active: bool = sqlx::query_scalar(
            "WITH locked AS MATERIALIZED
                 (SELECT id FROM users WHERE status='active' ORDER BY id FOR NO KEY UPDATE)
             SELECT count(*) FILTER (WHERE id=$1)=1 FROM locked",
        )
        .bind(user)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !active {
            return Err(StatusCode::UNAUTHORIZED);
        }
        lock_session(&mut transaction, user, &hash, SessionKind::Full).await?;
        Ok(Self {
            pool: pool.clone(),
            transaction,
            user,
            hash,
            kind: SessionKind::Full,
        })
    }

    /// Uses one identity-first ordering for ordinary and cross-account lifecycle mutations. A target
    /// that is the actor may be about to be deleted, so that account gets the lock for it right away:
    /// taking it after the session could wait for a sign-in that waits for this session.
    async fn acquire_with_target(
        pool: &PgPool,
        headers: &HeaderMap,
        user: Uuid,
        policy: Policy,
        timeout_ms: i64,
        target: Option<Uuid>,
    ) -> Result<Self, StatusCode> {
        let (kind, hash) = allowed_session(headers, policy)?;
        let mut transaction = super::operations::begin(pool, timeout_ms)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        // NO KEY UPDATE serializes lifecycle writers/elevations while permitting FK
        // key-share locks taken by separate factor/storage services.
        let others: Vec<Uuid> = target.into_iter().filter(|id| *id != user).collect();
        let active = if others.is_empty() {
            let lock = if target.is_some() {
                "SELECT status::text FROM users WHERE id=$1 FOR UPDATE"
            } else {
                "SELECT status::text FROM users WHERE id=$1 FOR NO KEY UPDATE"
            };
            let status: Option<String> = sqlx::query_scalar(lock)
                .bind(user)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            status.as_deref() == Some("active")
        } else {
            let identities: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id,status::text FROM users WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE",
            )
            .bind([others, vec![user]].concat())
            .fetch_all(&mut *transaction)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            identities
                .iter()
                .any(|(id, status)| *id == user && status == "active")
        };
        if !active {
            return Err(StatusCode::UNAUTHORIZED);
        }
        lock_session(&mut transaction, user, &hash, kind).await?;
        if kind == SessionKind::MfaBootstrap {
            // Another enrollment may already have enabled MFA after this limited cookie was issued.
            let unenrolled: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user_mfa_state WHERE user_id=$1 AND state='required_unenrolled')",
            )
            .bind(user)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if !unenrolled {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        let mut guard = Self {
            pool: pool.clone(),
            transaction,
            user,
            hash,
            kind,
        };
        if matches!(policy, Policy::Enrollment) {
            if kind == SessionKind::Full {
                guard
                    .require_recent_auth(FACTOR_RECENT_AUTH_SECONDS)
                    .await?;
            } else if !guard.may_choose_second_factor().await? {
                // An outside provider must never decide which second factor protects the account,
                // unless the account has nothing else.
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        Ok(guard)
    }

    /// The connection on which protected state changes and replacement sessions must run.
    pub(crate) fn connection(&mut self) -> &mut PgConnection {
        &mut self.transaction
    }

    /// Authorizes recent full-session authentication from the exact locked database row.
    /// Only a password or passkey of the account counts, not an outside provider. Rechecks expiry
    /// and time after lock waits; principal snapshots confer no authority.
    pub(crate) async fn require_recent_auth(
        &mut self,
        max_age_seconds: i64,
    ) -> Result<(), StatusCode> {
        if self.kind != SessionKind::Full {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let recent: Option<bool> = sqlx::query_scalar(
            "SELECT expires_at>clock_timestamp() AND session_allowed(user_id)
                 AND COALESCE(local_auth_at>=clock_timestamp()-$3::bigint*INTERVAL '1 second',false)
             FROM user_sessions WHERE user_id=$1 AND session_hash=$2",
        )
        .bind(self.user)
        .bind(&self.hash)
        .bind(max_age_seconds)
        .fetch_optional(&mut *self.transaction)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if recent != Some(true) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    /// Counts a failed proof against this database-backed challenge; the limit is fixed at issuance.
    /// A terminal failure commits without granting a full session, including across replicas.
    /// The refused proof is also counted in the account's sign-in activity. If that cannot be
    /// written, the attempt is still spent: it must never buy another guess.
    pub(crate) async fn record_failed_challenge(
        &mut self,
        attempt: super::activity::Attempt<'_>,
    ) -> Result<bool, StatusCode> {
        if self.kind != SessionKind::MfaChallenge {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let terminal: Option<bool> = sqlx::query_scalar(
            "UPDATE user_mfa_challenge_sessions
             SET failed_attempts=failed_attempts+1
             WHERE user_id=$1 AND session_hash=$2 AND failed_attempts<max_attempts
             RETURNING failed_attempts>=max_attempts",
        )
        .bind(self.user)
        .bind(&self.hash)
        .fetch_optional(&mut *self.transaction)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let terminal = terminal.ok_or(StatusCode::UNAUTHORIZED)?;
        super::activity::refused(&mut self.transaction, self.user, attempt).await;
        Ok(terminal)
    }

    /// How the locked limited session began. A full session has no first factor left to complete.
    pub(super) async fn first_factor(&mut self) -> Result<FirstFactor, sqlx::Error> {
        let query = match self.kind {
            SessionKind::Full => return Err(sqlx::Error::RowNotFound),
            SessionKind::MfaBootstrap => {
                "SELECT local_auth,from_origin FROM user_mfa_bootstrap_sessions WHERE user_id=$1 AND session_hash=$2"
            }
            SessionKind::MfaChallenge => {
                "SELECT local_auth,from_origin FROM user_mfa_challenge_sessions WHERE user_id=$1 AND session_hash=$2"
            }
        };
        sqlx::query_as(query)
            .bind(self.user)
            .bind(&self.hash)
            .fetch_one(&mut *self.transaction)
            .await
            .map(|(local, origin)| FirstFactor::from_markers(local, origin))
    }

    /// The sign-in of the locked limited session, once the caller accepted the factor it waited for. In a
    /// challenge the account had that factor before, so it is the first proof if a provider came before
    /// it. A factor that was set up just now proves nothing. A challenge that began with a password of
    /// unknown time was issued by an older version, and stays unknown. `accepted` says when that factor
    /// was checked.
    pub(super) async fn sign_in(&mut self, accepted: ProvedAt) -> Result<SignIn, sqlx::Error> {
        let first = self.first_factor().await?;
        let query = match self.kind {
            SessionKind::Full => return Err(sqlx::Error::RowNotFound),
            SessionKind::MfaBootstrap => {
                "SELECT proved_at,replaces_hash FROM user_mfa_bootstrap_sessions WHERE user_id=$1 AND session_hash=$2"
            }
            SessionKind::MfaChallenge => {
                "SELECT proved_at,replaces_hash FROM user_mfa_challenge_sessions WHERE user_id=$1 AND session_hash=$2"
            }
        };
        let (earlier, replaces): (Option<Timestamp>, Option<Vec<u8>>) = sqlx::query_as(query)
            .bind(self.user)
            .bind(&self.hash)
            .fetch_one(&mut *self.transaction)
            .await?;
        let proved_at = match earlier {
            Some(at) => ProvedAt::Earlier(at),
            None if self.kind == SessionKind::MfaChallenge && first != FirstFactor::Local => {
                accepted
            }
            None => ProvedAt::Never,
        };
        Ok(SignIn::continued(first, proved_at, replaces))
    }

    /// Whether the locked limited session began with the account's own password or passkey.
    pub(super) async fn began_locally(&mut self) -> Result<bool, StatusCode> {
        self.first_factor()
            .await
            .map(|first| first == FirstFactor::Local)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Whether the locked limited session may set up a second factor or use a recovery code: it began
    /// with the account's own password or passkey, or there is neither.
    pub(super) async fn may_choose_second_factor(&mut self) -> Result<bool, StatusCode> {
        Ok(self.began_locally().await? || self.first_credential_allowed().await?)
    }

    /// See [`entry::first_credential_allowed`]. The locked account makes the answer exact.
    async fn first_credential_allowed(&mut self) -> Result<bool, StatusCode> {
        entry::first_credential_allowed(&mut *self.transaction, self.user, &self.hash)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Authorizes adding a passkey: a recent password or passkey, or the first one of an account
    /// that came in with a provider a moment ago. The second value tells the latter, which its owner
    /// has to hear about.
    pub(crate) async fn acquire_for_passkey(
        pool: &PgPool,
        headers: &HeaderMap,
        user: Uuid,
        timeout_ms: i64,
    ) -> Result<(Self, bool), StatusCode> {
        let mut guard = Self::acquire(pool, headers, user, Policy::Full, timeout_ms).await?;
        let first = guard.first_credential_allowed().await?;
        if !first {
            guard
                .require_recent_auth(FACTOR_RECENT_AUTH_SECONDS)
                .await?;
        }
        Ok((guard, first))
    }

    /// Consumes the exact verified original session; failure rolls back replacement authority.
    pub(crate) async fn consume_original(&mut self) -> Result<(), sqlx::Error> {
        let query = match self.kind {
            SessionKind::Full => "DELETE FROM user_sessions WHERE user_id=$1 AND session_hash=$2",
            SessionKind::MfaBootstrap => {
                "DELETE FROM user_mfa_bootstrap_sessions WHERE user_id=$1 AND session_hash=$2"
            }
            SessionKind::MfaChallenge => {
                "DELETE FROM user_mfa_challenge_sessions WHERE user_id=$1 AND session_hash=$2"
            }
        };
        sqlx::query(query)
            .bind(self.user)
            .bind(&self.hash)
            .execute(&mut *self.transaction)
            .await?;
        Ok(())
    }

    /// Publishes authority only after all factor/lifecycle changes have succeeded.
    pub(crate) async fn commit(self) -> Result<(), sqlx::Error> {
        self.transaction.commit().await
    }
}

/// Kind and hash of the presented session token, if the route's policy admits that kind.
fn allowed_session(
    headers: &HeaderMap,
    policy: Policy,
) -> Result<(SessionKind, Vec<u8>), StatusCode> {
    let token = extract_session_token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let kind = SessionKind::from_token(&token);
    let allowed = match policy {
        Policy::Full => kind == SessionKind::Full,
        Policy::Enrollment => matches!(kind, SessionKind::Full | SessionKind::MfaBootstrap),
        Policy::Challenge => kind == SessionKind::MfaChallenge,
    };
    if !allowed {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok((kind, hash_session_token(&token)))
}

/// Locks the exact session of `user` and refuses one that is missing, expired, used up or
/// no longer covered by the rules that let the person in. The
/// caller holds the lock of the account. The conditions are checked in a second statement: PostgreSQL
/// checks those of the locking one before it waits, and the session may expire meanwhile.
async fn lock_session(
    connection: &mut PgConnection,
    user: Uuid,
    hash: &[u8],
    kind: SessionKind,
) -> Result<(), StatusCode> {
    let (lock, usable) = match kind {
        SessionKind::Full => (
            "SELECT FROM user_sessions WHERE user_id=$1 AND session_hash=$2 FOR UPDATE",
            "SELECT expires_at>clock_timestamp() AND session_allowed(user_id) FROM user_sessions WHERE user_id=$1 AND session_hash=$2",
        ),
        SessionKind::MfaBootstrap => (
            "SELECT FROM user_mfa_bootstrap_sessions WHERE user_id=$1 AND session_hash=$2 FOR UPDATE",
            "SELECT expires_at>clock_timestamp() AND session_allowed(user_id) FROM user_mfa_bootstrap_sessions WHERE user_id=$1 AND session_hash=$2",
        ),
        SessionKind::MfaChallenge => (
            "SELECT FROM user_mfa_challenge_sessions WHERE user_id=$1 AND session_hash=$2 FOR UPDATE",
            "SELECT expires_at>clock_timestamp() AND failed_attempts<max_attempts AND session_allowed(user_id) FROM user_mfa_challenge_sessions WHERE user_id=$1 AND session_hash=$2",
        ),
    };
    sqlx::query(lock)
        .bind(user)
        .bind(hash)
        .execute(&mut *connection)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let valid: Option<bool> = sqlx::query_scalar(usable)
        .bind(user)
        .bind(hash)
        .fetch_optional(connection)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if valid != Some(true) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

impl AuthorityGuard {
    /// Starts the deadline for issuing a session. Checking the factor before it can need OpenBao and has
    /// its own limits.
    pub(super) async fn limit_issuance(
        &mut self,
        auth: &super::AuthState,
    ) -> Result<(), StatusCode> {
        let budget = auth.config().opaque_exchange_timeout_ms();
        super::operations::end_within(self.connection(), budget)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    /// [`Self::issue_full`] for a factor that was set up just now, which proves nothing about the person.
    pub(super) async fn issue_enrolled(
        self,
        auth: &super::AuthState,
        attempt: super::activity::Attempt<'_>,
    ) -> Result<HeaderMap, StatusCode> {
        self.issue_full(auth, attempt, ProvedAt::Never).await
    }

    /// Issues full authority only after the caller verified the factor; consumes the original session.
    /// Completing a login records `attempt` in the same transaction; renewing a full session is
    /// not a login: it records nothing and keeps the times and the end of the old one. Returns the session cookie and the one that lets the
    /// server recognize this browser later. `accepted` is when the factor was checked.
    pub(super) async fn issue_full(
        mut self,
        auth: &super::AuthState,
        attempt: super::activity::Attempt<'_>,
        accepted: ProvedAt,
    ) -> Result<HeaderMap, StatusCode> {
        let user = self.user;
        self.limit_issuance(auth).await?;
        let mut owed = Owed::default();
        let (token, ttl) = if matches!(self.kind, SessionKind::Full) {
            renew_session_on(&mut self.transaction, user, &self.hash).await
        } else {
            let sign_in = self
                .sign_in(accepted)
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            insert_login_session_on(self.connection(), user, auth.config(), attempt, sign_in)
                .await
                .map(|(token, still)| {
                    owed = still;
                    (token, auth.config().session_ttl_seconds())
                })
        }
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.consume_original()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        // Completion ends enrollment authority for every earlier password login,
        // including ceremonies started on other replicas before MFA was enabled.
        sqlx::query("DELETE FROM user_mfa_bootstrap_sessions WHERE user_id=$1")
            .bind(user)
            .execute(self.connection())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let cookie = super::session::session_cookie_with_ttl(auth, &token, ttl)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut cookies = HeaderMap::from_iter([(axum::http::header::SET_COOKIE, cookie)]);
        let known = super::known_browser::remember(self.connection(), auth, attempt.client(), user)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if let Some(known) = known {
            cookies.append(axum::http::header::SET_COOKIE, known);
        }
        owed.commit(self.transaction, &self.pool)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(cookies)
    }
}
