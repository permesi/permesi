//! Operator elevation stored in PostgreSQL and tied to the session that earned it.
//!
//! An elevation is the step-up an enabled platform operator performs with an OpenBao
//! token or trusted passkey before accessing settings. It used to be a PASETO signed
//! with a key each process generated at start, which another replica could not verify
//! and which stayed valid after its session ended. A row removes both problems without
//! a shared signing key: every replica reads the same table, and the row is deleted
//! with its session.
//!
//! ## Flow Overview
//! 1. `POST /v1/auth/admin/elevate` reads the database [`clock`], then validates the
//!    OpenBao token. [`openbao_deadline`] turns that reading and the token's remaining
//!    life into the instant the elevation may not pass.
//! 2. The handler takes the identity and exact-session locks of `AuthorityGuard` and
//!    calls [`grant`] on that transaction. It rechecks the account, the session and the
//!    operator designation and writes the session's one row, replacing an earlier grant.
//!    An operator with a trusted passkey uses `POST /v1/auth/admin/passkey/elevate`
//!    instead, which calls [`grant_with_passkey`]; see `admin_passkey`.
//! 3. `GET /v1/auth/admin/infra` calls [`authorize`] with the session cookie's hash.
//!    One statement decides from the session, the account, the designation and the grant.
//!    Status alone needs only the enabled operator designation. Anyone holding that
//!    full session cookie can read it until the session ends or access is withdrawn.
//!    Settings require a current grant too, rechecked on the transaction for a change.
//!
//! ## Security boundaries
//! The grant is keyed by the session, so it cannot name another account and no browser
//! field selects it. Logout, session replacement, password rotation, containment and
//! expiry cleanup delete the session and the grant with it. Disabling the designation or
//! suspending the account rotates the designation revision, which leaves a surviving
//! row unusable. The grant never outlives the session, the configured lifetime or the
//! OpenBao token that earned it. No OpenBao token is stored.
//!
//! Every time bound is measured on the database clock, in one place, so replicas need
//! not agree on the time. The OpenBao bound is an instant fixed before the lookup, not
//! a duration added when the row is written: time spent waiting for OpenBao, for a lock
//! or for the statement shortens the elevation and can never extend it.
//!
//! Step-ups on one session are applied in the order they commit. Two that overlap are
//! each backed by their own valid OpenBao token, and the later commit decides the row.

use anyhow::{Context, Result};
use jiff::SignedDuration;
use jiff_sqlx::{Timestamp, ToSqlx};
use sqlx::{PgConnection, PgExecutor, PgPool};
use tracing::Instrument;
use uuid::Uuid;

/// The authority of a session on operator routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    /// A live full session of an active account holds a current, unexpired grant.
    Elevated,
    /// Enabled operator with a live full session but no current grant. Status only.
    Operator,
    /// A full session without an enabled operator designation.
    NotOperator,
    /// No live full session of an active account matches the cookie.
    NoSession,
}

/// Reads the database clock. Taken before the OpenBao lookup, it anchors the deadline
/// of the elevation on the same clock that later writes and checks the grant.
///
/// # Errors
/// Returns an error if the database cannot be read; no elevation may then proceed.
pub(super) async fn clock(pool: &PgPool) -> Result<Timestamp> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .context("failed to read the database clock")
}

/// The instant an elevation earned with an OpenBao token may not pass, or `None` when
/// the token leaves no usable time.
///
/// `anchor` must have been read before the lookup that reported `openbao_ttl_seconds`,
/// so the token cannot end before `anchor` plus its real remaining life. OpenBao
/// reports that life in whole seconds, rounded, so one second is given up: the deadline
/// is never later than the token's own end. A missing or negative lifetime, which the
/// lookup reports as zero or less, grants nothing.
///
/// The deadline depends on the token alone. The configured lifetime is a separate bound
/// that [`grant`] measures from the moment it writes, so a slow lookup shortens the
/// elevation only as far as the token requires. A lifetime too long for the calendar
/// gives the latest instant it can express: such a token bounds nothing in practice.
pub(super) fn openbao_deadline(anchor: Timestamp, openbao_ttl_seconds: i64) -> Option<Timestamp> {
    let usable = openbao_ttl_seconds
        .checked_sub(1)
        .filter(|seconds| *seconds > 0)?;
    let deadline = anchor
        .to_jiff()
        .checked_add(SignedDuration::from_secs(usable))
        .unwrap_or(jiff::Timestamp::MAX);
    Some(deadline.to_sqlx())
}

/// Records the elevation of one locked session and returns its expiry, or `None` when
/// the session, account or designation no longer qualifies or no lifetime is left.
///
/// The caller must hold `AuthorityGuard` locks for `user` and this session on
/// `connection`, and must already have validated the OpenBao token. The row expires at
/// the earliest of `ttl_seconds` from now, `deadline` (see [`openbao_deadline`]) and the
/// session's own expiry, and binds the designation revision read here. A repeated
/// elevation replaces the row. Every grant is also recorded for good in the same statement,
/// because the row disappears with the session. A lifetime that is not positive reaches no statement.
///
/// # Errors
/// Returns an error if the statement fails; the caller's transaction must then roll back.
pub(super) async fn grant(
    connection: &mut PgConnection,
    user: Uuid,
    session_hash: &[u8],
    ttl_seconds: i64,
    deadline: Timestamp,
) -> Result<Option<Timestamp>> {
    record(
        connection,
        user,
        session_hash,
        ttl_seconds,
        Earned::Token(deadline),
    )
    .await
}

/// As [`grant`], for a session that has just proved a trusted passkey. The row names that
/// passkey, so removing it, or no longer trusting it, ends the elevation.
///
/// The caller must also hold the lock of the passkey and must have verified the proof.
///
/// # Errors
/// Returns an error if the statement fails; the caller's transaction must then roll back.
pub(super) async fn grant_with_passkey(
    connection: &mut PgConnection,
    user: Uuid,
    session_hash: &[u8],
    ttl_seconds: i64,
    credential: &[u8],
) -> Result<Option<Timestamp>> {
    record(
        connection,
        user,
        session_hash,
        ttl_seconds,
        Earned::Passkey(credential),
    )
    .await
}

/// What somebody proved, with what bounds or carries the elevation.
enum Earned<'a> {
    Token(Timestamp),
    Passkey(&'a [u8]),
}

/// Writes the one grant of a session and its permanent record in one statement.
async fn record(
    connection: &mut PgConnection,
    user: Uuid,
    session_hash: &[u8],
    ttl_seconds: i64,
    earned: Earned<'_>,
) -> Result<Option<Timestamp>> {
    let (deadline, credential, method) = match earned {
        Earned::Token(deadline) => (Some(deadline), None, "openbao_token"),
        Earned::Passkey(credential) => (None, Some(credential), "passkey"),
    };
    if ttl_seconds <= 0 {
        return Ok(None);
    }
    // One clock reading for the session check, the bounds and both timestamps, so the
    // row cannot be written with an expiry at or before its creation.
    let query = r"
        WITH clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
        candidate AS (
            SELECT s.id,
                   po.token_revision,
                   clock.now,
                   LEAST(clock.now + $3::bigint * INTERVAL '1 second', $4, s.expires_at)
                       AS expires_at
            FROM clock
            JOIN user_sessions s
              ON s.user_id = $1 AND s.session_hash = $2 AND s.expires_at > clock.now
            JOIN users u ON u.id = s.user_id AND u.status = 'active' AND session_allowed(u.id)
            JOIN platform_operators po ON po.user_id = s.user_id AND po.enabled
        ),
        granted AS (
            INSERT INTO platform_operator_elevations (session_id, operator_revision, created_at, expires_at, credential_id)
            SELECT id, token_revision, now, expires_at, $5
            FROM candidate
            WHERE expires_at > now
            ON CONFLICT (session_id) DO UPDATE
                SET operator_revision = EXCLUDED.operator_revision,
                    created_at = EXCLUDED.created_at,
                    expires_at = EXCLUDED.expires_at,
                    credential_id = EXCLUDED.credential_id
            RETURNING expires_at
        ),
        recorded AS (
            INSERT INTO platform_operator_audit_log (actor_id, target_id, action, reason, method)
            SELECT $1, $1, 'elevate', 'administrative', $6 FROM granted
        )
        SELECT expires_at FROM granted
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "INSERT",
        db.statement = query
    );
    sqlx::query_scalar(query)
        .bind(user)
        .bind(session_hash)
        .bind(ttl_seconds)
        .bind(deadline)
        .bind(credential)
        .bind(method)
        .fetch_optional(connection)
        .instrument(span)
        .await
        .context("failed to record operator elevation")
}

/// Classifies a full session for status and elevated operator routes.
///
/// Status requires a live session of an active account and an enabled operator designation.
/// Elevated access additionally requires an unexpired grant bound to the current designation
/// revision and, for a passkey grant, a still trusted passkey. One read-only statement
/// uses server data and ignores client claims and roles. It leaves session activity untouched.
///
/// # Errors
/// Returns an error if the lookup fails; callers must treat that as a refusal.
pub(super) async fn authorize<'e>(db: impl PgExecutor<'e>, session_hash: &[u8]) -> Result<Access> {
    Ok(identify(db, session_hash).await?.0)
}

/// Classify access from the live session and return the account ID only for an enabled
/// operator. Used for per-operator diagnostic throttling, without marking session activity.
pub(super) async fn identify<'e>(
    db: impl PgExecutor<'e>,
    session_hash: &[u8],
) -> Result<(Access, Option<Uuid>)> {
    let query = r"
        SELECT s.user_id, po.enabled IS TRUE AS operator_enabled,
               (e.operator_revision = po.token_revision
                AND e.expires_at > clock_timestamp()
                AND (e.credential_id IS NULL OR p.trusted_at IS NOT NULL)) IS TRUE AS elevated
        FROM user_sessions s
        JOIN users u ON u.id = s.user_id AND u.status = 'active'
        LEFT JOIN platform_operators po ON po.user_id = s.user_id
        LEFT JOIN platform_operator_elevations e ON e.session_id = s.id
        LEFT JOIN passkeys p ON p.credential_id = e.credential_id
        WHERE s.session_hash = $1
          AND s.expires_at > clock_timestamp()
          AND session_allowed(u.id)
    ";
    let span = tracing::info_span!(
        "db.query",
        db.system = "postgresql",
        db.operation = "SELECT",
        db.statement = query
    );
    let access: Option<(Uuid, bool, bool)> = sqlx::query_as(query)
        .bind(session_hash)
        .fetch_optional(db)
        .instrument(span)
        .await
        .context("failed to look up operator elevation")?;
    Ok(match access {
        Some((user, true, true)) => (Access::Elevated, Some(user)),
        Some((user, true, false)) => (Access::Operator, Some(user)),
        Some((_, false, _)) => (Access::NotOperator, None),
        None => (Access::NoSession, None),
    })
}
