//! Ends in portions what people still hold whom nothing lets in any more.
//!
//! One change can take away the access of very many people. The function `end_lost_entry()` of the
//! schema ends everything in one transaction, which suits the nightly cleanup but not the deadline of
//! the service: whatever does not fit into it is undone as a whole. The service therefore goes through
//! the accounts in the order of their IDs and commits after every [`PEOPLE`] of them.
//!
//! Flow Overview: 1. read the next accounts that a provider created; 2. lock those that hold a
//! session they should not have, or for too long; 3. revoke refresh families and consents; 4. ask
//! the rules again and end the sessions; 5. commit and go on after the last account.
//!
//! The steps, their order and their locks are those of the function: accounts first, by ID. So several
//! replicas and the nightly cleanup wait for each other but never in a circle. Nothing depends on this
//! for safety, because every session, sign-in and application asks the rules itself.

use sqlx::PgConnection;
use uuid::Uuid;

/// Accounts looked at in one transaction. It takes a fraction of a second, so the deadline leaves room
/// for a slow database, and a sign-in never waits long for its account.
pub(in crate::api::handlers::auth) const PEOPLE: i64 = 1000;

/// Those of these accounts that hold something to end or to shorten, locked in the order of their IDs.
const HOLD: &str = "SELECT u.id FROM users u WHERE u.id IN (
        SELECT o.user_id FROM user_origins o
        WHERE o.user_id=ANY($1) AND (
            EXISTS (SELECT FROM user_sessions s WHERE s.user_id=o.user_id
                AND s.expires_at>company_deadline(o.user_id))
            OR EXISTS (SELECT FROM user_mfa_bootstrap_sessions s WHERE s.user_id=o.user_id
                AND s.expires_at>company_deadline(o.user_id))
            OR EXISTS (SELECT FROM user_mfa_challenge_sessions s WHERE s.user_id=o.user_id
                AND s.expires_at>company_deadline(o.user_id))
            OR ((EXISTS (SELECT FROM user_sessions s WHERE s.user_id=o.user_id)
                OR EXISTS (SELECT FROM user_mfa_bootstrap_sessions s WHERE s.user_id=o.user_id)
                OR EXISTS (SELECT FROM user_mfa_challenge_sessions s WHERE s.user_id=o.user_id))
                AND NOT entry_allowed(o.user_id))))
    ORDER BY u.id FOR NO KEY UPDATE";

/// What applications may still do for these people, also for those who lost only one application.
const REVOKE: [&str; 2] = [
    "UPDATE oauth_refresh_families SET revoked_at=clock_timestamp(),revocation_reason='authority'
     WHERE id IN (SELECT f.id FROM oauth_refresh_families f JOIN user_origins o USING (user_id)
        WHERE o.user_id=ANY($1) AND f.revoked_at IS NULL
            AND NOT application_permits(f.application_id,f.user_id)
        ORDER BY f.id FOR UPDATE OF f)",
    "UPDATE oauth_grants SET revoked_at=clock_timestamp()
     WHERE id IN (SELECT g.id FROM oauth_grants g JOIN user_origins o USING (user_id)
        WHERE o.user_id=ANY($1) AND g.revoked_at IS NULL
            AND NOT application_permits(g.application_id,g.user_id)
        ORDER BY g.id FOR UPDATE OF g)",
];

/// Ends the sessions of `$1`, and those of `$2` that the company's time does not cover.
const END: [&str; 4] = [
    "WITH ended AS (
        DELETE FROM user_sessions WHERE user_id=ANY($1)
            OR (user_id=ANY($2) AND company_deadline(user_id)<=clock_timestamp())
        RETURNING user_id,expires_at>clock_timestamp() AS live)
     INSERT INTO sign_in_activity (kind,outcome,method,user_id)
     SELECT DISTINCT 'session_ended','success','operator',user_id FROM ended WHERE live",
    // The trigger limit_company_session shortens them. Those of `$1` are gone already.
    "UPDATE user_sessions SET expires_at=expires_at
     WHERE user_id<>ALL($1) AND user_id=ANY($2) AND expires_at>company_deadline(user_id)",
    "DELETE FROM user_mfa_bootstrap_sessions WHERE user_id=ANY($1)
        OR (user_id=ANY($2) AND expires_at>company_deadline(user_id))",
    "DELETE FROM user_mfa_challenge_sessions WHERE user_id=ANY($1)
        OR (user_id=ANY($2) AND expires_at>company_deadline(user_id))",
];

/// What one portion did.
pub(in crate::api::handlers::auth) struct Portion {
    /// The next portion starts after this account.
    pub(in crate::api::handlers::auth) last: Uuid,
    /// How many people were signed out.
    pub(in crate::api::handlers::auth) people: u64,
}

/// Ends what the next [`PEOPLE`] accounts after `after` lost, on the caller's transaction, which has to
/// commit it and must not hold any lock yet. Returns nothing when no account is left.
///
/// Every portion starts after the previous one, so a walk through all accounts always ends.
pub(in crate::api::handlers::auth) async fn end_next(
    connection: &mut PgConnection,
    after: Uuid,
) -> Result<Option<Portion>, sqlx::Error> {
    let accounts: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM user_origins WHERE user_id>$1 ORDER BY user_id LIMIT $2",
    )
    .bind(after)
    .bind(PEOPLE)
    .fetch_all(&mut *connection)
    .await?;
    let Some(&final_account) = accounts.last() else {
        return Ok(None);
    };
    let held: Vec<Uuid> = sqlx::query_scalar(HOLD)
        .bind(&accounts)
        .fetch_all(&mut *connection)
        .await?;
    for statement in REVOKE {
        sqlx::query(statement)
            .bind(&accounts)
            .execute(&mut *connection)
            .await?;
    }
    if held.is_empty() {
        return Ok(Some(Portion {
            last: final_account,
            people: 0,
        }));
    }
    // Somebody may have been let in again while the rows were being locked.
    let lost: Vec<Uuid> = sqlx::query_scalar(
        "SELECT person FROM unnest($1::uuid[]) AS held (person) WHERE NOT entry_allowed(person)",
    )
    .bind(&held)
    .fetch_all(&mut *connection)
    .await?;
    let people = sqlx::query("UPDATE users SET authorization_revision=uuidv4() WHERE id=ANY($1)")
        .bind(&lost)
        .execute(&mut *connection)
        .await?
        .rows_affected();
    for statement in END {
        sqlx::query(statement)
            .bind(&lost)
            .bind(&held)
            .execute(&mut *connection)
            .await?;
    }
    Ok(Some(Portion {
        last: final_account,
        people,
    }))
}
