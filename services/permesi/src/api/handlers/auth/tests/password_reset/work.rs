//! Observe one real request in one PostgreSQL session. Plan-use counters distinguish an
//! untouched identity lookup from a lookup that ran and returned no row. Only counts leave SQL.
use super::*;
use crate::api::handlers::auth::rate_limit::SubjectKey;

/// Count the bounded transaction, slot reservation, user reads, keyed user reads and each
/// subject's persisted charge. Exclude the observation itself from query accounting.
async fn counts(f: &Fixture, email: &str) -> Result<[i64; 6]> {
    let key = SubjectKey::derive(&[20; 32])?;
    let mailbox = crate::api::handlers::auth::utils::mailbox(email);
    let pair = format!("reset-mail:unknown:{mailbox}");
    let (deadline, slots, users, keyed, ip, account): (i64, i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "WITH plans AS (
                SELECT lower(regexp_replace(statement,'[[:space:]]+','','g')) AS shape,
                       generic_plans+custom_plans AS uses FROM pg_prepared_statements
                WHERE statement NOT ILIKE '%pg_prepared_statements%'
             ) SELECT
                coalesce(sum(uses) FILTER (WHERE shape LIKE '%set_config(''lock_timeout''%'),0)::bigint,
                coalesce(sum(uses) FILTER (WHERE shape LIKE '%fromreserve_email_slots(%'),0)::bigint,
                coalesce(sum(uses) FILTER (WHERE shape LIKE '%fromusers%'),0)::bigint,
                coalesce(sum(uses) FILTER (WHERE shape LIKE '%fromuserswhereemail=$1%'),0)::bigint,
                coalesce((SELECT attempts FROM auth_rate_limits WHERE action='password_reset_request'
                          AND dimension='ip' AND subject_hash=$1),0),
                coalesce((SELECT attempts FROM auth_rate_limits WHERE action='password_reset_request'
                          AND dimension='account' AND subject_hash=$2),0)
             FROM plans",
        )
        .bind(key.tag("unknown").context("IP tag")?.to_vec())
        .bind(key.tag(&pair).context("account tag")?.to_vec())
        .fetch_one(&f.db.pool)
        .await?;
    Ok([deadline, slots, users, keyed, ip, account])
}

/// The same identity lookup follows admission for every normal class. At capacity the
/// reservation still runs, but even an eligible account must incur zero identity reads.
pub(super) async fn request(
    f: &Fixture,
    email: &str,
    expected: StatusCode,
) -> Result<axum::response::Response> {
    let before = counts(f, email).await?;
    let response = f.call(REQUEST, json!({"email":email})).await?;
    let after = counts(f, email).await?;
    let delta: Vec<_> = after.into_iter().zip(before).map(|(a, b)| a - b).collect();
    let lookups = i64::from(expected == StatusCode::NO_CONTENT);
    assert_eq!(delta, [1, 1, lookups, lookups, 1, 1]);
    Ok(response)
}
