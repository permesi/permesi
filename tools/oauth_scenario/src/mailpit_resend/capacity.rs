//! Public resend opacity at capacity, using the owned stack and real admission and login.

use super::{quiet, resend};
use crate::{
    client::{Actor, Api, PasswordFlow},
    error::{Result, Safe, check},
    infrastructure::Infrastructure,
};
use reqwest::StatusCode;
use uuid::Uuid;

/// Exercises all four admitted account classes and a real unaffected OPAQUE login.
pub(super) async fn assert_uniform(
    api: &Api,
    infra: &Infrastructure,
    active: &Actor,
) -> Result<()> {
    let (pending, _) = Actor::register(api).await?;
    let (disabled, _) = Actor::register(api).await?;
    sqlx::query("UPDATE users SET status='disabled' WHERE email=$1")
        .bind(&disabled.email)
        .execute(&infra.pool)
        .await
        .safe("Cannot stage a disabled fixture account.")?;
    let accounts = [&pending.email, &disabled.email, &active.email];
    let absent = format!("unknown-{}@example.test", Uuid::new_v4().simple());
    let before = protected_counts(infra).await?;
    for address in [&disabled.email, &active.email, &absent] {
        quiet(resend(api, address).await?, StatusCode::NO_CONTENT).await?;
    }
    check(
        protected_counts(infra).await? == before,
        "Ineligible resend changed protected state.",
    )?;
    // The smallest policy leaves verification mail one slot, which the first account holds.
    sqlx::query("UPDATE email_outbox_policy SET pending_cap=2,retained_cap=2")
        .execute(&infra.pool)
        .await
        .safe("Cannot select isolated fixture capacity.")?;
    for address in accounts.into_iter().chain([&absent]) {
        quiet(resend(api, address).await?, StatusCode::SERVICE_UNAVAILABLE).await?;
    }
    check(
        protected_counts(infra).await? == before,
        "Capacity refusal changed protected state.",
    )?;
    let login = active.password_proof(api, PasswordFlow::Login).await?;
    let response = login.finish(api).await?;
    let session = api.authenticated_response(&response).await?;
    check(
        session.user_id.is_some(),
        "Queue capacity blocked unrelated login.",
    )
}

/// Counts durable producer state before and after capacity rejection.
async fn protected_counts(infra: &Infrastructure) -> Result<(i64, i64, i64)> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM email_verification_tokens),
                           (SELECT count(*) FROM email_outbox)",
    )
    .fetch_one(&infra.pool)
    .await
    .safe("Cannot inspect protected fixture counts.")
}
