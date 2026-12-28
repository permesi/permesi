//! Replica failover and application deletion assertions.
//! Each case has its own applications and verifies the real service boundary.

use crate::error::Safe;

use super::{
    Context, Fixture, Method, Page, Request, Resource, Result, StatusCode, begin, callback, check,
    issue, json, redeem, snapshot,
};

/// Persists consent on A, stops A, and completes that unchanged authorization on B.
pub(super) async fn failover(context: &mut Context<'_>, fixture: &Fixture) -> Result<()> {
    let request = Request::new(context, fixture)?;
    // Ensure this case starts on A even if an earlier independent login-resume selected B.
    context.gateway.replica_a();
    let page = begin(context, &request, "owner").await?;
    crate::browser::expect_stage(
        &page,
        "consent",
        "Replica A did not persist consent request.",
    )?;
    context
        .services
        .stop_replica(0, crate::services::StopMode::Abrupt)
        .await?;
    context.gateway.replica_b();
    let result = context
        .browser
        .call(json!({"action":"decision","actor":"owner","decision":"allow"}))
        .await?;
    let code = callback(
        &result,
        &context.gateway.callback,
        &request.state,
        "code",
        &context.api.origin,
    )?;
    snapshot(context, fixture, &request, &code).await?;
    check(
        redeem(
            context.pool,
            context.policy,
            fixture,
            &request,
            &code,
            &context.gateway.callback,
            true,
        )
        .await?,
        "Replica-independent code redemption failed after A stopped.",
    )
}

/// Deleting an application takes its clients and issued authority along and nothing else.
pub(super) async fn deletion(context: &mut Context<'_>, fixture: &Fixture) -> Result<()> {
    let app = fixture.app()?;
    let request = Request::new(context, fixture)?;
    let code = issue(context, &request).await?;
    context
        .manager
        .status(Method::DELETE, &app.path, None, StatusCode::NO_CONTENT)
        .await?;
    check(
        !redeem(
            context.pool,
            context.policy,
            fixture,
            &request,
            &code,
            &context.gateway.callback,
            true,
        )
        .await?,
        "Deleted application retained redeemable OAuth authority.",
    )?;
    for path in [app.path.clone(), format!("{}/scopes", app.path)] {
        context
            .manager
            .status(Method::GET, &path, None, StatusCode::NOT_FOUND)
            .await?;
    }
    context
        .manager
        .status(Method::DELETE, &app.path, None, StatusCode::NOT_FOUND)
        .await?;
    let (deleted, clients): (bool, i64) = sqlx::query_as(
        "SELECT a.deleted_at IS NOT NULL,
                (SELECT count(*) FROM oauth_clients c
                 WHERE c.application_id=a.id AND c.deleted_at IS NULL)
         FROM applications a WHERE a.id=$1",
    )
    .bind(app.resource.id)
    .fetch_one(context.pool)
    .await
    .safe("Cannot verify application soft deletion.")?;
    check(
        deleted && clients == 0,
        "Application deletion physically removed the row or left an active client.",
    )?;
    let listed: Page<Resource> = context
        .manager
        .json(Method::GET, "/v1/applications", None, StatusCode::OK)
        .await?;
    check(
        !listed.items.iter().any(|item| item.id == app.resource.id)
            && fixture
                .applications
                .iter()
                .skip(1)
                .all(|other| listed.items.iter().any(|item| item.id == other.resource.id)),
        "Deletion left the application listed or touched another one.",
    )
}
