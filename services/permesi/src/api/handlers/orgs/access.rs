//! Read access to a tenant path for the current member, and the answers built on it.
//!
//! Each step resolves inside the one before it, starting from an active membership of the
//! signed-in user, so a path into another tenant answers the same `404` as one that does not
//! exist. This authorizes reading metadata only; every write checks roles again itself.

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use sqlx::PgPool;
use tracing::error;
use uuid::Uuid;

use super::{
    super::auth::principal::require_auth,
    storage::{resolve_environment, resolve_org_context, resolve_project},
    types::Page,
};

/// ID of an organization the signed-in user is an active member of.
pub(super) async fn organization(
    pool: &PgPool,
    headers: &HeaderMap,
    org: &str,
) -> Result<Uuid, StatusCode> {
    let principal = require_auth(headers, pool).await?;
    resolve_org_context(pool, principal.user_id, org)
        .await
        .map_err(|err| failure(&err))?
        .map(|context| context.id())
        .ok_or(StatusCode::NOT_FOUND)
}

/// ID of an active project below [`organization`].
pub(super) async fn project(
    pool: &PgPool,
    headers: &HeaderMap,
    org: &str,
    project: &str,
) -> Result<Uuid, StatusCode> {
    let org = organization(pool, headers, org).await?;
    resolve_project(pool, org, project)
        .await
        .map_err(|err| failure(&err))?
        .map(|row| row.id())
        .ok_or(StatusCode::NOT_FOUND)
}

/// ID of an active environment below [`project`].
pub(super) async fn environment(
    pool: &PgPool,
    headers: &HeaderMap,
    path: (&str, &str, &str),
) -> Result<Uuid, StatusCode> {
    let (org, project_slug, env) = path;
    let project = project(pool, headers, org, project_slug).await?;
    resolve_environment(pool, project, env)
        .await
        .map_err(|err| failure(&err))?
        .map(|row| row.id())
        .ok_or(StatusCode::NOT_FOUND)
}

/// Answers a listing; an unusable cursor is a `400` that does not say why.
pub(super) fn page<T: Serialize>(result: Result<Option<Page<T>>, sqlx::Error>) -> Response {
    match result {
        Ok(Some(page)) => Json(page).into_response(),
        Ok(None) => (StatusCode::BAD_REQUEST, "Invalid cursor.").into_response(),
        Err(err) => failure(&err).into_response(),
    }
}

/// Answers a single resource.
pub(super) fn item<T: Serialize>(result: Result<Option<T>, sqlx::Error>) -> Response {
    match result {
        Ok(Some(item)) => Json(item).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => failure(&err).into_response(),
    }
}

fn failure(err: &sqlx::Error) -> StatusCode {
    error!("Failed to read tenant resources: {err}");
    StatusCode::INTERNAL_SERVER_ERROR
}
