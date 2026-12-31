//! Who is connected to an application, and to which applications a person is connected.
//!
//! Both lists are for operators only and change nothing. Connected means live consent, which is
//! not the same as being allowed to sign in and says nothing about the last use.

use super::{
    require_operator,
    types::{
        ApplicationPath, ConnectedApplicationResponse, ConnectedPersonResponse, Page, PageQuery,
    },
};
use crate::oauth::connections;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use uuid::Uuid;

#[utoipa::path(
    get,
    path = "/v1/applications/{app_id}/connections",
    params(
        ("app_id" = String, Path, description = "UUID"),
        ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")
    ),
    responses(
        (status = 200, description = "Up to 50 people, in a fixed order.", body = Page<ConnectedPersonResponse>),
        (status = 400, description = "Invalid ID or cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
    ),
    tag = "applications"
)]
/// Lists the people who are connected to the application now: their consent for at least one of
/// its clients is valid. People who may sign in but never did are missing.
pub(crate) async fn list_application_connections(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    State(pool): State<PgPool>,
) -> Response {
    if let Err(status) = require_operator(&pool, &headers).await {
        return status.into_response();
    }
    match connections::people(&pool, path.app_id, query.after).await {
        Ok((items, next)) => Json(Page {
            items: items
                .into_iter()
                .map(ConnectedPersonResponse::from)
                .collect(),
            next_cursor: next.map(|id| id.to_string()),
        })
        .into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/users/{id}/applications",
    params(
        ("id" = String, Path, description = "UUID"),
        ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")
    ),
    responses(
        (status = 200, description = "Up to 50 applications, by name.", body = Page<ConnectedApplicationResponse>),
        (status = 400, description = "Invalid ID or cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "User not found."),
    ),
    tag = "users"
)]
/// Lists the applications a person is connected to now. Global user roles are not enough: what
/// somebody uses is shown to platform operators only.
pub(crate) async fn list_user_applications(
    Path(person): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    State(pool): State<PgPool>,
) -> Response {
    if let Err(status) = require_operator(&pool, &headers).await {
        return status.into_response();
    }
    match connections::applications(&pool, person, query.after).await {
        Ok((items, next)) => Json(Page {
            items: items
                .into_iter()
                .map(ConnectedApplicationResponse::from)
                .collect(),
            next_cursor: next.map(|id| id.to_string()),
        })
        .into_response(),
        Err(error) => error.into_response(),
    }
}
