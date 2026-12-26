//! Application endpoints scoped to an environment.
//!
//! Applications are created and listed within an environment under a project
//! within an organization. Authorization and existence checks happen via the
//! shared `storage` queries.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use tracing::error;
use uuid::Uuid;

use super::super::auth::principal::require_auth;
use super::{
    INVALID_NAME, access, name_is_valid,
    storage::{
        insert_application,
        pages::{APPLICATIONS, Selector},
        resolve_environment, resolve_org_context, resolve_project,
    },
    types::{ApplicationResponse, CreateApplicationRequest, Page, PageQuery},
};

#[utoipa::path(
    post,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps",
    request_body = CreateApplicationRequest,
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug"),
        ("env_slug" = String, Path, description = "Environment slug")
    ),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 201, description = "Application created.", body = ApplicationResponse),
        (status = 400, description = "Invalid input.", body = String),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization, project, or environment not found."),
        (status = 409, description = "Application already exists.", body = String),
    ),
    tag = "applications"
)]
/// Creates an application within an environment and returns an `ApplicationResponse`.
/// Requires `OrgContext::can_manage` and returns `404` when the org/project/env is inaccessible.
/// The response includes only app fields, not environment or membership details.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn create_application(
    Path((org_slug, project_slug, env_slug)): Path<(String, String, String)>,
    headers: HeaderMap,
    pool: State<PgPool>,
    policy: State<crate::api::tenant::MutationPolicy>,
    Json(payload): Json<CreateApplicationRequest>,
) -> impl IntoResponse {
    policy
        .0
        .respond(async {
            let principal = match require_auth(&headers, &pool).await {
                Ok(principal) => principal,
                Err(status) => return status.into_response(),
            };

            let name = payload.name.trim();
            if name.is_empty() {
                return (StatusCode::BAD_REQUEST, "Application name is required.").into_response();
            }
            if !name_is_valid(name) {
                return (StatusCode::BAD_REQUEST, INVALID_NAME).into_response();
            }

            let context = match resolve_org_context(&pool, principal.user_id, &org_slug).await {
                Ok(Some(context)) => context,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(err) => {
                    error!("Failed to resolve org for application: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };

            if !context.can_manage() {
                return StatusCode::NOT_FOUND.into_response();
            }

            let project = match resolve_project(&pool, context.id(), &project_slug).await {
                Ok(Some(project)) => project,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(err) => {
                    error!("Failed to resolve project for application: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };

            let env = match resolve_environment(&pool, project.id(), &env_slug).await {
                Ok(Some(env)) => env,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(err) => {
                    error!("Failed to resolve environment for application: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };

            match insert_application(&pool, principal.user_id, env.id(), name, policy.0).await {
                Ok(response) => (StatusCode::CREATED, Json(response)).into_response(),
                Err(err) => err.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    get,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug"),
        ("env_slug" = String, Path, description = "Environment slug"),
        ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")
    ),
    responses(
        (status = 200, description = "Up to 50 applications, newest first.", body = Page<ApplicationResponse>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization, project, or environment not found."),
    ),
    tag = "applications"
)]
/// Lists active applications of an environment, one page at a time.
/// Requires an active membership; anything outside it answers `404`.
pub async fn list_applications(
    Path((org_slug, project_slug, env_slug)): Path<(String, String, String)>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    pool: State<PgPool>,
) -> Response {
    match access::environment(&pool, &headers, (&org_slug, &project_slug, &env_slug)).await {
        Ok(parent) => access::page(APPLICATIONS.page(&pool, parent, query.after).await),
        Err(status) => status.into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps/{app_id}",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug"),
        ("env_slug" = String, Path, description = "Environment slug"),
        ("app_id" = String, Path, description = "Application UUID")
    ),
    responses(
        (status = 200, description = "Application metadata.", body = ApplicationResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization, project, environment, or application not found."),
    ),
    tag = "applications"
)]
/// Reads one active application.
/// Requires an active membership; anything outside it answers `404`.
pub async fn get_application(
    Path((org_slug, project_slug, env_slug, app_id)): Path<(String, String, String, Uuid)>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> Response {
    match access::environment(&pool, &headers, (&org_slug, &project_slug, &env_slug)).await {
        Ok(parent) => access::item(APPLICATIONS.find(&pool, parent, Selector::Id(app_id)).await),
        Err(status) => status.into_response(),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps/{app_id}",
    params(("org_slug" = String, Path, description = "org slug"),
        ("project_slug" = String, Path, description = "project slug"),
        ("env_slug" = String, Path, description = "env slug"),
        ("app_id" = String, Path, description = "Application UUID")),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 204, description = "Application soft-deleted."),
        (status = 400, description = "Invalid application UUID."),
        (status = 401, description = "Full authenticated session required."),
        (status = 404, description = "Resource inaccessible or not found."),
        (status = 409, description = "Application contains undeleted OAuth clients.", body = String),
    ),
    tag = "applications"
)]
/// Soft-deletes one owner/admin-authorized resource after locking current membership and ancestry.
/// Immediate OAuth clients must be explicitly deleted; no recursive deletion occurs.
/// Inaccessible and repeated targets return 404 without disclosing tenant information.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn delete_application(
    Path((org_slug, project_slug, env_slug, app_id)): Path<(String, String, String, uuid::Uuid)>,
    headers: HeaderMap,
    pool: State<PgPool>,
    policy: State<crate::api::tenant::MutationPolicy>,
) -> impl IntoResponse {
    policy
        .0
        .respond(async {
            let principal = match require_auth(&headers, &pool).await {
                Ok(principal) => principal,
                Err(status) => return status.into_response(),
            };
            match super::storage::delete_resource(
                &pool,
                principal.user_id,
                &org_slug,
                super::storage::Deletion::Application(&project_slug, &env_slug, app_id),
                policy.0,
            )
            .await
            {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}
