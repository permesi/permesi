//! Project endpoints scoped to an organization.
//!
//! These handlers validate slugs, enforce org-scoped authorization, and delegate
//! database operations to `storage`.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use tracing::error;

use super::super::auth::principal::require_auth;
use super::{
    INVALID_NAME, PROJECT_SLUG_MAX, PROJECT_SLUG_MIN, access, name_is_valid,
    slug::{normalize_slug, requested_slug},
    storage::{
        insert_project,
        pages::{PROJECTS, Selector},
        resolve_org_context,
    },
    types::{CreateProjectRequest, Page, PageQuery, ProjectResponse},
};

#[utoipa::path(
    post,
    path = "/v1/orgs/{org_slug}/projects",
    request_body = CreateProjectRequest,
    params(("org_slug" = String, Path, description = "Organization slug")),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 201, description = "Project created.", body = ProjectResponse),
        (status = 400, description = "Invalid input.", body = String),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization not found."),
        (status = 409, description = "Project slug already exists.", body = String),
    ),
    tag = "projects"
)]
/// Creates a project under an organization and returns a `ProjectResponse`.
/// Callers must pass `OrgContext::can_manage`; unauthorized callers receive `404` to avoid leaking existence.
/// The slug is normalized and uniqueness violations are mapped to `409`.
/// The response omits any org membership or role information.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn create_project(
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    policy: State<crate::api::tenant::MutationPolicy>,
    Json(payload): Json<CreateProjectRequest>,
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
                return (StatusCode::BAD_REQUEST, "Project name is required.").into_response();
            }
            if !name_is_valid(name) {
                return (StatusCode::BAD_REQUEST, INVALID_NAME).into_response();
            }

            let slug = match payload.slug.as_deref() {
                Some(slug) => requested_slug(slug, PROJECT_SLUG_MIN, PROJECT_SLUG_MAX),
                None => normalize_slug(name, PROJECT_SLUG_MIN, PROJECT_SLUG_MAX),
            };
            let Some(slug) = slug else {
                return (StatusCode::BAD_REQUEST, "Invalid project slug.").into_response();
            };

            let context = match resolve_org_context(&pool, principal.user_id, &org_slug).await {
                Ok(Some(context)) => context,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(err) => {
                    error!("Failed to resolve org for project: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };

            if !context.can_manage() {
                return StatusCode::NOT_FOUND.into_response();
            }

            match insert_project(
                &pool,
                principal.user_id,
                context.id(),
                name,
                &slug,
                policy.0,
            )
            .await
            {
                Ok(response) => (StatusCode::CREATED, Json(response)).into_response(),
                Err(err) => err.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    get,
    path = "/v1/orgs/{org_slug}/projects",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")
    ),
    responses(
        (status = 200, description = "Up to 50 projects, newest first.", body = Page<ProjectResponse>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization not found."),
    ),
    tag = "projects"
)]
/// Lists active projects of an organization, one page at a time.
/// Requires an active membership; anything outside it answers `404`.
pub async fn list_projects(
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    pool: State<PgPool>,
) -> Response {
    match access::organization(&pool, &headers, &org_slug).await {
        Ok(parent) => access::page(PROJECTS.page(&pool, parent, query.after).await),
        Err(status) => status.into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug")
    ),
    responses(
        (status = 200, description = "Project metadata.", body = ProjectResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization or project not found."),
    ),
    tag = "projects"
)]
/// Reads one active project.
/// Requires an active membership; anything outside it answers `404`.
pub async fn get_project(
    Path((org_slug, project_slug)): Path<(String, String)>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> Response {
    match access::organization(&pool, &headers, &org_slug).await {
        Ok(parent) => access::item(
            PROJECTS
                .find(&pool, parent, Selector::Slug(&project_slug))
                .await,
        ),
        Err(status) => status.into_response(),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}",
    params(("org_slug" = String, Path, description = "org slug"),
        ("project_slug" = String, Path, description = "project slug")),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 204, description = "Project soft-deleted."),
        (status = 401, description = "Full authenticated session required."),
        (status = 404, description = "Resource inaccessible or not found."),
        (status = 409, description = "Project contains active children.", body = String),
    ),
    tag = "projects"
)]
/// Soft-deletes one owner/admin-authorized resource after locking current membership and ancestry.
/// Immediate active children must be empty; no recursive deletion occurs.
/// Inaccessible and repeated targets return 404 without disclosing tenant information.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn delete_project(
    Path((org_slug, project_slug)): Path<(String, String)>,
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
                super::storage::Deletion::Project(&project_slug),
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
