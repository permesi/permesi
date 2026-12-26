//! Environment endpoints scoped to an org project.
//!
//! Environments belong directly to a project and can be created in either tier,
//! in any order. At most one active production environment is allowed per project.
//! Session membership and management roles guard writes; `storage` owns database
//! constraints, and inaccessible org/project resources remain hidden behind 404s.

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
    ENV_SLUG_MAX, ENV_SLUG_MIN, INVALID_NAME, access, name_is_valid,
    slug::normalize_slug,
    storage::{
        insert_environment,
        pages::{ENVIRONMENTS, Selector},
        resolve_org_context, resolve_project,
    },
    types::{CreateEnvironmentRequest, EnvironmentResponse, Page, PageQuery},
};

#[utoipa::path(
    post,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs",
    request_body = CreateEnvironmentRequest,
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug")
    ),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 201, description = "Environment created.", body = EnvironmentResponse),
        (status = 400, description = "Invalid input.", body = String),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization or project not found."),
        (status = 409, description = "Environment conflict.", body = String),
    ),
    tag = "environments"
)]
/// Creates an environment within a project and returns an `EnvironmentResponse`.
/// Requires `OrgContext::can_manage`; unauthorized callers receive `404` to avoid leaking existence.
/// Either tier may be created first; the database enforces at most one active production per project.
/// The response includes only environment DTO fields.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn create_environment(
    Path((org_slug, project_slug)): Path<(String, String)>,
    headers: HeaderMap,
    pool: State<PgPool>,
    policy: State<crate::api::tenant::MutationPolicy>,
    Json(payload): Json<CreateEnvironmentRequest>,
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
                return (StatusCode::BAD_REQUEST, "Environment name is required.").into_response();
            }
            if !name_is_valid(name) {
                return (StatusCode::BAD_REQUEST, INVALID_NAME).into_response();
            }

            let Some(slug) = normalize_slug(&payload.slug, ENV_SLUG_MIN, ENV_SLUG_MAX) else {
                return (StatusCode::BAD_REQUEST, "Invalid environment slug.").into_response();
            };

            let context = match resolve_org_context(&pool, principal.user_id, &org_slug).await {
                Ok(Some(context)) => context,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(err) => {
                    error!("Failed to resolve org for environment: {err}");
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
                    error!("Failed to resolve project for environment: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };

            match insert_environment(
                &pool,
                principal.user_id,
                project.id(),
                name,
                &slug,
                payload.tier,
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
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug"),
        ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")
    ),
    responses(
        (status = 200, description = "Up to 50 environments, newest first.", body = Page<EnvironmentResponse>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization or project not found."),
    ),
    tag = "environments"
)]
/// Lists active environments of a project, one page at a time.
/// Requires an active membership; anything outside it answers `404`.
pub async fn list_environments(
    Path((org_slug, project_slug)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    pool: State<PgPool>,
) -> Response {
    match access::project(&pool, &headers, &org_slug, &project_slug).await {
        Ok(parent) => access::page(ENVIRONMENTS.page(&pool, parent, query.after).await),
        Err(status) => status.into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("project_slug" = String, Path, description = "Project slug"),
        ("env_slug" = String, Path, description = "Environment slug")
    ),
    responses(
        (status = 200, description = "Environment metadata.", body = EnvironmentResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization, project, or environment not found."),
    ),
    tag = "environments"
)]
/// Reads one active environment.
/// Requires an active membership; anything outside it answers `404`.
pub async fn get_environment(
    Path((org_slug, project_slug, env_slug)): Path<(String, String, String)>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> Response {
    match access::project(&pool, &headers, &org_slug, &project_slug).await {
        Ok(parent) => access::item(
            ENVIRONMENTS
                .find(&pool, parent, Selector::Slug(&env_slug))
                .await,
        ),
        Err(status) => status.into_response(),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}",
    params(("org_slug" = String, Path, description = "org slug"),
        ("project_slug" = String, Path, description = "project slug"),
        ("env_slug" = String, Path, description = "env slug")),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 204, description = "Environment soft-deleted."),
        (status = 401, description = "Full authenticated session required."),
        (status = 404, description = "Resource inaccessible or not found."),
        (status = 409, description = "Environment contains active children.", body = String),
    ),
    tag = "environments"
)]
/// Soft-deletes one owner/admin-authorized resource after locking current membership and ancestry.
/// Immediate active children must be empty; no recursive deletion occurs.
/// Inaccessible and repeated targets return 404 without disclosing tenant information.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn delete_environment(
    Path((org_slug, project_slug, env_slug)): Path<(String, String, String)>,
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
                super::storage::Deletion::Environment(&project_slug, &env_slug),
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
