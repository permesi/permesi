//! Organization CRUD handlers.
//!
//! This module implements org-level endpoints and delegates database access to
//! the shared `storage` module. It intentionally returns `404` for unauthorized
//! access to avoid leaking tenant existence.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use service_utils::api_error::ApiError;
use sqlx::PgPool;
use tracing::error;

use super::super::auth::principal::require_auth;
use super::{
    INVALID_NAME, ORG_SLUG_MAX, ORG_SLUG_MIN, access, name_is_valid,
    slug::{normalize_slug, requested_slug},
    storage::{
        create_org_with_roles, pages::ORGANIZATIONS, resolve_org_context, update_org_record,
    },
    types::{CreateOrgRequest, OrgResponse, Page, PageQuery, UpdateOrgRequest},
};

#[utoipa::path(
    post,
    path = "/v1/orgs",
    request_body = CreateOrgRequest,
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 201, description = "Organization created.", body = OrgResponse),
        (status = 400, description = "Invalid input.", body = String),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 409, description = "Organization name or slug is unavailable.", body = String),
    ),
    tag = "orgs"
)]
/// Creates a new organization for the authenticated user and returns an `OrgResponse`.
/// On success, the creator is enrolled as an active member and granted the `owner` role.
/// The slug is normalized and collision-resolved on insert; creator name conflicts return `409`.
/// The response intentionally omits membership state and roles.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn create_org(
    headers: HeaderMap,
    pool: State<PgPool>,
    policy: State<crate::api::tenant::MutationPolicy>,
    Json(payload): Json<CreateOrgRequest>,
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
                return (StatusCode::BAD_REQUEST, "Organization name is required.").into_response();
            }
            if !name_is_valid(name) {
                return (StatusCode::BAD_REQUEST, INVALID_NAME).into_response();
            }

            let base_slug = match payload.slug.as_deref() {
                Some(slug) => requested_slug(slug, ORG_SLUG_MIN, ORG_SLUG_MAX),
                None => normalize_slug(name, ORG_SLUG_MIN, ORG_SLUG_MAX),
            };

            let Some(base_slug) = base_slug else {
                return (StatusCode::BAD_REQUEST, "Invalid organization slug.").into_response();
            };

            match create_org_with_roles(&pool, principal.user_id, name, &base_slug, policy.0).await
            {
                Ok(response) => (StatusCode::CREATED, Json(response)).into_response(),
                Err(err) => err.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    get,
    path = "/v1/orgs",
    params(("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")),
    responses(
        (status = 200, description = "Up to 50 organizations, newest first.", body = Page<OrgResponse>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid session cookie."),
    ),
    tag = "orgs"
)]
/// Lists organizations the authenticated user is an active member of, one page at a time.
/// Soft-deleted orgs are excluded, and membership scoping avoids leaking org existence across tenants.
/// The response uses only public `OrgResponse` fields.
pub async fn list_orgs(
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    pool: State<PgPool>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    access::page(
        ORGANIZATIONS
            .page(&pool, principal.user_id, query.after)
            .await,
    )
}

#[utoipa::path(
    get,
    path = "/v1/orgs/{org_slug}",
    params(("org_slug" = String, Path, description = "Organization slug")),
    responses(
        (status = 200, description = "Organization detail.", body = OrgResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization not found."),
    ),
    tag = "orgs"
)]
/// Fetches organization details by slug for the authenticated caller.
/// Returns `404` for non-members or inactive memberships to reduce cross-tenant enumeration.
/// Converts `OrgContext` to `OrgResponse`, excluding roles and membership status.
pub async fn get_org(
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match resolve_org_context(&pool, principal.user_id, &org_slug).await {
        Ok(Some(context)) => (StatusCode::OK, Json(context.to_response())).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            error!("Failed to get org: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[utoipa::path(
    patch,
    path = "/v1/orgs/{org_slug}",
    request_body = UpdateOrgRequest,
    params(("org_slug" = String, Path, description = "Organization slug")),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 200, description = "Organization updated.", body = OrgResponse),
        (status = 400, description = "Invalid input.", body = String),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 404, description = "Organization not found."),
        (status = 409, description = "Organization name or slug is unavailable.", body = String),
    ),
    tag = "orgs"
)]
/// Updates an organization's name and/or slug and returns the updated `OrgResponse`.
/// Requires `OrgContext::can_manage`; otherwise it returns `404` to avoid leaking org existence.
/// The slug is normalized and uniqueness conflicts map to `409`, and roles are never returned.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn patch_org(
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    policy: State<crate::api::tenant::MutationPolicy>,
    Json(payload): Json<UpdateOrgRequest>,
) -> impl IntoResponse {
    policy
        .0
        .respond(async {
            let principal = match require_auth(&headers, &pool).await {
                Ok(principal) => principal,
                Err(status) => return status.into_response(),
            };

            let context = match resolve_org_context(&pool, principal.user_id, &org_slug).await {
                Ok(Some(context)) => context,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(err) => {
                    error!("Failed to resolve org for patch: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };

            if !context.can_manage() {
                return StatusCode::NOT_FOUND.into_response();
            }

            let name = payload
                .name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            if name.is_some_and(|name| !name_is_valid(name)) {
                return (StatusCode::BAD_REQUEST, INVALID_NAME).into_response();
            }
            let slug = match payload.slug.as_deref() {
                Some(value) => requested_slug(value, ORG_SLUG_MIN, ORG_SLUG_MAX),
                None => None,
            };

            if payload.slug.is_some() && slug.is_none() {
                return (StatusCode::BAD_REQUEST, "Invalid organization slug.").into_response();
            }

            if name.is_none() && slug.is_none() {
                return (StatusCode::BAD_REQUEST, "No updates provided.").into_response();
            }

            match update_org_record(
                &pool,
                principal.user_id,
                &context,
                name,
                slug.as_deref(),
                policy.0,
            )
            .await
            {
                Ok(response) => (StatusCode::OK, Json(response)).into_response(),
                Err(err) => err.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/orgs/{org_slug}",
    params(
        ("org_slug" = String, Path, description = "org slug"),
        ("X-Permesi-Expected-Organization-Id" = Option<String>, Header, format = "uuid", description = "Optional UUID pin from the confirmed capabilities response. A different organization returns 404."),
    ),
    responses(
        (status = 503, description = "Tenant mutation budget exhausted; reconcile state before retrying."),
        (status = 204, description = "Organization soft-deleted."),
        (status = 400, description = "Malformed or repeated expected organization UUID header."),
        (status = 401, description = "Full authenticated session required; stale authentication returns reauthentication_required."),
        (status = 404, description = "Resource inaccessible or not found."),
        (status = 409, description = "Organization contains active children.", body = String),
    ),
    tag = "orgs"
)]
/// Soft-deletes one owner-authorized tenant after locking current membership and ancestry.
/// Immediate active children must be empty; no recursive deletion occurs.
/// Inaccessible and repeated targets return 404 without disclosing tenant information.
/// A valid session needing recent authentication receives the stable reauthentication error code.
/// An optional expected UUID restricts deletion to the originally confirmed organization.
///
/// Lock/handler budget exhaustion returns 503; callers must reconcile ambiguous mutations.
pub async fn delete_org(
    Path(org_slug): Path<String>,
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
            if !super::super::me::recent_auth_ok(&principal) {
                return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "reauthentication_required",
                "Recent authentication required. Sign in again before deleting the organization.",
            )
            .into_response();
            }
            let expected = match expected_organization_id(&headers) {
                Ok(expected) => expected,
                Err(error) => return error.into_response(),
            };
            match super::storage::delete_resource(
                &pool,
                principal.user_id,
                &org_slug,
                super::storage::Deletion::Organization(expected),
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

/// Parses a single optional UUID restriction, rejecting ambiguity rather than selecting a header.
/// This condition never supplies authorization and is compatible with clients omitting it.
fn expected_organization_id(headers: &HeaderMap) -> Result<Option<uuid::Uuid>, ApiError> {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid expected organization identifier.",
        )
    };
    let mut values = headers.get_all("x-permesi-expected-organization-id").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(invalid());
    }
    let value = value.to_str().map_err(|_| invalid())?;
    uuid::Uuid::parse_str(value)
        .map(Some)
        .map_err(|_| invalid())
}
