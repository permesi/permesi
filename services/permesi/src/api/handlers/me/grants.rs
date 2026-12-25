//! Self-service OAuth saved-consent listing and revocation.
//!
//! Flow Overview: The existing full session identifies the user; the database
//! lists only grants bound to that user and a currently active tenant hierarchy.
//! Revocation updates the exact user's grant, which code redemption and refresh
//! recheck under PostgreSQL locks. Internal principal permissions are never
//! presented as delegated OAuth scopes.

use crate::api::timestamp::rfc3339;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use super::super::auth::{extract_client_ip, principal::require_auth};
use crate::oauth::grant::{self, GRANT_PAGE_SIZE};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantListQuery {
    after: Option<String>,
}

/// Optional tenant-management coordinates returned only when the current user
/// holds an active owner/admin role in the grant's organization.
/// Presentation hint only; management routes independently verify authorization.
#[derive(Debug, Serialize, ToSchema)]
pub struct SavedGrantManagementResponse {
    pub project_slug: String,
    pub project_name: String,
    pub environment_slug: String,
    pub environment_name: String,
    pub application_id: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SavedGrantResponse {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub application_name: String,
    pub organization_slug: String,
    pub organization_name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub management: Option<SavedGrantManagementResponse>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SavedGrantPage {
    pub grants: Vec<SavedGrantResponse>,
    pub next_cursor: Option<String>,
}

impl From<grant::SavedGrantManagement> for SavedGrantManagementResponse {
    fn from(value: grant::SavedGrantManagement) -> Self {
        Self {
            project_slug: value.project_slug,
            project_name: value.project_name,
            environment_slug: value.environment_slug,
            environment_name: value.environment_name,
            application_id: value.application_id.to_string(),
        }
    }
}

impl From<grant::SavedGrant> for SavedGrantResponse {
    fn from(value: grant::SavedGrant) -> Self {
        Self {
            id: value.id.to_string(),
            client_id: value.client_id.to_string(),
            client_name: value.client_name,
            application_name: value.application_name,
            organization_slug: value.organization_slug,
            organization_name: value.organization_name,
            scopes: value.scopes,
            created_at: rfc3339(value.created_at),
            management: value.management.map(SavedGrantManagementResponse::from),
        }
    }
}

/// Prevents browser and intermediary caches from retaining delegated authority metadata.
fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Covers malformed path/query and method failures before a handler can add cache policy.
pub(crate) async fn prevent_cache(response: Response) -> Response {
    no_store(response)
}

/// Lists the session user's current saved OAuth consent in bounded, cursor-based pages.
#[utoipa::path(
    get,
    path = "/v1/me/oauth/grants",
    params(("after" = Option<String>, Query, description = "Last grant ID from the previous page.")),
    responses(
        (status = 200, description = "Active grants for the authenticated user.", body = SavedGrantPage),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 503, description = "Grant storage unavailable."),
    ),
    tag = "me"
)]
pub async fn list_grants(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(query): Query<GrantListQuery>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return no_store(status.into_response()),
    };
    let after = match query.after {
        Some(value) => match Uuid::parse_str(&value) {
            Ok(value) => Some(value),
            Err(_) => return no_store(StatusCode::BAD_REQUEST.into_response()),
        },
        None => None,
    };
    let response = match grant::list_user_grants(&pool, principal.user_id, after).await {
        Ok(mut grants) => {
            let has_more = grants.len() > GRANT_PAGE_SIZE;
            grants.truncate(GRANT_PAGE_SIZE);
            let next_cursor = if has_more {
                grants.last().map(|grant| grant.id.to_string())
            } else {
                None
            };
            let grants = grants.into_iter().map(SavedGrantResponse::from).collect();
            (
                StatusCode::OK,
                Json(SavedGrantPage {
                    grants,
                    next_cursor,
                }),
            )
                .into_response()
        }
        Err(error) => {
            tracing::error!(?error, "Failed to list saved OAuth grants");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    };
    no_store(response)
}

/// Permanently revokes one owned grant; foreign, unknown and repeated IDs all return 404.
#[utoipa::path(
    delete,
    path = "/v1/me/oauth/grants/{grant_id}",
    params(("grant_id" = String, Path, description = "Saved grant ID.")),
    responses(
        (status = 204, description = "Saved consent revoked."),
        (status = 400, description = "Invalid grant ID."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 404, description = "Grant not found for this user."),
        (status = 503, description = "Grant storage unavailable."),
    ),
    tag = "me"
)]
pub async fn revoke_grant(
    Path(grant_id): Path<String>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return no_store(status.into_response()),
    };
    let Ok(grant_id) = Uuid::parse_str(&grant_id) else {
        return no_store(StatusCode::BAD_REQUEST.into_response());
    };
    let response = match grant::revoke_user_grant(
        &pool,
        principal.user_id,
        grant_id,
        extract_client_ip(&headers).as_deref(),
    )
    .await
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!(?error, "Failed to revoke saved OAuth grant");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    };
    no_store(response)
}
