//! Sign-ins to an organization's own applications.
//!
//! Flow Overview: require a full session and an active owner or admin membership, then read
//! through the shared reader, whose organization scope excludes every other kind of record.
//! Outsiders and other members get the 404 used for inaccessible organizations. Members keep
//! their other sign-ins, addresses and sessions private from the organization.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;

use super::{
    super::{
        activity::{self, ActivityPage, ActivityQuery, Scope},
        auth::principal::require_auth,
    },
    storage::resolve_org_context,
};

#[utoipa::path(
    get,
    operation_id = "list_organization_activity",
    path = "/v1/orgs/{org_slug}/activity",
    params(
        ("org_slug" = String, Path, description = "Organization slug"),
        ("after" = Option<String>, Query, description = "`next_cursor` of the previous page."),
        ("account" = Option<String>, Query, description = "Only this account."),
        ("application" = Option<String>, Query, description = "Only this application."),
        ("outcome" = Option<activity::ActivityOutcome>, Query, description = "Only this outcome."),
        ("from" = Option<String>, Query, description = "First UTC day, as YYYY-MM-DD."),
        ("to" = Option<String>, Query, description = "Last UTC day, included, as YYYY-MM-DD."),
    ),
    responses(
        (status = 200, description = "Up to 50 sign-ins to this organization's applications, newest first.", body = ActivityPage),
        (status = 400, description = "Invalid filter or cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 404, description = "Organization inaccessible, or owner/admin role missing."),
        (status = 503, description = "Activity storage unavailable."),
    ),
    tag = "orgs"
)]
/// Lists app sign-ins for active owners and admins. Platform operators get no exception here.
pub(crate) async fn list_organization_activity(
    Path(slug): Path<String>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(query): Query<ActivityQuery>,
) -> Response {
    async {
        let principal = require_auth(&headers, &pool).await?;
        let context = resolve_org_context(&pool, principal.user_id, &slug)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .filter(super::storage::OrgContext::can_manage)
            .ok_or(StatusCode::NOT_FOUND)?;
        activity::page(&pool, Scope::Organization(context.id()), &query).await
    }
    .await
    .into_response()
}
