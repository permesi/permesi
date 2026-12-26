//! Reading sign-in activity: one query behind three authorization boundaries.
//!
//! Flow Overview:
//! 1) Require a full session.
//! 2) Choose a [`Scope`] from server data: the session's own account, everything for an enabled
//!    platform operator, or app sign-ins of one organization for its owners and admins
//!    (`orgs::activity`).
//! 3) Read one bounded page in which every row, and the cursor itself, must match that scope.
//!
//! Filters only narrow a scope. They take account and application IDs, never an email address,
//! because URLs end up in logs and browser history. Lists follow `created_at`, which never
//! changes, so paging neither repeats nor skips a record. No response may be cached.

use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use jiff::{ToSpan, civil::Date, tz::Offset};
use jiff_sqlx::Timestamp;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, QueryBuilder, Row, postgres::PgRow};
use utoipa::ToSchema;
use uuid::Uuid;

use super::auth::principal::{Permission, require_auth};
use crate::api::timestamp::rfc3339;

/// Most records one response carries.
const PAGE_SIZE: usize = 50;

/// Which records the caller may read. Built from the session and server data only.
#[derive(Clone, Copy, Debug)]
pub(super) enum Scope {
    /// Everything recorded about the session's own account.
    Account(Uuid),
    /// Every record, for enabled platform operators.
    Platform,
    /// Sign-ins to applications this organization owns, for its owners and admins.
    Organization(Uuid),
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityOutcome {
    Success,
    Failed,
    Incomplete,
    SecondFactorRequired,
}

impl ActivityOutcome {
    const fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Incomplete => "incomplete",
            Self::SecondFactorRequired => "second_factor_required",
        }
    }
}

/// Cursor of the caller's own activity.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    after: Option<Uuid>,
}

/// Filters for operators and organizations. Dates are whole UTC days, both included.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityQuery {
    after: Option<Uuid>,
    account: Option<Uuid>,
    application: Option<Uuid>,
    outcome: Option<ActivityOutcome>,
    from: Option<Date>,
    to: Option<Date>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityAccount {
    /// Account ID, which applications receive as `sub`.
    pub id: String,
    /// For organizations, present only while the person lets this application see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityApplication {
    pub id: String,
    pub name: String,
    pub organization_slug: String,
    pub organization_name: String,
}

/// One record. See `docs/sign-in-activity.md` for the kinds, outcomes and methods.
#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityEntry {
    pub id: String,
    pub kind: String,
    pub outcome: String,
    pub method: String,
    /// Attempts counted together, which is 1 except for unsuccessful logins.
    pub attempts: i32,
    pub created_at: String,
    /// Time of the latest attempt counted here.
    pub last_at: String,
    /// Absent when unknown, and always absent for organizations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    /// Two-character country code as the edge reported it. Absent when the address is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Absent in the caller's own activity and for attempts on unknown accounts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<ActivityAccount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<ActivityApplication>,
}

/// One page, newest first. No `next_cursor` means there are no older records.
#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityPage {
    pub items: Vec<ActivityEntry>,
    pub next_cursor: Option<String>,
}

#[utoipa::path(
    get,
    operation_id = "list_my_activity",
    path = "/v1/me/activity",
    params(("after" = Option<String>, Query, description = "`next_cursor` of the previous page.")),
    responses(
        (status = 200, description = "Up to 50 records about the caller's own account, newest first.", body = ActivityPage),
        (status = 400, description = "Malformed cursor, or its record was deleted. Start again without one."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 503, description = "Activity storage unavailable."),
    ),
    tag = "me"
)]
/// Lists the session account's own activity; no parameter can select another account.
pub async fn list_my_activity(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(query): Query<PageQuery>,
) -> Response {
    async {
        let principal = require_auth(&headers, &pool).await?;
        let query = ActivityQuery {
            after: query.after,
            ..ActivityQuery::default()
        };
        page(&pool, Scope::Account(principal.user_id), &query).await
    }
    .await
    .into_response()
}

#[utoipa::path(
    get,
    operation_id = "admin_list_activity",
    path = "/v1/admin/activity",
    params(
        ("after" = Option<String>, Query, description = "`next_cursor` of the previous page."),
        ("account" = Option<String>, Query, description = "Only this account."),
        ("application" = Option<String>, Query, description = "Only this application."),
        ("outcome" = Option<ActivityOutcome>, Query, description = "Only this outcome."),
        ("from" = Option<String>, Query, description = "First UTC day, as YYYY-MM-DD."),
        ("to" = Option<String>, Query, description = "Last UTC day, included, as YYYY-MM-DD."),
    ),
    responses(
        (status = 200, description = "Up to 50 matching records, newest first.", body = ActivityPage),
        (status = 400, description = "Invalid filter or cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 503, description = "Activity storage unavailable."),
    ),
    tag = "users"
)]
/// Lists activity on the whole platform for enabled operators with a full session.
pub async fn list_platform_activity(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(query): Query<ActivityQuery>,
) -> Response {
    async {
        let principal = require_auth(&headers, &pool).await?;
        if !principal.allows(Permission::InspectActivity) {
            return Err(StatusCode::FORBIDDEN);
        }
        page(&pool, Scope::Platform, &query).await
    }
    .await
    .into_response()
}

/// Email as an organization may see it: only while the person allows this application the
/// `email` scope, with an active account and membership and a live client and application.
/// The approval decides, whether or not the application holds a valid token right now.
/// Signing in alone does not share it.
const SHARED_EMAIL: &str = "CASE WHEN EXISTS(
        SELECT 1 FROM oauth_grants g
        JOIN oauth_clients c ON c.id=g.client_id
        JOIN org_memberships m ON m.org_id=g.organization_id AND m.user_id=g.user_id
        JOIN oauth_grant_scopes gs ON gs.grant_id=g.id
        JOIN oauth_scopes sc ON sc.id=gs.scope_id
        WHERE g.user_id=s.user_id AND g.application_id=s.application_id
          AND g.organization_id=s.organization_id AND g.revoked_at IS NULL
          AND c.disabled_at IS NULL AND c.deleted_at IS NULL AND a.deleted_at IS NULL
          AND m.status='active' AND u.status='active' AND sc.name='email'
    ) THEN u.email END";

/// Reads one page of an already authorized scope.
pub(super) async fn page(
    pool: &PgPool,
    scope: Scope,
    query: &ActivityQuery,
) -> Result<Json<ActivityPage>, StatusCode> {
    let cursor = match query.after {
        Some(id) => Some(
            position(pool, scope, id)
                .await
                .map_err(|error| unavailable(&error))?
                .ok_or(StatusCode::BAD_REQUEST)?,
        ),
        None => None,
    };
    let email = match scope {
        Scope::Account(_) | Scope::Platform => "u.email",
        Scope::Organization(_) => SHARED_EMAIL,
    };
    let mut sql = select(
        &format!(
            "SELECT s.*,host(s.ip_address) AS address,{email} AS email,
                    a.name AS application_name,o.slug AS organization_slug,
                    o.name AS organization_name"
        ),
        scope,
    );
    // Attempts that were cleared are not activity.
    sql.push(" AND s.attempts>0");
    if let Some(account) = query.account {
        sql.push(" AND s.user_id=").push_bind(account);
    }
    if let Some(application) = query.application {
        sql.push(" AND s.application_id=").push_bind(application);
    }
    if let Some(outcome) = query.outcome {
        sql.push(" AND s.outcome=").push_bind(outcome.name());
    }
    if let Some(from) = query.from {
        sql.push(" AND s.created_at>=").push_bind(day_start(from)?);
    }
    if let Some(to) = query.to {
        let next = to
            .checked_add(1.day())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        sql.push(" AND s.created_at<").push_bind(day_start(next)?);
    }
    if let Some((created_at, id)) = cursor {
        sql.push(" AND (s.created_at,s.id)<(")
            .push_bind(created_at)
            .push(",")
            .push_bind(id)
            .push(")");
    }
    sql.push(" ORDER BY s.created_at DESC,s.id DESC LIMIT ")
        .push_bind(i64::try_from(PAGE_SIZE + 1).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?);
    let mut items: Vec<ActivityEntry> = sql
        .build()
        .fetch_all(pool)
        .await
        .and_then(|rows| rows.iter().map(|row| entry(row, scope)).collect())
        .map_err(|error: sqlx::Error| unavailable(&error))?;
    let has_more = items.len() > PAGE_SIZE;
    items.truncate(PAGE_SIZE);
    let next_cursor = items
        .last()
        .filter(|_| has_more)
        .map(|item| item.id.clone());
    Ok(Json(ActivityPage { items, next_cursor }))
}

/// Starts every read with its authorization scope.
fn select(columns: &str, scope: Scope) -> QueryBuilder<Postgres> {
    let mut sql = QueryBuilder::new(columns);
    sql.push(
        " FROM sign_in_activity s
          LEFT JOIN users u ON u.id=s.user_id
          LEFT JOIN applications a ON a.id=s.application_id
          LEFT JOIN organizations o ON o.id=s.organization_id
          WHERE TRUE",
    );
    match scope {
        Scope::Account(user) => {
            sql.push(" AND s.user_id=").push_bind(user);
        }
        Scope::Platform => {}
        Scope::Organization(organization) => {
            sql.push(" AND s.kind='app_sign_in' AND s.organization_id=")
                .push_bind(organization);
        }
    }
    sql
}

/// Resolves a cursor inside the same scope, so it reveals nothing about other records. A record
/// whose attempts were cleared since still marks its place.
async fn position(
    pool: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<(Timestamp, Uuid)>, sqlx::Error> {
    let mut sql = select("SELECT s.created_at,s.id", scope);
    sql.push(" AND s.id=").push_bind(id);
    sql.build_query_as().fetch_optional(pool).await
}

fn day_start(day: Date) -> Result<Timestamp, StatusCode> {
    Offset::UTC
        .to_timestamp(day.at(0, 0, 0, 0))
        .map(Into::into)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

/// Copies only what the scope may see. An organization learns which account signed in to its
/// application and when, but not from which address.
fn entry(row: &PgRow, scope: Scope) -> Result<ActivityEntry, sqlx::Error> {
    let user: Option<Uuid> = row.try_get("user_id")?;
    let account = match (scope, user) {
        (Scope::Account(_), _) | (_, None) => None,
        (Scope::Platform | Scope::Organization(_), Some(id)) => Some(ActivityAccount {
            id: id.to_string(),
            email: row.try_get("email")?,
        }),
    };
    let (ip_address, country) = match scope {
        Scope::Organization(_) => (None, None),
        Scope::Account(_) | Scope::Platform => (row.try_get("address")?, row.try_get("country")?),
    };
    let application = match row.try_get::<Option<Uuid>, _>("application_id")? {
        Some(id) => Some(ActivityApplication {
            id: id.to_string(),
            name: row.try_get("application_name")?,
            organization_slug: row.try_get("organization_slug")?,
            organization_name: row.try_get("organization_name")?,
        }),
        None => None,
    };
    Ok(ActivityEntry {
        id: row.try_get::<Uuid, _>("id")?.to_string(),
        kind: row.try_get("kind")?,
        outcome: row.try_get("outcome")?,
        method: row.try_get("method")?,
        attempts: row.try_get("attempts")?,
        created_at: rfc3339(row.try_get("created_at")?),
        last_at: rfc3339(row.try_get("last_at")?),
        ip_address,
        country,
        account,
        application,
    })
}

/// Reports a storage failure without the query or its values.
fn unavailable(error: &sqlx::Error) -> StatusCode {
    tracing::error!(
        code = ?error.as_database_error().and_then(sqlx::error::DatabaseError::code),
        "Reading sign-in activity failed"
    );
    StatusCode::SERVICE_UNAVAILABLE
}
