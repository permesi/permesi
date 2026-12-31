//! The users list of the console: search, order, last login and linked providers.
//!
//! Flow Overview:
//! 1) A caller with global read access to users asks for one page. The search travels in the body,
//!    because an address ends up in proxy logs and browser histories, and it may be an email address.
//! 2) One statement counts the matches, picks the page and reads the providers linked to it.
//! 3) The cursor carries the position itself, not an account to look up, so a page can be read
//!    whatever happened to the account that ended the page before.
//!
//! Security boundary: last login and providers are for principals that may inspect activity, as on
//! the page of one user. For everybody else they are absent and nothing can be ordered by them,
//! because the order alone would already tell who signed in last.
//!
//! Paging: every page continues strictly below its cursor, so a traversal always ends and shows
//! nobody twice. By newest account nobody is skipped either. By last login somebody who signs in
//! meanwhile moves to the top; whoever was not shown yet is then on the first page again.

use super::{PAGE_SIZE, ServiceError, ensure_permission};
use crate::api::handlers::auth::{
    principal::{Permission, Principal, require_auth},
    providers::Provider,
};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row, postgres::PgRow};
use utoipa::ToSchema;
use uuid::Uuid;

/// Longest search text in characters; an email address has at most 255.
const MAX_SEARCH: usize = 255;
/// A search reads every account. It must not keep a connection for longer than this.
const STATEMENT_MILLISECONDS: i64 = 3_000;

/// Order of the list. Accounts with the same time follow each other by ID.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserOrder {
    /// Latest successful sign-in first, accounts without a recorded one last.
    LastLogin,
    /// Newest account first.
    Newest,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserSearchRequest {
    /// Part of an email address or display name, in any case; at most 255 characters.
    #[serde(default)]
    pub search: Option<String>,
    /// Without it, `last_login` for principals that may see it and `newest` for others.
    #[serde(default)]
    pub order: Option<UserOrder>,
    /// `next_cursor` of the previous page, with the same search and order.
    #[serde(default)]
    pub after: Option<String>,
}

/// One page of matching accounts. No `next_cursor` means there are no more.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserSearchPage {
    pub users: Vec<FoundUser>,
    /// Matches on all pages.
    pub total: i64,
    pub order: UserOrder,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FoundUser {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    /// Absent for principals that may not inspect activity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInSummary>,
}

/// How somebody can come in and when they last did. Never what identifies them at a provider.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInSummary {
    /// Providers linked now, in the order they were linked.
    pub providers: Vec<LinkedProvider>,
    pub last_login_at: Option<String>,
    /// False when the account is older than the recording, so a missing login proves nothing.
    pub login_tracking_complete: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct LinkedProvider {
    pub provider: String,
    /// The name people know.
    pub name: String,
}

impl LinkedProvider {
    /// The only place that names a stored provider for this list. `entered` is the name that
    /// operators gave a server of their own.
    fn stored((id, entered): (String, Option<String>)) -> Self {
        let known = Provider::find(&id)
            .and_then(Provider::catalog_name)
            .map(str::to_owned);
        Self {
            name: known.or(entered).unwrap_or_else(|| id.clone()),
            provider: id,
        }
    }
}

/// Where a page ended: `<order>.<microseconds>.<account>`, without a time for accounts that have
/// none. It repeats what the page itself showed to the same caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Position {
    order: UserOrder,
    at: Option<jiff::Timestamp>,
    id: Uuid,
}

impl Position {
    /// `None` for anything that [`Self::encode`] does not write.
    fn parse(cursor: &str) -> Option<Self> {
        let mut parts = cursor.splitn(3, '.');
        let order = match parts.next()? {
            "login" => UserOrder::LastLogin,
            "newest" => UserOrder::Newest,
            _ => return None,
        };
        let at = match parts.next()? {
            "" if order == UserOrder::LastLogin => None,
            microseconds => {
                Some(jiff::Timestamp::from_microsecond(microseconds.parse().ok()?).ok()?)
            }
        };
        let id = parts.next()?.parse().ok()?;
        Some(Self { order, at, id })
    }

    fn encode(self) -> String {
        let order = match self.order {
            UserOrder::LastLogin => "login",
            UserOrder::Newest => "newest",
        };
        let at = self.at.map_or_default(|at| at.as_microsecond().to_string());
        format!("{order}.{at}.{}", self.id)
    }
}

#[utoipa::path(
    post,
    path = "/v1/users/search",
    request_body = UserSearchRequest,
    responses(
        (status = 200, description = "Up to 50 matching users and how many there are in all. Linked providers and last login are for platform operators only.", body = UserSearchPage),
        (status = 400, description = "Malformed body, search too long, or a cursor that is malformed or of another order."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "Forbidden, also for ordering by a last login that the caller may not see."),
        (status = 503, description = "The database did not answer in time."),
    ),
    tag = "users"
)]
/// Finds accounts for requests with a valid full-session cookie and global user read access. It
/// changes nothing; it is a `POST` only to keep the search out of addresses.
pub async fn search_users(
    headers: HeaderMap,
    pool: State<PgPool>,
    payload: Result<Json<UserSearchRequest>, JsonRejection>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    // The text of a rejection can repeat the search.
    let Ok(Json(request)) = payload else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match search_for_principal(&pool, &principal, &request).await {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(error) => error.into_response(),
    }
}

/// Decides what the caller may see before anything in the request is looked at.
async fn search_for_principal(
    pool: &PgPool,
    principal: &Principal,
    request: &UserSearchRequest,
) -> Result<UserSearchPage, ServiceError> {
    ensure_permission(principal, Permission::Read)?;
    let sign_ins = principal.allows(Permission::InspectActivity);
    let order = match request.order {
        Some(UserOrder::LastLogin) if !sign_ins => return Err(ServiceError::Forbidden),
        Some(order) => order,
        None if sign_ins => UserOrder::LastLogin,
        None => UserOrder::Newest,
    };
    let search = request.search.as_deref().unwrap_or_default().trim();
    if search.chars().count() > MAX_SEARCH || search.contains('\0') {
        return Err(ServiceError::BadRequest("The search is not valid."));
    }
    let after = match request.after.as_deref() {
        Some(cursor) => Some(
            Position::parse(cursor)
                .filter(|position| position.order == order)
                .ok_or_else(|| ServiceError::BadRequest("The page is not valid."))?,
        ),
        None => None,
    };
    fetch(pool, search, order, after, sign_ins)
        .await
        .map_err(ServiceError::Database)
}

/// Reads total, page and providers in one statement, so they belong to the same moment.
/// `strpos` has no wildcards, so `%` and `_` in a search mean themselves.
async fn fetch(
    pool: &PgPool,
    search: &str,
    order: UserOrder,
    after: Option<Position>,
    sign_ins: bool,
) -> Result<UserSearchPage, sqlx::Error> {
    // Matches the indexes `idx_users_last_login` and `idx_users_created`.
    let key = match order {
        UserOrder::LastLogin => "COALESCE(last_login_at, '-infinity')",
        UserOrder::Newest => "created_at",
    };
    let matching = |query: &mut sqlx::QueryBuilder<sqlx::Postgres>| {
        query.push(" FROM users WHERE TRUE");
        if !search.is_empty() {
            query.push(" AND (strpos(lower(email::text), lower(");
            query.push_bind(search.to_owned());
            query.push(")) > 0 OR strpos(lower(display_name), lower(");
            query.push_bind(search.to_owned());
            query.push(")) > 0)");
        }
    };
    let mut query = sqlx::QueryBuilder::<sqlx::Postgres>::new("WITH page AS (SELECT id, ");
    query.push(key).push(" AS position");
    matching(&mut query);
    if let Some(after) = after {
        query.push(" AND (").push(key).push(", id) < (COALESCE(");
        query.push_bind(after.at.map(jiff_sqlx::Timestamp::from));
        query.push(", '-infinity'), ").push_bind(after.id).push(")");
    }
    // One row more than a page tells whether another page follows.
    let limit = i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX);
    query
        .push(" ORDER BY ")
        .push(key)
        .push(" DESC, id DESC LIMIT ");
    query.push_bind(limit);
    query.push("), matches AS (SELECT count(*) AS total");
    matching(&mut query);
    // The total has to come back for an empty page as well.
    query.push(
        r#") SELECT matches.total, u.id, u.email::text AS email, u.display_name,
            NULLIF(page.position, '-infinity') AS position,
            to_char(u.last_login_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_login_at,
            u.created_at >= u.last_login_tracking_since AS login_tracking_complete,
            ARRAY(SELECT i.provider FROM user_identities i
                WHERE i.user_id = u.id ORDER BY i.created_at, i.provider) AS providers,
            ARRAY(SELECT p.name FROM user_identities i JOIN identity_providers p ON p.provider = i.provider
                WHERE i.user_id = u.id ORDER BY i.created_at, i.provider) AS provider_names
        FROM matches LEFT JOIN (page JOIN users u ON u.id = page.id) ON TRUE
        ORDER BY page.position DESC, page.id DESC"#,
    );

    let mut transaction = service_utils::database::begin(pool).await?;
    crate::oauth::locking::deadline(&mut transaction, STATEMENT_MILLISECONDS).await?;
    let mut rows = query.build().fetch_all(&mut *transaction).await?;
    transaction.commit().await?;

    let total = rows
        .first()
        .map_or(Ok(0), |row| row.try_get::<i64, _>("total"))?;
    let has_more = rows.len() > PAGE_SIZE;
    rows.truncate(PAGE_SIZE);
    let next_cursor = match rows.last() {
        Some(row) if has_more => Some(
            Position {
                order,
                at: row
                    .try_get::<Option<jiff_sqlx::Timestamp>, _>("position")?
                    .map(jiff_sqlx::Timestamp::to_jiff),
                id: row.try_get("id")?,
            }
            .encode(),
        ),
        _ => None,
    };
    let mut users = Vec::with_capacity(rows.len());
    for row in &rows {
        if let Some(id) = row.try_get::<Option<Uuid>, _>("id")? {
            users.push(found(row, id, sign_ins)?);
        }
    }
    Ok(UserSearchPage {
        users,
        total,
        order,
        next_cursor,
    })
}

fn found(row: &PgRow, id: Uuid, sign_ins: bool) -> Result<FoundUser, sqlx::Error> {
    let sign_in = if sign_ins {
        Some(SignInSummary {
            providers: row
                .try_get::<Vec<String>, _>("providers")?
                .into_iter()
                .zip(row.try_get::<Vec<Option<String>>, _>("provider_names")?)
                .map(LinkedProvider::stored)
                .collect(),
            last_login_at: row.try_get("last_login_at")?,
            login_tracking_complete: row.try_get("login_tracking_complete")?,
        })
    } else {
        None
    };
    Ok(FoundUser {
        id: id.to_string(),
        email: row.try_get("email")?,
        display_name: row.try_get("display_name")?,
        sign_in,
    })
}

#[cfg(test)]
mod tests;
