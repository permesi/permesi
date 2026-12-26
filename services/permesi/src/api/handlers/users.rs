//! Role-based user management handlers.
//!
//! This module provides endpoints for listing, retrieving, updating, and
//! deleting user records, as well as managing global user roles.

pub mod lifecycle;
pub mod operator;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, Row};
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

use super::auth::{
    AuthState,
    authority_guard::AuthorityGuard,
    principal::{Permission, Principal, holds_permission, require_auth},
};

/// Most accounts one `GET /v1/users` response carries.
const PAGE_SIZE: usize = 50;

/// Cursor of `GET /v1/users`: the last account ID of the page before.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserListQuery {
    after: Option<Uuid>,
}

/// One page of accounts, newest first. No `next_cursor` means there are no older ones.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserPage {
    pub users: Vec<UserSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserSummary {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserDetail {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub role: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// Successful interactive authentication only; visible to platform administrators.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<String>,
    /// True only when tracking covered the user's entire lifetime; absent for non-admins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_tracking_complete: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserUpdateRequest {
    pub display_name: Option<String>,
    pub locale: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserRoleRequest {
    pub role: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserRoleResponse {
    pub id: String,
    pub role: String,
    pub assigned_at: String,
}

#[utoipa::path(
    get,
    path = "/v1/users",
    params(("after" = Option<String>, Query, description = "`next_cursor` of the previous page.")),
    responses(
        (status = 200, description = "Up to 50 users, newest first (role-based).", body = UserPage),
        (status = 400, description = "Malformed cursor, or its account no longer exists. Start again without one."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "Forbidden."),
    ),
    tag = "users"
)]
/// Lists one page of users only for requests with a valid full-session cookie and global
/// user read access. Accounts keep their place in the order, so a traversal neither
/// repeats nor skips an account that existed when it began, whatever signs up meanwhile.
pub async fn list_users(
    headers: HeaderMap,
    pool: State<PgPool>,
    Query(query): Query<UserListQuery>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    match list_user_summaries_for_principal(&pool, &principal, query.after).await {
        Ok(Some(page)) => (StatusCode::OK, Json(page)).into_response(),
        Ok(None) => StatusCode::BAD_REQUEST.into_response(),
        Err(err) => err.into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/users/{id}",
    params(
        ("id" = String, Path, description = "User id")
    ),
    responses(
        (status = 200, description = "User detail (role-based).", body = UserDetail),
        (status = 400, description = "Invalid user id."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "Forbidden."),
        (status = 404, description = "User not found."),
    ),
    tag = "users"
)]
/// Fetch one user only for requests with a valid full-session cookie.
pub async fn get_user(
    Path(id): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let Ok(user_id) = Uuid::parse_str(id.trim()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    match fetch_user_detail_for_principal(&pool, &principal, user_id).await {
        Ok(Some(detail)) => (StatusCode::OK, Json(detail)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => err.into_response(),
    }
}

#[utoipa::path(
    patch,
    path = "/v1/users/{id}",
    request_body = UserUpdateRequest,
    responses(
        (status = 200, description = "User updated (editor/admin).", body = UserDetail),
        (status = 400, description = "Invalid input."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "Forbidden."),
        (status = 404, description = "User not found."),
    ),
    tag = "users"
)]
/// Update user profile fields after session authentication and scope authorization.
pub async fn patch_user(
    headers: HeaderMap,
    Path(id): Path<String>,
    pool: State<PgPool>,
    Json(payload): Json<UserUpdateRequest>,
) -> impl IntoResponse {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };

    let Ok(user_id) = Uuid::parse_str(id.trim()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let update = match super::me::parse_profile_fields(payload.display_name, payload.locale) {
        Ok(update) => update,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    match update_user_profile(&pool, &principal, user_id, update).await {
        Ok(Some(detail)) => (StatusCode::OK, Json(detail)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => err.into_response(),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/users/{id}",
    responses(
        (status = 204, description = "User deleted (admin-only)."),
        (status = 400, description = "Invalid user id."),
        (status = 401, description = "Missing or invalid session cookie, or recent authentication required."),
        (status = 403, description = "Forbidden."),
        (status = 404, description = "User not found."),
        (status = 503, description = "Authentication storage unavailable."),
        (status = 409, description = "User has dependent records or retained authorization history."),
    ),
    tag = "users"
)]
/// Delete a user after recent session authentication and scope authorization. It can't be
/// undone, so a forgotten or stolen session must not be enough.
pub async fn delete_user(
    headers: HeaderMap,
    Path(id): Path<String>,
    pool: State<PgPool>,
    auth: State<Arc<AuthState>>,
) -> impl IntoResponse {
    let (principal, user_id, mut guard) =
        match sensitive_change(&headers, &pool, &auth, &id, Permission::Delete).await {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
    match delete_user_record(guard.connection(), &principal, user_id).await {
        Ok(true) if guard.commit().await.is_err() => {
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => err.into_response(),
    }
}

#[utoipa::path(
    put,
    path = "/v1/users/{id}/role",
    request_body = UserRoleRequest,
    responses(
        (status = 200, description = "Role updated (admin-only).", body = UserRoleResponse),
        (status = 400, description = "Invalid role."),
        (status = 401, description = "Missing or invalid session cookie, or recent authentication required."),
        (status = 403, description = "Forbidden."),
        (status = 404, description = "User not found."),
        (status = 503, description = "Authentication storage unavailable."),
    ),
    tag = "users"
)]
/// Assign a global role after recent session authentication and scope authorization. A role can
/// carry the right to delete users, so it asks for the same proof as a deletion.
pub async fn set_user_role(
    headers: HeaderMap,
    Path(id): Path<String>,
    pool: State<PgPool>,
    auth: State<Arc<AuthState>>,
    Json(payload): Json<UserRoleRequest>,
) -> impl IntoResponse {
    let (principal, user_id, mut guard) =
        match sensitive_change(&headers, &pool, &auth, &id, Permission::AssignRole).await {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
    let role = normalize_role(&payload.role);
    if role.is_empty() {
        return (StatusCode::BAD_REQUEST, "Role is required.").into_response();
    }
    match assign_user_role(guard.connection(), &principal, user_id, role).await {
        Ok(_) if guard.commit().await.is_err() => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(err) => err.into_response(),
    }
}

/// Admits a change to another account that a forgotten or stolen session must not be able to
/// make: the caller needs a recent sign-in and must hold `permission` when the change is made.
/// Returns the caller, the target and the transaction that holds the locks on both.
async fn sensitive_change(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
    target: &str,
    permission: Permission,
) -> Result<(Principal, Uuid, AuthorityGuard), Response> {
    let principal = require_auth(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    let target =
        Uuid::parse_str(target.trim()).map_err(|_| StatusCode::BAD_REQUEST.into_response())?;
    ensure_permission(&principal, permission).map_err(IntoResponse::into_response)?;
    let mut guard = AuthorityGuard::acquire_for_target(
        pool,
        headers,
        principal.user_id,
        target,
        auth.config().opaque_exchange_timeout_ms(),
    )
    .await
    .map_err(IntoResponse::into_response)?;
    match holds_permission(guard.connection(), principal.user_id, permission).await {
        Ok(true) => Ok((principal, target, guard)),
        Ok(false) => Err(ServiceError::Forbidden.into_response()),
        Err(err) => Err(ServiceError::Database(err).into_response()),
    }
}

#[derive(Debug)]
enum ServiceError {
    Forbidden,
    BadRequest(&'static str),
    NotFound,
    Conflict,
    Database(sqlx::Error),
}

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        match self {
            Self::Forbidden => StatusCode::FORBIDDEN.into_response(),
            Self::NotFound => StatusCode::NOT_FOUND.into_response(),
            Self::Conflict => (StatusCode::CONFLICT, "User has dependent records.").into_response(),
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message).into_response(),
            Self::Database(err) => {
                error!("Failed to handle user request: {err}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

fn ensure_permission(principal: &Principal, permission: Permission) -> Result<(), ServiceError> {
    if principal.allows(permission) {
        Ok(())
    } else {
        Err(ServiceError::Forbidden)
    }
}

/// Lists users after verifying that the caller has global user-management read access.
/// The cursor is looked up only then, so it reveals nothing to other callers. `None`
/// means the cursor names no account.
async fn list_user_summaries_for_principal(
    pool: &PgPool,
    principal: &Principal,
    after: Option<Uuid>,
) -> Result<Option<UserPage>, ServiceError> {
    ensure_permission(principal, Permission::Read)?;
    fetch_user_page(pool, after)
        .await
        .map_err(ServiceError::Database)
}

/// Reads one page ordered by creation time and then ID, both of which never change.
async fn fetch_user_page(
    pool: &PgPool,
    after: Option<Uuid>,
) -> Result<Option<UserPage>, sqlx::Error> {
    // One row more than a page tells whether another page follows.
    let limit = i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX);
    // Reading the cursor's position first keeps the page complete even if that account is
    // deleted before the page is read.
    let position: Option<jiff_sqlx::Timestamp> = match after {
        Some(after) => {
            let created: Option<jiff_sqlx::Timestamp> =
                sqlx::query_scalar("SELECT created_at FROM users WHERE id = $1")
                    .bind(after)
                    .fetch_optional(pool)
                    .await?;
            if created.is_none() {
                return Ok(None);
            }
            created
        }
        None => None,
    };
    let mut query =
        sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id, email, display_name FROM users");
    if let (Some(created), Some(after)) = (position, after) {
        query.push(" WHERE (created_at, id) < (");
        query
            .push_bind(created)
            .push(", ")
            .push_bind(after)
            .push(")");
    }
    query.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    let rows = query.push_bind(limit).build().fetch_all(pool).await?;
    let has_more = rows.len() > PAGE_SIZE;
    let users: Vec<UserSummary> = rows
        .into_iter()
        .take(PAGE_SIZE)
        .map(|row| UserSummary {
            id: row.get::<Uuid, _>("id").to_string(),
            email: row.get("email"),
            display_name: row.get("display_name"),
        })
        .collect();
    let next_cursor = if has_more {
        users.last().map(|user| user.id.clone())
    } else {
        None
    };
    Ok(Some(UserPage { users, next_cursor }))
}

/// Reads profile metadata and conditionally exposes login history to platform administrators.
async fn fetch_user_detail(
    pool: &PgPool,
    user_id: Uuid,
    include_login: bool,
) -> Result<Option<UserDetail>, sqlx::Error> {
    let query = r#"
        SELECT
            u.id::text AS id,
            u.email,
            u.display_name,
            u.locale,
            r.role,
            to_char(u.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
            to_char(u.updated_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
            CASE WHEN $2 THEN to_char(u.last_login_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') END AS last_login_at,
            CASE WHEN $2 THEN u.created_at >= u.last_login_tracking_since END AS login_tracking_complete
        FROM users u
        LEFT JOIN user_roles r ON r.user_id = u.id
        WHERE u.id = $1
        LIMIT 1
    "#;
    let row = sqlx::query(query)
        .bind(user_id)
        .bind(include_login)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| UserDetail {
        id: row.get("id"),
        email: row.get("email"),
        display_name: row.get("display_name"),
        locale: row.get("locale"),
        role: row.get("role"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        last_login_at: row.get("last_login_at"),
        login_tracking_complete: row.get("login_tracking_complete"),
    }))
}

/// Fetches one user after verifying that the caller has global user-management read access.
async fn fetch_user_detail_for_principal(
    pool: &PgPool,
    principal: &Principal,
    user_id: Uuid,
) -> Result<Option<UserDetail>, ServiceError> {
    ensure_permission(principal, Permission::Read)?;
    fetch_user_detail(pool, user_id, principal.allows(Permission::InspectTenants))
        .await
        .map_err(ServiceError::Database)
}

async fn update_user_profile(
    pool: &PgPool,
    principal: &Principal,
    user_id: Uuid,
    update: super::me::ProfileUpdate,
) -> Result<Option<UserDetail>, ServiceError> {
    ensure_permission(principal, Permission::Write)?;
    let (update_display_name, display_name) = update.display_name.into_sql();
    let (update_locale, locale) = update.locale.into_sql();
    // What applications and other people see of the account changes with it, so the record is
    // part of the same statement. It keeps who changed which field, not the values.
    let query = r#"
        WITH changed AS (UPDATE users
        SET
            display_name = CASE WHEN $1 THEN $2 ELSE display_name END,
            locale = CASE WHEN $3 THEN $4 ELSE locale END
        WHERE id = $5
        RETURNING
            id::text AS id,
            email,
            display_name,
            locale,
            to_char(created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
            to_char(updated_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        ), recorded AS (
            INSERT INTO user_profile_audit_log
                (actor_id, target_id, display_name_changed, locale_changed)
            SELECT $6, $5, $1, $3 FROM changed
        )
        SELECT * FROM changed
    "#;
    let row = sqlx::query(query)
        .bind(update_display_name)
        .bind(display_name)
        .bind(update_locale)
        .bind(locale)
        .bind(user_id)
        .bind(principal.user_id)
        .fetch_optional(pool)
        .await
        .map_err(ServiceError::Database)?;
    Ok(row.map(|row| UserDetail {
        id: row.get("id"),
        email: row.get("email"),
        display_name: row.get("display_name"),
        locale: row.get("locale"),
        role: None,
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        last_login_at: None,
        login_tracking_complete: None,
    }))
}

/// Deletes only after global delete authorization; dependent history blocks deletion atomically.
/// Foreign-key conflicts disclose no tenant, grant or token identifiers. The caller commits
/// the deletion together with its audit row.
async fn delete_user_record(
    connection: &mut PgConnection,
    principal: &Principal,
    user_id: Uuid,
) -> Result<bool, ServiceError> {
    ensure_permission(principal, Permission::Delete)?;
    // User, then profile, then image, like every other writer. The cascade alone follows the
    // order in which the foreign keys were created, which a dump and restore can change.
    for lock in [
        "SELECT 1 FROM users WHERE id = $1 FOR UPDATE",
        "SELECT 1 FROM user_public_profiles WHERE user_id = $1 FOR UPDATE",
    ] {
        sqlx::query(lock)
            .bind(user_id)
            .execute(&mut *connection)
            .await
            .map_err(ServiceError::Database)?;
    }
    let result = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&mut *connection)
        .await
        .map_err(|error| {
            if error.as_database_error().is_some_and(|database| {
                database.is_foreign_key_violation() || database.code().as_deref() == Some("23001")
            }) {
                ServiceError::Conflict
            } else {
                ServiceError::Database(error)
            }
        })?;
    if result.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query("INSERT INTO user_deletion_audit_log (actor_id, target_id) VALUES ($1, $2)")
        .bind(principal.user_id)
        .bind(user_id)
        .execute(connection)
        .await
        .map_err(ServiceError::Database)?;
    Ok(true)
}

/// Stores the role and its audit row. The caller has authorized the change and commits it.
async fn assign_user_role(
    connection: &mut sqlx::PgConnection,
    principal: &Principal,
    user_id: Uuid,
    role: String,
) -> Result<UserRoleResponse, ServiceError> {
    let target_exists = sqlx::query("SELECT 1 FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(ServiceError::Database)?;
    if target_exists.is_none() {
        return Err(ServiceError::NotFound);
    }

    let role_exists = sqlx::query("SELECT 1 FROM roles WHERE name = $1")
        .bind(&role)
        .fetch_optional(&mut *connection)
        .await
        .map_err(ServiceError::Database)?;
    if role_exists.is_none() {
        return Err(ServiceError::BadRequest("Unknown role."));
    }

    let previous_role = sqlx::query("SELECT role FROM user_roles WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(ServiceError::Database)?
        .map(|row| row.get::<String, _>("role"));

    let row = sqlx::query(
        r#"
        INSERT INTO user_roles (user_id, role, assigned_by, assigned_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (user_id)
        DO UPDATE SET role = EXCLUDED.role, assigned_by = EXCLUDED.assigned_by, assigned_at = NOW()
        RETURNING
            role,
            to_char(assigned_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS assigned_at
        "#,
    )
    .bind(user_id)
    .bind(&role)
    .bind(principal.user_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(ServiceError::Database)?;

    if previous_role.as_deref() != Some(role.as_str()) {
        let _ = sqlx::query(
            r"
            INSERT INTO role_audit_log (actor_id, target_id, previous_role, new_role)
            VALUES ($1, $2, $3, $4)
            ",
        )
        .bind(principal.user_id)
        .bind(user_id)
        .bind(previous_role.as_deref())
        .bind(&role)
        .execute(&mut *connection)
        .await
        .map_err(ServiceError::Database)?;
    }

    Ok(UserRoleResponse {
        id: user_id.to_string(),
        role: row.get("role"),
        assigned_at: row.get("assigned_at"),
    })
}

fn normalize_role(value: &str) -> String {
    value.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{
        ServiceError, UserRoleRequest, UserUpdateRequest, delete_user, delete_user_record,
        fetch_user_detail_for_principal, get_user, list_user_summaries_for_principal, list_users,
        patch_user, set_user_role, update_user_profile,
    };
    use crate::api::{
        AppState,
        handlers::auth::principal::{Permission, Principal},
    };
    use anyhow::{Context as _, Result};
    use axum::{
        Json,
        extract::{Path, Query, State},
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
    };
    use sqlx::postgres::PgPoolOptions;
    use std::sync::Arc;
    use uuid::Uuid;

    fn non_admin_principal() -> Principal {
        Principal {
            session_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            email: "member@example.com".to_string(),
            scopes: Vec::new(),
            session_issued_at_unix: 0,
            session_auth_time_unix: None,
        }
    }

    fn writer_principal() -> Principal {
        Principal {
            session_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            email: "writer@example.com".to_string(),
            scopes: vec!["users:write".to_string()],
            session_issued_at_unix: 0,
            session_auth_time_unix: None,
        }
    }

    fn lazy_pool() -> Result<sqlx::PgPool> {
        PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://postgres@localhost/postgres")
            .map_err(Into::into)
    }

    /// An administrator who signed in an hour ago, seen through the runtime role.
    struct StaleAdmin {
        _postgres: test_support::postgres::PostgresContainer,
        admin: sqlx::PgPool,
        pool: sqlx::PgPool,
        user: Uuid,
        headers: HeaderMap,
        auth: Arc<super::AuthState>,
    }

    async fn stale_admin() -> Result<StaleAdmin> {
        use sha2::{Digest as _, Sha256};
        use test_support::{postgres::PostgresContainer, runtime};

        runtime::ensure_container_runtime()?;
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect(&postgres.admin_dsn_for_db("permesi"))
            .await?;
        let user = Uuid::new_v4();
        let token = format!("retention-session-{}", Uuid::new_v4());
        sqlx::query("INSERT INTO users(id,email,opaque_registration_record,status,email_verified_at) VALUES($1,$2,$3,'active',NOW())")
            .bind(user).bind(format!("retention-{user}@example.test")).bind(vec![1_u8]).execute(&admin).await?;
        sqlx::query("INSERT INTO user_roles(user_id,role) VALUES($1,'admin')")
            .bind(user)
            .execute(&admin)
            .await?;
        sqlx::query("INSERT INTO user_sessions(user_id,session_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL '1 hour')")
            .bind(user).bind(Sha256::digest(token.as_bytes()).to_vec()).execute(&admin).await?;
        let name = format!("delete_test_{}", Uuid::new_v4().simple());
        let password = Uuid::new_v4().simple().to_string();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT permesi_runtime TO {name};"
        )))
        .execute(&admin)
        .await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&format!(
                "postgres://{name}:{password}@127.0.0.1:{}/permesi?sslmode=disable",
                postgres.host_port()
            ))
            .await?;
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("__Host-permesi_session={token}").parse()?,
        );
        let auth = AppState::for_tests(pool.clone())?.auth;
        sqlx::query("UPDATE user_sessions SET created_at=NOW()-INTERVAL '1 hour',auth_time=NOW()-INTERVAL '1 hour'")
            .execute(&admin)
            .await?;
        Ok(StaleAdmin {
            _postgres: postgres,
            admin,
            pool,
            user,
            headers,
            auth,
        })
    }

    /// Applications show the name to other people, so whoever changed it must be on record.
    #[tokio::test]
    async fn profile_change_by_an_administrator_is_recorded() -> Result<()> {
        let f = stale_admin().await?;
        let other = Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,email,opaque_registration_record,status) VALUES($1,'other@example.test',$2,'active')")
            .bind(other).bind(vec![1_u8]).execute(&f.admin).await?;
        for (target, expected) in [
            (other, StatusCode::OK),
            (Uuid::new_v4(), StatusCode::NOT_FOUND),
        ] {
            let update = serde_json::from_value(serde_json::json!({"display_name":"New name"}))?;
            let reply = patch_user(
                f.headers.clone(),
                Path(target.to_string()),
                State(f.pool.clone()),
                Json(update),
            )
            .await
            .into_response();
            assert_eq!(reply.status(), expected);
        }
        let recorded: Vec<(Uuid, Uuid, bool, bool)> = sqlx::query_as(
            "SELECT actor_id,target_id,display_name_changed,locale_changed FROM user_profile_audit_log",
        )
        .fetch_all(&f.admin)
        .await?;
        assert_eq!(recorded, [(f.user, other, true, false)]);
        Ok(())
    }

    /// A role can carry the right to delete, so a stale session must not be able to give it.
    #[tokio::test]
    async fn role_assignment_needs_a_recent_sign_in_and_outlives_the_account() -> Result<()> {
        let StaleAdmin {
            _postgres,
            admin,
            pool,
            user,
            headers,
            auth,
        } = stale_admin().await?;
        let other = Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,email,opaque_registration_record,status) VALUES($1,'other@example.test',$2,'active')")
            .bind(other).bind(vec![1_u8]).execute(&admin).await?;
        let promote = || {
            set_user_role(
                headers.clone(),
                Path(other.to_string()),
                State(pool.clone()),
                State(Arc::clone(&auth)),
                Json(UserRoleRequest {
                    role: "admin".to_owned(),
                }),
            )
        };
        let roles = "SELECT count(*) FROM user_roles WHERE user_id=$1";
        let reply = promote().await.into_response();
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "stale sign-in");
        let held: i64 = sqlx::query_scalar(roles)
            .bind(other)
            .fetch_one(&admin)
            .await?;
        assert_eq!(held, 0, "a stale session assigned a role");
        sqlx::query("UPDATE user_sessions SET auth_time=NOW()")
            .execute(&admin)
            .await?;
        let reply = promote().await.into_response();
        assert_eq!(reply.status(), StatusCode::OK);
        // The one who gave the role goes first: the role itself and its record both stay.
        for account in [user, other] {
            sqlx::query("DELETE FROM users WHERE id=$1")
                .bind(account)
                .execute(&admin)
                .await?;
        }
        let recorded: (Uuid, Uuid) =
            sqlx::query_as("SELECT actor_id,target_id FROM role_audit_log")
                .fetch_one(&admin)
                .await?;
        assert_eq!(recorded, (user, other), "the record went with the account");
        Ok(())
    }

    /// Whoever gave a member a role in an organization can go; the member keeps the role.
    #[tokio::test]
    async fn organization_role_outlives_the_account_that_gave_it() -> Result<()> {
        let f = stale_admin().await?;
        let (owner, org) = (Uuid::new_v4(), Uuid::new_v4());
        for (statement, first, second) in [
            (
                "INSERT INTO users(id,email,opaque_registration_record,status) SELECT $1,'owner@example.test','\\x01','active' WHERE $2::uuid IS NOT NULL",
                owner,
                org,
            ),
            (
                "INSERT INTO organizations(id,slug,name,created_by) VALUES($2,'acme','Acme',$1)",
                owner,
                org,
            ),
            (
                "INSERT INTO org_memberships(user_id,org_id,status) VALUES($1,$2,'active')",
                owner,
                org,
            ),
            (
                "WITH role AS (INSERT INTO org_roles(org_id,name) VALUES($1,'helper'))
                 SELECT $2::uuid",
                org,
                owner,
            ),
            (
                "INSERT INTO org_member_roles(org_id,user_id,role_name,assigned_by)
                 SELECT org_id,user_id,'helper',$1 FROM org_memberships WHERE org_id=$2",
                f.user,
                org,
            ),
            (
                "DELETE FROM users WHERE id=$1 AND $2::uuid IS NOT NULL",
                f.user,
                org,
            ),
        ] {
            sqlx::query(statement)
                .bind(first)
                .bind(second)
                .execute(&f.admin)
                .await?;
        }
        let kept: Vec<(Uuid, Option<Uuid>)> =
            sqlx::query_as("SELECT user_id,assigned_by FROM org_member_roles")
                .fetch_all(&f.admin)
                .await?;
        assert_eq!(kept, [(owner, None)]);
        Ok(())
    }

    /// Exercises actual PostgreSQL RESTRICT and authorization before the generic HTTP conflict.
    #[tokio::test]
    async fn user_delete_restrict_conflict_is_authorized_and_sanitized() -> Result<()> {
        let StaleAdmin {
            _postgres,
            admin,
            pool,
            user,
            headers,
            auth,
        } = stale_admin().await?;
        sqlx::query("CREATE TABLE public.user_delete_retention_probe(user_id UUID REFERENCES users(id) ON DELETE RESTRICT)").execute(&admin).await?;
        sqlx::query("INSERT INTO user_delete_retention_probe(user_id) VALUES($1)")
            .bind(user)
            .execute(&admin)
            .await?;
        let delete = |headers: HeaderMap| {
            delete_user(
                headers,
                Path(user.to_string()),
                State(pool.clone()),
                State(Arc::clone(&auth)),
            )
        };
        let reply = delete(headers.clone()).await.into_response();
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "stale sign-in");
        sqlx::query("UPDATE user_sessions SET auth_time=NOW()")
            .execute(&admin)
            .await?;
        let reply = delete(headers.clone()).await.into_response();
        assert_eq!(reply.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(reply.into_body(), 1024).await?;
        assert_eq!(body.as_ref(), b"User has dependent records.");
        let intact: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1)")
            .bind(user)
            .fetch_one(&admin)
            .await?;
        assert!(intact, "Failed deletion must preserve the user");
        // A role withdrawn after the request was admitted, but before the deletion, wins.
        let mut downgrade = admin.begin().await?;
        sqlx::query("UPDATE user_roles SET role='member' WHERE user_id=$1")
            .bind(user)
            .execute(&mut *downgrade)
            .await?;
        let (reply, ()) = tokio::join!(delete(headers.clone()), async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(downgrade.commit().await.is_ok());
        });
        assert_eq!(reply.into_response().status(), StatusCode::FORBIDDEN);
        sqlx::query("DELETE FROM user_roles WHERE user_id=$1")
            .bind(user)
            .execute(&admin)
            .await?;
        let reply = delete(headers).await.into_response();
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        pool.close().await;
        admin.close().await;
        Ok(())
    }

    /// A restored database can cascade to the image before the profile, the opposite of the
    /// order an operator removing that image uses.
    #[tokio::test]
    async fn user_delete_waits_for_an_image_removal_whatever_the_cascade_order() -> Result<()> {
        use std::time::Duration;
        use test_support::{postgres::PostgresContainer, runtime};

        runtime::ensure_container_runtime()?;
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let pool = PgPoolOptions::new()
            .max_connections(3)
            .connect(&postgres.admin_dsn_for_db("permesi"))
            .await?;
        // Recreating the profile's foreign key puts it after the image's.
        sqlx::raw_sql(
            "ALTER TABLE user_public_profiles DROP CONSTRAINT user_public_profiles_user_id_fkey;
             ALTER TABLE user_public_profiles ADD CONSTRAINT user_public_profiles_user_id_fkey
                 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;",
        )
        .execute(&pool)
        .await?;
        let user: Uuid = sqlx::query_scalar(
            "INSERT INTO users(email,opaque_registration_record,status)
             VALUES('restored@example.test','\\x01','active') RETURNING id",
        )
        .fetch_one(&pool)
        .await?;
        sqlx::query("INSERT INTO user_public_profiles(user_id) VALUES($1)")
            .bind(user)
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO user_avatars(user_id,storage_key_prefix,byte_size_64,byte_size_128,
                byte_size_256,byte_size_512,sha256_etag)
             VALUES($1,'avatars/'||uuidv4()||'/'||uuidv4(),1,1,1,1,repeat('a',64))",
        )
        .bind(user)
        .execute(&pool)
        .await?;

        let mut removal = pool.begin().await?;
        sqlx::query("SELECT 1 FROM user_public_profiles WHERE user_id=$1 FOR UPDATE")
            .bind(user)
            .execute(&mut *removal)
            .await?;
        let mut principal = writer_principal();
        principal.scopes = vec!["users:delete".to_owned()];
        let deleting = {
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut tx = pool.begin().await.map_err(ServiceError::Database)?;
                let deleted = delete_user_record(&mut tx, &principal, user).await?;
                tx.commit().await.map_err(ServiceError::Database)?;
                Ok::<_, ServiceError>(deleted)
            })
        };
        let mut waiting = false;
        for _ in 0..200 {
            waiting = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                 WHERE wait_event_type='Lock' AND datname=current_database())",
            )
            .fetch_one(&pool)
            .await?;
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(waiting, "the deletion never waited");
        let removed = sqlx::query("DELETE FROM user_avatars WHERE user_id=$1")
            .bind(user)
            .execute(&mut *removal)
            .await?;
        assert_eq!(removed.rows_affected(), 1);
        removal.commit().await?;
        assert!(matches!(deleting.await?, Ok(true)));
        let audited: Vec<Uuid> =
            sqlx::query_scalar("SELECT target_id FROM user_deletion_audit_log")
                .fetch_all(&pool)
                .await?;
        assert_eq!(audited, [user]);
        Ok(())
    }

    #[tokio::test]
    async fn list_users_requires_auth() -> Result<()> {
        let response = list_users(
            HeaderMap::new(),
            State(lazy_pool()?),
            Query(super::UserListQuery::default()),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    /// Many accounts share one creation time here, which is where a careless order repeats
    /// or drops rows between pages.
    #[tokio::test]
    async fn list_users_traverses_every_account_once_in_bounded_pages() -> Result<()> {
        use test_support::{postgres::PostgresContainer, runtime};

        runtime::ensure_container_runtime()?;
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&postgres.admin_dsn_for_db("permesi"))
            .await?;
        let add = |from: i32, to: i32| {
            sqlx::query(
                "INSERT INTO users(email,opaque_registration_record,status,created_at)
                 SELECT 'page-'||n||'@example.test','\\x01','active',
                        TIMESTAMPTZ '2026-01-01'+(n/40)*INTERVAL '1 day'
                 FROM generate_series($1,$2) n",
            )
            .bind(from)
            .bind(to)
        };
        add(1, 120).execute(&pool).await?;
        let expected: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM users ORDER BY created_at DESC, id DESC")
                .fetch_all(&pool)
                .await?;
        let page = async |after: Option<Uuid>| {
            list_user_summaries_for_principal(&pool, &writer_principal(), after)
                .await
                .map_err(|_| anyhow::anyhow!("listing failed"))
        };

        let (mut seen, mut sizes, mut after) = (Vec::new(), Vec::new(), None);
        loop {
            let current = page(after).await?.context("the cursor must be known")?;
            sizes.push(current.users.len());
            for user in &current.users {
                seen.push(Uuid::parse_str(&user.id)?);
            }
            // Newer accounts that arrive during a traversal do not shift the older pages.
            add(
                1000 + i32::try_from(seen.len())?,
                1005 + i32::try_from(seen.len())?,
            )
            .execute(&pool)
            .await?;
            let Some(next) = current.next_cursor else {
                break;
            };
            after = Some(Uuid::parse_str(&next)?);
        }
        assert_eq!(sizes, [50, 50, 20]);
        assert_eq!(seen, expected);

        let gone = expected.first().copied().context("expected an account")?;
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(gone)
            .execute(&pool)
            .await?;
        assert!(page(Some(gone)).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn get_user_requires_auth() -> Result<()> {
        let response = get_user(
            Path(Uuid::new_v4().to_string()),
            HeaderMap::new(),
            State(lazy_pool()?),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn patch_user_requires_auth() -> Result<()> {
        let response = patch_user(
            HeaderMap::new(),
            Path(Uuid::new_v4().to_string()),
            State(lazy_pool()?),
            Json(UserUpdateRequest {
                display_name: Some("Example".to_string()),
                locale: None,
            }),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn delete_user_requires_auth() -> Result<()> {
        let response = delete_user(
            HeaderMap::new(),
            Path(Uuid::new_v4().to_string()),
            State(lazy_pool()?),
            State(AppState::for_tests(lazy_pool()?)?.auth),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn set_user_role_requires_auth() -> Result<()> {
        let response = set_user_role(
            HeaderMap::new(),
            Path(Uuid::new_v4().to_string()),
            State(lazy_pool()?),
            State(AppState::for_tests(lazy_pool()?)?.auth),
            Json(UserRoleRequest {
                role: "admin".to_string(),
            }),
        )
        .await
        .into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        Ok(())
    }

    #[tokio::test]
    async fn update_user_profile_forbids_non_admin() -> Result<()> {
        let update =
            crate::api::handlers::me::parse_profile_fields(Some("Example".to_string()), None)
                .map_err(anyhow::Error::msg)?;
        let result = update_user_profile(
            &lazy_pool()?,
            &non_admin_principal(),
            Uuid::new_v4(),
            update,
        )
        .await;

        assert!(matches!(result, Err(ServiceError::Forbidden)));
        Ok(())
    }

    #[test]
    fn ensure_permission_forbids_role_assignment_for_non_admin() {
        assert!(matches!(
            super::ensure_permission(&non_admin_principal(), Permission::AssignRole),
            Err(ServiceError::Forbidden)
        ));
    }

    #[tokio::test]
    async fn list_users_forbids_non_admin() -> Result<()> {
        let result = list_user_summaries_for_principal(
            &lazy_pool()?,
            &non_admin_principal(),
            Some(Uuid::new_v4()),
        )
        .await;

        assert!(matches!(result, Err(ServiceError::Forbidden)));
        Ok(())
    }

    #[tokio::test]
    async fn get_user_forbids_non_admin() -> Result<()> {
        let result =
            fetch_user_detail_for_principal(&lazy_pool()?, &non_admin_principal(), Uuid::new_v4())
                .await;

        assert!(matches!(result, Err(ServiceError::Forbidden)));
        Ok(())
    }

    #[test]
    fn ensure_permission_forbids_non_admin() {
        let result = super::ensure_permission(&non_admin_principal(), Permission::Delete);
        assert!(matches!(result, Err(ServiceError::Forbidden)));
    }

    #[test]
    fn ensure_permission_forbids_read_for_non_admin() {
        let result = super::ensure_permission(&non_admin_principal(), Permission::Read);
        assert!(matches!(result, Err(ServiceError::Forbidden)));
    }

    #[test]
    fn ensure_permission_allows_read_for_writer() {
        let result = super::ensure_permission(&writer_principal(), Permission::Read);
        assert!(result.is_ok());
    }
}
