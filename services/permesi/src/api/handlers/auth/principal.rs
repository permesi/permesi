//! Authenticated principal extraction and authorization helpers.
//!
//! This module provides functions to extract and verify the user principal
//! from session cookies, supporting different session kinds
//! (full, bootstrap, challenge).
//!
//! Flow Overview:
//! 1) Resolve and validate the session cookie.
//! 2) Load server-side authorization context (`platform_operators`, `user_roles`).
//! 3) Build a deny-by-default principal used by handlers for permission decisions.
//!
//! Security boundary:
//! - Role and scope decisions are derived only from server-side database state.
//!   Client input is never trusted for authorization.

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use service_utils::api_error::ApiError;
use sqlx::{PgPool, Row};
use tracing::error;
use uuid::Uuid;

use super::{
    authority_guard::FACTOR_RECENT_AUTH_SECONDS,
    session::{authenticate_session, extract_session_token},
    session_kind::SessionKind,
};

const SCOPE_PLATFORM_ADMIN: &str = "platform:admin";
const SCOPE_USERS_WRITE: &str = "users:write";
const SCOPE_USERS_DELETE: &str = "users:delete";
const SCOPE_USERS_ASSIGN_ROLE: &str = "users:assign-role";

/// Authenticated user context derived from the session cookie.
#[derive(Clone, Debug)]
pub struct Principal {
    /// Row ID of the authenticating session (`user_sessions.id` for `require_auth`,
    /// or the corresponding MFA session table for limited bootstrap/challenge guards).
    pub session_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    pub email: String,
    /// Permesi-internal capabilities from trusted server roles; never OAuth delegated scopes.
    pub scopes: Vec<String>,
    /// When this session last proved a password or passkey of the account, or `None` if it never
    /// did, as after signing in with an outside provider and for limited sessions.
    pub session_local_auth_unix: Option<i64>,
}

impl Principal {
    /// Authorizes the first step of a sensitive change: the session proved a password or passkey
    /// of this account within `max_age_seconds`. Without such a proof it is never recent.
    /// The write checks the locked session again.
    #[must_use]
    pub(crate) fn recent_auth_ok(&self, max_age_seconds: i64) -> bool {
        self.session_local_auth_unix.is_some_and(|proved| {
            Timestamp::now().as_second().saturating_sub(proved) <= max_age_seconds
        })
    }
}

/// Asks for the password again before a change, and says so in a way the web app can act on.
/// Nothing was changed.
pub(crate) fn reauthentication_required() -> Response {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "reauthentication_required",
        "Your last sign-in was a while ago. Verify your password before this change.",
    )
    .into_response()
}

/// Whether a full session may start to add a factor. A limited session has no recent proof to
/// renew: the locked session of [`super::authority_guard::Policy::Enrollment`] decides about it,
/// as it does again about a full one.
pub(crate) fn enrollment_needs_password(principal: &Principal, headers: &HeaderMap) -> bool {
    let full = extract_session_token(headers)
        .is_some_and(|token| SessionKind::from_token(&token) == SessionKind::Full);
    full && !principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS)
}

/// Logical permissions available in the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Ability to list and inspect users in global user-management endpoints.
    Read,
    /// Ability to update user profiles.
    Write,
    /// Ability to delete users.
    Delete,
    /// Account suspension/reactivation, restricted to enabled platform operators.
    ManageStatus,
    /// Creating and changing applications, restricted to enabled platform operators.
    ManageApplications,
    /// Entering sign-in providers, restricted to enabled platform operators.
    ManageProviders,
    /// Reading everyone's sign-in activity, restricted to enabled platform operators.
    InspectActivity,
    /// Ability to assign roles to users.
    AssignRole,
}

impl Principal {
    /// Returns `true` if the principal holds the requested permission.
    ///
    /// Authorization is deny-by-default. Only server-issued scopes are trusted.
    /// Account-status management, applications, sign-in providers and activity require platform operator authority;
    /// global user roles do not suffice.
    #[must_use]
    pub fn allows(&self, permission: Permission) -> bool {
        scopes_allow(&self.scopes, permission)
    }
}

/// Maps server-issued scopes to a permission; everything not listed is denied.
fn scopes_allow(scopes: &[String], permission: Permission) -> bool {
    let has = |scope: &str| scopes.iter().any(|value| value == scope);
    has(SCOPE_PLATFORM_ADMIN)
        || match permission {
            Permission::Read => {
                has(SCOPE_USERS_WRITE) || has(SCOPE_USERS_DELETE) || has(SCOPE_USERS_ASSIGN_ROLE)
            }
            Permission::ManageStatus
            | Permission::ManageApplications
            | Permission::ManageProviders
            | Permission::InspectActivity => false,
            Permission::Write => has(SCOPE_USERS_WRITE),
            Permission::Delete => has(SCOPE_USERS_DELETE),
            Permission::AssignRole => has(SCOPE_USERS_ASSIGN_ROLE),
        }
}

/// Whether the user holds `permission` now. Locks the operator designation and global role it
/// comes from until the transaction ends, so a change that commits first wins. Only server
/// records count. The caller must already hold the user lock.
pub(crate) async fn holds_permission(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
    permission: Permission,
) -> Result<bool, sqlx::Error> {
    for lock in [
        "SELECT 1 FROM platform_operators WHERE user_id = $1 FOR SHARE",
        "SELECT 1 FROM user_roles WHERE user_id = $1 FOR SHARE",
    ] {
        sqlx::query(lock)
            .bind(user_id)
            .execute(&mut *connection)
            .await?;
    }
    let scopes = resolve_scopes(connection, user_id).await?;
    Ok(scopes_allow(&scopes, permission))
}

/// Build server-issued scopes for a user from trusted role/operator records.
///
/// This function never reads client-provided claims. Unknown roles map to no scopes.
async fn resolve_scopes(
    executor: impl sqlx::PgExecutor<'_>,
    user_id: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    let row = sqlx::query(
        r"
        SELECT
            EXISTS (
                SELECT 1
                FROM platform_operators
                WHERE user_id = $1 AND enabled = TRUE
            ) AS is_operator,
            (
                SELECT role
                FROM user_roles
                WHERE user_id = $1
                LIMIT 1
            ) AS role
        ",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await?;

    let mut scopes = Vec::new();
    if row.get::<bool, _>("is_operator") {
        add_scope(&mut scopes, SCOPE_PLATFORM_ADMIN);
    }

    let role = row.get::<Option<String>, _>("role");
    match role.as_deref() {
        Some("owner" | "admin") => {
            add_scope(&mut scopes, SCOPE_USERS_WRITE);
            add_scope(&mut scopes, SCOPE_USERS_DELETE);
            add_scope(&mut scopes, SCOPE_USERS_ASSIGN_ROLE);
        }
        Some("editor") => {
            add_scope(&mut scopes, SCOPE_USERS_WRITE);
        }
        _ => {}
    }

    Ok(scopes)
}

fn add_scope(scopes: &mut Vec<String>, scope: &str) {
    if !scopes.iter().any(|existing| existing == scope) {
        scopes.push(scope.to_string());
    }
}

/// Resolve a session cookie into a principal, or return 401 for missing sessions.
pub async fn require_auth(headers: &HeaderMap, pool: &PgPool) -> Result<Principal, StatusCode> {
    match authenticate_session(headers, pool).await {
        Ok(Some(record)) => {
            if record.kind != SessionKind::Full {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let scopes = resolve_scopes(pool, record.user_id).await.map_err(|err| {
                error!("Failed to resolve principal scopes: {err}");
                StatusCode::SERVICE_UNAVAILABLE
            })?;
            Ok(Principal {
                session_id: record.session_id,
                scopes,
                user_id: record.user_id,
                email: record.email,
                session_local_auth_unix: record.local_auth_unix,
            })
        }
        Ok(None) => Err(StatusCode::UNAUTHORIZED),
        Err(status) => Err(status),
    }
}

/// Require either a full session or an MFA bootstrap session.
pub async fn require_any_auth(headers: &HeaderMap, pool: &PgPool) -> Result<Principal, StatusCode> {
    match authenticate_session(headers, pool).await {
        Ok(Some(record)) => {
            if record.kind != SessionKind::Full && record.kind != SessionKind::MfaBootstrap {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let scopes = resolve_scopes(pool, record.user_id).await.map_err(|err| {
                error!("Failed to resolve principal scopes: {err}");
                StatusCode::SERVICE_UNAVAILABLE
            })?;
            Ok(Principal {
                session_id: record.session_id,
                scopes,
                user_id: record.user_id,
                email: record.email,
                session_local_auth_unix: record.local_auth_unix,
            })
        }
        Ok(None) => Err(StatusCode::UNAUTHORIZED),
        Err(status) => Err(status),
    }
}

/// Require an MFA challenge session to complete recovery or factor verification.
///
/// Only sessions tagged as `mfa_challenge` are accepted.
pub async fn require_mfa_challenge(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<Principal, StatusCode> {
    match authenticate_session(headers, pool).await {
        Ok(Some(record)) => {
            if record.kind != SessionKind::MfaChallenge {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let scopes = resolve_scopes(pool, record.user_id).await.map_err(|err| {
                error!("Failed to resolve principal scopes: {err}");
                StatusCode::SERVICE_UNAVAILABLE
            })?;
            Ok(Principal {
                session_id: record.session_id,
                scopes,
                user_id: record.user_id,
                email: record.email,
                session_local_auth_unix: record.local_auth_unix,
            })
        }
        Ok(None) => Err(StatusCode::UNAUTHORIZED),
        Err(status) => Err(status),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Permission, Principal, SCOPE_PLATFORM_ADMIN, SCOPE_USERS_ASSIGN_ROLE, SCOPE_USERS_DELETE,
        SCOPE_USERS_WRITE,
    };
    use uuid::Uuid;

    fn principal_with_scopes(scopes: &[&str]) -> Principal {
        Principal {
            session_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            email: "member@example.com".to_string(),
            scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
            session_local_auth_unix: None,
        }
    }

    #[test]
    fn allows_read_for_write_scope() {
        let principal = principal_with_scopes(&[SCOPE_USERS_WRITE]);
        assert!(principal.allows(Permission::Read));
    }

    #[test]
    fn allows_read_for_delete_scope() {
        let principal = principal_with_scopes(&[SCOPE_USERS_DELETE]);
        assert!(principal.allows(Permission::Read));
    }

    #[test]
    fn allows_read_for_assign_scope() {
        let principal = principal_with_scopes(&[SCOPE_USERS_ASSIGN_ROLE]);
        assert!(principal.allows(Permission::Read));
    }

    #[test]
    fn denies_read_without_user_management_scope() {
        let principal = principal_with_scopes(&[]);
        assert!(!principal.allows(Permission::Read));
    }

    #[test]
    fn platform_admin_allows_all_permissions() {
        let principal = principal_with_scopes(&[SCOPE_PLATFORM_ADMIN]);
        assert!(principal.allows(Permission::Read));
        assert!(principal.allows(Permission::Write));
        assert!(principal.allows(Permission::Delete));
        assert!(principal.allows(Permission::AssignRole));
        assert!(principal.allows(Permission::ManageStatus));
        assert!(principal.allows(Permission::ManageApplications));
        assert!(principal.allows(Permission::InspectActivity));
    }

    #[test]
    fn oauth_scope_names_grant_no_internal_permissions() {
        let principal =
            principal_with_scopes(&["openid", "profile", "email", "jobs:read", "runs:execute"]);
        for permission in [
            Permission::Read,
            Permission::Write,
            Permission::Delete,
            Permission::AssignRole,
            Permission::ManageStatus,
            Permission::ManageApplications,
            Permission::InspectActivity,
        ] {
            assert!(!principal.allows(permission));
        }
    }

    /// User-management scopes grant neither application management nor sign-in activity access.
    #[test]
    fn user_management_scopes_grant_neither_application_management_nor_activity_access() {
        for scopes in [
            vec![],
            vec![SCOPE_USERS_WRITE],
            vec![SCOPE_USERS_DELETE],
            vec![SCOPE_USERS_ASSIGN_ROLE],
        ] {
            assert!(!principal_with_scopes(&scopes).allows(Permission::ManageApplications));
            assert!(!principal_with_scopes(&scopes).allows(Permission::InspectActivity));
        }
    }
}
