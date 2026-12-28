//! Explicit consent persistence context, shared by authorization and token services.
//!
//! A grant binds one identity to one client and the audience of its application.
//! Composite foreign keys constrain grant scopes to that client's configured scopes
//! in the same application. A database trigger holds the application, client and account and
//! checks that the person may use the application. Revocation is permanent and still works
//! after access was lost; restored access needs new consent.
//! Authorization, code redemption, refresh and `UserInfo` recheck access, lifecycle and consent.
//! A saved grant alone never authorizes a resource.

use crate::api::handlers::auth::Client;
use crate::api::handlers::auth::activity;
use jiff_sqlx::Timestamp;
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Maximum saved-consent records returned on one self-service page.
pub(crate) const GRANT_PAGE_SIZE: usize = 50;

/// User-visible consent metadata; internal permissions stay private.
#[derive(Debug)]
pub(crate) struct SavedGrant {
    pub id: Uuid,
    pub client_id: Uuid,
    pub client_name: String,
    pub application_name: String,
    pub scopes: Vec<String>,
    pub created_at: Timestamp,
}

/// Lists only the authenticated user's live grants to applications they may use now.
/// A cursor is resolved within the same user, and an extra row signals another page.
pub(crate) async fn list_user_grants(
    pool: &PgPool,
    user_id: Uuid,
    after: Option<Uuid>,
) -> Result<Vec<SavedGrant>, sqlx::Error> {
    let query_limit = i64::try_from(GRANT_PAGE_SIZE + 1)
        .map_err(|_| sqlx::Error::Protocol("Invalid saved-grant page size.".to_string()))?;
    let rows = sqlx::query(
        "SELECT g.id,c.client_id,c.name AS client_name,a.name AS application_name,g.created_at,
                ARRAY(SELECT s.name FROM oauth_grant_scopes gs
                      JOIN oauth_scopes s ON s.id=gs.scope_id AND s.application_id=g.application_id
                      WHERE gs.grant_id=g.id ORDER BY s.name) AS scopes
         FROM oauth_grants g
         JOIN oauth_clients c ON c.id=g.client_id AND c.application_id=g.application_id
         JOIN applications a ON a.id=g.application_id
         LEFT JOIN oauth_grants cursor ON cursor.id=$2 AND cursor.user_id=g.user_id
         WHERE g.user_id=$1 AND g.revoked_at IS NULL AND c.deleted_at IS NULL
           AND c.disabled_at IS NULL AND application_access_allowed(g.application_id,g.user_id)
           AND ($2::uuid IS NULL OR (cursor.id IS NOT NULL AND
                (g.created_at,g.id)<(cursor.created_at,cursor.id)))
         ORDER BY g.created_at DESC,g.id DESC LIMIT $3",
    )
    .bind(user_id)
    .bind(after)
    .bind(query_limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(SavedGrant {
                id: row.try_get("id")?,
                client_id: row.try_get("client_id")?,
                client_name: row.try_get("client_name")?,
                application_name: row.try_get("application_name")?,
                scopes: row.try_get("scopes")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
}

/// Permanently revokes only the current user's grant and its refresh families. Redemption and refresh
/// recheck this row under a PostgreSQL share lock, so no later transaction can
/// mint new authority from it after this update commits.
pub(crate) async fn revoke_user_grant(
    pool: &PgPool,
    user_id: Uuid,
    grant_id: Uuid,
    client: &Client,
) -> Result<bool, sqlx::Error> {
    let mut tx = service_utils::database::begin(pool).await?;
    // The ownership check is part of both statements. Families go first, as everywhere.
    sqlx::query(
        "WITH live AS MATERIALIZED (SELECT id FROM oauth_refresh_families
             WHERE grant_id=$1 AND user_id=$2 AND revoked_at IS NULL ORDER BY id LIMIT $3 FOR UPDATE)
         UPDATE oauth_refresh_families SET revoked_at=clock_timestamp(),
             revocation_reason='authority' WHERE id IN (SELECT id FROM live)",
    )
    .bind(grant_id)
    .bind(user_id)
    .bind(super::tokens::MARKED_FAMILIES)
    .execute(&mut *tx)
    .await?;
    let application: Option<Uuid> = sqlx::query_scalar(
        "UPDATE oauth_grants SET revoked_at=clock_timestamp()
         WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL
         RETURNING application_id",
    )
    .bind(grant_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if application.is_some() {
        activity::app_access_revoked(&mut tx, user_id, activity::Cause::User, application, client)
            .await;
    }
    tx.commit().await?;
    Ok(application.is_some())
}
