//! Bounded reads of the four tenant collections for active organization members.
//!
//! Every collection grows without a count limit, so a listing returns [`PAGE_SIZE`] rows and
//! the position to continue from. Order is creation time and then ID, newest first, because
//! rows created together share a time. A cursor counts only inside the caller's own
//! collection: a foreign, deleted or unknown ID gets one and the same refusal.
//!
//! Callers resolve the parent for the authenticated member first; the organization
//! collection checks the membership itself.

use sqlx::{PgPool, Postgres, QueryBuilder, Row, postgres::PgRow};
use uuid::Uuid;

use super::super::types::{
    ApplicationResponse, EnvironmentResponse, OrgResponse, Page, ProjectResponse,
};

const PAGE_SIZE: usize = 50;

/// Fixed SQL of one collection. The parent ID is bound right after `source`; no caller
/// value ever becomes part of the text.
pub(in super::super) struct Collection<T> {
    columns: &'static str,
    source: &'static str,
    read: fn(&PgRow) -> Result<T, sqlx::Error>,
}

/// Organizations of one active member; the parent is the user ID.
pub(in super::super) const ORGANIZATIONS: Collection<OrgResponse> = Collection {
    columns: "r.slug, r.name",
    source: "organizations r JOIN org_memberships m ON m.org_id = r.id
             WHERE r.deleted_at IS NULL AND m.status = 'active' AND m.user_id = ",
    read: |row| {
        Ok(OrgResponse {
            id: row.try_get("id_text")?,
            slug: row.try_get("slug")?,
            name: row.try_get("name")?,
            created_at: row.try_get("created_text")?,
        })
    },
};

pub(in super::super) const PROJECTS: Collection<ProjectResponse> = Collection {
    columns: "r.slug, r.name",
    source: "projects r WHERE r.deleted_at IS NULL AND r.org_id = ",
    read: |row| {
        Ok(ProjectResponse {
            id: row.try_get("id_text")?,
            slug: row.try_get("slug")?,
            name: row.try_get("name")?,
            created_at: row.try_get("created_text")?,
        })
    },
};

pub(in super::super) const ENVIRONMENTS: Collection<EnvironmentResponse> = Collection {
    columns: "r.slug, r.name, r.tier::text AS tier",
    source: "environments r WHERE r.deleted_at IS NULL AND r.project_id = ",
    read: |row| {
        Ok(EnvironmentResponse {
            id: row.try_get("id_text")?,
            slug: row.try_get("slug")?,
            name: row.try_get("name")?,
            tier: row.try_get("tier")?,
            created_at: row.try_get("created_text")?,
        })
    },
};

pub(in super::super) const APPLICATIONS: Collection<ApplicationResponse> = Collection {
    columns: "r.name",
    source: "applications r WHERE r.deleted_at IS NULL AND r.environment_id = ",
    read: |row| {
        Ok(ApplicationResponse {
            id: row.try_get("id_text")?,
            name: row.try_get("name")?,
            created_at: row.try_get("created_text")?,
        })
    },
};

/// Names one row of a collection.
pub(in super::super) enum Selector<'a> {
    Slug(&'a str),
    Id(Uuid),
}

impl<T> Collection<T> {
    fn select(&self, parent: Uuid) -> QueryBuilder<Postgres> {
        let mut query = QueryBuilder::new("SELECT r.id::text AS id_text, ");
        query
            .push(self.columns)
            .push(
                r#", to_char(r.created_at AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_text FROM "#,
            )
            .push(self.source)
            .push_bind(parent);
        query
    }

    /// Reads one active row of the parent.
    pub(in super::super) async fn find(
        &self,
        pool: &PgPool,
        parent: Uuid,
        selector: Selector<'_>,
    ) -> Result<Option<T>, sqlx::Error> {
        let mut query = self.select(parent);
        match selector {
            Selector::Slug(slug) => query.push(" AND r.slug = ").push_bind(slug.to_owned()),
            Selector::Id(id) => query.push(" AND r.id = ").push_bind(id),
        };
        query
            .build()
            .fetch_optional(pool)
            .await?
            .as_ref()
            .map(self.read)
            .transpose()
    }

    /// Reads one page after the row `after`; `None` when that is not an active row of this
    /// parent.
    pub(in super::super) async fn page(
        &self,
        pool: &PgPool,
        parent: Uuid,
        after: Option<Uuid>,
    ) -> Result<Option<Page<T>>, sqlx::Error> {
        let mut query = self.select(parent);
        if let Some(after) = after {
            let mut anchor = QueryBuilder::<Postgres>::new("SELECT r.created_at FROM ");
            anchor
                .push(self.source)
                .push_bind(parent)
                .push(" AND r.id = ")
                .push_bind(after);
            let Some(created) = anchor
                .build_query_scalar::<jiff_sqlx::Timestamp>()
                .fetch_optional(pool)
                .await?
            else {
                return Ok(None);
            };
            query
                .push(" AND (r.created_at, r.id) < (")
                .push_bind(created)
                .push(", ")
                .push_bind(after)
                .push(")");
        }
        query
            .push(" ORDER BY r.created_at DESC, r.id DESC LIMIT ")
            .push_bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX));
        let rows = query.build().fetch_all(pool).await?;
        let next_cursor = if rows.len() > PAGE_SIZE {
            rows.get(PAGE_SIZE - 1)
                .map(|row| row.try_get("id_text"))
                .transpose()?
        } else {
            None
        };
        let items = rows
            .iter()
            .take(PAGE_SIZE)
            .map(self.read)
            .collect::<Result<_, _>>()?;
        Ok(Some(Page { items, next_cursor }))
    }
}
