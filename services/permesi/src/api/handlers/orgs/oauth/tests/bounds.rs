//! Listings, stored values and request bodies stay bounded however much one tenant creates.

use super::*;
use std::collections::BTreeSet;

const PROJECT: &str = "/v1/orgs/oauth-org/projects/project";

impl Fixture {
    async fn get(&self, path: &str, token: &str) -> Result<(StatusCode, Value)> {
        request(&self.router, "GET", path, token, None).await
    }

    /// Adds 60 siblings to every collection, all created in the same instant so that only
    /// the ID tells them apart.
    async fn crowd(&self) -> Result<()> {
        for (sql, parent) in [
            (
                "WITH o AS (INSERT INTO organizations (slug,name,created_by,created_at) SELECT 'crowd-'||n,'Crowd '||n,$1,now() FROM generate_series(1,60) n RETURNING id) INSERT INTO org_memberships (org_id,user_id,status) SELECT id,$1,'active' FROM o",
                self.owner,
            ),
            (
                "INSERT INTO projects (org_id,slug,name,created_at) SELECT $1,'crowd-'||n,'Crowd '||n,now() FROM generate_series(1,60) n",
                self.org,
            ),
            (
                "INSERT INTO environments (project_id,slug,name,created_at) SELECT $1,'crowd-'||n,'Crowd '||n,now() FROM generate_series(1,60) n",
                self.project,
            ),
            (
                "INSERT INTO applications (environment_id,name,created_at) SELECT $1,'Crowd '||n,now() FROM generate_series(1,60) n",
                self.environment,
            ),
            (
                "INSERT INTO oauth_clients (application_id,name,client_type,created_at) SELECT $1,'Crowd '||n,'public',now() FROM generate_series(1,60) n",
                self.application,
            ),
        ] {
            sqlx::query(sql).bind(parent).execute(&self.db.pool).await?;
        }
        Ok(())
    }
}

fn items(page: &Value) -> Result<&Vec<Value>> {
    page.get("items").and_then(Value::as_array).context("items")
}

/// Walks a whole listing and returns the distinct IDs, failing on an oversized page, a
/// repeated row or a cursor that never ends.
async fn walk(f: &Fixture, path: &str) -> Result<BTreeSet<Uuid>> {
    let mut seen = BTreeSet::new();
    let mut next = path.to_owned();
    for _ in 0..5 {
        let (status, page) = f.get(&next, &f.token).await?;
        assert_eq!(status, StatusCode::OK, "{next}: {page}");
        assert!(items(&page)?.len() <= 50, "{path} returned too many rows");
        for item in items(&page)? {
            assert!(seen.insert(id(item, "id")?), "{path} repeated a row");
        }
        let Some(cursor) = page.get("next_cursor").and_then(Value::as_str) else {
            return Ok(seen);
        };
        next = format!("{path}?after={cursor}");
    }
    anyhow::bail!("{path} never reached its last page")
}

#[tokio::test]
async fn tenant_listings_are_paged_and_every_row_stays_reachable() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    f.client("original").await?;
    f.crowd().await?;
    let clients = format!("{}/clients", f.base);
    for path in [
        "/v1/orgs",
        "/v1/orgs/oauth-org/projects",
        &format!("{PROJECT}/envs"),
        &format!("{PROJECT}/envs/prod/apps"),
        &clients,
    ] {
        assert_eq!(walk(&f, path).await?.len(), 61, "{path}");
    }

    // The oldest rows sit on the second page; their own address must not depend on that.
    let app = format!("{PROJECT}/envs/prod/apps/{}", f.application);
    for (path, expected) in [
        (PROJECT.to_owned(), f.project),
        (format!("{PROJECT}/envs/prod"), f.environment),
        (app.clone(), f.application),
    ] {
        let (status, body) = f.get(&path, &f.token).await?;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(id(&body, "id")?, expected);
    }

    let outsider = insert_active_user(&f.db.pool, "outsider@example.com").await?;
    let outsider = insert_session(&f.db.pool, outsider).await?;
    for path in [
        PROJECT,
        &format!("{PROJECT}/envs/prod"),
        &app,
        "/v1/orgs/oauth-org/projects",
        &clients,
    ] {
        assert_eq!(f.get(path, &outsider).await?.0, StatusCode::NOT_FOUND);
        assert_eq!(f.get(path, "none").await?.0, StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

/// A cursor naming a row the caller cannot list must not reveal that the row exists.
#[tokio::test]
async fn tenant_cursors_answer_alike_for_foreign_deleted_and_unknown_rows() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let stranger = insert_active_user(&f.db.pool, "stranger@example.com").await?;
    let foreign: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (slug,name,created_by) VALUES ('foreign','Foreign',$1) RETURNING id",
    )
    .bind(stranger)
    .fetch_one(&f.db.pool)
    .await?;
    let (project, environment, application) = insert_application(&f.db.pool, foreign).await?;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (application_id,name,client_type) VALUES ($1,'Foreign','public') RETURNING client_id",
    )
    .bind(application)
    .fetch_one(&f.db.pool)
    .await?;
    let deleted: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (org_id,slug,name,deleted_at) VALUES ($1,'gone','Gone',now()) RETURNING id",
    )
    .bind(f.org)
    .fetch_one(&f.db.pool)
    .await?;
    for (path, row) in [
        ("/v1/orgs".to_owned(), foreign),
        ("/v1/orgs/oauth-org/projects".to_owned(), project),
        ("/v1/orgs/oauth-org/projects".to_owned(), deleted),
        (format!("{PROJECT}/envs"), environment),
        (format!("{PROJECT}/envs/prod/apps"), application),
        (format!("{}/clients", f.base), client),
    ] {
        let known = f.get(&format!("{path}?after={row}"), &f.token).await?;
        let unknown = f
            .get(&format!("{path}?after={}", Uuid::new_v4()), &f.token)
            .await?;
        assert_eq!(known.0, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(known, unknown, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn oauth_configuration_is_capped_per_client_and_application() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("capped").await?;
    let client = id(&client, "client_id")?;
    // The longest allow-list the rules permit has to fit through the request limit.
    let redirect = |index: usize| {
        let start = format!("https://example.com/{index}/");
        format!("{start}{}", "a".repeat(2048 - start.len()))
    };
    for (count, expected) in [(100, StatusCode::OK), (101, StatusCode::BAD_REQUEST)] {
        let uris = (0..count).map(redirect).collect::<Vec<_>>();
        let (status, body) = f
            .call(
                "PUT",
                &format!("/clients/{client}/redirect-uris"),
                &f.token,
                Some(json!({"redirect_uris": uris})),
            )
            .await?;
        assert_eq!(status, expected, "{count} redirect URIs: {body}");
    }
    let scopes = (0..101)
        .map(|n| format!("jobs{n}:read"))
        .collect::<Vec<_>>();
    let (status, body) = f
        .call(
            "PUT",
            &format!("/clients/{client}/scopes"),
            &f.token,
            Some(json!({"scopes": scopes})),
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("At most 100"), "{body}");

    sqlx::query("INSERT INTO oauth_scopes (application_id,name,kind) SELECT $1,'crowd'||n||':read','application' FROM generate_series(1,99) n")
        .bind(f.application)
        .execute(&f.db.pool)
        .await?;
    for (name, expected) in [
        ("last:read", StatusCode::CREATED),
        ("excess:read", StatusCode::BAD_REQUEST),
    ] {
        let payload = json!({"name": name, "description": ""});
        let (status, body) = f.call("POST", "/scopes", &f.token, Some(payload)).await?;
        assert_eq!(status, expected, "{name}: {body}");
    }
    Ok(())
}

#[tokio::test]
async fn json_bodies_above_the_shared_limit_are_refused_unread() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let payload = json!({"name": "a".repeat(256 * 1024)});
    let (status, _) = request(&f.router, "POST", "/v1/orgs", &f.token, Some(payload)).await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}

/// Names saved before the limit existed are shortened when the schema is applied again, stay
/// distinct where they must be, and leave their rows usable.
#[tokio::test]
async fn schema_reapplication_shortens_old_names_without_blocking_their_rows() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    for table in ["organizations", "projects", "environments", "applications"] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE {table} DROP CONSTRAINT {table}_name_bounds_check"
        )))
        .execute(&f.db.pool)
        .await?;
    }
    sqlx::query("INSERT INTO applications (environment_id,name) SELECT $1, repeat('x',5000)||n FROM generate_series(1,2) n")
        .bind(f.environment)
        .execute(&f.db.pool)
        .await?;
    sqlx::query("UPDATE projects SET name=E'two\\nlines' WHERE id=$1")
        .bind(f.project)
        .execute(&f.db.pool)
        .await?;
    let mut connection = f.db.pool.acquire().await?;
    let schema = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../db/sql/02_permesi.sql"
    ));
    test_support::sql::execute_script(&mut connection, "02_permesi.sql", schema).await?;
    drop(connection);

    let names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM applications WHERE environment_id=$1")
            .bind(f.environment)
            .fetch_all(&f.db.pool)
            .await?;
    assert_eq!(names.len(), 3);
    assert_eq!(names.iter().collect::<BTreeSet<_>>().len(), 3);
    assert!(names.iter().all(|name| name.chars().count() <= 255));
    assert!(names.contains(&"Application".to_owned()));
    let project: String = sqlx::query_scalar("SELECT name FROM projects WHERE id=$1")
        .bind(f.project)
        .fetch_one(&f.db.pool)
        .await?;
    assert!(project.starts_with("two lines "), "{project}");
    let refused = sqlx::query("UPDATE projects SET name=repeat('x',256) WHERE id=$1")
        .bind(f.project)
        .execute(&f.db.pool)
        .await;
    assert!(refused.is_err());
    Ok(())
}
