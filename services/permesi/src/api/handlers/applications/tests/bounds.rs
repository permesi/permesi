//! Listings, stored values and request bodies stay bounded however much is created.

use super::*;
use std::collections::BTreeSet;

impl Fixture {
    async fn get(&self, path: &str, token: &str) -> Result<(StatusCode, Value)> {
        request(&self.router, "GET", path, token, None).await
    }

    /// Adds 60 siblings to every collection, all created in the same instant so that only
    /// the ID tells them apart.
    async fn crowd(&self) -> Result<()> {
        for (sql, parent) in [
            (
                "INSERT INTO applications (name,access,issuer,created_by,created_at) SELECT 'Crowd '||n,'everyone','https://issuer.example',$1,now() FROM generate_series(1,60) n",
                self.owner,
            ),
            (
                "WITH u AS (INSERT INTO users (email,opaque_registration_record,status) SELECT 'crowd'||n||'@example.com','x','active' FROM generate_series(1,61) n RETURNING id) INSERT INTO application_users (application_id,user_id,status,assigned_by,created_at) SELECT $1,id,'allowed',id,now() FROM u",
                self.application,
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
async fn walk(f: &Fixture, path: &str, key: &str) -> Result<BTreeSet<Uuid>> {
    let mut seen = BTreeSet::new();
    let mut next = path.to_owned();
    for _ in 0..5 {
        let (status, page) = f.get(&next, &f.token).await?;
        assert_eq!(status, StatusCode::OK, "{next}: {page}");
        assert!(items(&page)?.len() <= 50, "{path} returned too many rows");
        for item in items(&page)? {
            assert!(seen.insert(id(item, key)?), "{path} repeated a row");
        }
        let Some(cursor) = page.get("next_cursor").and_then(Value::as_str) else {
            return Ok(seen);
        };
        next = format!("{path}?after={cursor}");
    }
    anyhow::bail!("{path} never reached its last page")
}

#[tokio::test]
async fn listings_are_paged_and_every_row_stays_reachable() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    f.client("original").await?;
    f.crowd().await?;
    for (path, key) in [
        ("/v1/applications".to_owned(), "id"),
        (format!("{}/users", f.base), "user_id"),
        (format!("{}/clients", f.base), "client_id"),
    ] {
        assert_eq!(walk(&f, &path, key).await?.len(), 61, "{path}");
        assert_eq!(f.get(&path, "none").await?.0, StatusCode::UNAUTHORIZED);
    }
    // The oldest application sits on the second page; its own address must not depend on that.
    let (status, body) = f.get(&f.base, &f.token).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(id(&body, "id")?, f.application);
    Ok(())
}

/// A cursor from another application or a deleted row answers like one that never existed.
#[tokio::test]
async fn cursors_answer_alike_for_foreign_deleted_and_unknown_rows() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let other = insert_application(&f.db.pool, f.owner, "Other").await?;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (application_id,name,client_type) VALUES ($1,'Foreign','public') RETURNING client_id",
    )
    .bind(other)
    .fetch_one(&f.db.pool)
    .await?;
    sqlx::query("INSERT INTO application_users (application_id,user_id,status,assigned_by) VALUES ($1,$2,'allowed',$2)")
        .bind(other)
        .bind(f.owner)
        .execute(&f.db.pool)
        .await?;
    let deleted = insert_application(&f.db.pool, f.owner, "Gone").await?;
    sqlx::query("UPDATE applications SET disabled_at=now(),deleted_at=now() WHERE id=$1")
        .bind(deleted)
        .execute(&f.db.pool)
        .await?;
    for (path, row) in [
        ("/v1/applications".to_owned(), deleted),
        (format!("{}/users", f.base), f.owner),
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
    let (status, _) = request(
        &f.router,
        "POST",
        "/v1/applications",
        &f.token,
        Some(payload),
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}
