//! Who is connected follows live consent, once per person and application.

use super::*;
use std::collections::HashSet;

/// The IDs on one page, and its cursor.
async fn page(f: &Fixture, path: &str, field: &str) -> Result<(Vec<Uuid>, Option<String>)> {
    let (status, body) = request(&f.router, "GET", path, &f.token, None).await?;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    let ids = body
        .get("items")
        .and_then(Value::as_array)
        .context("items")?
        .iter()
        .map(|item| id(item, field))
        .collect::<Result<_>>()?;
    let next = body.get("next_cursor").and_then(Value::as_str);
    Ok((ids, next.map(ToOwned::to_owned)))
}

async fn people(f: &Fixture) -> Result<Vec<Uuid>> {
    Ok(page(f, &format!("{}/connections", f.base), "user_id")
        .await?
        .0)
}

async fn applications(f: &Fixture, person: Uuid) -> Result<Vec<Uuid>> {
    let path = format!("/v1/users/{person}/applications");
    Ok(page(f, &path, "application_id").await?.0)
}

#[tokio::test]
async fn connections_show_each_person_and_application_once_while_consent_is_live() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let pool = &f.db.pool;
    let first = id(&f.client("web").await?, "id")?;
    let phone = f.client("phone").await?;
    let second = id(&phone, "id")?;
    let person = insert_active_user(pool, "alice@example.com").await?;
    // Allowed one by one, but never signed in.
    let allowed = insert_active_user(pool, "bob@example.com").await?;
    let entry = Some(json!({"status":"allowed"}));
    let path = format!("/users/{allowed}");
    assert_eq!(
        f.call("PUT", &path, &f.token, entry).await?.0,
        StatusCode::OK
    );
    assert_eq!(people(&f).await?, [] as [Uuid; 0]);

    let oldest = insert_grant(pool, person, first).await?;
    sqlx::query("UPDATE oauth_grants SET created_at='2026-01-02T03:04:05Z' WHERE id=$1")
        .bind(oldest)
        .execute(pool)
        .await?;
    insert_grant(pool, person, second).await?;
    let (_, body) = f.call("GET", "/connections", &f.token, None).await?;
    assert_eq!(
        body,
        json!({"items": [{"user_id": person, "email": "alice@example.com",
            "connected_at": "2026-01-02T03:04:05+00:00"}], "next_cursor": null})
    );
    let path = format!("/v1/users/{person}/applications");
    let (_, body) = request(&f.router, "GET", &path, &f.token, None).await?;
    assert_eq!(
        body,
        json!({"items": [{"application_id": f.application, "name": "Application",
            "connected_at": "2026-01-02T03:04:05+00:00"}], "next_cursor": null})
    );
    assert_eq!(applications(&f, allowed).await?, [] as [Uuid; 0]);

    // One withdrawn consent leaves the other client's; the last one ends the connection.
    sqlx::query("UPDATE oauth_grants SET revoked_at=now() WHERE id=$1")
        .bind(oldest)
        .execute(pool)
        .await?;
    assert_eq!(people(&f).await?, [person]);
    let path = format!("/clients/{}", id(&phone, "client_id")?);
    let paused = Some(json!({"disabled":true}));
    assert_eq!(
        f.call("PATCH", &path, &f.token, paused).await?.0,
        StatusCode::OK
    );
    assert_eq!(people(&f).await?, [] as [Uuid; 0]);
    assert_eq!(applications(&f, person).await?, [] as [Uuid; 0]);

    // Lost access counts at once, before the consent is withdrawn.
    insert_grant(pool, person, first).await?;
    assert_eq!(people(&f).await?, [person]);
    for (access, connected) in [("assigned", false), ("everyone", true)] {
        sqlx::query("UPDATE applications SET access=$2 WHERE id=$1")
            .bind(f.application)
            .bind(access)
            .execute(pool)
            .await?;
        assert_eq!(people(&f).await?.contains(&person), connected, "{access}");
        assert_eq!(
            applications(&f, person).await?.contains(&f.application),
            connected
        );
    }

    // So does a block, for this person only.
    insert_grant(pool, allowed, first).await?;
    let blocked = Some(json!({"status":"blocked"}));
    let path = format!("/users/{person}");
    assert_eq!(
        f.call("PUT", &path, &f.token, blocked).await?.0,
        StatusCode::OK
    );
    assert_eq!(people(&f).await?, [allowed]);
    assert_eq!(applications(&f, person).await?, [] as [Uuid; 0]);
    Ok(())
}

#[tokio::test]
async fn connections_are_read_page_by_page() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let pool = &f.db.pool;
    let clients = [f.client("web").await?, f.client("phone").await?];
    let mut expected = HashSet::new();
    for index in 0..53 {
        let user = insert_active_user(pool, &format!("person{index}@example.com")).await?;
        for client in &clients {
            insert_grant(pool, user, id(client, "id")?).await?;
        }
        expected.insert(user);
    }
    let base = format!("{}/connections", f.base);
    let (mut seen, next) = page(&f, &base, "user_id").await?;
    assert_eq!(seen.len(), 50);
    let cursor = next.context("a second page")?;
    // The person the cursor names may leave in between.
    sqlx::query("UPDATE oauth_grants SET revoked_at=now() WHERE user_id=$1::uuid")
        .bind(&cursor)
        .execute(pool)
        .await?;
    let (rest, next) = page(&f, &format!("{base}?after={cursor}"), "user_id").await?;
    assert_eq!((rest.len(), next), (3, None));
    seen.extend(rest);
    assert_eq!(seen.into_iter().collect::<HashSet<_>>(), expected);

    let mut names = Vec::new();
    for index in 0..51 {
        let name = format!("App {index:02}");
        let application = insert_application(pool, f.owner, &name).await?;
        let client: Uuid = sqlx::query_scalar(
            "INSERT INTO oauth_clients (application_id,name,client_type)
             VALUES ($1,'web','public') RETURNING id",
        )
        .bind(application)
        .fetch_one(pool)
        .await?;
        insert_grant(pool, f.owner, client).await?;
        names.push(application);
    }
    let base = format!("/v1/users/{}/applications", f.owner);
    let (mut seen, next) = page(&f, &base, "application_id").await?;
    let cursor = next.context("a second page")?;
    seen.extend(
        page(&f, &format!("{base}?after={cursor}"), "application_id")
            .await?
            .0,
    );
    assert_eq!(seen, names);
    Ok(())
}

#[tokio::test]
async fn connections_refuse_unknown_targets_and_broken_cursors() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let unknown = Uuid::new_v4();
    let mine = format!("/v1/users/{}/applications", f.owner);
    for (path, status) in [
        (
            format!("/v1/applications/{unknown}/connections"),
            StatusCode::NOT_FOUND,
        ),
        (
            format!("/v1/users/{unknown}/applications"),
            StatusCode::NOT_FOUND,
        ),
        (
            "/v1/users/me/applications".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{}/connections?after=x", f.base),
            StatusCode::BAD_REQUEST,
        ),
        (format!("{mine}?after={unknown}"), StatusCode::BAD_REQUEST),
    ] {
        let answer = request(&f.router, "GET", &path, &f.token, None).await?;
        assert_eq!(answer.0, status, "{path}");
    }
    Ok(())
}
