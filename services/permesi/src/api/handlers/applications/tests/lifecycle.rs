//! Creating, disabling and deleting applications, including requests that race each other.

#![allow(clippy::too_many_lines)]

use super::*;

/// Body of a new application whose first client has the given type.
fn application(name: &str, client_type: &str) -> Value {
    json!({
        "name": name, "access": "assigned",
        "client": {"client_type": client_type, "redirect_uris": ["https://example.com/callback"]},
    })
}

#[tokio::test]
async fn application_creation_saves_a_usable_first_client() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    for client_type in ["confidential", "public"] {
        let body = application(client_type, client_type);
        let (status, created) =
            request(&f.router, "POST", "/v1/applications", &f.token, Some(body)).await?;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let app = created.get("application").context("application")?;
        let app_id = id(app, "id")?;
        assert_eq!(app.get("access"), Some(&json!("assigned")));
        assert_eq!(
            app.get("audience"),
            Some(&json!(format!("{ISSUER}/apps/{app_id}")))
        );
        let client = id(created.get("client").context("client")?, "client_id")?;
        assert!(load_active_client(&f.db.pool, client).await?.is_some());
        let base = format!("/v1/applications/{app_id}/clients/{client}");
        for (suffix, expected) in [
            ("/redirect-uris", json!(["https://example.com/callback"])),
            ("/scopes", json!(["openid"])),
        ] {
            let path = format!("{base}{suffix}");
            let answer = request(&f.router, "GET", &path, &f.token, None).await?;
            assert_eq!(answer, (StatusCode::OK, expected));
        }
        let secret = created.pointer("/credential/client_secret");
        assert_eq!(secret.is_some(), client_type == "confidential");
        if let Some(secret) = secret.and_then(Value::as_str) {
            assert!(credentials::verify(&f.db.pool, client, secret).await?);
            // It appears in this one answer only.
            for path in [base.clone(), format!("{base}/secrets")] {
                let (_, answer) = request(&f.router, "GET", &path, &f.token, None).await?;
                assert!(!answer.to_string().contains(secret));
            }
        }
    }
    Ok(())
}

/// The question who may sign in has no default, and nothing is half saved.
#[tokio::test]
async fn application_creation_refuses_incomplete_input_without_leaving_anything() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let before = authority::configuration(&f.db.pool).await?;
    let mut without_access = application("New", "public");
    without_access
        .as_object_mut()
        .context("object")?
        .remove("access");
    let mut wildcard = application("New", "confidential");
    wildcard
        .get_mut("client")
        .and_then(Value::as_object_mut)
        .context("client")?
        .insert("redirect_uris".into(), json!(["https://*.example.com/"]));
    let mut unknown_scope = application("New", "public");
    unknown_scope
        .get_mut("client")
        .and_then(Value::as_object_mut)
        .context("client")?
        .insert("scopes".into(), json!(["openid", "missing:read"]));
    let mut owner = application("New", "public");
    owner
        .as_object_mut()
        .context("object")?
        .insert("created_by".into(), json!(f.owner));
    for (body, expected) in [
        (without_access, StatusCode::UNPROCESSABLE_ENTITY),
        (owner, StatusCode::UNPROCESSABLE_ENTITY),
        (wildcard, StatusCode::BAD_REQUEST),
        (unknown_scope, StatusCode::BAD_REQUEST),
        (application("  ", "public"), StatusCode::BAD_REQUEST),
        (application("Application", "public"), StatusCode::CONFLICT),
    ] {
        let label = body.to_string();
        let answer = request(&f.router, "POST", "/v1/applications", &f.token, Some(body)).await?;
        assert_eq!(answer.0, expected, "{label}");
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    Ok(())
}

/// Each of these can hand somebody access, so an old sign-in is not enough. Disabling is.
#[tokio::test]
async fn sensitive_application_changes_need_a_recent_sign_in() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("paused").await?;
    let client = format!("{}/clients/{}", f.base, id(&client, "client_id")?);
    let paused = request(
        &f.router,
        "PATCH",
        &client,
        &f.token,
        Some(json!({"disabled":true})),
    )
    .await?;
    assert_eq!(paused.0, StatusCode::OK);
    sqlx::query("UPDATE user_sessions SET auth_time=now()-interval '11 minutes', local_auth_at=now()-interval '11 minutes',created_at=now()-interval '11 minutes'")
        .execute(&f.db.pool)
        .await?;
    let before = authority::configuration(&f.db.pool).await?;
    let person = format!("{}/users/{}", f.base, f.owner);
    for (method, path, body) in [
        (
            "POST",
            "/v1/applications",
            Some(application("New", "public")),
        ),
        ("PATCH", &f.base, Some(json!({"access":"assigned"}))),
        ("PATCH", &f.base, Some(json!({"disabled":false}))),
        ("DELETE", &f.base, None),
        (
            "POST",
            &format!("{}/users", f.base),
            Some(json!({"email":"person@example.com","status":"allowed"})),
        ),
        ("PUT", &person, Some(json!({"status":"allowed"}))),
        ("DELETE", &person, None),
        ("PATCH", &client, Some(json!({"disabled":false}))),
        (
            "PATCH",
            &client,
            Some(json!({"name":"Renamed","disabled":false})),
        ),
        (
            "PATCH",
            &client,
            Some(json!({"backchannel_logout_uri":"https://app.example/out"})),
        ),
        ("PATCH", &client, Some(json!({"backchannel_logout_uri":""}))),
    ] {
        let (status, answer) = request(&f.router, method, path, &f.token, body).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(
            answer.pointer("/error/code").and_then(Value::as_str),
            Some("reauthentication_required")
        );
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    let disabled = f
        .call("PATCH", "", &f.token, Some(json!({"disabled":true})))
        .await?;
    assert_eq!(disabled.0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn client_sign_out_address_is_checked_kept_and_removed() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("told").await?;
    let client = format!("{}/clients/{}", f.base, id(&client, "client_id")?);
    let patch = |body: Value| request(&f.router, "PATCH", &client, &f.token, Some(body));
    let address = "https://app.example/signed-out?tenant=1";
    let (status, saved) = patch(json!({"backchannel_logout_uri": address})).await?;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved.get("backchannel_logout_uri"), Some(&json!(address)));
    for refused in [
        "http://app.example/",
        "https://10.0.0.1/",
        "https://[::1]/",
        "https://app.example:8443/",
        "https://user@app.example/",
        "https://app.example/#a",
        "https://app.example/ a",
        "app.example",
    ] {
        let answer = patch(json!({"backchannel_logout_uri": refused})).await?;
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{refused}");
    }
    // Another change leaves it alone, and an empty one removes it.
    let (_, renamed) = patch(json!({"name":"Renamed"})).await?;
    assert_eq!(renamed.get("backchannel_logout_uri"), Some(&json!(address)));
    // Messages that wait for this address go with it, also those of the same request.
    sqlx::query("INSERT INTO oauth_logout_messages(client_id,subject) SELECT id,uuidv4() FROM oauth_clients")
        .execute(&f.db.pool)
        .await?;
    let (_, removed) = patch(json!({"backchannel_logout_uri":"","disabled":true})).await?;
    let waiting: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_logout_messages m JOIN oauth_clients c ON c.id=m.client_id WHERE c.name='Renamed'",
    )
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(waiting, 0);
    assert_eq!(removed.get("backchannel_logout_uri"), Some(&Value::Null));
    Ok(())
}

/// Operators know addresses, not account IDs. An address without an account changes nothing.
#[tokio::test]
async fn application_people_are_added_by_the_address_of_their_account() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let person = insert_active_user(&f.db.pool, "person@example.com").await?;
    let add = |email: &str, status: &str| json!({"email": email, "status": status});
    let (status, entry) = f
        .call(
            "POST",
            "/users",
            &f.token,
            Some(add(" Person@Example.com ", "allowed")),
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "{entry}");
    assert_eq!(id(&entry, "user_id")?, person);
    assert_eq!(entry.get("status"), Some(&json!("allowed")));
    let before = authority::configuration(&f.db.pool).await?;
    for (body, expected) in [
        (add("nobody@example.com", "allowed"), StatusCode::NOT_FOUND),
        (add("person", "allowed"), StatusCode::NOT_FOUND),
        (
            add("person@example.com", "owner"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let label = body.to_string();
        let answer = f.call("POST", "/users", &f.token, Some(body)).await?;
        assert_eq!(answer.0, expected, "{label}");
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    let (_, entry) = f
        .call(
            "POST",
            "/users",
            &f.token,
            Some(add("person@example.com", "blocked")),
        )
        .await?;
    assert_eq!(id(&entry, "user_id")?, person);
    assert_eq!(entry.get("status"), Some(&json!("blocked")));
    Ok(())
}

/// Deleting takes clients and secrets along, keeps their IDs reserved and frees the name.
#[tokio::test]
async fn application_deletion_ends_its_clients_and_leaves_others_alone() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = id(&f.client("web").await?, "client_id")?;
    let (_, issued) = f
        .call(
            "POST",
            &format!("/clients/{client}/secrets"),
            &f.token,
            Some(json!({})),
        )
        .await?;
    let secret = credentials::raw(&issued)?.to_owned();
    let other = insert_application(&f.db.pool, f.owner, "Other").await?;
    let other_client: Uuid = sqlx::query_scalar("INSERT INTO oauth_clients (application_id,name,client_type) VALUES ($1,'Other','public') RETURNING client_id")
        .bind(other)
        .fetch_one(&f.db.pool)
        .await?;
    assert_eq!(
        f.call("DELETE", "", &f.token, None).await?.0,
        StatusCode::NO_CONTENT
    );
    for (method, suffix) in [("GET", ""), ("GET", "/clients"), ("DELETE", "")] {
        assert_eq!(
            f.call(method, suffix, &f.token, None).await?.0,
            StatusCode::NOT_FOUND,
            "{method} {suffix}"
        );
    }
    assert!(load_active_client(&f.db.pool, client).await?.is_none());
    assert!(!credentials::verify(&f.db.pool, client, &secret).await?);
    let left: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM oauth_clients WHERE application_id=$1 AND deleted_at IS NULL),
                (SELECT count(*) FROM oauth_client_secrets WHERE revoked_at IS NULL)",
    )
    .bind(f.application)
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(left, (0, 0));
    assert!(
        load_active_client(&f.db.pool, other_client)
            .await?
            .is_some()
    );
    // The name can be used again, by an application with another ID and audience.
    let again = insert_application(&f.db.pool, f.owner, "Application").await?;
    assert_ne!(again, f.application);
    Ok(())
}

/// Ensures a racing OAuth registration is deleted with the application or refused.
#[tokio::test]
async fn application_deletion_and_oauth_client_creation_have_only_valid_race_outcomes() -> Result<()>
{
    for delete_first in [true, false] {
        let Some(f) = Fixture::new().await? else {
            return Ok(());
        };
        let app = f.base.clone();
        let mut barrier = f.db.pool.begin().await?;
        sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE")
            .bind(f.application)
            .execute(&mut *barrier)
            .await?;
        let spawn = |delete: bool| {
            let router = f.router.clone();
            let token = f.token.clone();
            let path = if delete {
                app.clone()
            } else {
                format!("{}/clients", f.base)
            };
            tokio::spawn(async move {
                request(&router,if delete {"DELETE"} else {"POST"},&path,&token,
                if delete {None} else {Some(json!({"name":"Race","client_type":"public","redirect_uris":["https://example.com/callback"],"scopes":["openid"]}))}).await
            })
        };
        let first = spawn(delete_first);
        wait_for_waiters(&f.db.pool, 1).await?;
        let second = spawn(!delete_first);
        wait_for_waiters(&f.db.pool, 2).await?;
        barrier.commit().await?;
        let first = timeout(Duration::from_secs(10), first).await???;
        let second = timeout(Duration::from_secs(10), second).await???;
        let (deleted, created) = if delete_first {
            (first.0, second.0)
        } else {
            (second.0, first.0)
        };
        assert_eq!(
            deleted,
            StatusCode::NO_CONTENT,
            "a client created first is deleted with its application"
        );
        assert_eq!(
            created,
            if delete_first {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CREATED
            }
        );
        let invalid: bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM applications a JOIN oauth_clients c ON c.application_id=a.id WHERE a.id=$1 AND a.deleted_at IS NOT NULL AND c.deleted_at IS NULL)")
            .bind(f.application).fetch_one(&f.db.pool).await?;
        assert!(!invalid);
    }
    Ok(())
}

/// Waits for actual PostgreSQL lock contention; no scheduler timing assumptions authorize a race.
pub(super) async fn wait_for_waiters(pool: &PgPool, count: i64) -> Result<()> {
    timeout(crate::api::handlers::auth::OBSERVED_WITHIN,async {
        loop {
            let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'")
                .fetch_one(pool).await?;
            if waiting >= count { return Ok::<_,anyhow::Error>(()); }
            sleep(Duration::from_millis(10)).await;
        }
    }).await.context("Lifecycle contenders did not reach PostgreSQL locks")??;
    Ok(())
}

/// Simultaneous requests must not add more scopes than an application may define.
#[tokio::test]
async fn oauth_scope_cap_holds_for_simultaneous_requests() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    sqlx::query("INSERT INTO oauth_scopes(application_id,name,kind) SELECT $1,'fill:' || n,'application' FROM generate_series((SELECT count(*) FROM oauth_scopes WHERE application_id=$1 AND kind='application')+2,100) n")
        .bind(f.application)
        .execute(&f.db.pool)
        .await?;
    // Hold every request at the same lock, so they all count at once when it is released.
    let mut barrier = f.db.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE")
        .bind(f.application)
        .execute(&mut *barrier)
        .await?;
    let mut requests = tokio::task::JoinSet::new();
    for n in 0..3 {
        let pool = f.db.pool.clone();
        let context = crate::oauth::service::ApplicationContext::resolved(f.application, f.owner);
        requests.spawn(async move {
            crate::oauth::service::create_scope(&pool, &context, format!("late:{n}"), String::new())
                .await
                .is_ok()
        });
    }
    wait_for_waiters(&f.db.pool, 3).await?;
    barrier.rollback().await?;
    let created = requests
        .join_all()
        .await
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(created, 1);
    Ok(())
}

/// Every change names its actor and target. Repeated edits are kept once a minute, while each
/// change of access is kept every time.
#[tokio::test]
async fn application_changes_are_audited() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = id(&f.client("audited").await?, "client_id")?;
    for _ in 0..3 {
        let path = format!("/clients/{client}/redirect-uris");
        let body = json!({"redirect_uris":["https://example.com/other"]});
        assert_eq!(
            f.call("PUT", &path, &f.token, Some(body)).await?.0,
            StatusCode::OK
        );
    }
    let path = format!("/clients/{client}");
    assert_eq!(
        f.call("DELETE", &path, &f.token, None).await?.0,
        StatusCode::NO_CONTENT
    );
    // A refused change leaves nothing behind.
    assert_eq!(
        f.call("DELETE", &path, &f.token, None).await?.0,
        StatusCode::NOT_FOUND
    );
    let person = insert_active_user(&f.db.pool, "person@example.com").await?;
    let path = format!("/users/{person}");
    // The second "blocked" changes nothing and is not history.
    for status in ["blocked", "blocked", "allowed", "blocked"] {
        let body = Some(json!({"status":status}));
        assert_eq!(
            f.call("PUT", &path, &f.token, body).await?.0,
            StatusCode::OK
        );
    }
    assert_eq!(
        f.call("DELETE", &path, &f.token, None).await?.0,
        StatusCode::NO_CONTENT
    );
    for body in [
        json!({"access":"assigned"}),
        json!({"access":"assigned"}),
        json!({"disabled":true}),
        json!({"name":"Renamed","disabled":false}),
    ] {
        assert_eq!(
            f.call("PATCH", "", &f.token, Some(body)).await?.0,
            StatusCode::OK
        );
    }
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT action, actor_id=$1 AND application_id=$2 AND
             CASE WHEN action LIKE 'user%' THEN target_id=$3
                  WHEN action LIKE 'client%' THEN target_id IN (SELECT id FROM oauth_clients)
                  ELSE target_id=$2 END
         FROM application_audit_log ORDER BY created_at",
    )
    .bind(f.owner)
    .bind(f.application)
    .bind(person)
    .fetch_all(&f.db.pool)
    .await?;
    let expected = [
        "client_create",
        "client_redirects",
        "client_delete",
        "user_block",
        "user_allow",
        "user_block",
        "user_reset",
        "access_assigned",
        "application_disable",
        "application_rename",
        "application_enable",
    ];
    assert_eq!(rows, expected.map(|action| (action.to_owned(), true)));
    Ok(())
}

/// Asking again for what an application already is leaves its row alone.
#[tokio::test]
async fn application_update_to_the_present_state_changes_nothing() -> Result<()> {
    let f = Fixture::new().await?.context("requires PostgreSQL")?;
    let (_, before) = f.call("GET", "", &f.token, None).await?;
    let same = json!({"name":before.get("name"),"access":before.get("access"),"disabled":false});
    let (status, after) = f.call("PATCH", "", &f.token, Some(same)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after, before);
    Ok(())
}

/// One account that uses two clients of an application lost one access, not two.
#[tokio::test]
async fn application_pause_records_each_account_once() -> Result<()> {
    let f = Fixture::new().await?.context("requires PostgreSQL")?;
    for name in ["website", "phone"] {
        let client = f.client(name).await?;
        sqlx::query(
            "INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
             SELECT (SELECT id FROM users ORDER BY id LIMIT 1),$1,id,audience
             FROM applications WHERE id=$2",
        )
        .bind(id(&client, "id")?)
        .bind(f.application)
        .execute(&f.db.pool)
        .await?;
    }
    let (status, _) = f
        .call("PATCH", "", &f.token, Some(json!({"disabled":true})))
        .await?;
    assert_eq!(status, StatusCode::OK);
    let (live, recorded): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM oauth_grants WHERE revoked_at IS NULL),
                (SELECT COUNT(*) FROM sign_in_activity WHERE kind='app_access_revoked')",
    )
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!((live, recorded), (0, 1));
    Ok(())
}

/// Saved consent decides whether a refresh session lives, whatever their number.
#[tokio::test]
async fn application_block_holds_with_very_many_refresh_sessions() -> Result<()> {
    let f = Fixture::new().await?.context("requires PostgreSQL")?;
    let client = f.client("popular").await?;
    let person = insert_active_user(&f.db.pool, "person@example.com").await?;
    let grant: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
         SELECT $1,$2,id,audience FROM applications WHERE id=$3 RETURNING id",
    )
    .bind(person)
    .bind(id(&client, "id")?)
    .bind(f.application)
    .fetch_one(&f.db.pool)
    .await?;
    sqlx::raw_sql(
        "ALTER TABLE oauth_refresh_families DISABLE TRIGGER validate_oauth_refresh_family",
    )
    .execute(&f.db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_refresh_families (source_code_hash,client_id,application_id,user_id,
             grant_id,authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,
             issued_at,expires_at,idle_ttl_seconds)
         SELECT sha256(n::text::bytea),g.client_id,g.application_id,g.user_id,g.id,
             u.authorization_revision,ARRAY[uuidv4(),uuidv4()],ARRAY['offline_access','openid'],
             a.issuer,g.audience,now(),now(),now()+INTERVAL '30 days',86400
         FROM oauth_grants g JOIN users u ON u.id=g.user_id JOIN applications a ON a.id=g.application_id,
             generate_series(1,250000) n
         WHERE g.id=$1",
    )
    .bind(grant)
    .execute(&f.db.pool)
    .await?;
    let path = format!("/users/{person}");
    let (status, _) = f
        .call("PUT", &path, &f.token, Some(json!({"status":"blocked"})))
        .await?;
    assert_eq!(status, StatusCode::OK);
    let (allowed, live): (bool, i64) = sqlx::query_as(
        "SELECT application_access_allowed($1,$2),
                (SELECT COUNT(*) FROM oauth_grants WHERE user_id=$2 AND revoked_at IS NULL)",
    )
    .bind(f.application)
    .bind(person)
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!((allowed, live), (false, 0));
    Ok(())
}
