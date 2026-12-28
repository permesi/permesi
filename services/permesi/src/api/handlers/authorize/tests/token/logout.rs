//! Sign-out messages from the change that ends access to the application that receives them, with
//! real PostgreSQL, a real signing key and a server standing in for the applications.
use super::*;
use crate::oauth::logout::Courier;
use axum::http::header::ORIGIN;
use std::sync::Mutex;

/// Applications under one roof. The first part of the path is the host a message was meant for.
#[derive(Clone, Default)]
struct Apps {
    received: Arc<Mutex<Vec<(String, String)>>>,
    broken: Arc<Mutex<Vec<String>>>,
    /// Takes the message and never answers.
    hanging: Arc<Mutex<Option<String>>>,
}

impl Apps {
    async fn serve(&self) -> Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("http://{}", listener.local_addr()?);
        let apps = self.clone();
        let router = Router::new().fallback(move |request: Request<Body>| {
            let apps = apps.clone();
            async move {
                let path = request.uri().path().to_owned();
                let body = to_bytes(request.into_body(), 65536)
                    .await
                    .unwrap_or_default();
                let token = url::form_urlencoded::parse(&body)
                    .find(|(name, _)| name == "logout_token")
                    .map_or_else(String::new, |(_, token)| token.into_owned());
                let hangs = apps
                    .hanging
                    .lock()
                    .is_ok_and(|hanging| hanging.as_ref() == Some(&path));
                if hangs {
                    std::future::pending::<()>().await;
                }
                if apps
                    .broken
                    .lock()
                    .is_ok_and(|broken| broken.contains(&path))
                {
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
                if let Ok(mut received) = apps.received.lock() {
                    received.push((path, token));
                }
                StatusCode::OK
            }
        });
        tokio::spawn(async move { axum::serve(listener, router).await });
        Ok(address)
    }

    fn take(&self) -> Vec<(String, String)> {
        self.received.lock().map_or_else(
            |_| Vec::new(),
            |mut received| std::mem::take(&mut *received),
        )
    }

    fn break_only(&self, paths: &[&str]) {
        if let Ok(mut broken) = self.broken.lock() {
            *broken = paths.iter().map(ToString::to_string).collect();
        }
    }
}

/// A server of its own that signs in with the runtime role, as in production.
async fn courier(t: &TokenFixture, apps: &str) -> Result<Arc<Courier>> {
    let state = runtime_state(&t.f).await?;
    Ok(Arc::new(Courier::for_tests(
        state.pool,
        state.oauth,
        apps.to_owned(),
    )?))
}

async fn register(t: &TokenFixture, address: &str) -> Result<()> {
    sqlx::query("UPDATE oauth_clients SET backchannel_logout_uri=$2 WHERE client_id=$1")
        .bind(t.f.client)
        .bind(address)
        .execute(&t.f.pool)
        .await?;
    Ok(())
}

async fn queued(t: &TokenFixture) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM oauth_logout_messages")
            .fetch_one(&t.f.pool)
            .await?,
    )
}

/// Makes every message due, as if the time had passed.
async fn wait_for_retry(t: &TokenFixture) -> Result<()> {
    sqlx::query("UPDATE oauth_logout_messages SET next_attempt_at='-infinity'")
        .execute(&t.f.pool)
        .await?;
    Ok(())
}

async fn send(t: &TokenFixture, method: &str, path: &str) -> Result<StatusCode> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(ORIGIN, "https://auth.permesi.dev")
        .header(COOKIE, format!("__Host-permesi_session={}", t.f.token))
        .body(Body::empty())?;
    Ok(t.f.router.clone().oneshot(request).await?.status())
}

/// Each change ends access in one transaction, and the application hears of it exactly once.
#[tokio::test]
async fn logout_messages_follow_every_end_of_access() -> Result<()> {
    let t = TokenFixture::new().await?;
    let apps = Apps::default();
    let courier = courier(&t, &apps.serve().await?).await?;
    register(&t, "https://app.example/signed-out").await?;
    let keys = serde_json::to_value(t.f.state.oauth.jwks().await?)?;
    for (event, change, undo) in [
        (
            "disconnected",
            "UPDATE oauth_grants SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL",
            "",
        ),
        (
            "password changed",
            "UPDATE users SET opaque_registration_record='new' WHERE id=$1",
            "",
        ),
        (
            // Suspension changes the account and then the consents.
            "suspended",
            "WITH u AS (UPDATE users SET status='disabled' WHERE id=$1 RETURNING id)
             UPDATE oauth_grants SET revoked_at=clock_timestamp() WHERE user_id=(SELECT id FROM u) AND revoked_at IS NULL",
            "UPDATE users SET status='active' WHERE id=$1",
        ),
        ("deleted", "DELETE FROM users WHERE id=$1", ""),
    ] {
        refresh::issue(&t).await?;
        assert_eq!(queued(&t).await?, 0, "before: {event}");
        sqlx::query(change)
            .bind(t.f.user)
            .execute(&t.f.pool)
            .await?;
        assert!(queued(&t).await? > 0, "{event}");
        while courier.deliver_due().await? > 0 {}
        assert_eq!(queued(&t).await?, 0, "after: {event}");
        let received = apps.take();
        assert_eq!(received.len(), 1, "{event}");
        assert_eq!(received[0].0, "/app.example/signed-out");
        let claims = verify(&received[0].1, &keys, "logout+jwt")?;
        assert_eq!(claims["iss"], t.f.state.oauth.config.issuer);
        assert_eq!(claims["aud"], t.f.client.to_string());
        assert_eq!(claims["sub"], t.f.user.to_string());
        assert_eq!(
            claims["events"],
            json!({"http://schemas.openid.net/event/backchannel-logout": {}})
        );
        let life = claims["exp"].as_i64().context("exp")? - claims["iat"].as_i64().context("iat")?;
        assert_eq!(life, 120);
        // With a nonce it could pass for an ID token. Nothing else is told either.
        let mut names: Vec<_> = claims.as_object().context("claims")?.keys().collect();
        names.sort_unstable();
        assert_eq!(names, ["aud", "events", "exp", "iat", "iss", "jti", "sub"]);
        if !undo.is_empty() {
            sqlx::query(undo).bind(t.f.user).execute(&t.f.pool).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn logout_messages_are_only_for_clients_that_asked_and_only_after_a_commit() -> Result<()> {
    let t = TokenFixture::new().await?;
    refresh::issue(&t).await?;
    let change = "UPDATE users SET authorization_revision=uuidv4() WHERE id=$1";
    sqlx::query(change)
        .bind(t.f.user)
        .execute(&t.f.pool)
        .await?;
    assert_eq!(queued(&t).await?, 0, "no address");
    register(&t, "https://app.example/out").await?;
    let mut tx = t.f.pool.begin().await?;
    sqlx::query(change).bind(t.f.user).execute(&mut *tx).await?;
    tx.rollback().await?;
    assert_eq!(queued(&t).await?, 0, "rolled back");
    // Neither a new name nor a sign-in ends anything.
    sqlx::query("UPDATE users SET display_name='A',last_login_at=now() WHERE id=$1")
        .bind(t.f.user)
        .execute(&t.f.pool)
        .await?;
    assert_eq!(queued(&t).await?, 0, "unrelated");
    // Somebody who never used the application is not mentioned to it.
    sqlx::query("DELETE FROM oauth_grants")
        .execute(&t.f.pool)
        .await?;
    sqlx::query(change)
        .bind(t.f.user)
        .execute(&t.f.pool)
        .await?;
    assert_eq!(queued(&t).await?, 0, "never connected");
    Ok(())
}

/// A broken application keeps its message and holds up nobody else.
#[tokio::test]
async fn logout_messages_are_tried_again_without_holding_up_other_applications() -> Result<()> {
    let t = TokenFixture::new().await?;
    let apps = Apps::default();
    let courier = courier(&t, &apps.serve().await?).await?;
    register(&t, "https://broken.example/").await?;
    apps.break_only(&["/broken.example/"]);
    let (broken, healthy): (Uuid, Uuid) = sqlx::query_as(
        "WITH other AS (INSERT INTO oauth_clients(application_id,name,client_type,backchannel_logout_uri)
             VALUES($1,'Healthy','confidential','https://healthy.example/') RETURNING id)
         SELECT (SELECT id FROM oauth_clients WHERE client_id=$2),(SELECT id FROM other)",
    )
    .bind(t.f.application)
    .bind(t.f.client)
    .fetch_one(&t.f.pool)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_logout_messages(client_id,subject)
         SELECT $1,uuidv4() FROM generate_series(1,40) UNION ALL SELECT $2,uuidv4()",
    )
    .bind(broken)
    .bind(healthy)
    .execute(&t.f.pool)
    .await?;
    courier.deliver_due().await?;
    let received = apps.take();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].0, "/healthy.example/");
    assert_eq!(queued(&t).await?, 40);
    // Each was tried once and waits about ten seconds.
    let waiting: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE attempts=1 AND next_attempt_at BETWEEN now()+INTERVAL '5 seconds' AND now()+INTERVAL '11 seconds'),
                count(*) FILTER (WHERE attempts=0) FROM oauth_logout_messages",
    )
    .fetch_one(&t.f.pool)
    .await?;
    assert_eq!(waiting, (40, 0));
    apps.break_only(&[]);
    wait_for_retry(&t).await?;
    while courier.deliver_due().await? > 0 {}
    assert_eq!(apps.take().len(), 40);
    assert_eq!(queued(&t).await?, 0);
    Ok(())
}

/// An application that accepts connections and never answers costs the others nothing.
#[tokio::test]
async fn logout_messages_do_not_wait_for_an_application_that_hangs() -> Result<()> {
    let t = TokenFixture::new().await?;
    let apps = Apps::default();
    let address = apps.serve().await?;
    let state = runtime_state(&t.f).await?;
    let courier = Arc::new(Courier::for_tests_with_timeout(
        state.pool,
        state.oauth,
        address,
        Duration::from_mins(1),
    )?);
    register(&t, "https://hanging.example/").await?;
    if let Ok(mut hanging) = apps.hanging.lock() {
        *hanging = Some("/hanging.example/".to_owned());
    }
    let healthy: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients(application_id,name,client_type,backchannel_logout_uri)
         VALUES($1,'Healthy','confidential','https://healthy.example/') RETURNING id",
    )
    .bind(t.f.application)
    .fetch_one(&t.f.pool)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_logout_messages(client_id,subject)
         SELECT c.id,uuidv4() FROM oauth_clients c,generate_series(1,40)
         WHERE c.id=$1 OR c.client_id=$2",
    )
    .bind(healthy)
    .bind(t.f.client)
    .execute(&t.f.pool)
    .await?;
    // It cannot finish while four messages hang, so it is stopped from outside.
    let delivery = tokio::spawn(async move { courier.deliver_due().await });
    let mut received = 0;
    for _ in 0..200 {
        received += apps.take().len();
        if received == 40 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!delivery.is_finished());
    delivery.abort();
    assert_eq!(received, 40, "every message of the healthy application");
    let hanging: (i64, i64) = sqlx::query_as(
        "SELECT count(*),count(*) FILTER (WHERE attempts=1) FROM oauth_logout_messages
         WHERE client_id<>$1",
    )
    .bind(healthy)
    .fetch_one(&t.f.pool)
    .await?;
    assert_eq!(hanging, (40, 4), "a few at a time for the hanging one");
    Ok(())
}

/// Two servers share the work, and one continues what another left behind.
#[tokio::test]
async fn logout_messages_survive_a_server_that_dies_and_are_shared_between_servers() -> Result<()> {
    let t = TokenFixture::new().await?;
    let apps = Apps::default();
    let address = apps.serve().await?;
    let (one, two) = (courier(&t, &address).await?, courier(&t, &address).await?);
    register(&t, "https://app.example/").await?;
    let queue = "INSERT INTO oauth_logout_messages(client_id,subject,attempts,next_attempt_at)
         SELECT c.id,uuidv4(),$2,now()+$3*INTERVAL '1 second'
         FROM oauth_clients c,generate_series(1,$4) WHERE c.client_id=$1";
    // Claimed by a server that died: not due before its claim ends.
    sqlx::query(queue)
        .bind(t.f.client)
        .bind(1)
        .bind(60)
        .bind(1)
        .execute(&t.f.pool)
        .await?;
    assert_eq!(one.deliver_due().await?, 0);
    wait_for_retry(&t).await?;
    assert_eq!(one.deliver_due().await?, 1);
    assert_eq!(apps.take().len(), 1);

    sqlx::query(queue)
        .bind(t.f.client)
        .bind(0)
        .bind(0)
        .bind(20)
        .execute(&t.f.pool)
        .await?;
    let drain = |courier: Arc<Courier>| async move {
        while courier.deliver_due().await? > 0 {}
        Ok::<_, anyhow::Error>(())
    };
    let (first, second) = tokio::join!(drain(one), drain(two));
    first.and(second)?;
    let mut subjects = Vec::new();
    for (_, token) in apps.take() {
        subjects.push(introspection::claims_of(&token)?["sub"].to_string());
    }
    assert_eq!(subjects.len(), 20);
    subjects.sort_unstable();
    subjects.dedup();
    assert_eq!(subjects.len(), 20, "nobody is mentioned twice");
    assert_eq!(queued(&t).await?, 0);
    Ok(())
}

/// Two messages about one person become one, and the newest stays: it has a day left.
#[tokio::test]
async fn logout_messages_about_one_person_merge_into_the_newest() -> Result<()> {
    let t = TokenFixture::new().await?;
    let apps = Apps::default();
    let courier = courier(&t, &apps.serve().await?).await?;
    register(&t, "https://app.example/").await?;
    apps.break_only(&["/app.example/"]);
    // Both orders of the random IDs, because one of them would pass by luck.
    sqlx::query(
        "INSERT INTO oauth_logout_messages(id,client_id,subject,created_at)
         SELECT v.id::uuid,c.id,v.subject::uuid,now()-v.age*INTERVAL '1 hour' FROM oauth_clients c,(VALUES
             ('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-0000000000aa',23),
             ('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-0000000000aa',0),
             ('00000000-0000-4000-8000-000000000003','00000000-0000-4000-8000-0000000000bb',0),
             ('00000000-0000-4000-8000-000000000004','00000000-0000-4000-8000-0000000000bb',23)
         ) v(id,subject,age) WHERE c.client_id=$1",
    )
    .bind(t.f.client)
    .execute(&t.f.pool)
    .await?;
    courier.deliver_due().await?;
    let left: (i64, bool) = sqlx::query_as(
        "SELECT count(*),bool_and(created_at>now()-INTERVAL '1 hour') FROM oauth_logout_messages",
    )
    .fetch_one(&t.f.pool)
    .await?;
    assert_eq!(left, (2, true));
    Ok(())
}

/// The client of production refuses a name that leads to this machine, and logs name no address.
#[tokio::test]
async fn logout_messages_do_not_reach_private_addresses() -> Result<()> {
    let t = TokenFixture::new().await?;
    refresh::issue(&t).await?;
    let state = runtime_state(&t.f).await?;
    let courier = Arc::new(Courier::new(state.pool, state.oauth)?);
    register(&t, "https://localhost/out").await?;
    sqlx::query("UPDATE users SET authorization_revision=uuidv4() WHERE id=$1")
        .bind(t.f.user)
        .execute(&t.f.pool)
        .await?;
    assert_eq!(courier.deliver_due().await?, 1);
    assert_eq!(queued(&t).await?, 1);
    Ok(())
}

/// Signing out everywhere ends the browser, the tokens and the sessions of the applications, while
/// the applications stay connected. Another person keeps everything.
#[tokio::test]
async fn sign_out_everywhere_ends_sessions_and_tokens_but_keeps_the_connections() -> Result<()> {
    let t = TokenFixture::new().await?;
    register(&t, "https://app.example/").await?;
    let issued = refresh::issue(&t).await?;
    let access = issued["access_token"].as_str().context("access")?;
    let refresh_token = issued["refresh_token"].as_str().context("refresh")?;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO users(email,opaque_registration_record,status,email_verified_at)
         VALUES('other@example.com','x','active',now()) RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    sqlx::query(
        "INSERT INTO user_sessions(user_id,session_hash,expires_at)
         VALUES($1,decode(repeat('a1',32),'hex'),now()+INTERVAL '1 hour'),($2,decode(repeat('a2',32),'hex'),now()+INTERVAL '1 hour')",
    )
    .bind(t.f.user)
    .bind(other)
    .execute(&t.f.pool)
    .await?;
    assert_eq!(
        introspection::userinfo_status(&t.f.router, access).await?,
        StatusCode::OK
    );

    let mut runtime = runtime_state(&t.f).await?;
    runtime.oauth = Arc::clone(&t.f.state.oauth);
    let request = Request::builder()
        .method("DELETE")
        .uri("/v1/me/sessions")
        .header(ORIGIN, "https://auth.permesi.dev")
        .header(COOKIE, format!("__Host-permesi_session={}", t.f.token))
        .body(Body::empty())?;
    let response = router(&runtime).oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let cookie = response.headers().get(SET_COOKIE).context("cookie")?;
    assert!(cookie.to_str()?.contains("Max-Age=0"));

    let sessions: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM user_sessions")
        .fetch_all(&t.f.pool)
        .await?;
    assert_eq!(sessions, [other]);
    assert_eq!(
        introspection::userinfo_status(&t.f.router, access).await?,
        StatusCode::UNAUTHORIZED
    );
    let (status, _) = refresh::refresh(&t.f.router, t.f.client, refresh_token, None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let connected: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_grants WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(t.f.user)
    .fetch_one(&t.f.pool)
    .await?;
    assert_eq!((connected, queued(&t).await?), (1, 1));
    // The session is gone, so the same request proves nothing any more.
    assert_eq!(
        send(&t, "DELETE", "/v1/me/sessions").await?,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

/// Every token of everybody ends, on every server, and the application is told once.
#[tokio::test]
async fn signing_everybody_out_ends_real_tokens_and_tells_applications() -> Result<()> {
    let t = TokenFixture::new().await?;
    register(&t, "https://app.example/out").await?;
    let issued = refresh::issue(&t).await?;
    let access = issued["access_token"].as_str().context("access")?;
    let refresh_token = issued["refresh_token"].as_str().context("refresh")?;
    let replica = refresh::replica(&t).await?;
    let access_status = introspection::userinfo_status(&replica, access).await?;
    assert_eq!(access_status, StatusCode::OK);
    let runtime = runtime_state(&t.f).await?;
    sqlx::query("SELECT accounts FROM sign_everybody_out($1)")
        .bind(t.f.user)
        .execute(&runtime.pool)
        .await?;
    let access_status = introspection::userinfo_status(&replica, access).await?;
    assert_eq!(access_status, StatusCode::UNAUTHORIZED);
    let (status, _) = refresh::refresh(&replica, t.f.client, refresh_token, None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        send(&t, "DELETE", "/v1/me/sessions").await?,
        StatusCode::UNAUTHORIZED
    );
    let connected: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth_grants WHERE revoked_at IS NULL")
            .fetch_one(&t.f.pool)
            .await?;
    assert_eq!((connected, queued(&t).await?), (1, 1));
    Ok(())
}
