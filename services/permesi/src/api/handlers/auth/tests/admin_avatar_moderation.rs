//! Authorization, audit and effects of removing one account's image, on the real routes.

use super::{
    admin_elevation::{Fixture, elevate, operator, send, user},
    *,
};
use crate::api::handlers::auth::storage;
use serde_json::Value;

const RETENTION_DAYS: f64 = 30.0;

fn path(account: impl std::fmt::Display) -> String {
    format!("/v1/auth/admin/users/{account}/avatar")
}

async fn read(router: &Router, cookie: Option<&str>, uri: &str) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("permesi_session={cookie}"));
    }
    send(router, request.body(Body::empty())?).await
}

async fn act(
    router: &Router,
    cookie: Option<&str>,
    uri: &str,
    body: &Value,
) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("permesi_session={cookie}"));
    }
    send(router, request.body(Body::from(body.to_string()))?).await
}

/// An account with a published image, as an upload leaves it.
async fn with_image(pool: &PgPool, sha256: &str) -> Result<(Uuid, Uuid)> {
    let account = user(pool).await?;
    let version = add_image(pool, account, sha256).await?;
    Ok((account, version))
}

async fn add_image(pool: &PgPool, account: Uuid, sha256: &str) -> Result<Uuid> {
    let public_id: Uuid = sqlx::query_scalar(
        "INSERT INTO user_public_profiles(user_id,avatar_public) VALUES($1,TRUE)
         ON CONFLICT (user_id) DO UPDATE SET avatar_public=TRUE RETURNING public_id",
    )
    .bind(account)
    .fetch_one(pool)
    .await?;
    let version = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO user_avatars(user_id,avatar_version,storage_key_prefix,
            byte_size_64,byte_size_128,byte_size_256,byte_size_512,sha256_etag)
         VALUES($1,$2,$3,1,1,1,1,$4)",
    )
    .bind(account)
    .bind(version)
    .bind(format!("avatars/{public_id}/{version}"))
    .bind(sha256)
    .execute(pool)
    .await?;
    Ok(version)
}

async fn has_image(pool: &PgPool, account: Uuid) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_avatars WHERE user_id=$1)")
            .bind(account)
            .fetch_one(pool)
            .await?,
    )
}

async fn events(pool: &PgPool) -> Result<Vec<(Uuid, Uuid, String, Option<String>)>> {
    Ok(sqlx::query_as(
        "SELECT actor_id,target_id,action,reason FROM avatar_moderation_events ORDER BY id",
    )
    .fetch_all(pool)
    .await?)
}

fn removal(version: Option<Uuid>, block_image: bool) -> Value {
    json!({"action":"remove","avatar_version":version,"reason":"sexual","block_image":block_image})
}

#[tokio::test]
async fn avatar_removal_requires_a_live_elevation_and_the_image_that_was_seen() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (actor, cookie) = operator(pool).await?;
    let (target, version) = with_image(pool, &"a".repeat(64)).await?;
    let ordinary = user(pool).await?;
    let ordinary = storage::insert_session(pool, ordinary, 3600).await?;
    let uri = path(target);
    let remove = removal(Some(version), false);

    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(ordinary.as_str()), StatusCode::FORBIDDEN),
        (Some(cookie.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(read(&router, caller, &uri).await?.0, expected);
        assert_eq!(act(&router, caller, &uri, &remove).await?.0, expected);
        // An unknown account looks the same to them.
        let unknown = path(Uuid::new_v4());
        assert_eq!(act(&router, caller, &unknown, &remove).await?.0, expected);
    }

    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let own = path(actor);
    let unknown = path(Uuid::new_v4());
    let forged = json!({"action":"remove","avatar_version":version,"reason":"sexual",
        "block_image":false,"actor_id":Uuid::new_v4()});
    for (uri, body, expected) in [
        (
            &uri,
            removal(Some(Uuid::new_v4()), false),
            StatusCode::CONFLICT,
        ),
        (&uri, removal(None, false), StatusCode::CONFLICT),
        (&uri, forged, StatusCode::UNPROCESSABLE_ENTITY),
        (
            &uri,
            json!({"action":"restore"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (&own, removal(None, false), StatusCode::CONFLICT),
        (
            &own,
            json!({"action":"allow_uploads"}),
            StatusCode::CONFLICT,
        ),
        (&unknown, removal(None, false), StatusCode::NOT_FOUND),
        (
            &path("not-an-id"),
            removal(None, false),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            act(&router, Some(&cookie), uri, &body).await?.0,
            expected,
            "{uri} {body}"
        );
    }
    assert!(has_image(pool, target).await?);
    assert_eq!(events(pool).await?, []);

    let (status, state) = read(&router, Some(&cookie), &uri).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.get("avatar_version"), Some(&json!(version)));
    assert!(
        state
            .get("public_url")
            .and_then(Value::as_str)
            .is_some_and(|url| url.contains("/a/"))
    );
    assert_eq!(state.get("uploads_blocked"), Some(&json!(false)));
    Ok(())
}

#[tokio::test]
async fn avatar_removal_keeps_files_for_review_and_blocks_only_that_account() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (actor, cookie) = operator(pool).await?;
    let sha256 = "b".repeat(64);
    let (target, version) = with_image(pool, &sha256).await?;
    let (other, _) = with_image(pool, &sha256).await?;
    let session = storage::insert_session(pool, target, 3600).await?;
    let uri = path(target);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let (status, state) = act(&router, Some(&cookie), &uri, &removal(Some(version), false)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.get("avatar_version"), Some(&Value::Null));
    assert_eq!(state.get("public_url"), Some(&Value::Null));
    assert_eq!(state.get("uploads_blocked"), Some(&json!(true)));
    assert_eq!(state.get("image_blocked"), Some(&json!(false)));
    assert_eq!(state.get("last_reason"), Some(&json!("sexual")));
    assert!(!has_image(pool, target).await?);
    assert!(has_image(pool, other).await?);
    let days: Vec<f64> = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM next_attempt_at-NOW())/86400)::float8 FROM avatar_storage_deletions",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(days.len(), 4);
    assert!(
        days.iter().all(|days| (days - RETENTION_DAYS).abs() < 0.01),
        "{days:?}"
    );

    // Repeating it, now with nothing to remove, neither fails nor adds history.
    assert_eq!(
        act(&router, Some(&cookie), &uri, &removal(None, false))
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(
        act(&router, Some(&cookie), &uri, &removal(None, true))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    let removed = (
        actor,
        target,
        "remove".to_owned(),
        Some("sexual".to_owned()),
    );
    assert_eq!(events(pool).await?, std::slice::from_ref(&removed));

    // The account itself is untouched: same session, and its profile says why.
    let (status, profile) = read(&router, Some(&session), "/v1/me/public-profile").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile.get("avatar_uploads"), Some(&json!("blocked")));
    assert_eq!(profile.get("has_avatar"), Some(&json!(false)));

    for _ in 0..2 {
        let (status, state) = act(
            &router,
            Some(&cookie),
            &uri,
            &json!({"action":"allow_uploads"}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state.get("uploads_blocked"), Some(&json!(false)));
        assert_eq!(
            state.get("avatar_version"),
            Some(&Value::Null),
            "the image does not return"
        );
    }
    let allowed = (actor, target, "allow_uploads".to_owned(), None);
    assert_eq!(events(pool).await?, [removed, allowed]);

    // History does not keep an account from being deleted.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(target)
        .execute(pool)
        .await?;
    assert_eq!(events(pool).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn avatar_removal_can_block_the_exact_image_for_everyone() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (actor, cookie) = operator(pool).await?;
    let sha256 = "c".repeat(64);
    let (target, version) = with_image(pool, &sha256).await?;
    let (copy, _) = with_image(pool, &sha256).await?;
    let (different, _) = with_image(pool, &"d".repeat(64)).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let (status, state) = act(
        &router,
        Some(&cookie),
        &path(target),
        &removal(Some(version), true),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.get("image_blocked"), Some(&json!(true)));
    assert!(!has_image(pool, copy).await?);
    assert!(has_image(pool, different).await?);
    let mut recorded = events(pool).await?;
    recorded.sort_by(|a, b| a.2.cmp(&b.2));
    let reason = Some("sexual".to_owned());
    assert_eq!(
        recorded,
        [
            (actor, target, "remove".to_owned(), reason.clone()),
            (actor, copy, "remove_copy".to_owned(), reason),
        ]
    );
    // The other account lost the copy, not the right to upload something else.
    let (_, state) = read(&router, Some(&cookie), &path(copy)).await?;
    assert_eq!(state.get("uploads_blocked"), Some(&json!(false)));
    assert_eq!(state.get("image_blocked"), Some(&json!(false)));
    assert_eq!(state.get("last_reason"), Some(&json!("sexual")));

    let blocked = |sha256: String| async move {
        sqlx::query_scalar::<_, bool>("SELECT avatar_image_blocked($1)")
            .bind(sha256)
            .fetch_one(pool)
            .await
    };
    assert!(blocked(sha256.clone()).await?);
    assert!(!blocked("d".repeat(64)).await?);
    // Allowing uploads keeps the image itself blocked until that is lifted on its own.
    let (_, state) = act(
        &router,
        Some(&cookie),
        &path(target),
        &json!({"action":"allow_uploads"}),
    )
    .await?;
    assert_eq!(state.get("image_blocked"), Some(&json!(true)));
    for _ in 0..2 {
        let (status, state) = act(
            &router,
            Some(&cookie),
            &path(target),
            &json!({"action":"unblock_image"}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state.get("image_blocked"), Some(&json!(false)));
    }
    assert!(!blocked(sha256).await?);
    assert_eq!(events(pool).await?.len(), 4);
    Ok(())
}
