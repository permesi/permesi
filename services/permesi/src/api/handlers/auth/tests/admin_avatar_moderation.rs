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
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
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
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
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

fn allow(block: Option<i64>) -> Value {
    json!({"action":"allow_uploads","block_id":block})
}

/// The block on this account's uploads.
fn hold(state: &Value) -> Option<i64> {
    assert_eq!(
        state.get("uploads_blocked").and_then(Value::as_bool),
        Some(state.get("upload_block_id").is_some_and(Value::is_i64))
    );
    state.get("upload_block_id").and_then(Value::as_i64)
}

fn unblock(block: i64) -> Value {
    json!({"action":"unblock_image","block_id":block})
}

/// The only block in force from this account.
fn block_id(state: &Value) -> Result<i64> {
    let blocks = state
        .get("blocked_images")
        .and_then(Value::as_array)
        .context("missing blocked_images")?;
    assert_eq!(blocks.len(), 1);
    blocks
        .first()
        .and_then(|block| block.get("id"))
        .and_then(Value::as_i64)
        .context("missing block id")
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
        (&uri, allow(Some(1)), StatusCode::CONFLICT),
        (&uri, allow(None), StatusCode::UNPROCESSABLE_ENTITY),
        (
            &uri,
            json!({"action":"restore"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (&own, removal(None, false), StatusCode::CONFLICT),
        (&own, allow(Some(1)), StatusCode::CONFLICT),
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
    // This server has no image storage, so its address would only show a placeholder.
    assert_eq!(state.get("public_url"), Some(&Value::Null));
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
    let profile_before: i64 =
        sqlx::query_scalar("SELECT profile_version FROM user_public_profiles WHERE user_id=$1")
            .bind(target)
            .fetch_one(pool)
            .await?;
    let session = storage::insert_session(pool, target, 3600).await?;
    let uri = path(target);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let (status, state) = act(&router, Some(&cookie), &uri, &removal(Some(version), false)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.get("avatar_version"), Some(&Value::Null));
    assert_eq!(state.get("public_url"), Some(&Value::Null));
    assert_eq!(state.get("uploads_blocked"), Some(&json!(true)));
    assert_eq!(state.get("blocked_images"), Some(&json!([])));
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

    let held = hold(&state);
    // A profile save prepared before the removal carries the old version and is refused.
    let (public, saved): (bool, i64) = sqlx::query_as(
        "SELECT avatar_public,profile_version FROM user_public_profiles WHERE user_id=$1",
    )
    .bind(target)
    .fetch_one(pool)
    .await?;
    assert!(!public && saved > profile_before);

    // Repeating it, now with nothing to remove, is refused and adds no history.
    assert_eq!(
        act(&router, Some(&cookie), &uri, &removal(None, false))
            .await?
            .0,
        StatusCode::CONFLICT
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
    assert!(
        profile
            .get("avatar_removed_at")
            .is_some_and(Value::is_string)
    );
    assert_eq!(profile.get("has_avatar"), Some(&json!(false)));

    let (status, state) = act(&router, Some(&cookie), &uri, &allow(held)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hold(&state), None);
    assert_eq!(
        state.get("avatar_version"),
        Some(&Value::Null),
        "the image does not return"
    );
    let repeated = act(&router, Some(&cookie), &uri, &allow(held)).await?;
    assert_eq!(repeated.0, StatusCode::CONFLICT);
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
    let block = block_id(&state)?;
    let held = hold(&state);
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
    assert_eq!(state.get("blocked_images"), Some(&json!([])));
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
    let (_, state) = act(&router, Some(&cookie), &path(target), &allow(held)).await?;
    assert_eq!(block_id(&state)?, block);
    for expected in [StatusCode::OK, StatusCode::CONFLICT] {
        let (status, state) = act(&router, Some(&cookie), &path(target), &unblock(block)).await?;
        assert_eq!(status, expected);
        if status == StatusCode::OK {
            assert_eq!(state.get("blocked_images"), Some(&json!([])));
        }
    }
    assert!(!blocked(sha256).await?);
    assert_eq!(events(pool).await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn avatar_block_is_lifted_only_by_naming_the_one_in_force() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let sha256 = "e".repeat(64);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let block = async |account: Uuid, version: Uuid| {
        let (status, state) = act(
            &router,
            Some(&cookie),
            &path(account),
            &removal(Some(version), true),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        block_id(&state)
    };

    // The first account's block is lifted, then the same image is blocked again elsewhere.
    let (first, version) = with_image(pool, &sha256).await?;
    let old = block(first, version).await?;
    let lifted = act(&router, Some(&cookie), &path(first), &unblock(old)).await?;
    assert_eq!(lifted.0, StatusCode::OK);
    let (second, version) = with_image(pool, &sha256).await?;
    let current = block(second, version).await?;

    // The first account no longer has a say, whichever block its page names.
    let (_, state) = read(&router, Some(&cookie), &path(first)).await?;
    assert_eq!(state.get("blocked_images"), Some(&json!([])));
    for (account, id) in [(first, old), (first, current), (second, old)] {
        let refused = act(&router, Some(&cookie), &path(account), &unblock(id)).await?;
        assert_eq!(refused.0, StatusCode::CONFLICT);
    }
    let blocked = || {
        sqlx::query_scalar::<_, bool>("SELECT avatar_image_blocked($1)")
            .bind(&sha256)
            .fetch_one(pool)
    };
    assert!(blocked().await?);

    // A deleted account's block stays in force and can still be read and lifted.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(second)
        .execute(pool)
        .await?;
    let (status, state) = read(&router, Some(&cookie), &path(second)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(block_id(&state)?, current);
    let gone = act(&router, Some(&cookie), &path(second), &removal(None, false)).await?;
    assert_eq!(gone.0, StatusCode::NOT_FOUND);
    let lifted = act(&router, Some(&cookie), &path(second), &unblock(current)).await?;
    assert_eq!(lifted.0, StatusCode::OK);
    assert!(!blocked().await?);
    Ok(())
}

#[tokio::test]
async fn avatar_upload_block_is_lifted_only_by_naming_the_one_in_force() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let (target, version) = with_image(pool, &"1".repeat(64)).await?;
    let (other, other_version) = with_image(pool, &"2".repeat(64)).await?;
    let uri = path(target);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let (_, state) = act(&router, Some(&cookie), &uri, &removal(Some(version), false)).await?;
    let old = hold(&state);
    let allowed = act(&router, Some(&cookie), &uri, &allow(old)).await?;
    assert_eq!(allowed.0, StatusCode::OK);
    let version = add_image(pool, target, &"3".repeat(64)).await?;
    let (_, state) = act(&router, Some(&cookie), &uri, &removal(Some(version), false)).await?;
    let current = hold(&state);
    assert_ne!(old, current);

    // An old page, or one about another account, cannot lift the newer block.
    let (_, state) = act(
        &router,
        Some(&cookie),
        &path(other),
        &removal(Some(other_version), false),
    )
    .await?;
    let before = events(pool).await?;
    for block in [old, hold(&state)] {
        let refused = act(&router, Some(&cookie), &uri, &allow(block)).await?;
        assert_eq!(refused.0, StatusCode::CONFLICT);
    }
    assert_eq!(events(pool).await?, before);
    let (_, state) = read(&router, Some(&cookie), &uri).await?;
    assert_eq!(hold(&state), current);
    let allowed = act(&router, Some(&cookie), &uri, &allow(current)).await?;
    assert_eq!(allowed.0, StatusCode::OK);
    Ok(())
}

/// Blocking uploads alone took nothing away, so the owner is not told that it did.
#[tokio::test]
async fn avatar_upload_block_without_an_image_is_not_reported_as_a_removal() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let target = user(pool).await?;
    let session = storage::insert_session(pool, target, 3600).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let (status, state) = act(&router, Some(&cookie), &path(target), &removal(None, false)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(hold(&state).is_some());
    let (_, profile) = read(&router, Some(&session), "/v1/me/public-profile").await?;
    assert_eq!(profile.get("avatar_uploads"), Some(&json!("blocked")));
    assert!(profile.get("avatar_removed_at").is_none_or(Value::is_null));
    Ok(())
}

/// Waits until a removal is blocked on a profile row that the caller holds.
async fn removal_is_waiting(pool: &PgPool) -> Result<()> {
    for _ in 0..3000 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
             WHERE wait_event_type='Lock' AND query LIKE '%FROM user_public_profiles%')",
        )
        .fetch_one(pool)
        .await?;
        if waiting {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    anyhow::bail!("the removal never waited for the profile")
}

/// The account is deleted while blocking its uploads waits for its profile row.
#[tokio::test]
async fn avatar_upload_block_is_not_recorded_for_an_account_deleted_meanwhile() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let target = user(pool).await?;
    sqlx::query("INSERT INTO user_public_profiles(user_id) VALUES($1)")
        .bind(target)
        .execute(pool)
        .await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let mut deletion = pool.begin().await?;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(target)
        .execute(&mut *deletion)
        .await?;
    let uri = path(target);
    let body = removal(None, false);
    let blocking = act(&router, Some(&cookie), &uri, &body);
    let deleting = async {
        removal_is_waiting(pool).await?;
        deletion.commit().await?;
        anyhow::Ok(())
    };
    let (blocked, deleted) = tokio::join!(blocking, deleting);
    deleted?;
    assert_eq!(blocked?.0, StatusCode::NOT_FOUND);
    assert_eq!(events(pool).await?, []);
    Ok(())
}

/// The elevation ends while the removal waits for the owner's profile row.
#[tokio::test]
async fn avatar_removal_is_refused_when_the_elevation_ends_during_a_lock_wait() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let (target, version) = with_image(pool, &"f".repeat(64)).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let mut owner = pool.begin().await?;
    sqlx::query("SELECT 1 FROM user_public_profiles WHERE user_id=$1 FOR UPDATE")
        .bind(target)
        .execute(&mut *owner)
        .await?;
    let uri = path(target);
    let body = removal(Some(version), false);
    let removing = act(&router, Some(&cookie), &uri, &body);
    let ending = async {
        removal_is_waiting(pool).await?;
        sqlx::query(
            "UPDATE platform_operator_elevations
             SET created_at=clock_timestamp()-INTERVAL '2 hours',
                 expires_at=clock_timestamp()-INTERVAL '1 second'",
        )
        .execute(pool)
        .await?;
        owner.rollback().await?;
        anyhow::Ok(())
    };
    let (removed, ended) = tokio::join!(removing, ending);
    ended?;
    assert_eq!(removed?.0, StatusCode::FORBIDDEN);
    assert!(has_image(pool, target).await?);
    assert_eq!(events(pool).await?, []);
    Ok(())
}
