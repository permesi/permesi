//! Real PostgreSQL integration tests for optional public identity profiles and
//! the universal avatar service.
//!
//! Exercises private-by-default isolation, username claiming/conflict/quarantine,
//! independent avatar visibility, PNG upload/resize/ETag/304/deletion, and
//! non-enumeration of private vs missing accounts against the canonical schema.

use super::*;
use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, header},
    routing::get,
};
use sha2::{Digest as _, Sha256};
use sqlx::{Connection as _, PgPool};
use std::sync::Arc;
use tower::ServiceExt as _;

async fn database() -> Result<(test_support::postgres::PostgresContainer, PgPool)> {
    test_support::runtime::ensure_container_runtime()?;
    let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    let mut connection = sqlx::PgConnection::connect(&postgres.admin_dsn()).await?;
    test_support::sql::execute_script(
        &mut connection,
        "02_permesi.sql",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../db/sql/02_permesi.sql"
        )),
    )
    .await?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&postgres.admin_dsn())
        .await?;
    Ok((postgres, pool))
}

#[derive(Clone)]
struct TestState {
    pool: PgPool,
    public_identity: Arc<PublicIdentityConfig>,
}

impl axum::extract::FromRef<TestState> for PgPool {
    fn from_ref(state: &TestState) -> Self {
        state.pool.clone()
    }
}

impl axum::extract::FromRef<TestState> for Arc<PublicIdentityConfig> {
    fn from_ref(state: &TestState) -> Self {
        Arc::clone(&state.public_identity)
    }
}

fn router(pool: PgPool, public_identity: Arc<PublicIdentityConfig>) -> Router {
    let state = TestState {
        pool,
        public_identity,
    };
    Router::new()
        .route(
            "/v1/me/public-profile",
            get(get_my_public_profile).put(update_my_public_profile),
        )
        .route(
            "/v1/me/public-profile/username-available",
            get(check_username_available),
        )
        .route(
            "/v1/me/avatar",
            get(delivery::get_my_avatar)
                .put(upload_my_avatar)
                .delete(delete_my_avatar),
        )
        .route("/u/{username}", get(delivery::get_public_profile_html))
        .route(
            "/p/{public_id}",
            get(delivery::get_public_profile_html_by_id),
        )
        .route(
            "/u/{username}/profile.json",
            get(delivery::get_public_profile_json),
        )
        .route(
            "/p/{public_id}/profile.json",
            get(delivery::get_public_profile_json_by_id),
        )
        .route(
            "/u/{username}/vcard",
            get(delivery::get_public_profile_vcard),
        )
        .route(
            "/u/{username}/avatar",
            get(delivery::get_avatar_by_username),
        )
        .route("/a/{public_id}", get(delivery::get_avatar_by_public_id))
        .with_state(state)
}

async fn create_active_user_with_session(
    pool: &PgPool,
    email: &str,
    display_name: &str,
) -> Result<(Uuid, String)> {
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, display_name, opaque_registration_record, status, email_verified_at)
         VALUES ($1, $2, '\\x01'::bytea, 'active', NOW())
         RETURNING id",
    )
    .bind(email)
    .bind(display_name)
    .fetch_one(pool)
    .await?;

    let token = format!("session-token-{user_id}");
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    sqlx::query(
        "INSERT INTO user_sessions (user_id, session_hash, expires_at, auth_time)
         VALUES ($1, $2, NOW() + INTERVAL '1 hour', NOW())",
    )
    .bind(user_id)
    .bind(hash)
    .execute(pool)
    .await?;

    Ok((user_id, format!("permesi_session={token}")))
}

fn sample_png_bytes(width: u32, height: u32) -> Result<Vec<u8>> {
    let img = image::RgbaImage::from_fn(width, height, |x, y| {
        image::Rgba([
            u8::try_from(x % 256).unwrap_or(0),
            u8::try_from(y % 256).unwrap_or(0),
            180,
            255,
        ])
    });
    let mut out = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut out);
    image::DynamicImage::ImageRgba8(img).write_to(&mut cursor, image::ImageFormat::Png)?;
    Ok(out)
}

fn profile_payload(username: &str, profile_public: bool, avatar_public: bool) -> serde_json::Value {
    serde_json::json!({
        "username": username,
        "profile_public": profile_public,
        "avatar_public": avatar_public,
        "headline": "Identity Engineer",
        "bio": "Private bio",
        "location": "Madrid",
        "website_url": "https://alice.example",
        "links": [{"label": "GitHub", "url": "https://github.com/alice"}],
        "visibility": {
            "display_name": "public",
            "avatar": "public",
            "headline": "public",
            "bio": "private",
            "location": "private",
            "website": "public",
            "links": "public"
        }
    })
}

async fn get_status(app: &Router, path: &str) -> Result<StatusCode> {
    let res = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty())?)
        .await?;
    Ok(res.status())
}

async fn put_profile(app: &Router, cookie: &str, body: &serde_json::Value) -> Result<StatusCode> {
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/me/public-profile")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(body)?))?,
        )
        .await?;
    Ok(res.status())
}

async fn assert_avatar_etag_and_304(app: &Router, public_id: &str) -> Result<()> {
    let url = format!("/a/{public_id}?s=128");
    let res = app
        .clone()
        .oneshot(Request::get(&url).body(Body::empty())?)
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static("image/png"))
    );
    let etag = res
        .headers()
        .get(header::ETAG)
        .context("missing avatar ETag")?
        .to_str()?
        .to_owned();
    assert!(
        !res.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .contains("immutable")
    );
    let res304 = app
        .clone()
        .oneshot(
            Request::get(&url)
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(res304.status(), StatusCode::NOT_MODIFIED);
    Ok(())
}

async fn assert_published_json_and_vcard(
    app: &Router,
    pool: &PgPool,
    alice_id: Uuid,
) -> Result<()> {
    let res = app
        .clone()
        .oneshot(Request::get("/u/alice-dev/profile.json").body(Body::empty())?)
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let etag_before = res
        .headers()
        .get(header::ETAG)
        .context("missing profile ETag")?
        .to_str()?
        .to_owned();
    let raw_json = String::from_utf8(to_bytes(res.into_body(), 64 * 1024).await?.to_vec())?;
    assert!(!raw_json.contains("alice@example.test"));
    assert!(!raw_json.contains("Private bio"));
    assert!(!raw_json.contains(&alice_id.to_string()));
    let dto: PublicProfileResponse = serde_json::from_str(&raw_json)?;
    assert_eq!(dto.username, "alice-dev");
    assert_eq!(dto.display_name.as_deref(), Some("Alice Example"));
    assert_eq!(dto.headline.as_deref(), Some("Identity Engineer"));
    assert!(dto.bio.is_none());
    assert!(dto.location.is_none());
    assert_eq!(dto.website.as_deref(), Some("https://alice.example/"));

    // Updating users.display_name must invalidate the public profile ETag.
    sqlx::query("UPDATE users SET display_name = 'Alice Updated' WHERE id = $1")
        .bind(alice_id)
        .execute(pool)
        .await?;
    let after = app
        .clone()
        .oneshot(
            Request::get("/u/alice-dev/profile.json")
                .header(header::IF_NONE_MATCH, &etag_before)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(after.status(), StatusCode::OK);
    let updated_dto: PublicProfileResponse =
        serde_json::from_slice(&to_bytes(after.into_body(), 64 * 1024).await?)?;
    assert_eq!(updated_dto.display_name.as_deref(), Some("Alice Updated"));

    let res = app
        .clone()
        .oneshot(Request::get("/u/alice-dev/vcard").body(Body::empty())?)
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let vcard = String::from_utf8(to_bytes(res.into_body(), 64 * 1024).await?.to_vec())?;
    assert!(vcard.contains("BEGIN:VCARD"));
    assert!(vcard.contains("FN:Alice Updated"));
    assert!(!vcard.contains("alice@example.test"));
    Ok(())
}

async fn assert_owner_preview_and_stale_conflict(app: &Router, cookie: &str) -> Result<()> {
    let preview = app
        .clone()
        .oneshot(
            Request::get("/v1/me/avatar")
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(preview.status(), StatusCode::OK);
    assert_eq!(
        preview.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let mut stale = profile_payload("Alice-Dev", true, true);
    if let Some(obj) = stale.as_object_mut() {
        obj.insert("expected_version".to_owned(), serde_json::json!(999));
    }
    assert_eq!(
        put_profile(app, cookie, &stale).await?,
        StatusCode::CONFLICT
    );
    Ok(())
}

async fn assert_quarantine_and_avatar_deletion(
    app: &Router,
    alice_cookie: &str,
    bob_cookie: &str,
    public_id: &str,
) -> Result<()> {
    let bob_claim = profile_payload("ALICE-DEV", true, false);
    assert_eq!(
        put_profile(app, bob_cookie, &bob_claim).await?,
        StatusCode::CONFLICT
    );
    assert_eq!(
        put_profile(app, alice_cookie, &profile_payload("alice-two", true, true)).await?,
        StatusCode::OK
    );
    assert_eq!(
        put_profile(app, bob_cookie, &bob_claim).await?,
        StatusCode::CONFLICT
    );
    // An immediate second rename within 24 hours is rejected with 429 Too Many Requests.
    assert_eq!(
        put_profile(
            app,
            alice_cookie,
            &profile_payload("alice-three", true, true)
        )
        .await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    let del = app
        .clone()
        .oneshot(
            Request::delete("/v1/me/avatar")
                .header(header::COOKIE, alice_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        get_status(app, &format!("/a/{public_id}?d=404")).await?,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

async fn assert_suspension_and_delete_quarantine(
    app: &Router,
    pool: &PgPool,
    alice_id: Uuid,
    bob_cookie: &str,
) -> Result<()> {
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(alice_id)
        .execute(pool)
        .await?;
    assert_eq!(
        get_status(app, "/u/alice-two/profile.json").await?,
        StatusCode::NOT_FOUND
    );
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(alice_id)
        .execute(pool)
        .await?;
    assert_eq!(
        put_profile(app, bob_cookie, &profile_payload("alice-two", true, false)).await?,
        StatusCode::CONFLICT
    );
    Ok(())
}

#[tokio::test]
async fn existing_user_without_public_profile_row_gets_read_only_empty_state_and_creates_without_avatar_storage()
-> Result<()> {
    let (_postgres, pool) = database().await?;
    // Point S3 at an unreachable local port so any accidental avatar storage dependency
    // during public profile reads or creation fails immediately.
    let s3 = crate::public_identity::s3_config(
        "https://127.0.0.1:1".to_owned(),
        "unused-avatars".to_owned(),
        "us-east-1".to_owned(),
        secrecy::SecretString::from("test-key".to_owned()),
        secrecy::SecretString::from("test-secret".to_owned()),
        true,
    );
    let config = Arc::new(PublicIdentityConfig::s3(
        "https://permesi.com",
        2 * 1024 * 1024,
        90,
        s3,
    )?);
    let app = router(pool.clone(), config);
    let (legacy_id, legacy_cookie) =
        create_active_user_with_session(&pool, "legacy@example.test", "Legacy User").await?;

    // GET /v1/me/public-profile is read-only and returns uninitialized state without inserting a row.
    let res = app
        .clone()
        .oneshot(
            Request::get("/v1/me/public-profile")
                .header(header::COOKIE, &legacy_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let initial: MePublicProfileResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 64 * 1024).await?)?;
    assert_eq!(initial.state, PublicProfileState::Uninitialized);
    assert!(initial.public_id.is_none());
    assert!(initial.urls.is_none());
    assert_eq!(initial.profile_version, 0);
    assert_eq!(initial.display_name.as_deref(), Some("Legacy User"));
    let row_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_public_profiles WHERE user_id = $1")
            .bind(legacy_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(row_count, 0, "GET must not mutate user_public_profiles");

    // First PUT with expected_version=0 initializes and publishes without touching avatar storage.
    let mut create_body = profile_payload("legacy-handle", true, false);
    if let Some(obj) = create_body.as_object_mut() {
        obj.insert("expected_version".to_owned(), serde_json::json!(0));
    }
    assert_eq!(
        put_profile(&app, &legacy_cookie, &create_body).await?,
        StatusCode::OK
    );
    // Replaying expected_version=0 from another tab is rejected with 409 Conflict.
    assert_eq!(
        put_profile(&app, &legacy_cookie, &create_body).await?,
        StatusCode::CONFLICT
    );
    assert_eq!(
        get_status(&app, "/u/legacy-handle/profile.json").await?,
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn public_profile_privacy_quarantine_and_avatar_lifecycle() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let config = Arc::new(PublicIdentityConfig::postgres(
        "https://permesi.com",
        2 * 1024 * 1024,
        90,
    )?);
    let app = router(pool.clone(), config);

    let (alice_id, alice_cookie) =
        create_active_user_with_session(&pool, "alice@example.test", "Alice Example").await?;
    let (_bob_id, bob_cookie) =
        create_active_user_with_session(&pool, "bob@example.test", "Bob Example").await?;

    // Default profile is private with a distinct public_id != user_id.
    let res = app
        .clone()
        .oneshot(
            Request::get("/v1/me/public-profile")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let me: MePublicProfileResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 64 * 1024).await?)?;
    assert_eq!(me.state, PublicProfileState::Uninitialized);
    assert!(!me.profile_public);
    assert!(!me.avatar_public);
    assert!(me.public_id.is_none());

    // Upload avatar (initializes public_id != user_id) and enable avatar_public independently.
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/me/avatar")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(sample_png_bytes(160, 120)?))?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let uploaded: AvatarUploadResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 64 * 1024).await?)?;
    assert_ne!(uploaded.public_id, alice_id.to_string());

    for path in [
        format!("/p/{}/profile.json", uploaded.public_id),
        format!("/a/{}?d=404", uploaded.public_id),
    ] {
        assert_eq!(get_status(&app, &path).await?, StatusCode::NOT_FOUND);
    }

    assert_owner_preview_and_stale_conflict(&app, &alice_cookie).await?;
    assert_eq!(
        put_profile(
            &app,
            &alice_cookie,
            &profile_payload("Alice-Dev", false, true)
        )
        .await?,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, &format!("/a/{}?s=70000", uploaded.public_id)).await?,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/u/alice-dev/profile.json").await?,
        StatusCode::NOT_FOUND
    );
    assert_avatar_etag_and_304(&app, &uploaded.public_id).await?;

    // Publish profile and verify selective field disclosure + rename quarantine.
    assert_eq!(
        put_profile(
            &app,
            &alice_cookie,
            &profile_payload("Alice-Dev", true, true)
        )
        .await?,
        StatusCode::OK
    );
    assert_published_json_and_vcard(&app, &pool, alice_id).await?;
    assert_quarantine_and_avatar_deletion(&app, &alice_cookie, &bob_cookie, &uploaded.public_id)
        .await?;
    assert_suspension_and_delete_quarantine(&app, &pool, alice_id, &bob_cookie).await?;
    Ok(())
}

#[tokio::test]
async fn db_error_response_maps_schema_and_grant_sqlstates_to_503() -> Result<()> {
    for code in ["42P01", "42703", "42501"] {
        let res = db_error_response_for_sqlstate(
            Some(code),
            &"relation \"user_public_profiles\" does not exist",
            "test_op",
        );
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let body = String::from_utf8(to_bytes(res.into_body(), 4096).await?.to_vec())?;
        assert!(body.contains("public_profile_unavailable"));
        assert!(!body.contains("user_public_profiles"));
        assert!(!body.contains(code));
    }

    let other = db_error_response_for_sqlstate(Some("23505"), &"unique violation", "test_op");
    assert_eq!(other.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let none = db_error_response_for_sqlstate(None, &"connection closed", "test_op");
    assert_eq!(none.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}

#[tokio::test]
async fn verify_schema_rejects_missing_tables_and_grants_and_concurrent_writes_avoid_deadlock()
-> Result<()> {
    let (postgres, pool) = database().await?;
    verify_schema(&pool).await?;

    // Avatar-first setup returns the committed profile_version (2) so the first save succeeds.
    let app = router(pool.clone(), Arc::new(PublicIdentityConfig::for_tests()));
    let (_user_id, cookie) =
        create_active_user_with_session(&pool, "avatar-first@example.test", "Avatar First").await?;
    let upload_res = app
        .clone()
        .oneshot(
            Request::put("/v1/me/avatar")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(sample_png_bytes(128, 128)?))?,
        )
        .await?;
    assert_eq!(upload_res.status(), StatusCode::OK);
    let uploaded: AvatarUploadResponse =
        serde_json::from_slice(&to_bytes(upload_res.into_body(), 64 * 1024).await?)?;
    assert_eq!(uploaded.profile_version, 2);

    let mut payload = profile_payload("avatar-first-user", true, true);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "expected_version".to_owned(),
            serde_json::json!(uploaded.profile_version),
        );
    }
    assert_eq!(put_profile(&app, &cookie, &payload).await?, StatusCode::OK);

    // Concurrent first-time profile save and avatar upload must serialize without deadlocking (no 500).
    let (_race_user_id, race_cookie) =
        create_active_user_with_session(&pool, "race-user@example.test", "Race User").await?;
    let race_png = sample_png_bytes(128, 128)?;
    let race_payload = profile_payload("race-handle", true, false);
    let save_fut = put_profile(&app, &race_cookie, &race_payload);
    let upload_fut = async {
        let res = app
            .clone()
            .oneshot(
                Request::put("/v1/me/avatar")
                    .header(header::COOKIE, &race_cookie)
                    .header(header::CONTENT_TYPE, "image/png")
                    .body(Body::from(race_png))?,
            )
            .await?;
        Ok::<StatusCode, anyhow::Error>(res.status())
    };
    let (save_status, upload_status) = tokio::join!(save_fut, upload_fut);
    assert_ne!(save_status?, StatusCode::INTERNAL_SERVER_ERROR);
    assert_ne!(upload_status?, StatusCode::INTERNAL_SERVER_ERROR);

    // Verify a least-privilege role missing grants fails verify_schema with actionable guidance.
    sqlx::query("CREATE ROLE restricted_runtime LOGIN PASSWORD 'test_pass'")
        .execute(&pool)
        .await?;
    let restricted_dsn = postgres
        .admin_dsn()
        .replace("postgres:postgres@", "restricted_runtime:test_pass@");
    let restricted_pool = PgPool::connect(&restricted_dsn).await?;
    let grant_err = verify_schema(&restricted_pool).await.err().ok_or_else(|| {
        anyhow::anyhow!("verify_schema must fail when runtime grants are missing")
    })?;
    assert!(
        grant_err
            .to_string()
            .contains("SELECT ON user_public_profiles")
    );
    restricted_pool.close().await;

    // Verify missing table fails startup schema check with actionable guidance.
    sqlx::query("DROP TABLE user_avatar_blobs")
        .execute(&pool)
        .await?;
    let err = verify_schema(&pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must fail when a table is missing"))?;
    assert!(err.to_string().contains("user_avatar_blobs"));
    Ok(())
}
