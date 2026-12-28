//! Real PostgreSQL + `RustFS` integration tests for optional public identity profiles
//! and S3-only universal avatar storage via `s3m-core`.
//!
//! Exercises private-by-default isolation, username claiming/conflict/quarantine,
//! independent avatar visibility, PNG upload/resize/ETag/304/replacement/deletion against
//! a real `RustFS` S3 container, claim-fenced upload/cleanup recovery, active-object
//! protection, and core IAM/profile availability when object storage is disabled or down.

mod claims;
mod moderation;
mod public_keys;
mod stored_files;

use super::*;
use crate::public_identity::{AvatarLifecycleTiming, s3::S3Config};
use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, header},
    routing::get,
};
use secrecy::SecretString;
use sha2::{Digest as _, Sha256};
use sqlx::{Connection as _, PgPool};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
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

fn build_s3_config(base_url: &str, s3_config: &S3Config) -> Result<PublicIdentityConfig> {
    temp_env::with_vars(
        [
            ("AWS_ACCESS_KEY_ID", None::<&str>),
            ("AWS_SECRET_ACCESS_KEY", None::<&str>),
        ],
        || {
            PublicIdentityConfig::s3(
                base_url,
                base_url,
                crate::public_identity::DEFAULT_AVATAR_MAX_UPLOAD_BYTES,
                crate::public_identity::DEFAULT_USERNAME_QUARANTINE_DAYS,
                s3_config,
            )
        },
    )
}

fn rustfs_public_config(
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
) -> Result<PublicIdentityConfig> {
    let mut cfg = build_s3_config(
        "https://permesi.dev",
        &S3Config {
            endpoint: rustfs.endpoint().to_owned(),
            bucket: bucket.to_owned(),
            region: rustfs.region().to_owned(),
            access_key_id: SecretString::from(rustfs.access_key().to_owned()),
            secret_access_key: SecretString::from(rustfs.secret_key().to_owned()),
            force_path_style: true,
            timeout: Duration::from_secs(10),
        },
    )?;
    // Short grace & backoff timings make cleanup worker tests deterministic without sleeping.
    cfg.timing = AvatarLifecycleTiming {
        upload_lease: Duration::from_secs(60),
        cleanup_claim_ttl: Duration::from_secs(30),
        replacement_grace: Duration::from_millis(10),
        retry_base_backoff: Duration::from_millis(50),
        retry_max_backoff: Duration::from_secs(2),
        upload_deadline: Duration::from_secs(15),
    };
    Ok(cfg)
}

#[derive(Clone)]
struct TestState {
    pool: PgPool,
    public_identity: Arc<PublicIdentityConfig>,
    auth: Arc<AuthState>,
}

impl axum::extract::FromRef<TestState> for Arc<AuthState> {
    fn from_ref(state: &TestState) -> Self {
        Arc::clone(&state.auth)
    }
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

fn router(pool: PgPool, public_identity: Arc<PublicIdentityConfig>) -> Result<Router> {
    let auth = crate::api::AppState::for_tests(pool.clone())?.auth;
    let state = TestState {
        pool,
        public_identity,
        auth,
    };
    Ok(Router::new()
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
        .route(
            "/{profile}/profile.json",
            get(delivery::get_public_profile_json),
        )
        .route("/{profile}/vcard", get(delivery::get_public_profile_vcard))
        .route("/a/{public_id}", get(delivery::get_avatar_by_public_id))
        .route(
            "/a/{public_id}/avatar",
            get(delivery::get_avatar_by_public_id_alias),
        )
        .with_state(state))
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

    Ok((user_id, format!("__Host-permesi_session={token}")))
}

fn sample_png_bytes(width: u32, height: u32, tint: u8) -> Result<Vec<u8>> {
    let img = image::RgbaImage::from_fn(width, height, |x, y| {
        image::Rgba([
            u8::try_from(x % 256).unwrap_or(0),
            u8::try_from(y % 256).unwrap_or(0),
            tint,
            255,
        ])
    });
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)?;
    Ok(out)
}

fn profile_payload(username: &str, profile_public: bool, avatar_public: bool) -> serde_json::Value {
    serde_json::json!({
        "username": username,
        "profile_public": profile_public,
        "avatar_public": avatar_public,
        "headline": "Identity Architect",
        "bio": "Private bio should stay hidden",
        "location": "Remote",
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

async fn put_profile(
    app: &Router,
    cookie: &str,
    payload: &serde_json::Value,
) -> Result<StatusCode> {
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/me/public-profile")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(payload)?))?,
        )
        .await?;
    Ok(res.status())
}

async fn upload_avatar(app: &Router, cookie: &str, png: Vec<u8>) -> Result<(StatusCode, Vec<u8>)> {
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/me/avatar")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(png))?,
        )
        .await?;
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 128 * 1024).await?.to_vec();
    Ok((status, bytes))
}

async fn get_status(app: &Router, uri: &str) -> Result<StatusCode> {
    Ok(app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty())?)
        .await?
        .status())
}

#[tokio::test]
async fn db_error_response_maps_schema_and_grant_sqlstates_to_503() -> Result<()> {
    for code in ["42P01", "42703", "42883", "42501"] {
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

fn mock_bucket_config(server: &wiremock::MockServer) -> Result<Arc<PublicIdentityConfig>> {
    Ok(Arc::new(build_s3_config(
        "https://permesi.dev",
        &S3Config {
            endpoint: server.uri(),
            bucket: "permesi-avatars".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: SecretString::from("fixture-id".to_owned()),
            secret_access_key: SecretString::from("fixture-key".to_owned()),
            force_path_style: true,
            timeout: Duration::from_secs(10),
        },
    )?))
}

/// Credentials that may not read the versioning setting must not hide a versioned bucket: the
/// first deletion shows it, and uploads stop.
async fn assert_versioned_deletion_blocks_uploads(pool: &PgPool) -> Result<()> {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(403))
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("DELETE"))
        .respond_with(
            wiremock::ResponseTemplate::new(204).insert_header("x-amz-delete-marker", "true"),
        )
        .mount(&server)
        .await;
    let prefix = format!("avatars/{}/{}", Uuid::new_v4(), Uuid::new_v4());
    let key = format!("{prefix}/64.webp");
    sqlx::query(
        "INSERT INTO avatar_storage_deletions (object_key, storage_key_prefix) VALUES ($1, $2)",
    )
    .bind(&key)
    .bind(&prefix)
    .execute(pool)
    .await?;

    let config = mock_bucket_config(&server)?;
    let cancel = CancellationToken::new();
    let worker = spawn_avatar_cleanup_worker(pool.clone(), Arc::clone(&config), cancel.clone())
        .context("expected a worker")?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !config.is_bucket_versioning_blocked() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("uploads stayed open on a versioned bucket")?;
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(3), worker).await??;
    let removed = sqlx::query("DELETE FROM avatar_storage_deletions WHERE object_key = $1")
        .bind(&key)
        .execute(pool)
        .await?;
    assert_eq!(
        removed.rows_affected(),
        1,
        "the image still waits for its deletion"
    );
    Ok(())
}

/// A stalled access check must not leave uploads open on a versioned bucket.
#[tokio::test]
async fn bucket_probe_blocks_versioned_uploads_while_the_access_check_stalls() -> Result<()> {
    use wiremock::matchers::{method, path_regex, query_param};
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(method("GET"))
        .and(path_regex("/avatars/.+/64[.]webp$"))
        .respond_with(wiremock::ResponseTemplate::new(404).set_delay(Duration::from_secs(30)))
        .mount(&server)
        .await;
    wiremock::Mock::given(method("GET"))
        .and(query_param("versioning", ""))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
        ))
        .mount(&server)
        .await;
    let config = mock_bucket_config(&server)?;
    let pool =
        sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://127.0.0.1:1/permesi")?;
    let cancel = CancellationToken::new();
    let worker = spawn_avatar_cleanup_worker(pool, Arc::clone(&config), cancel.clone())
        .context("expected a worker")?;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !config.is_bucket_versioning_blocked() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("uploads stayed open while the access check stalled")?;
    // Shutdown does not wait for the stalled check either.
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(3), worker).await??;
    Ok(())
}

async fn assert_all_variants_exist(
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    prefix: &str,
    expected_present: bool,
) -> Result<()> {
    for size in [64_u16, 128, 256, 512] {
        let key = format!("{prefix}/{size}.webp");
        assert_eq!(
            rustfs.object_exists(bucket, &key).await?,
            expected_present,
            "unexpected RustFS presence for {key}"
        );
    }
    Ok(())
}

/// With an avatar origin, a stored image is public only there; the owner preview stays on the
/// main host and still needs a session.
async fn assert_stored_avatar_stays_on_its_dedicated_host(
    pool: &PgPool,
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    avatar: &AvatarUploadResponse,
    cookie: &str,
) -> Result<()> {
    let origin =
        crate::public_identity::avatar_origin::AvatarOrigin::parse("https://avatars.example.com")?;
    let mut state = crate::api::AppState::for_tests(pool.clone())?;
    state.public_identity =
        Arc::new(rustfs_public_config(rustfs, bucket)?.with_avatar_origin(origin)?);
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let image = format!("/a/{}?s=128", avatar.public_id);
    let (avatars, main) = ("avatars.example.com", "auth.example.com");
    for (host, uri, cookie, expected) in [
        (avatars, image.as_str(), None, StatusCode::OK),
        (
            avatars,
            "/alice-dev/avatar?s=128",
            None,
            StatusCode::NOT_FOUND,
        ),
        (main, image.as_str(), None, StatusCode::NOT_FOUND),
        (main, "/alice-dev/avatar?s=128", None, StatusCode::NOT_FOUND),
        (main, "/v1/me/avatar", Some(cookie), StatusCode::OK),
        (main, "/v1/me/avatar", None, StatusCode::UNAUTHORIZED),
        (
            avatars,
            "/v1/me/avatar",
            Some(cookie),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let mut request = Request::get(uri).header(header::HOST, host);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let response = app.clone().oneshot(request.body(Body::empty())?).await?;
        assert_eq!(response.status(), expected, "{host} {uri}");
        if expected == StatusCode::OK {
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE),
                Some(&HeaderValue::from_static("image/webp"))
            );
        }
    }
    Ok(())
}

async fn assert_all_variants_served_with_etag(app: &Router, public_id: &str) -> Result<()> {
    for size in [64_u16, 128, 256, 512] {
        let resp = app
            .clone()
            .oneshot(Request::get(format!("/a/{public_id}?s={size}")).body(Body::empty())?)
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("image/webp"))
        );
        let etag = resp
            .headers()
            .get(header::ETAG)
            .context("missing avatar ETag")?
            .to_str()?
            .to_owned();
        let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await?;
        let decoded = webp::Decoder::new(&bytes)
            .decode()
            .context("expected a WebP file")?;
        assert_eq!(decoded.width(), u32::from(size));
        assert_eq!(decoded.height(), u32::from(size));

        // A cached PNG of the same picture has the same fingerprint but is another file.
        let png_etag = etag.replace("-webp", "");
        assert_ne!(png_etag, etag);
        let png_cached = Request::get(format!("/a/{public_id}?s={size}"))
            .header(header::IF_NONE_MATCH, png_etag)
            .body(Body::empty())?;
        let changed = app.clone().oneshot(png_cached).await?;
        assert_eq!(changed.status(), StatusCode::OK);

        let not_mod = app
            .clone()
            .oneshot(
                Request::get(format!("/a/{public_id}?s={size}"))
                    .header(header::IF_NONE_MATCH, &etag)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
    }
    Ok(())
}

async fn assert_invalid_credentials_preserve_active_avatar(
    pool: &PgPool,
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    config: &PublicIdentityConfig,
    cookie: &str,
    active_prefix: &str,
) -> Result<()> {
    let bad_cfg = Arc::new(build_s3_config(
        "https://permesi.dev",
        &S3Config {
            endpoint: rustfs.endpoint().to_owned(),
            bucket: bucket.to_owned(),
            region: rustfs.region().to_owned(),
            access_key_id: SecretString::from("wrong-access-key".to_owned()),
            secret_access_key: SecretString::from("wrong-secret-key".to_owned()),
            force_path_style: true,
            timeout: Duration::from_secs(5),
        },
    )?);
    let bad_app = router(pool.clone(), bad_cfg)?;
    let (bad_status, _) = upload_avatar(&bad_app, cookie, sample_png_bytes(80, 80, 30)?).await?;
    assert_eq!(bad_status, StatusCode::SERVICE_UNAVAILABLE);
    // Worker drains the 4 staged rows released by the failed upload (idempotent NoSuchKey)
    // while leaving the active avatar untouched.
    let s3 = config.avatar_store.s3().context("expected S3 store")?;
    let cancel = CancellationToken::new();
    assert_eq!(
        storage::drain_avatar_deletions_once(pool, s3, config.timing, &cancel).await,
        4
    );
    assert_all_variants_exist(rustfs, bucket, active_prefix, true).await?;
    Ok(())
}

async fn get_public_profile(app: &Router, address: &str) -> Result<PublicProfileResponse> {
    let response = app
        .clone()
        .oneshot(Request::get(format!("/{address}/profile.json")).body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK, "{address}");
    Ok(serde_json::from_slice(
        &to_bytes(response.into_body(), 64 * 1024).await?,
    )?)
}

/// A name leads to whoever holds it now. Everything a site may have stored leads to the ID,
/// so it stays with the first holder after the name moved to somebody else.
async fn assert_name_follows_its_holder_and_id_does_not(pool: &PgPool) -> Result<()> {
    let app = router(pool.clone(), Arc::new(PublicIdentityConfig::for_tests()))?;
    let (_, first_cookie) =
        create_active_user_with_session(pool, "first@example.test", "First Holder").await?;
    let (_, second_cookie) =
        create_active_user_with_session(pool, "second@example.test", "Second Holder").await?;

    let claim = profile_payload("moving-name", true, false);
    assert_eq!(
        put_profile(&app, &first_cookie, &claim).await?,
        StatusCode::OK
    );
    let first = get_public_profile(&app, "moving-name").await?;
    let first_id = first.public_id.clone();
    assert_eq!(first.profile_url, format!("https://permesi.dev/{first_id}"));
    let card = app
        .clone()
        .oneshot(Request::get(format!("/{first_id}/vcard")).body(Body::empty())?)
        .await?;
    let card = String::from_utf8(to_bytes(card.into_body(), 64 * 1024).await?.to_vec())?;
    assert!(card.contains(&format!("URL:https://permesi.dev/{first_id}\r\n")));
    assert!(card.contains("NICKNAME:moving-name\r\n"));

    // Giving up the name keeps the profile public under its ID.
    let mut nameless = claim.clone();
    if let Some(fields) = nameless.as_object_mut() {
        fields.insert("username".to_owned(), serde_json::Value::Null);
    }
    assert_eq!(
        put_profile(&app, &first_cookie, &nameless).await?,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, "/moving-name/profile.json").await?,
        StatusCode::NOT_FOUND
    );
    sqlx::query("UPDATE username_reservations SET reserved_until = NOW() WHERE username = $1")
        .bind("moving-name")
        .execute(pool)
        .await?;
    assert_eq!(
        put_profile(&app, &second_cookie, &claim).await?,
        StatusCode::OK
    );

    let second = get_public_profile(&app, "moving-name").await?;
    assert_eq!(second.display_name.as_deref(), Some("Second Holder"));
    assert_ne!(second.public_id, first_id);
    let kept = get_public_profile(&app, &first_id).await?;
    assert_eq!(kept.display_name.as_deref(), Some("First Holder"));
    assert_eq!(kept.username, None);
    let card = app
        .clone()
        .oneshot(Request::get(format!("/{first_id}/vcard")).body(Body::empty())?)
        .await?;
    let card = String::from_utf8(to_bytes(card.into_body(), 64 * 1024).await?.to_vec())?;
    assert!(!card.contains("NICKNAME"));

    // The removed addresses no longer answer, and a private profile stays hidden by ID too.
    for gone in [
        format!("/p/{first_id}/profile.json"),
        "/moving-name/avatar".to_owned(),
    ] {
        assert_eq!(
            get_status(&app, &gone).await?,
            StatusCode::NOT_FOUND,
            "{gone}"
        );
    }
    // A name from before today's length rule stays usable; choosing one is still refused.
    sqlx::query("UPDATE user_public_profiles SET username = 'old' WHERE public_id = $1::uuid")
        .bind(&first_id)
        .execute(pool)
        .await?;
    for (name, answer) in [("old", StatusCode::OK), ("new", StatusCode::BAD_REQUEST)] {
        let saved = profile_payload(name, true, false);
        assert_eq!(
            put_profile(&app, &first_cookie, &saved).await?,
            answer,
            "{name}"
        );
    }
    sqlx::query("UPDATE user_public_profiles SET username = NULL WHERE public_id = $1::uuid")
        .bind(&first_id)
        .execute(pool)
        .await?;

    if let Some(fields) = nameless.as_object_mut() {
        fields.insert("profile_public".to_owned(), serde_json::json!(false));
    }
    assert_eq!(
        put_profile(&app, &first_cookie, &nameless).await?,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&app, &format!("/{first_id}/profile.json")).await?,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

async fn assert_published_privacy_etag_quarantine_and_cooldown(
    pool: &PgPool,
    app: &Router,
    alice_id: Uuid,
    alice_cookie: &str,
    bob_cookie: &str,
) -> Result<()> {
    // Public profile JSON & vCard must omit email, private bio/location, and internal user_id.
    let res = app
        .clone()
        .oneshot(Request::get("/alice-dev/profile.json").body(Body::empty())?)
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
    assert_eq!(dto.username.as_deref(), Some("alice-dev"));
    assert_eq!(dto.display_name.as_deref(), Some("Alice Example"));
    assert!(dto.bio.is_none());
    assert!(dto.location.is_none());

    // Updating users.display_name invalidates profile ETag and updates vCard.
    sqlx::query("UPDATE users SET display_name = 'Alice Updated' WHERE id = $1")
        .bind(alice_id)
        .execute(pool)
        .await?;
    let after = app
        .clone()
        .oneshot(
            Request::get("/alice-dev/profile.json")
                .header(header::IF_NONE_MATCH, &etag_before)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(after.status(), StatusCode::OK);
    let vcard_res = app
        .clone()
        .oneshot(Request::get("/alice-dev/vcard").body(Body::empty())?)
        .await?;
    assert_eq!(vcard_res.status(), StatusCode::OK);
    let vcard = String::from_utf8(to_bytes(vcard_res.into_body(), 64 * 1024).await?.to_vec())?;
    assert!(vcard.contains("FN:Alice Updated"));
    assert!(!vcard.contains("alice@example.test"));

    // Optimistic concurrency rejects stale expected_version with 409 Conflict.
    let mut stale = profile_payload("Alice-Dev", true, true);
    if let Some(obj) = stale.as_object_mut() {
        obj.insert("expected_version".to_owned(), serde_json::json!(999));
    }
    assert_eq!(
        put_profile(app, alice_cookie, &stale).await?,
        StatusCode::CONFLICT
    );

    // Case-insensitive conflict, rename quarantine, and 24-hour rename cooldown.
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
    assert_eq!(
        put_profile(
            app,
            alice_cookie,
            &profile_payload("alice-three", true, true)
        )
        .await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

async fn assert_active_protection_and_explicit_delete(
    pool: &PgPool,
    app: &Router,
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    config: &PublicIdentityConfig,
    cookie: &str,
    second: &AvatarUploadResponse,
) -> Result<()> {
    let second_prefix = format!("avatars/{}/{}", second.public_id, second.avatar_version);
    let s3 = config.avatar_store.s3().context("expected S3 store")?;
    let cancel = CancellationToken::new();

    // Active-avatar protection: queued active keys must be skipped by the cleanup worker.
    let active_key = format!("{second_prefix}/128.webp");
    sqlx::query(
        "INSERT INTO avatar_storage_deletions (object_key, storage_key_prefix, next_attempt_at)
         VALUES ($1, $2, NOW() - INTERVAL '1 minute')",
    )
    .bind(&active_key)
    .bind(&second_prefix)
    .execute(pool)
    .await?;
    assert_eq!(
        storage::drain_avatar_deletions_once(pool, s3, config.timing, &cancel).await,
        0
    );
    assert!(rustfs.object_exists(bucket, &active_key).await?);
    sqlx::query("DELETE FROM avatar_storage_deletions WHERE object_key = $1")
        .bind(&active_key)
        .execute(pool)
        .await?;

    // Explicit avatar delete disables avatar_public and queues all 4 keys for cleanup.
    let del_res = app
        .clone()
        .oneshot(
            Request::delete("/v1/me/avatar")
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        get_status(app, &format!("/a/{}?d=404", second.public_id)).await?,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        storage::drain_avatar_deletions_once(pool, s3, config.timing, &cancel).await,
        4
    );
    assert_all_variants_exist(rustfs, bucket, &second_prefix, false).await?;
    Ok(())
}

async fn assert_account_cascade_and_concurrent_writes(
    pool: &PgPool,
    app: &Router,
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    config: &PublicIdentityConfig,
    alice_id: Uuid,
    bob_cookie: &str,
) -> Result<()> {
    let s3 = config.avatar_store.s3().context("expected S3 store")?;
    let cancel = CancellationToken::new();

    // Suspending Alice hides her public profile, and deleting Alice quarantines her handle.
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(alice_id)
        .execute(pool)
        .await?;
    assert_eq!(
        get_status(app, "/alice-two/profile.json").await?,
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

    let (bob_status, bob_body) =
        upload_avatar(app, bob_cookie, sample_png_bytes(96, 96, 90)?).await?;
    assert_eq!(bob_status, StatusCode::OK);
    let bob_upload: AvatarUploadResponse = serde_json::from_slice(&bob_body)?;
    let bob_prefix = format!(
        "avatars/{}/{}",
        bob_upload.public_id, bob_upload.avatar_version
    );
    sqlx::query("DELETE FROM users WHERE email = 'bob@example.test'")
        .execute(pool)
        .await?;
    assert_eq!(
        storage::drain_avatar_deletions_once(pool, s3, config.timing, &cancel).await,
        4
    );
    assert_all_variants_exist(rustfs, bucket, &bob_prefix, false).await?;

    // Concurrent first-time profile save and avatar upload serialize cleanly: both succeed
    // (or profile save returns 409) and the uploaded avatar is persisted consistently.
    let (race_id, race_cookie) =
        create_active_user_with_session(pool, "race@example.test", "Race User").await?;
    let race_payload = profile_payload("race-user", true, false);
    let (save_status, up_res) = tokio::join!(
        put_profile(app, &race_cookie, &race_payload),
        upload_avatar(app, &race_cookie, sample_png_bytes(128, 128, 200)?)
    );
    let save_code = save_status?;
    let (up_code, _) = up_res?;
    assert!(
        save_code == StatusCode::OK || save_code == StatusCode::CONFLICT,
        "unexpected concurrent save status: {save_code}"
    );
    assert_eq!(up_code, StatusCode::OK);
    let stored_prefix: Option<String> =
        sqlx::query_scalar("SELECT storage_key_prefix FROM user_avatars WHERE user_id = $1")
            .bind(race_id)
            .fetch_optional(pool)
            .await?;
    assert!(stored_prefix.is_some());
    Ok(())
}

async fn assert_initial_upload_and_publish(
    app: &Router,
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    alice_id: Uuid,
    alice_cookie: &str,
) -> Result<(AvatarUploadResponse, String)> {
    let res = app
        .clone()
        .oneshot(
            Request::get("/v1/me/public-profile")
                .header(header::COOKIE, alice_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let initial: MePublicProfileResponse =
        serde_json::from_slice(&to_bytes(res.into_body(), 64 * 1024).await?)?;
    assert_eq!(initial.state, PublicProfileState::Uninitialized);
    assert!(initial.public_id.is_none());

    let (status, body) = upload_avatar(app, alice_cookie, sample_png_bytes(160, 120, 180)?).await?;
    assert_eq!(status, StatusCode::OK);
    let first: AvatarUploadResponse = serde_json::from_slice(&body)?;
    assert_ne!(first.public_id, alice_id.to_string());
    assert_eq!(first.profile_version, 2);
    let first_prefix = format!("avatars/{}/{}", first.public_id, first.avatar_version);
    assert_all_variants_exist(rustfs, bucket, &first_prefix, true).await?;

    assert_eq!(
        get_status(app, &format!("/a/{}?d=404", first.public_id)).await?,
        StatusCode::NOT_FOUND
    );
    let preview = app
        .clone()
        .oneshot(
            Request::get("/v1/me/avatar")
                .header(header::COOKIE, alice_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(preview.status(), StatusCode::OK);
    assert_eq!(
        preview.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    let mut payload = profile_payload("Alice-Dev", true, true);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "expected_version".to_owned(),
            serde_json::json!(first.profile_version),
        );
    }
    assert_eq!(
        put_profile(app, alice_cookie, &payload).await?,
        StatusCode::OK
    );
    Ok((first, first_prefix))
}

async fn switch_images(pool: &PgPool, actor: Uuid, enabled: bool) -> Result<()> {
    let mut tx = pool.begin().await?;
    switch::lock(&mut tx).await?;
    switch::set_user_images(&mut tx, actor, enabled).await?;
    tx.commit().await?;
    Ok(())
}

/// While the switch is off, no stored image is served by any route or validator and no
/// upload is accepted; turning it on restores the same image, because nothing was deleted.
async fn assert_switch_stops_and_restores_images(
    pool: &PgPool,
    app: &Router,
    rustfs: &test_support::rustfs::RustfsContainer,
    bucket: &str,
    (user_id, cookie): (Uuid, &str),
    stored: &AvatarUploadResponse,
) -> Result<()> {
    let (operator, _) =
        create_active_user_with_session(pool, "operator@example.test", "Operator").await?;
    let by_id = format!("/a/{}", stored.public_id);
    let image_etag = format!("\"a-{}-128-webp\"", stored.sha256_etag);
    let fetch = |uri: String| {
        let (app, etag) = (app.clone(), image_etag.clone());
        async move {
            let request = Request::get(uri)
                .header(header::IF_NONE_MATCH, etag)
                .header(header::COOKIE, cookie)
                .body(Body::empty())?;
            anyhow::Ok(app.oneshot(request).await?)
        }
    };
    let public = [by_id.clone(), format!("{by_id}/avatar")];
    for uri in &public {
        let status = fetch(format!("{uri}?s=128")).await?.status();
        assert_eq!(status, StatusCode::NOT_MODIFIED);
    }

    switch_images(pool, operator, false).await?;
    for uri in &public {
        // A cached image must not be confirmed as current: its validator gets a new body.
        let response = fetch(format!("{uri}?s=128")).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("image/svg+xml; charset=utf-8"))
        );
        let missing = fetch(format!("{uri}?s=128&d=404")).await?;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        // Neither answer may be cached, or it would outlive turning images on again.
        for answer in [&response, &missing] {
            assert_eq!(
                answer.headers().get(header::CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store"))
            );
        }
    }
    assert_eq!(
        fetch("/v1/me/avatar".to_owned()).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (status, body) = upload_avatar(app, cookie, sample_png_bytes(80, 80, 90)?).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(String::from_utf8_lossy(&body).contains("user_images_disabled"));

    // An upload that passed the first check before the switch still cannot commit.
    let processed = crate::public_identity::avatar::process_uploaded_png(
        &sample_png_bytes(64, 64, 10)?,
        2 * 1024 * 1024,
    )
    .map_err(|err| anyhow::anyhow!(err.message()))?;
    let version = Uuid::new_v4();
    let late = storage::persist_avatar_metadata(
        pool,
        user_id,
        version,
        Uuid::new_v4(),
        &format!("avatars/{}/{version}", stored.public_id),
        &processed,
        AvatarLifecycleTiming::default(),
    )
    .await;
    assert!(matches!(
        late,
        Err(storage::PersistAvatarError::ImagesDisabled)
    ));

    let profile = fetch("/v1/me/public-profile".to_owned()).await?;
    let profile: MePublicProfileResponse =
        serde_json::from_slice(&to_bytes(profile.into_body(), 64 * 1024).await?)?;
    assert_eq!(profile.user_images, UserImagesState::Off);
    assert_eq!(
        profile.avatar_version.as_deref(),
        Some(&*stored.avatar_version)
    );
    let prefix = format!("avatars/{}/{}", stored.public_id, stored.avatar_version);
    assert_all_variants_exist(rustfs, bucket, &prefix, true).await?;

    switch_images(pool, operator, true).await?;
    assert_all_variants_served_with_etag(app, &stored.public_id).await?;
    assert_eq!(
        fetch("/v1/me/avatar".to_owned()).await?.status(),
        StatusCode::OK
    );
    Ok(())
}

/// Real PostgreSQL + `RustFS` end-to-end lifecycle:
/// upload, fetch all 4 resized variants, ETag/304, invalid-credential isolation,
/// replacement + worker S3 cleanup, active protection, explicit deletion,
/// account cascade cleanup, and concurrent writes.
#[tokio::test]
async fn rustfs_full_avatar_lifecycle_privacy_replacement_and_cascade_cleanup() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let rustfs = test_support::rustfs::RustfsContainer::start().await?;
    let bucket = test_support::rustfs::unique_bucket("avatars");
    rustfs.create_bucket(&bucket).await?;
    verify_schema(&pool).await?;

    let config = Arc::new(rustfs_public_config(&rustfs, &bucket)?);
    let app = router(pool.clone(), Arc::clone(&config))?;
    let (alice_id, alice_cookie) =
        create_active_user_with_session(&pool, "alice@example.test", "Alice Example").await?;
    let (_bob_id, bob_cookie) =
        create_active_user_with_session(&pool, "bob@example.test", "Bob Example").await?;

    let (first, first_prefix) =
        assert_initial_upload_and_publish(&app, &rustfs, &bucket, alice_id, &alice_cookie).await?;
    assert_all_variants_served_with_etag(&app, &first.public_id).await?;
    assert_eq!(
        get_status(&app, "/alice-dev/avatar?s=128").await?,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_status(&app, &format!("/a/{}/avatar?s=128", first.public_id)).await?,
        StatusCode::OK
    );

    assert_switch_stops_and_restores_images(
        &pool,
        &app,
        &rustfs,
        &bucket,
        (alice_id, &alice_cookie),
        &first,
    )
    .await?;

    assert_stored_avatar_stays_on_its_dedicated_host(
        &pool,
        &rustfs,
        &bucket,
        &first,
        &alice_cookie,
    )
    .await?;

    assert_published_privacy_etag_quarantine_and_cooldown(
        &pool,
        &app,
        alice_id,
        &alice_cookie,
        &bob_cookie,
    )
    .await?;

    // Invalid S3 credentials fail cleanly without corrupting the active avatar.
    assert_invalid_credentials_preserve_active_avatar(
        &pool,
        &rustfs,
        &bucket,
        &config,
        &alice_cookie,
        &first_prefix,
    )
    .await?;

    // Replace avatar -> worker purges old 4 objects while preserving new 4 objects.
    let (status, body) =
        upload_avatar(&app, &alice_cookie, sample_png_bytes(200, 200, 40)?).await?;
    assert_eq!(status, StatusCode::OK);
    let second: AvatarUploadResponse = serde_json::from_slice(&body)?;
    assert_ne!(second.avatar_version, first.avatar_version);
    let second_prefix = format!("avatars/{}/{}", second.public_id, second.avatar_version);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let s3 = config.avatar_store.s3().context("expected S3 store")?;
    let cancel = CancellationToken::new();
    assert_eq!(
        storage::drain_avatar_deletions_once(&pool, s3, config.timing, &cancel).await,
        4
    );
    assert_all_variants_exist(&rustfs, &bucket, &first_prefix, false).await?;
    assert_all_variants_exist(&rustfs, &bucket, &second_prefix, true).await?;

    assert_active_protection_and_explicit_delete(
        &pool,
        &app,
        &rustfs,
        &bucket,
        &config,
        &alice_cookie,
        &second,
    )
    .await?;
    assert_account_cascade_and_concurrent_writes(
        &pool,
        &app,
        &rustfs,
        &bucket,
        &config,
        alice_id,
        &bob_cookie,
    )
    .await?;

    rustfs.remove().await?;
    Ok(())
}

async fn assert_s3_outage_backoff_and_isolation(pool: &PgPool, cookie: &str) -> Result<()> {
    let unreachable_cfg = Arc::new(build_s3_config(
        "https://permesi.dev",
        &S3Config {
            endpoint: "http://127.0.0.1:1".to_owned(),
            bucket: "unreachable-avatars".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: SecretString::from("ak".to_owned()),
            secret_access_key: SecretString::from("sk".to_owned()),
            force_path_style: true,
            timeout: Duration::from_secs(2),
        },
    )?);
    let outage_app = router(pool.clone(), Arc::clone(&unreachable_cfg))?;
    let (outage_status, _) =
        upload_avatar(&outage_app, cookie, sample_png_bytes(64, 64, 50)?).await?;
    assert_eq!(outage_status, StatusCode::SERVICE_UNAVAILABLE);

    // Exhaust this config's isolated upload permit pool (never affects other parallel test
    // routers) and verify non-avatar profile endpoints stay 200 OK while uploads fail fast (503).
    let mut held_permits = Vec::new();
    while let Some(permit) = unreachable_cfg.try_acquire_s3_upload_permit() {
        held_permits.push(permit);
    }
    let (busy_status, _) =
        upload_avatar(&outage_app, cookie, sample_png_bytes(64, 64, 55)?).await?;
    assert_eq!(busy_status, StatusCode::SERVICE_UNAVAILABLE);
    let profile_res = outage_app
        .clone()
        .oneshot(
            Request::get("/v1/me/public-profile")
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(profile_res.status(), StatusCode::OK);
    drop(held_permits);

    // Queue a failed deletion row and verify exponential backoff increments attempts and preserves row,
    // and that a cancelled token stops draining immediately without touching the queue.
    let poison_prefix = format!("avatars/{}/{}", Uuid::new_v4(), Uuid::new_v4());
    let poison_key = format!("{poison_prefix}/64.webp");
    sqlx::query(
        "INSERT INTO avatar_storage_deletions (object_key, storage_key_prefix, next_attempt_at)
         VALUES ($1, $2, NOW() - INTERVAL '1 minute')",
    )
    .bind(&poison_key)
    .bind(&poison_prefix)
    .execute(pool)
    .await?;
    let s3_down = unreachable_cfg
        .avatar_store
        .s3()
        .context("expected unreachable S3 client")?;
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        storage::drain_avatar_deletions_once(pool, s3_down, unreachable_cfg.timing, &cancelled)
            .await,
        0
    );
    let pre_attempts: i32 =
        sqlx::query_scalar("SELECT attempts FROM avatar_storage_deletions WHERE object_key = $1")
            .bind(&poison_key)
            .fetch_one(pool)
            .await?;
    assert_eq!(pre_attempts, 0);

    let active_cancel = CancellationToken::new();
    assert_eq!(
        storage::drain_avatar_deletions_once(pool, s3_down, unreachable_cfg.timing, &active_cancel)
            .await,
        0
    );
    let (attempts, claim_is_null, future_retry): (i32, bool, bool) = sqlx::query_as(
        "SELECT attempts, claim_id IS NULL, next_attempt_at > NOW()
         FROM avatar_storage_deletions WHERE object_key = $1",
    )
    .bind(&poison_key)
    .fetch_one(pool)
    .await?;
    assert_eq!(attempts, 1);
    assert!(claim_is_null);
    assert!(future_retry);
    Ok(())
}

/// A second upload is refused before its body is read, and another account is not affected.
async fn assert_one_upload_at_a_time(
    config: &PublicIdentityConfig,
    app: &Router,
    cookie: &str,
) -> Result<()> {
    let owner: Uuid = cookie
        .rsplit_once("session-token-")
        .context("a session cookie of these tests")?
        .1
        .parse()?;
    let turn = config.begin_upload(owner).context("no upload is running")?;
    let (busy, _) = upload_avatar(app, cookie, sample_png_bytes(64, 64, 88)?).await?;
    assert_eq!(busy, StatusCode::TOO_MANY_REQUESTS);
    assert!(config.begin_upload(Uuid::new_v4()).is_some());
    drop(turn);
    assert!(config.begin_upload(owner).is_some());
    Ok(())
}

async fn assert_gateway_504_preserves_upload_lease_and_budget_isolation(
    pool: &PgPool,
    cookie: &str,
) -> Result<()> {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(wiremock::ResponseTemplate::new(504))
        .mount(&server)
        .await;
    let gw_cfg = Arc::new(build_s3_config(
        "https://permesi.dev",
        &S3Config {
            endpoint: server.uri(),
            bucket: "gw-avatars".to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: SecretString::from("ak".to_owned()),
            secret_access_key: SecretString::from("sk".to_owned()),
            force_path_style: true,
            timeout: Duration::from_secs(5),
        },
    )?);
    let gw_app = router(pool.clone(), Arc::clone(&gw_cfg))?;
    let (status, _) = upload_avatar(&gw_app, cookie, sample_png_bytes(64, 64, 77)?).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // HTTP 504 is ambiguous: assert that specifically THIS upload's exact prefix kept
    // all 4 staged rows leased (not rows left over from an earlier test).
    let reqs = server
        .received_requests()
        .await
        .context("expected mock server to record PUT request")?;
    let first_path = reqs
        .first()
        .context("expected at least one mocked PUT request")?
        .url
        .path();
    let trimmed = first_path
        .strip_prefix("/gw-avatars/")
        .context("unexpected mocked PUT path")?;
    let (gw_prefix, _) = trimmed
        .rsplit_once('/')
        .context("expected prefix/variant.webp path")?;
    let leased_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM avatar_storage_deletions
         WHERE storage_key_prefix = $1
           AND claim_id IS NOT NULL
           AND claim_expires_at > NOW()",
    )
    .bind(gw_prefix)
    .fetch_one(pool)
    .await?;
    assert_eq!(
        leased_count, 4,
        "504 Gateway Timeout must preserve all 4 staged upload leases for {gw_prefix}"
    );

    assert_one_upload_at_a_time(&gw_cfg, &gw_app, cookie).await?;

    // A bucket confirmed as versioned must fail closed on new uploads with 503.
    gw_cfg.mark_bucket_versioning_blocked();
    let (ver_status, _) = upload_avatar(&gw_app, cookie, sample_png_bytes(64, 64, 88)?).await?;
    assert_eq!(ver_status, StatusCode::SERVICE_UNAVAILABLE);

    // Verify full `build_router` with low protocol limits (2) isolates anonymous public
    // avatar delivery from owner mutations (/v1/me/avatar), /v1/me/public-profile, and
    // /{handle}/profile.json.
    let tight = service_utils::work_limit::Limits::new(2, 2, 2)?;
    let public_avatar_budget = Arc::new(service_utils::work_limit::Budget::new(tight));
    let mut state = crate::api::AppState::for_tests(pool.clone())?;
    state.management_budget = Arc::new(service_utils::work_limit::Budget::new(tight));
    state.public_identity_budget = Arc::new(service_utils::work_limit::Budget::new(tight));
    state.avatar_storage_budget = Arc::clone(&public_avatar_budget);
    state.avatar_mutation_budget = Arc::new(service_utils::work_limit::Budget::new(tight));
    let public_permits = [public_avatar_budget.enter(), public_avatar_budget.enter()];
    assert!(public_permits.iter().all(Option::is_some));
    let full_router = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    // Public avatar delivery is rejected (429) while owner mutation, management, and public profile JSON stay unaffected.
    let pub_av_res = full_router
        .clone()
        .oneshot(Request::get("/a/x?s=64").body(Body::empty())?)
        .await?;
    assert_eq!(pub_av_res.status(), StatusCode::TOO_MANY_REQUESTS);
    let owner_del = full_router
        .clone()
        .oneshot(
            Request::delete("/v1/me/avatar")
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(owner_del.status(), StatusCode::NO_CONTENT);
    let me_res = full_router
        .clone()
        .oneshot(
            Request::get("/v1/me/public-profile")
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(me_res.status(), StatusCode::OK);
    let pub_res = full_router
        .oneshot(Request::get("/no-s3-handle/profile.json").body(Body::empty())?)
        .await?;
    assert_eq!(pub_res.status(), StatusCode::OK);
    drop(public_permits);
    Ok(())
}

async fn assert_upload_lease_fencing(pool: &PgPool, user_id: Uuid) -> Result<()> {
    let fake_version = Uuid::new_v4();
    let fake_upload_id = Uuid::new_v4();
    let public_id: Uuid =
        sqlx::query_scalar("SELECT public_id FROM user_public_profiles WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    let fenced_prefix = format!("avatars/{public_id}/{fake_version}");
    // Upload lease fencing: expired lease (even with matching upload_id) MUST refuse to
    // publish and leave `user_avatars` completely unchanged.
    for key in storage::variant_keys(&fenced_prefix) {
        sqlx::query(
            "INSERT INTO avatar_storage_deletions (
                object_key, storage_key_prefix, next_attempt_at, claim_id, claim_expires_at
            ) VALUES ($1, $2, NOW() - INTERVAL '1 minute', $3, NOW() - INTERVAL '1 second')",
        )
        .bind(&key)
        .bind(&fenced_prefix)
        .bind(fake_upload_id)
        .execute(pool)
        .await?;
    }
    let processed = crate::public_identity::avatar::process_uploaded_png(
        &sample_png_bytes(64, 64, 10)?,
        2 * 1024 * 1024,
    )
    .map_err(|err| anyhow::anyhow!(err.message()))?;
    let fenced_res = storage::persist_avatar_metadata(
        pool,
        user_id,
        fake_version,
        fake_upload_id,
        &fenced_prefix,
        &processed,
        AvatarLifecycleTiming::default(),
    )
    .await;
    assert!(matches!(
        fenced_res,
        Err(storage::PersistAvatarError::LeaseLost)
    ));
    let avatar_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_avatars WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(avatar_rows, 0);
    Ok(())
}

async fn assert_startup_schema_checks(
    postgres: &test_support::postgres::PostgresContainer,
    pool: &PgPool,
) -> Result<()> {
    // Startup schema verifier rejects replica-only or disabled deletion triggers,
    // missing grants and missing tables.
    sqlx::query("ALTER TABLE user_avatars ENABLE REPLICA TRIGGER trg_enqueue_s3_avatar_deletions")
        .execute(pool)
        .await?;
    let replica_trigger_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject replica-only trigger"))?;
    assert!(
        replica_trigger_err
            .to_string()
            .contains("trg_enqueue_s3_avatar_deletions")
    );
    sqlx::query("ALTER TABLE user_avatars DISABLE TRIGGER trg_enqueue_s3_avatar_deletions")
        .execute(pool)
        .await?;
    let trigger_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject disabled deletion trigger"))?;
    assert!(
        trigger_err
            .to_string()
            .contains("trg_enqueue_s3_avatar_deletions")
    );
    sqlx::query("ALTER TABLE user_avatars ENABLE TRIGGER trg_enqueue_s3_avatar_deletions")
        .execute(pool)
        .await?;

    // Startup schema verifier rejects missing runtime grants and missing tables.
    sqlx::query("CREATE ROLE restricted_runtime LOGIN PASSWORD 'test_pass'")
        .execute(pool)
        .await?;
    let restricted_dsn = postgres
        .admin_dsn()
        .replace("postgres:postgres@", "restricted_runtime:test_pass@");
    let restricted_pool = PgPool::connect(&restricted_dsn).await?;
    let grant_err = verify_schema(&restricted_pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject missing grants"))?;
    assert!(
        grant_err
            .to_string()
            .contains("SELECT ON user_public_profiles")
    );
    restricted_pool.close().await;

    sqlx::query("ALTER FUNCTION user_images_enabled() RENAME TO user_images_lost")
        .execute(pool)
        .await?;
    let switch_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject an unreadable switch"))?;
    assert!(switch_err.to_string().contains("user image switch"));
    sqlx::query("ALTER FUNCTION user_images_lost() RENAME TO user_images_enabled")
        .execute(pool)
        .await?;

    sqlx::query("DROP TABLE avatar_storage_deletions")
        .execute(pool)
        .await?;
    let missing_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject missing deletion queue"))?;
    assert!(missing_err.to_string().contains("avatar_storage_deletions"));
    Ok(())
}

/// Verifies disabled S3, S3 outages, semaphore saturation isolation, lease-loss fencing,
/// exponential backoff, and strict startup schema validation.
#[tokio::test]
async fn disabled_s3_outage_resilience_lease_fencing_and_schema_verification() -> Result<()> {
    let (postgres, pool) = database().await?;
    verify_schema(&pool).await?;
    assert_versioned_deletion_blocks_uploads(&pool).await?;

    // Disabled S3: public profile creation & publishing work; avatar upload fails fast with 503.
    let disabled_app = router(pool.clone(), Arc::new(PublicIdentityConfig::for_tests()))?;
    let (user_id, cookie) =
        create_active_user_with_session(&pool, "disabled-s3@example.test", "No S3 User").await?;

    let (up_status, up_body) =
        upload_avatar(&disabled_app, &cookie, sample_png_bytes(64, 64, 120)?).await?;
    assert_eq!(up_status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(String::from_utf8_lossy(&up_body).contains("avatar_storage_unavailable"));
    let row_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_public_profiles WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(row_count, 0);

    let mut create_payload = profile_payload("no-s3-handle", true, false);
    if let Some(obj) = create_payload.as_object_mut() {
        obj.insert("expected_version".to_owned(), serde_json::json!(0));
    }
    assert_eq!(
        put_profile(&disabled_app, &cookie, &create_payload).await?,
        StatusCode::OK
    );
    assert_eq!(
        get_status(&disabled_app, "/no-s3-handle/profile.json").await?,
        StatusCode::OK
    );
    let svg_resp = disabled_app
        .clone()
        .oneshot(Request::get(format!("/a/{}?s=128", Uuid::new_v4())).body(Body::empty())?)
        .await?;
    assert_eq!(svg_resp.status(), StatusCode::OK);
    assert_eq!(
        svg_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    assert_name_follows_its_holder_and_id_does_not(&pool).await?;
    assert_s3_outage_backoff_and_isolation(&pool, &cookie).await?;
    assert_gateway_504_preserves_upload_lease_and_budget_isolation(&pool, &cookie).await?;
    assert_upload_lease_fencing(&pool, user_id).await?;
    assert_startup_schema_checks(&postgres, &pool).await?;
    Ok(())
}

/// Uploads leave work for the cleanup worker, so one account may only start ten in ten minutes.
#[tokio::test]
async fn avatar_uploads_are_limited_per_account() -> Result<()> {
    use crate::api::handlers::auth::{AuthConfig, RateLimiter, SubjectKey};
    let (_postgres, pool) = database().await?;
    let auth = AuthState::new(
        AuthConfig::new("https://permesi.dev".to_string()),
        crate::api::handlers::auth::OpaqueState::from_seed(
            [1u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_secs(30),
            100,
        ),
        Arc::new(RateLimiter::postgres(
            pool.clone(),
            RateLimitConfig::new(60, 1, 1),
            SubjectKey::derive(b"test")?,
        )),
        crate::api::handlers::auth::mfa::MfaConfig::new(),
    );
    let config = PublicIdentityConfig::for_tests();
    let (busy, other) = (Uuid::new_v4(), Uuid::new_v4());
    for _ in 0..10 {
        assert!(admit_upload(&config, &auth, &pool, busy).await.is_ok());
    }
    let refused = admit_upload(&config, &auth, &pool, busy)
        .await
        .err()
        .context("the eleventh upload was accepted")?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(admit_upload(&config, &auth, &pool, other).await.is_ok());
    Ok(())
}
