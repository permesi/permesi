//! Avatars that earlier versions stored as PNG: still served, and their files still deleted.

use super::*;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path_regex},
};

const PNG_FILE: &[u8] = b"\x89PNG\r\n\x1a\nstored before WebP";

struct Fixture {
    _postgres: test_support::postgres::PostgresContainer,
    pool: PgPool,
    server: wiremock::MockServer,
    config: Arc<PublicIdentityConfig>,
    app: Router,
    user: Uuid,
    cookie: String,
    public_id: Uuid,
    prefix: String,
}

/// An account with a published avatar in the state an earlier version left it in.
async fn fixture() -> Result<Fixture> {
    let (postgres, pool) = database().await?;
    let (user, cookie) =
        create_active_user_with_session(&pool, "alice@example.test", "Alice").await?;
    let server = wiremock::MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex("/(64|128|256|512)[.]png$"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(PNG_FILE))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex("[.]webp$"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let mut config = build_s3_config(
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
    )?;
    config.timing.replacement_grace = Duration::ZERO;
    let config = Arc::new(config);
    let app = router(pool.clone(), Arc::clone(&config))?;
    let saved = put_profile(&app, &cookie, &profile_payload("alice-dev", true, false)).await?;
    assert_eq!(saved, StatusCode::OK);
    let public_id: Uuid = sqlx::query_scalar(
        "UPDATE user_public_profiles SET avatar_public=TRUE WHERE user_id=$1 RETURNING public_id",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    let version = Uuid::new_v4();
    let prefix = format!("avatars/{public_id}/{version}");
    sqlx::query(
        "INSERT INTO user_avatars(user_id,avatar_version,storage_key_prefix,content_type,
            sha256_etag,byte_size_64,byte_size_128,byte_size_256,byte_size_512)
         VALUES($1,$2,$3,'image/png',repeat('a',64),$4,$4,$4,$4)",
    )
    .bind(user)
    .bind(version)
    .bind(&prefix)
    .bind(i32::try_from(PNG_FILE.len())?)
    .execute(&pool)
    .await?;
    Ok(Fixture {
        _postgres: postgres,
        pool,
        server,
        config,
        app,
        user,
        cookie,
        public_id,
        prefix,
    })
}

impl Fixture {
    /// Runs the cleanup worker once and returns the files it removed from the bucket.
    async fn deleted_files(&self) -> Result<Vec<String>> {
        let s3 = self.config.avatar_store.s3().context("expected S3")?;
        let cancel = CancellationToken::new();
        storage::drain_avatar_deletions_once(&self.pool, s3, self.config.timing, &cancel).await;
        let requests = self.server.received_requests().await.context("requests")?;
        let mut files: Vec<String> = requests
            .iter()
            .filter(|request| request.method.as_str() == "DELETE")
            .map(|request| request.url.path().replace("/permesi-avatars/", ""))
            .collect();
        files.sort();
        Ok(files)
    }

    fn png_files(&self) -> Vec<String> {
        ["128", "256", "512", "64"]
            .map(|size| format!("{}/{size}.png", self.prefix))
            .to_vec()
    }
}

#[tokio::test]
async fn png_avatar_is_served_as_png_and_its_files_go_when_it_is_replaced() -> Result<()> {
    let fixture = fixture().await?;
    let public = format!("/a/{}?s=128&d=404", fixture.public_id);
    let mut etags = Vec::new();
    for uri in [public.as_str(), "/v1/me/avatar"] {
        let request = Request::get(uri)
            .header(header::COOKIE, &fixture.cookie)
            .body(Body::empty())?;
        let response = fixture.app.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("image/png"))
        );
        etags.extend(response.headers().get(header::ETAG).cloned());
        assert_eq!(to_bytes(response.into_body(), 1024).await?, PNG_FILE);
    }
    // Unchanged from earlier versions, so copies in browsers and caches stay valid.
    let etag = format!("\"a-{}-128\"", "a".repeat(64));
    assert_eq!(etags.first(), Some(&HeaderValue::from_str(&etag)?));

    let image = sample_png_bytes(96, 96, 200)?;
    let (status, _) = upload_avatar(&fixture.app, &fixture.cookie, image).await?;
    assert_eq!(status, StatusCode::OK);
    let stored: String =
        sqlx::query_scalar("SELECT content_type FROM user_avatars WHERE user_id=$1")
            .bind(fixture.user)
            .fetch_one(&fixture.pool)
            .await?;
    assert_eq!(stored, "image/webp");
    assert_eq!(fixture.deleted_files().await?, fixture.png_files());
    Ok(())
}

#[tokio::test]
async fn png_avatar_files_go_when_the_owner_removes_it() -> Result<()> {
    let fixture = fixture().await?;
    let request = Request::delete("/v1/me/avatar")
        .header(header::COOKIE, &fixture.cookie)
        .header(header::ORIGIN, "https://permesi.dev")
        .body(Body::empty())?;
    let response = fixture.app.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(fixture.deleted_files().await?, fixture.png_files());
    Ok(())
}

/// An operator's removal keeps the files for the retention, then deletes the right ones.
#[tokio::test]
async fn png_avatar_removed_by_an_operator_keeps_and_then_deletes_its_png_files() -> Result<()> {
    let fixture = fixture().await?;
    let (operator, _) =
        create_active_user_with_session(&fixture.pool, "operator@example.test", "Operator").await?;
    let version = fixture.prefix.rsplit('/').next().context("version")?;
    moderation::remove(&fixture.pool, (operator, fixture.user), version, true).await?;
    assert_eq!(fixture.deleted_files().await?, Vec::<String>::new());
    sqlx::query("UPDATE avatar_storage_deletions SET next_attempt_at=NOW()")
        .execute(&fixture.pool)
        .await?;
    assert_eq!(fixture.deleted_files().await?, fixture.png_files());
    Ok(())
}
