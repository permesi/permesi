//! An operator's removal of one image, end to end against PostgreSQL and `RustFS`.

use super::{super::moderation as rules, *};
use crate::public_identity::avatar::{ProcessedAvatar, process_uploaded_png};
use rules::{Removal, RemovalOutcome, RemovalReason};

/// Commits one removal the way the operator route does.
async fn remove(
    pool: &PgPool,
    (actor, target): (Uuid, Uuid),
    version: &str,
    block_image: bool,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    switch::lock(&mut tx).await?;
    let removal = Removal {
        actor,
        target,
        seen_version: Some(Uuid::parse_str(version)?),
        reason: RemovalReason::Other,
        block_image,
        retention_days: 30,
    };
    assert_eq!(
        rules::remove(&mut tx, &removal).await?,
        RemovalOutcome::Removed
    );
    tx.commit().await?;
    Ok(())
}

async fn allow(pool: &PgPool, actor: Uuid, target: Uuid) -> Result<()> {
    let mut tx = pool.begin().await?;
    switch::lock(&mut tx).await?;
    let block = rules::state(&mut tx, target)
        .await?
        .upload_block
        .context("uploads are not blocked")?;
    assert!(rules::allow_uploads(&mut tx, actor, target, block).await?);
    tx.commit().await?;
    Ok(())
}

/// Commits an upload that already passed every check made before the image was processed.
async fn late_upload(
    pool: &PgPool,
    user: Uuid,
    public_id: &str,
    image: &ProcessedAvatar,
) -> Result<i64, storage::PersistAvatarError> {
    let version = Uuid::new_v4();
    storage::persist_avatar_metadata(
        pool,
        user,
        version,
        Uuid::new_v4(),
        &format!("avatars/{public_id}/{version}"),
        image,
        AvatarLifecycleTiming::default(),
    )
    .await
}

async fn upload(app: &Router, cookie: &str, png: Vec<u8>) -> Result<AvatarUploadResponse> {
    let (status, body) = upload_avatar(app, cookie, png).await?;
    assert_eq!(status, StatusCode::OK);
    Ok(serde_json::from_slice(&body)?)
}

async fn assert_refused(app: &Router, cookie: &str, png: Vec<u8>, code: &str) -> Result<()> {
    let (status, body) = upload_avatar(app, cookie, png).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains(code));
    Ok(())
}

/// The operator's link shows its image or nothing: no other version, placeholder or cached copy.
async fn assert_link_shows_one_image(
    app: &Router,
    link: &str,
    image: &AvatarUploadResponse,
    other: &AvatarUploadResponse,
) -> Result<()> {
    let request = Request::get(link).body(Body::empty())?;
    let shown = app.clone().oneshot(request).await?;
    assert_eq!(
        shown.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    for version in [&other.avatar_version, "not-a-version"] {
        let link = format!("/a/{}?s=512&v={version}", image.public_id);
        assert_eq!(get_status(app, &link).await?, StatusCode::NOT_FOUND);
    }
    let malformed = format!("/a/not-an-id?v={}", image.avatar_version);
    assert_eq!(get_status(app, &malformed).await?, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn removed_avatar_stops_everywhere_and_its_files_outlive_the_cleanup_worker() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let rustfs = test_support::rustfs::RustfsContainer::start().await?;
    let bucket = test_support::rustfs::unique_bucket("avatars");
    rustfs.create_bucket(&bucket).await?;
    let config = Arc::new(rustfs_public_config(&rustfs, &bucket)?);
    let app = router(pool.clone(), Arc::clone(&config));
    let (operator, _) =
        create_active_user_with_session(&pool, "operator@example.test", "Operator").await?;
    let (alice, alice_cookie) =
        create_active_user_with_session(&pool, "alice@example.test", "Alice").await?;
    let (bob, bob_cookie) =
        create_active_user_with_session(&pool, "bob@example.test", "Bob").await?;
    let bad = sample_png_bytes(96, 96, 200)?;
    let image = process_uploaded_png(&bad, 2 * 1024 * 1024)
        .map_err(|err| anyhow::anyhow!(err.message()))?;

    let first = upload(&app, &alice_cookie, bad.clone()).await?;
    let copy = upload(&app, &bob_cookie, bad.clone()).await?;
    for (name, cookie) in [("alice-dev", &alice_cookie), ("bobby-dev", &bob_cookie)] {
        let saved = put_profile(&app, cookie, &profile_payload(name, true, true)).await?;
        assert_eq!(saved, StatusCode::OK);
    }
    let prefix = |image: &AvatarUploadResponse| {
        format!("avatars/{}/{}", image.public_id, image.avatar_version)
    };

    // The link an operator opens to judge the image reaches it, and stops with it.
    let seen = config.versioned_avatar_url(
        Uuid::parse_str(&first.public_id)?,
        512,
        Uuid::parse_str(&first.avatar_version)?,
    );
    let (_, address) = seen
        .split_once("/a/")
        .context("expected an avatar address")?;
    let seen = format!("/a/{address}&d=404");
    assert_eq!(get_status(&app, &seen).await?, StatusCode::OK);

    assert_link_shows_one_image(&app, &seen, &first, &copy).await?;

    remove(&pool, (operator, alice), &first.avatar_version, false).await?;
    assert_eq!(get_status(&app, &seen).await?, StatusCode::NOT_FOUND);

    // Every address answers as if there were no image, also to a browser holding a copy.
    let id = &first.public_id;
    for uri in [
        "/alice-dev/avatar?s=128&d=404".to_owned(),
        format!("/a/{id}?s=128&d=404"),
        format!("/a/{id}/avatar?s=128&d=404"),
    ] {
        let request = Request::get(&uri)
            .header(
                header::IF_NONE_MATCH,
                format!("\"a-{}-128\"", first.sha256_etag),
            )
            .body(Body::empty())?;
        assert_eq!(
            app.clone().oneshot(request).await?.status(),
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    let preview = Request::get("/v1/me/avatar")
        .header(header::COOKIE, &alice_cookie)
        .body(Body::empty())?;
    assert_eq!(
        app.clone().oneshot(preview).await?.status(),
        StatusCode::NOT_FOUND
    );
    let bobs = format!("/a/{}?s=128&d=404", copy.public_id);
    assert_eq!(get_status(&app, &bobs).await?, StatusCode::OK);

    // No upload gets through, including one that was under way.
    let other = sample_png_bytes(96, 96, 20)?;
    assert_refused(&app, &alice_cookie, other.clone(), "avatar_uploads_blocked").await?;
    assert!(matches!(
        late_upload(&pool, alice, id, &image).await,
        Err(storage::PersistAvatarError::UploadsBlocked)
    ));

    // The worker leaves the files alone until the retention ends, then deletes them.
    let s3 = config.avatar_store.s3().context("expected S3 store")?;
    let cancel = CancellationToken::new();
    let drain = || storage::drain_avatar_deletions_once(&pool, s3, config.timing, &cancel);
    assert_eq!(drain().await, 0);
    assert_all_variants_exist(&rustfs, &bucket, &prefix(&first), true).await?;
    sqlx::query(
        "UPDATE avatar_storage_deletions SET next_attempt_at=next_attempt_at-INTERVAL '30 days'",
    )
    .execute(&pool)
    .await?;
    assert_eq!(drain().await, 4);
    assert_all_variants_exist(&rustfs, &bucket, &prefix(&first), false).await?;

    // Allowed again: a new image works, and is private until its owner publishes it.
    allow(&pool, operator, alice).await?;
    let second = upload(&app, &alice_cookie, bad.clone()).await?;
    assert!(!second.avatar_public);

    // Blocking the exact image takes it from everyone and refuses it from everyone.
    remove(&pool, (operator, alice), &second.avatar_version, true).await?;
    assert_eq!(get_status(&app, &bobs).await?, StatusCode::NOT_FOUND);
    assert_refused(&app, &bob_cookie, bad, "avatar_image_blocked").await?;
    assert!(matches!(
        late_upload(&pool, bob, &copy.public_id, &image).await,
        Err(storage::PersistAvatarError::ImageBlocked)
    ));
    upload(&app, &bob_cookie, other).await?;

    rustfs.remove().await?;
    Ok(())
}

/// An image removed while its file is being read is not sent, to the public or to its owner.
#[tokio::test]
async fn removal_during_a_storage_read_is_respected_by_that_response() -> Result<()> {
    use wiremock::matchers::{method, path_regex};
    let (_postgres, pool) = database().await?;
    let (operator, _) =
        create_active_user_with_session(&pool, "operator@example.test", "Operator").await?;
    let (alice, cookie) =
        create_active_user_with_session(&pool, "alice@example.test", "Alice").await?;
    let image = process_uploaded_png(&sample_png_bytes(96, 96, 200)?, 2 * 1024 * 1024)
        .map_err(|err| anyhow::anyhow!(err.message()))?;
    let server = wiremock::MockServer::start().await;
    for (size, bytes) in image.variants() {
        wiremock::Mock::given(method("GET"))
            .and(path_regex(format!("/{size}[.]png$")))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_bytes(bytes)
                    .set_delay(Duration::from_millis(1500)),
            )
            .mount(&server)
            .await;
    }
    let config = Arc::new(build_s3_config(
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
    )?);
    let app = router(pool.clone(), config);
    let saved = put_profile(&app, &cookie, &profile_payload("alice-dev", true, false)).await?;
    assert_eq!(saved, StatusCode::OK);
    let [small, shown, preview, large] = image.variants().map(|(_, bytes)| bytes.len());
    let version = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO user_avatars(user_id,avatar_version,storage_key_prefix,sha256_etag,
            byte_size_64,byte_size_128,byte_size_256,byte_size_512)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(alice)
    .bind(version)
    .bind(format!("avatars/{}/{version}", Uuid::new_v4()))
    .bind(&image.sha256_etag)
    .bind(i32::try_from(small)?)
    .bind(i32::try_from(shown)?)
    .bind(i32::try_from(preview)?)
    .bind(i32::try_from(large)?)
    .execute(&pool)
    .await?;
    let public_id: Uuid = sqlx::query_scalar(
        "UPDATE user_public_profiles SET avatar_public=TRUE WHERE user_id=$1 RETURNING public_id",
    )
    .bind(alice)
    .fetch_one(&pool)
    .await?;
    let public = format!("/a/{public_id}?s=128&d=404");
    assert_eq!(get_status(&app, &public).await?, StatusCode::OK);

    let owner = Request::get("/v1/me/avatar")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())?;
    let before = server.received_requests().await.context("requests")?.len();
    let (shared, preview, removed) = tokio::join!(
        app.clone()
            .oneshot(Request::get(&public).body(Body::empty())?),
        app.clone().oneshot(owner),
        async {
            // Both reads have to be under way before the removal commits.
            tokio::time::timeout(Duration::from_secs(5), async {
                while server.received_requests().await.map_or(0, |all| all.len()) < before + 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .context("the reads never reached storage")?;
            remove(&pool, (operator, alice), &version.to_string(), false).await
        }
    );
    removed?;
    let shared = shared?;
    assert_eq!(shared.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        shared.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(preview?.status(), StatusCode::NOT_FOUND);
    Ok(())
}

/// A removal waits for an upload that is committing, so it always sees the final image.
#[tokio::test]
async fn removal_waits_for_an_upload_that_is_committing() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let mut upload = pool.begin().await?;
    assert!(switch::enabled_until_commit(&mut upload).await?);
    let mut removal = pool.begin().await?;
    let waiting =
        tokio::time::timeout(Duration::from_millis(300), switch::lock(&mut removal)).await;
    assert!(waiting.is_err());
    Ok(())
}

/// The retention comes from the setting, not from a constant.
#[tokio::test]
async fn avatar_removal_keeps_files_for_the_configured_days() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let mut tx = pool.begin().await?;
    let prefix = format!("avatars/{}/{}", Uuid::new_v4(), Uuid::new_v4());
    rules::keep_files(&mut tx, &prefix, 7).await?;
    let days: Vec<f64> = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM next_attempt_at-NOW())/86400)::float8 FROM avatar_storage_deletions",
    )
    .fetch_all(&mut *tx)
    .await?;
    assert_eq!(days.len(), 4);
    assert!(
        days.iter().all(|days| (days - 7.0).abs() < 0.01),
        "{days:?}"
    );
    Ok(())
}
