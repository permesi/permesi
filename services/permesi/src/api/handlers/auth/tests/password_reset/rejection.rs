//! A rejected ceremony has no effect on either unfinished or established authority.
use super::*;

pub(super) async fn empty(
    response: axum::response::Response,
    status: StatusCode,
) -> Result<axum::http::HeaderMap> {
    assert_eq!(response.status(), status);
    let (parts, body) = response.into_parts();
    assert!(!parts.headers.contains_key(SET_COOKIE));
    assert!(to_bytes(body, 4096).await?.is_empty());
    Ok(parts.headers)
}

/// Exercise the raw JSON extractor (the usual POST helper always serializes valid JSON).
/// A small fixture body limit tests rejection precedence without allocating a large payload.
async fn check_body_rejections(enabled: &Router, disabled: &Router, zero: &str) -> Result<()> {
    let json = "application/json";
    let oversized = format!(r#"{{"email":"{}@example.test"}}"#, "a".repeat(64));
    for (router, path, media, body, status) in [
        (enabled, REQUEST, json, "{", StatusCode::BAD_REQUEST),
        (disabled, REQUEST, json, "{}", StatusCode::BAD_REQUEST),
        (
            enabled,
            REQUEST,
            "text/plain",
            r#"{"email":"a@example.test"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            enabled,
            START,
            json,
            oversized.as_str(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            disabled,
            FINISH,
            json,
            oversized.as_str(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let request = Request::post(path)
            .header(CONTENT_TYPE, media)
            .header("X-Permesi-Zero-Token", zero)
            .body(Body::from(body.to_owned()))?;
        let response = router
            .clone()
            .layer(axum::extract::DefaultBodyLimit::max(64))
            .oneshot(request)
            .await?;
        empty(response, status).await?;
    }
    Ok(())
}

#[tokio::test]
async fn ineligible_cooldown_and_capacity_share_the_same_request_envelope() -> Result<()> {
    let db = TestDb::with_connections(1).await?;
    let f = Fixture::from_db(db, [20; 32]).await?;
    sqlx::query("INSERT INTO users(email,opaque_registration_record,status) VALUES('disabled@example.test','fixture','disabled'),('pending@example.test','fixture','pending_verification')").execute(&f.db.pool).await?;
    let baseline = empty(
        work::request(&f, EMAIL, StatusCode::NO_CONTENT).await?,
        StatusCode::NO_CONTENT,
    )
    .await?;
    let addresses = [
        "disabled@example.test",
        "pending@example.test",
        "absent@example.test",
        EMAIL,
        "not an email",
        "nul\0@example.test",
    ];
    for email in addresses {
        anyhow::ensure!(
            empty(
                work::request(&f, email, StatusCode::NO_CONTENT).await?,
                StatusCode::NO_CONTENT
            )
            .await?
                == baseline,
            "reset request headers differed between account classes"
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM password_reset_tokens")
            .fetch_one(&f.db.pool)
            .await?,
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM email_outbox WHERE purpose='password_reset'"
        )
        .fetch_one(&f.db.pool)
        .await?,
        1
    );
    // Hold every eligible slot via the shared policy; unrelated sessions remain usable.
    sqlx::query("UPDATE email_outbox_policy SET pending_cap=1,retained_cap=1")
        .execute(&f.db.pool)
        .await?;
    let before = protected::snapshot(&f).await?;
    let denied = empty(
        work::request(&f, EMAIL, StatusCode::SERVICE_UNAVAILABLE).await?,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await?;
    for email in addresses {
        anyhow::ensure!(
            empty(
                work::request(&f, email, StatusCode::SERVICE_UNAVAILABLE).await?,
                StatusCode::SERVICE_UNAVAILABLE
            )
            .await?
                == denied,
            "capacity denial headers differed between account classes"
        );
    }
    anyhow::ensure!(
        protected::snapshot(&f).await? == before,
        "capacity denial changed protected state"
    );
    let (a, _, _) = test_admission_context()?;
    let off = opaque_router(auth_state(), a, f.db.pool.clone());
    for (path, body, status) in [
        (REQUEST, json!({"email":EMAIL}), StatusCode::NO_CONTENT),
        (START, json!({}), StatusCode::NOT_FOUND),
        (FINISH, json!({}), StatusCode::NOT_FOUND),
    ] {
        empty(post(&off, path, body, &f.zero, None).await?, status).await?;
    }
    check_body_rejections(&f.router, &off, &f.zero).await?;
    anyhow::ensure!(
        protected::snapshot(&f).await? == before,
        "disabled or malformed request changed protected state"
    );
    Ok(())
}

/// Reject admission independently of the mailed capability so the client can retry the same link.
#[tokio::test]
async fn denied_admission_preserves_the_reset_link() -> Result<()> {
    let f = Fixture::new([33; 32]).await?;
    let token = f.token().await?;
    let upload = f.upload(&token, &test_password()).await?;
    let finish = json!({"token":token,"registration_record":upload});
    let before = protected::snapshot(&f).await?;
    for zero in ["", "invalid"] {
        for (path, body) in [
            (REQUEST, json!({"email":EMAIL})),
            (START, json!({"token":token,"registration_request":""})),
            (FINISH, finish.clone()),
        ] {
            empty(
                post(&f.router, path, body, zero, None).await?,
                StatusCode::FORBIDDEN,
            )
            .await?;
        }
    }
    anyhow::ensure!(
        protected::snapshot(&f).await? == before,
        "admission refusal changed protected state"
    );
    assert_eq!(
        f.call(FINISH, finish).await?.status(),
        StatusCode::NO_CONTENT
    );
    Ok(())
}

/// Throttling an otherwise valid reset must preserve the link and permit retry after the window.
#[tokio::test]
async fn reset_start_preserves_valid_link_at_account_limit() -> Result<()> {
    let fixture = Fixture::new([31; 32]).await?;
    let token = fixture.token().await?;
    let password = test_password();
    fixture.upload(&token, &password).await?;
    let limiter =
        "UPDATE auth_rate_limits SET attempts=50 WHERE action='login' AND dimension='account'";
    assert_eq!(
        sqlx::query(limiter)
            .execute(&fixture.db.pool)
            .await?
            .rows_affected(),
        1
    );
    let before = protected::snapshot(&fixture).await?;
    let mut rng = ChaCha20Rng::from_seed([32; 32]);
    let request = ClientRegistration::<OpaqueSuite>::start(&mut rng, &password)?
        .message
        .serialize();
    empty(
        fixture
            .call(
                START,
                json!({"token":token, "registration_request":STANDARD.encode(request)}),
            )
            .await?,
        StatusCode::TOO_MANY_REQUESTS,
    )
    .await?;
    anyhow::ensure!(
        protected::snapshot(&fixture).await? == before,
        "throttling changed protected state"
    );
    sqlx::query(
        "UPDATE auth_rate_limits SET expires_at=now() WHERE action='login' AND dimension='account'",
    )
    .execute(&fixture.db.pool)
    .await?;
    fixture.upload(&token, &password).await?;
    Ok(())
}

#[tokio::test]
async fn rejected_and_rolled_back_resets_preserve_established_and_pending_state() -> Result<()> {
    let f = Fixture::new([21; 32]).await?;
    let token = f.token().await?;
    let upload = f.upload(&token, &test_password()).await?;
    protected::seed(&f).await?;
    proof(&f.router, EMAIL, &f.old, &f.zero, None).await?;
    let stale = token;
    sqlx::query("UPDATE password_reset_tokens SET created_at=now()-interval '2 minutes'")
        .execute(&f.db.pool)
        .await?;
    let token = f.token().await?;
    let mut rng = ChaCha20Rng::from_seed([43; 32]);
    let msg = STANDARD.encode(
        ClientRegistration::<OpaqueSuite>::start(&mut rng, b"fixture")?
            .message
            .serialize(),
    );
    let pending = "verification-owner@example.test";
    let cookie = run_opaque_signup(&f.router, pending, &test_password(), &f.zero, [24; 32]).await?;
    let verification = latest_verification_token(&f.db.pool, pending).await?;
    let before = protected::snapshot(&f).await?;
    let foreign = generate_verification_token()?;
    let mut tampered = token.clone();
    tampered.replace_range(..1, if token.starts_with('A') { "B" } else { "A" });
    for bad in ["malformed", &foreign, &tampered, &stale, &verification] {
        empty(
            f.call(START, json!({"token":bad,"registration_request":msg}))
                .await?,
            StatusCode::BAD_REQUEST,
        )
        .await?;
        empty(
            f.call(FINISH, json!({"token":bad,"registration_record":upload}))
                .await?,
            StatusCode::BAD_REQUEST,
        )
        .await?;
    }
    // Neither ceremony consumes a capability belonging to the other purpose.
    assert_eq!(
        open_verification_link(&f.router, &token, &f.zero, Some(&cookie))
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        open_verification_link(&f.router, &verification, &f.zero, Some(&cookie))
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    empty(
        f.call(FINISH, json!({"token":token,"registration_record":"!"}))
            .await?,
        StatusCode::BAD_REQUEST,
    )
    .await?;
    empty(
        f.call(
            START,
            json!({"token":token,"registration_request":msg,"email":"other@example.test"}),
        )
        .await?,
        StatusCode::BAD_REQUEST,
    )
    .await?;
    anyhow::ensure!(
        protected::snapshot(&f).await? == before,
        "invalid reset changed protected state"
    );
    sqlx::raw_sql("CREATE FUNCTION reset_fixture_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$;
        CREATE TRIGGER reset_fixture_failure BEFORE DELETE ON user_sessions FOR EACH ROW EXECUTE FUNCTION reset_fixture_failure()")
        .execute(&f.db.pool).await?;
    empty(
        f.call(FINISH, json!({"token":token,"registration_record":upload}))
            .await?,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await?;
    anyhow::ensure!(
        protected::snapshot(&f).await? == before,
        "failed rotation changed protected state"
    );
    check_revoked_authority(&f, &token, &upload, &msg).await
}

/// Rejected stale, expired and disabled authority must leave each fixture's own state unchanged.
async fn check_revoked_authority(f: &Fixture, token: &str, upload: &str, msg: &str) -> Result<()> {
    for mutation in [
        "UPDATE password_reset_tokens SET user_revision=uuidv4() WHERE consumed_at IS NULL",
        "UPDATE password_reset_tokens SET user_revision=(SELECT authorization_revision FROM users WHERE id=user_id),created_at=now()-interval '5 minutes',expires_at=now()-interval '1 minute' WHERE consumed_at IS NULL",
        "UPDATE password_reset_tokens SET expires_at=now()+interval '15 minutes' WHERE consumed_at IS NULL",
    ] {
        sqlx::query(mutation).execute(&f.db.pool).await?;
        if mutation.starts_with("UPDATE password_reset_tokens SET expires_at") {
            sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
                .bind(f.user)
                .execute(&f.db.pool)
                .await?;
        }
        let before = protected::snapshot(f).await?;
        empty(
            f.call(START, json!({"token":token,"registration_request":msg}))
                .await?,
            StatusCode::BAD_REQUEST,
        )
        .await?;
        empty(
            f.call(FINISH, json!({"token":token,"registration_record":upload}))
                .await?,
            StatusCode::BAD_REQUEST,
        )
        .await?;
        anyhow::ensure!(
            protected::snapshot(f).await? == before,
            "revoked reset changed protected state"
        );
    }
    Ok(())
}
