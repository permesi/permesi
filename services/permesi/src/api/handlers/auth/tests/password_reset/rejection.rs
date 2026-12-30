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
async fn check_body_rejections(enabled: &Router, disabled: &Router) -> Result<()> {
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
            .header("X-Permesi-Zero-Token", fitting_token(path)?)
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
    // No free slot is left; unrelated sessions remain usable.
    sqlx::query("DELETE FROM email_outbox_slot WHERE holder IS NULL")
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
        empty(post(&off, path, body, FITTING, None).await?, status).await?;
    }
    check_body_rejections(&f.router, &off).await?;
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

/// The relay may have delivered an attempt whose answer got lost. If it then refuses the retry, the
/// owner can still hold a working link.
#[tokio::test]
async fn refusal_after_a_retry_keeps_the_reset_link() -> Result<()> {
    let f = Fixture::new([37; 32]).await?;
    for (attempts, links) in [(2, 1), (1, 2)] {
        sqlx::raw_sql("DELETE FROM email_outbox; DELETE FROM password_reset_tokens")
            .execute(&f.db.pool)
            .await?;
        for _ in 0..2 {
            f.call(REQUEST, json!({"email":EMAIL})).await?;
            sqlx::query(
                "UPDATE email_outbox SET status='failed',outcome='smtp_rejected',attempts=$1
                 WHERE status='pending'",
            )
            .bind(attempts)
            .execute(&f.db.pool)
            .await?;
            sqlx::query(
                "UPDATE password_reset_tokens SET created_at=created_at-interval '2 minutes'",
            )
            .execute(&f.db.pool)
            .await?;
        }
        let sent: i64 = sqlx::query_scalar("SELECT count(*) FROM password_reset_tokens")
            .fetch_one(&f.db.pool)
            .await?;
        assert_eq!(sent, links, "refused at attempt {attempts}");
    }
    Ok(())
}

/// Anyone can fill the queue with signup mail. Asking for a reset must not read all of it.
#[tokio::test]
async fn reset_request_does_not_read_the_signup_backlog() -> Result<()> {
    let db = TestDb::with_connections(1).await?;
    let f = Fixture::from_db(db, [38; 32]).await?;
    f.call(REQUEST, json!({"email":EMAIL})).await?;
    sqlx::raw_sql(
        "UPDATE password_reset_tokens SET created_at=created_at-interval '2 minutes';
         INSERT INTO email_outbox(id,to_email,purpose,user_id,user_revision,deliver_by,message_id,
             status,attempts,outcome,created_at,terminal_at)
         SELECT uuidv4(),'flood'||n||'@example.test','verify_email',uuidv4(),uuidv4(),now(),
             '<'||uuidv4()||'@example.test>','sent',1,'smtp_accepted',now(),now()
         FROM generate_series(1,5000) n;
         ANALYZE email_outbox;",
    )
    .execute(&f.db.pool)
    .await?;
    let read = async || {
        sqlx::query("SELECT pg_stat_force_next_flush()")
            .execute(&f.db.pool)
            .await?;
        sqlx::query_scalar::<_, i64>(
            "SELECT seq_tup_read+idx_tup_fetch FROM pg_stat_user_tables WHERE relname='email_outbox'",
        )
        .fetch_one(&f.db.pool)
        .await
    };
    let before = read().await?;
    f.call(REQUEST, json!({"email":EMAIL})).await?;
    let rows = read().await? - before;
    assert!(rows < 50, "one request read {rows} queued mails");
    Ok(())
}

/// A network gets its own daily share for one mailbox and for all of them. Nobody else, above all
/// not the owner on another network, loses theirs by it, and no answer shows that a limit was hit.
#[tokio::test]
async fn reset_mail_is_limited_per_day_and_network() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let limits = RateLimitConfig::new(600, 1000, 10);
    let quota = MailQuota {
        network: 5,
        mailbox: 3,
    };
    let f = Fixture::with_quota(db, [36; 32], limits, true, quota).await?;
    let ask = async |ip: &str, email: &str| -> Result<i64> {
        f.expire_links().await?;
        // The ordinary ten-minute window passes; the day's quota must not reset with it.
        sqlx::query("UPDATE auth_rate_limits SET expires_at=expires_at-INTERVAL '1 hour'")
            .execute(&f.db.pool)
            .await?;
        let before = "SELECT count(*) FROM password_reset_tokens";
        let links: i64 = sqlx::query_scalar(before).fetch_one(&f.db.pool).await?;
        let body = json!({"email":email});
        let answer = post_from(&f.router, REQUEST, body, FITTING, None, Some(ip)).await?;
        empty(answer, StatusCode::NO_CONTENT).await?;
        let after: i64 = sqlx::query_scalar(before).fetch_one(&f.db.pool).await?;
        Ok(after - links)
    };
    // Each request comes from another /64 of one customer.
    for (n, sent) in [1, 1, 1, 0].into_iter().enumerate() {
        let ip = format!("2001:db8:0:{n:x}::1");
        assert_eq!(ask(&ip, EMAIL).await?, sent, "request {n}");
    }
    // The spelling of the address buys nothing; the fifth request also ends the network's share.
    assert_eq!(ask("2001:db8::1", "owner+x@example.test").await?, 0);
    let spent = async || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM auth_rate_limits WHERE dimension='account'
             AND action='password_reset_request'",
        )
        .fetch_one(&f.db.pool)
        .await
    };
    let mailboxes = spent().await?;
    assert_eq!(mailboxes, 1, "both spellings share one budget");
    ask("2001:db8::1", "someone-else@example.test").await?;
    assert_eq!(spent().await?, mailboxes, "the network was refused first");
    // The owner elsewhere still gets a link.
    assert_eq!(ask("192.0.2.7", EMAIL).await?, 1);
    Ok(())
}

/// Strangers can ask for any address again and again. That must not end the link its owner has.
#[tokio::test]
async fn later_requests_leave_a_mailed_reset_link_working() -> Result<()> {
    let f = Fixture::new([35; 32]).await?;
    let token = f.token().await?;
    let upload = f.upload(&token, &test_password()).await?;
    let past_cooldown = "UPDATE password_reset_tokens SET created_at=now()-interval '2 minutes'";
    sqlx::query(past_cooldown).execute(&f.db.pool).await?;
    let before = protected::snapshot(&f).await?;
    empty(
        f.call_from(REQUEST, json!({"email":EMAIL})).await?,
        StatusCode::NO_CONTENT,
    )
    .await?;
    anyhow::ensure!(protected::snapshot(&f).await? == before, "link replaced");
    let finish = json!({"token":token,"registration_record":upload});
    assert_eq!(
        f.call(FINISH, finish).await?.status(),
        StatusCode::NO_CONTENT
    );

    // A used link, and one whose mail was refused, make room for a new one.
    let jobs = async || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM email_outbox WHERE purpose='password_reset'",
        )
        .fetch_one(&f.db.pool)
        .await
    };
    for expected in [2, 3] {
        sqlx::query(past_cooldown).execute(&f.db.pool).await?;
        let asked = f.call(REQUEST, json!({"email":EMAIL})).await?;
        empty(asked, StatusCode::NO_CONTENT).await?;
        assert_eq!(jobs().await?, expected);
        sqlx::query(
            "UPDATE email_outbox SET status='failed',outcome='smtp_rejected' WHERE status='pending'",
        )
        .execute(&f.db.pool)
        .await?;
    }
    Ok(())
}

/// Each accepted request sends mail that would hold a place in the queue for a week. One
/// address, asked for again and again, must not use up everyone's places.
#[tokio::test]
async fn repeated_requests_for_one_account_leave_room_in_the_mail_queue() -> Result<()> {
    use crate::api::email::{payload::Purpose, producer::Slots};
    let f = Fixture::new([33; 32]).await?;
    sqlx::query("UPDATE email_outbox_policy SET retained_cap=10,pending_cap=5")
        .execute(&f.db.pool)
        .await?;
    for sent in [false, true] {
        for _ in 0..10 {
            f.expire_links().await?;
            empty(
                f.call(REQUEST, json!({"email":EMAIL})).await?,
                StatusCode::NO_CONTENT,
            )
            .await?;
            if sent {
                sqlx::query("UPDATE email_outbox SET status='sent',outcome='smtp_accepted' WHERE status='pending'")
                    .execute(&f.db.pool)
                    .await?;
            }
        }
    }
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_outbox_slot WHERE kind='retained' AND holder IS NOT NULL",
    )
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(held, 4, "only the last four finished messages");
    for purpose in [Purpose::PasswordReset, Purpose::Verification] {
        let mut tx = f.db.pool.begin().await?;
        Slots::reserve(&mut tx, purpose).await?;
        tx.rollback().await?;
    }
    Ok(())
}

/// Attempts without a valid admission token must not count against the account they name.
#[tokio::test]
async fn unadmitted_attempts_do_not_spend_the_named_account_budget() -> Result<()> {
    let f = Fixture::new([34; 32]).await?;
    let spent = async || {
        sqlx::query_scalar::<_, i64>(
            "SELECT COALESCE(sum(attempts),0)::bigint FROM auth_rate_limits WHERE dimension='account'",
        )
        .fetch_one(&f.db.pool)
        .await
    };
    let before = spent().await?;
    for (path, body) in [
        (
            "/v1/auth/opaque/login/start",
            json!({"email":EMAIL,"credential_request":"AAAA"}),
        ),
        (
            "/v1/auth/opaque/signup/start",
            json!({"email":EMAIL,"registration_request":"AAAA"}),
        ),
        (
            "/v1/auth/opaque/signup/finish",
            json!({"email":EMAIL,"registration_record":"AAAA"}),
        ),
        (REQUEST, json!({"email":EMAIL})),
    ] {
        let ip = Some("198.51.100.66");
        let response = post_from(&f.router, path, body, "not-a-token", None, ip).await?;
        assert!(response.status().is_client_error(), "{path}");
        assert_eq!(spent().await?, before, "{path}");
    }
    Ok(())
}

/// Throttling an otherwise valid reset must preserve the link and permit retry after the window.
#[tokio::test]
async fn reset_start_preserves_valid_link_at_account_limit() -> Result<()> {
    let fixture = Fixture::new([31; 32]).await?;
    let token = fixture.token().await?;
    let password = test_password();
    fixture.upload(&token, &password).await?;
    let exhaust = async |action: &str| {
        sqlx::query(
            "UPDATE auth_rate_limits SET attempts=50 WHERE action=$1 AND dimension='account'",
        )
        .bind(action)
        .execute(&fixture.db.pool)
        .await
        .map(|done| done.rows_affected())
    };
    // Anyone who knows the address can use up its sign-in budget; the link must survive that.
    assert_eq!(exhaust("login").await?, 1);
    fixture.upload(&token, &password).await?;
    // One count for the link and one for the account.
    assert_eq!(exhaust("password_reset_start").await?, 2);
    let before = protected::snapshot(&fixture).await?;
    let mut rng = ChaCha20Rng::from_seed([32; 32]);
    let request = ClientRegistration::<OpaqueSuite>::start(&mut rng, &password)?
        .message
        .serialize();
    let refused = fixture
        .call(
            START,
            json!({"token":token, "registration_request":STANDARD.encode(request)}),
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!refused.headers().contains_key(SET_COOKIE));
    assert!(
        refused
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER)
    );
    anyhow::ensure!(
        protected::snapshot(&fixture).await? == before,
        "throttling changed protected state"
    );
    sqlx::query(
        "UPDATE auth_rate_limits SET expires_at=now() WHERE action='password_reset_start' AND dimension='account'",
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
    proof(&f.router, EMAIL, &f.old, FITTING, None).await?;
    let stale = token;
    f.expire_links().await?;
    let token = f.token().await?;
    let mut rng = ChaCha20Rng::from_seed([43; 32]);
    let msg = STANDARD.encode(
        ClientRegistration::<OpaqueSuite>::start(&mut rng, b"fixture")?
            .message
            .serialize(),
    );
    let pending = "verification-owner@example.test";
    let cookie = run_opaque_signup(
        &f.router,
        pending,
        &test_password(),
        &fitting_token("/signup/")?,
        [24; 32],
    )
    .await?;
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
        open_verification_link(&f.router, &token, &fitting_token("verify")?, Some(&cookie))
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        open_verification_link(
            &f.router,
            &verification,
            &fitting_token("verify")?,
            Some(&cookie)
        )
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
