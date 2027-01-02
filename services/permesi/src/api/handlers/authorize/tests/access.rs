//! Who may sign in to an application: every answer, every change, and changes that race a sign-in.
//!
//! Changes go through the operator endpoints of the production router. Races use real row locks
//! and independent pools, so either order of the two transactions is deterministic.

use super::*;

/// The three states a person can have in an application, as their stored status.
const NO_ENTRY: Option<&str> = None;

impl Fixture {
    async fn rule(&self, access: &str, entry: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE applications SET access=$2 WHERE id=$1")
            .bind(self.application)
            .bind(access)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM application_users")
            .execute(&self.pool)
            .await?;
        if let Some(status) = entry {
            sqlx::query("INSERT INTO application_users (application_id,user_id,status,assigned_by) VALUES ($1,$2,$3,$2)")
                .bind(self.application)
                .bind(self.user)
                .bind(status)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Creates another operator, so that changes do not depend on the person they are about.
    async fn manager(&self) -> Result<String> {
        let user: Uuid = sqlx::query_scalar("INSERT INTO users (email,opaque_registration_record,status) VALUES ('operator@authorization.test','x','active') RETURNING id")
            .fetch_one(&self.pool)
            .await?;
        self.operator(user).await?;
        let token = super::super::super::auth::generate_session_token()?;
        sqlx::query("INSERT INTO user_sessions (user_id,session_hash,expires_at) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour')")
            .bind(user)
            .bind(hash_session_token(&token))
            .execute(&self.pool)
            .await?;
        Ok(token)
    }

    async fn revoked(&self) -> Result<(i64, i64)> {
        Ok(sqlx::query_as(
            "SELECT count(*) FILTER (WHERE revoked_at IS NULL),
                    count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM oauth_grants",
        )
        .fetch_one(&self.pool)
        .await?)
    }
}

/// Sends a JSON change as an operator.
async fn manage(
    router: &Router,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<StatusCode> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(COOKIE, format!("__Host-permesi_session={token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))?;
    Ok(router.clone().oneshot(request).await?.status())
}

/// Waits until `count` other connections wait for a row lock.
async fn waiting(pool: &PgPool, count: i64) -> Result<()> {
    tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        while sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'")
            .fetch_one(pool)
            .await?
            < count
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("nobody waited for the lock")?
}

/// The refusal goes to the application with its state and the issuer. It shows no page, also
/// not for `prompt=none`, and issues nothing.
#[tokio::test]
async fn access_rule_and_exceptions_decide_every_sign_in() -> Result<()> {
    let f = Fixture::new().await?;
    for (access, entry, allowed) in [
        ("everyone", NO_ENTRY, true),
        ("everyone", Some("allowed"), true),
        ("everyone", Some("blocked"), false),
        ("assigned", NO_ENTRY, false),
        ("assigned", Some("allowed"), true),
        ("assigned", Some("blocked"), false),
    ] {
        f.rule(access, entry).await?;
        for prompt in [None, Some("none")] {
            let label = format!("{access} {entry:?} {prompt:?}");
            let reply = f.start(&[("prompt", prompt.map(str::to_owned))]).await?;
            let location = reply.location.clone().unwrap_or_default();
            if allowed {
                assert!(!location.contains("access_denied"), "{label}: {location}");
                continue;
            }
            protocol_error(&reply, "access_denied").with_context(|| label.clone())?;
            assert!(location.starts_with(REDIRECT), "{label}");
            assert_eq!(parameter(&location, "state")?, "opaque + / & = % ü");
            assert_eq!(parameter(&location, "iss")?, "https://issuer.test");
        }
    }
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_authorization_codes")
        .fetch_one(&f.pool)
        .await?;
    assert_eq!(issued, 0);
    Ok(())
}

/// Access can end while the consent page is open. The decision must not bring it back.
#[tokio::test]
async fn access_lost_while_the_consent_page_is_open_issues_nothing() -> Result<()> {
    let f = Fixture::new().await?;
    let operator = f.manager().await?;
    let app = format!("/v1/applications/{}", f.application);
    let person = format!("{app}/users/{}", f.user);
    for (method, path, body, undo) in [
        (
            "PUT",
            &person,
            json!({"status":"blocked"}),
            ("DELETE", &person, None),
        ),
        (
            "PATCH",
            &app,
            json!({"access":"assigned"}),
            ("PATCH", &app, Some(json!({"access":"everyone"}))),
        ),
        (
            "PATCH",
            &app,
            json!({"disabled":true}),
            ("PATCH", &app, Some(json!({"disabled":false}))),
        ),
    ] {
        let page = f.start(&[]).await?;
        assert_eq!(page.status, StatusCode::OK);
        let label = format!("{method} {body}");
        let status = manage(&f.router, &operator, method, path, Some(body)).await?;
        assert_eq!(status, StatusCode::OK, "{label}");
        let (method, path, body) = undo;
        let status = manage(&f.router, &operator, method, path, body).await?;
        assert!(status.is_success(), "{label}: {status}");
        // Even with access restored, the old page is closed.
        direct_rejection(&f.decide(&page, "allow", "").await?);
        assert_eq!(f.revoked().await?.0, 0, "{label}");
    }
    // Without the closing step, the decision itself still refuses.
    let page = f.start(&[]).await?;
    f.rule("assigned", NO_ENTRY).await?;
    protocol_error(&f.decide(&page, "allow", "").await?, "access_denied")?;
    Ok(())
}

/// PostgreSQL reads the time in a locking statement before it waits. The session and the request have
/// to be valid after the wait, also if nobody changed them meanwhile.
#[tokio::test]
async fn consent_refuses_what_expired_during_the_lock_wait() -> Result<()> {
    let f = Fixture::new().await?;
    // So that the request writes no activity, which would wait for the same row.
    sqlx::query("UPDATE user_sessions SET last_seen_at=clock_timestamp()")
        .execute(&f.pool)
        .await?;
    for table in ["oauth_authorization_requests", "user_sessions"] {
        let page = f.start(&[("prompt", Some("consent".into()))]).await?;
        assert_eq!(page.status, StatusCode::OK, "{table}");
        let mut held = f.pool.begin().await?;
        // A request is immutable; only the trigger that says so is left out here.
        sqlx::query("SET LOCAL session_replication_role=replica")
            .execute(&mut *held)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET expires_at=clock_timestamp()+INTERVAL '500 ms'"
        )))
        .execute(&mut *held)
        .await?;
        held.commit().await?;
        let mut held = f.pool.begin().await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT FROM {table} FOR UPDATE"
        )))
        .execute(&mut *held)
        .await?;
        let (reply, released) = tokio::join!(f.decide(&page, "allow", ""), async {
            waiting(&f.pool, 1).await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT pg_sleep_until(max(expires_at)) FROM {table}"
            )))
            .execute(&mut *held)
            .await?;
            held.rollback().await?;
            anyhow::Ok(())
        });
        released?;
        let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_authorization_codes")
            .fetch_one(&f.pool)
            .await?;
        assert_eq!((issued, f.revoked().await?), (0, (0, 0)), "{table}");
        let reply = reply?;
        if table == "user_sessions" {
            protocol_error(&reply, "access_denied")?;
        } else {
            direct_rejection(&reply);
        }
    }
    Ok(())
}

/// Blocking ends saved consent of this person in this application and of nobody else.
#[tokio::test]
async fn blocking_ends_consent_for_good_and_only_for_that_person() -> Result<()> {
    let f = Fixture::new().await?;
    let operator = f.manager().await?;
    let code = f.issue().await?;
    let other: Uuid = sqlx::query_scalar("INSERT INTO users (email,opaque_registration_record,status) VALUES ('other@authorization.test','x','active') RETURNING id")
        .fetch_one(&f.pool)
        .await?;
    f.grant(other, f.client_internal).await?;
    let person = format!("/v1/applications/{}/users/{}", f.application, f.user);
    let blocked = Some(json!({"status":"blocked"}));
    assert_eq!(
        manage(&f.router, &operator, "PUT", &person, blocked).await?,
        StatusCode::OK
    );
    assert_eq!(f.revoked().await?, (1, 1));
    assert!(
        f.redeem(&f.pool, &code, f.client, REDIRECT, VERIFIER)
            .await?
            .is_none()
    );
    let recorded: Vec<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM sign_in_activity WHERE kind='app_access_revoked' AND method='operator'",
    )
    .fetch_all(&f.pool)
    .await?;
    assert_eq!(recorded, [f.user]);
    assert_eq!(
        manage(&f.router, &operator, "DELETE", &person, None).await?,
        StatusCode::NO_CONTENT
    );
    // Access is back, but neither the code nor the consent is.
    assert!(
        f.redeem(&f.pool, &code, f.client, REDIRECT, VERIFIER)
            .await?
            .is_none()
    );
    assert_eq!(f.revoked().await?, (1, 1));
    let page = f.start(&[]).await?;
    assert_eq!(page.status, StatusCode::OK, "consent must be asked again");
    assert!(page.body.contains("name=\"csrf\""));
    Ok(())
}

/// A stranger, a wrong application and a missing entry are plain 404 answers.
#[tokio::test]
async fn people_can_only_be_changed_where_they_exist() -> Result<()> {
    let f = Fixture::new().await?;
    let operator = f.manager().await?;
    let app = format!("/v1/applications/{}", f.application);
    let (nobody, nowhere) = (Uuid::new_v4(), Uuid::new_v4());
    let allow = || Some(json!({"status":"allowed"}));
    for (method, path, body) in [
        ("PUT", format!("{app}/users/{nobody}"), allow()),
        (
            "PUT",
            format!("/v1/applications/{nowhere}/users/{}", f.user),
            allow(),
        ),
        ("DELETE", format!("{app}/users/{}", f.user), None),
    ] {
        assert_eq!(
            manage(&f.router, &operator, method, &path, body).await?,
            StatusCode::NOT_FOUND,
            "{method} {path}"
        );
    }
    let entries: i64 = sqlx::query_scalar("SELECT count(*) FROM application_users")
        .fetch_one(&f.pool)
        .await?;
    assert_eq!(entries, 0);
    Ok(())
}

/// Two replicas, both orders: a block that commits first defeats the code, and a block that
/// waits for a redemption ends what that redemption created.
#[tokio::test]
async fn blocking_and_code_redemption_have_only_valid_race_outcomes() -> Result<()> {
    let f = Fixture::new().await?;
    let operator = f.manager().await?;
    let person = format!("/v1/applications/{}/users/{}", f.application, f.user);
    let replica = PgPoolOptions::new()
        .max_connections(2)
        .connect(&f.postgres.admin_dsn())
        .await?;

    // Redemption first: the block has to wait for it.
    let code = f.issue().await?;
    let mut redemption = replica.begin().await?;
    redeem_authorization_code(
        &mut redemption,
        &f.state.oauth.config,
        RedemptionInput {
            code: &code,
            client_id: f.client,
            redirect_uri: REDIRECT,
            code_verifier: VERIFIER,
        },
    )
    .await?;
    let block = {
        let (router, operator, person) = (f.router.clone(), operator.clone(), person.clone());
        tokio::spawn(async move {
            let body = Some(json!({"status":"blocked"}));
            manage(&router, &operator, "PUT", &person, body).await
        })
    };
    waiting(&f.pool, 1).await?;
    redemption.commit().await?;
    assert_eq!(block.await??, StatusCode::OK);
    assert_eq!(f.revoked().await?, (0, 1));

    // Block first: the redemption waits, then sees the block.
    assert_eq!(
        manage(&f.router, &operator, "DELETE", &person, None).await?,
        StatusCode::NO_CONTENT
    );
    let code = f.issue().await?;
    let mut block = f.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR NO KEY UPDATE")
        .bind(f.application)
        .execute(&mut *block)
        .await?;
    sqlx::query("INSERT INTO application_users (application_id,user_id,status,assigned_by) VALUES ($1,$2,'blocked',$2)")
        .bind(f.application)
        .bind(f.user)
        .execute(&mut *block)
        .await?;
    let redeemed = f.redeem(&replica, &code, f.client, REDIRECT, VERIFIER);
    let (redeemed, committed) = tokio::join!(redeemed, async {
        waiting(&f.pool, 1).await?;
        block.commit().await?;
        anyhow::Ok(())
    });
    committed?;
    assert!(redeemed?.is_none());
    replica.close().await;
    Ok(())
}
