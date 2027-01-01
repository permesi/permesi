//! A sign-in that an outside provider confirmed is a real sign-in, but no sensitive change may
//! rely on it: only a password or passkey of the account counts as recent.

use super::{
    application_deletion::{Fixture, call},
    *,
};
use crate::api::handlers::auth::{
    Client,
    activity::{Attempt, Method},
    authority_guard::{AuthorityGuard, Policy},
    mfa::{MfaState, storage::upsert_mfa_state},
    storage::{self, FirstFactor, ProvedAt, SignIn},
};
use axum::http::HeaderMap;
use serde_json::Value;

/// `local_auth_at` of the session of `token`, and whether its sign-in itself is recent.
async fn times(pool: &PgPool, token: &str) -> Result<(Option<jiff_sqlx::Timestamp>, bool)> {
    Ok(sqlx::query_as(
        "SELECT local_auth_at, auth_time>NOW()-INTERVAL '1 minute' FROM user_sessions WHERE session_hash=$1",
    )
    .bind(hash_session_token(token))
    .fetch_one(pool)
    .await?)
}

/// Every route that needs a recent sign-in, least destructive first.
fn sensitive(application: &str, other: Uuid) -> Vec<(&'static str, String, Option<Value>)> {
    let user = |rest: &str| format!("/v1/users/{other}{rest}");
    let post = |path: &str, body: Value| ("POST", path.to_owned(), Some(body));
    vec![
        post(
            "/v1/auth/opaque/password/start",
            json!({"registration_request":"AA=="}),
        ),
        post(
            "/v1/auth/opaque/password/finish",
            json!({"registration_record":"AA=="}),
        ),
        ("POST", "/v1/me/mfa/recovery-codes".to_owned(), None),
        ("DELETE", "/v1/me/mfa/totp".to_owned(), None),
        ("DELETE", "/v1/me/mfa/webauthn/aabb".to_owned(), None),
        ("DELETE", "/v1/me/webauthn/credentials/qrs".to_owned(), None),
        post("/v1/me/webauthn/register/options", json!({})),
        post("/v1/auth/mfa/totp/enroll/start", json!({})),
        post("/v1/auth/mfa/webauthn/register/start", json!({})),
        post("/v1/me/public-keys", json!({"key":"ssh-ed25519 AAAA"})),
        post(
            "/v1/applications",
            json!({"name":"New","access":"everyone",
                "client":{"name":"Website","client_type":"public","redirect_uris":["https://client.example/callback"],"scopes":["openid"]}}),
        ),
        (
            "PATCH",
            application.to_owned(),
            Some(json!({"access":"assigned"})),
        ),
        post(
            &format!("{application}/users"),
            json!({"email":"other@deletion-browser.test","status":"allowed"}),
        ),
        ("DELETE", application.to_owned(), None),
        ("PUT", user("/role"), Some(json!({"role":"member"}))),
        post(
            &user("/operator/disable"),
            json!({"reason":"administrative"}),
        ),
        post(&user("/suspend"), json!({"reason":"administrative"})),
        ("DELETE", user(""), None),
        ("DELETE", "/v1/me".to_owned(), None),
    ]
}

/// The routes must refuse such a session as they refuse an old one, not fail on it, and accept
/// it as soon as the password was entered.
#[tokio::test]
async fn externally_confirmed_session_needs_the_password_for_every_sensitive_change() -> Result<()>
{
    let f = Fixture::new().await?.context("PostgreSQL")?;
    let pool = &f.db.pool;
    sqlx::query("UPDATE user_sessions SET auth_time=NOW(), local_auth_at=NULL")
        .execute(pool)
        .await?;
    let other = sqlx::query_scalar("SELECT id FROM users WHERE id<>$1")
        .bind(f.user)
        .fetch_one(pool)
        .await?;
    let router = service_utils::request_id::with_request_correlation(f.router.clone());
    let send = async |method: &str, path: &str, body: Option<Value>| {
        call(&router, &f.token, &f.admission, method, path, body).await
    };
    for (method, path, body) in sensitive(&f.path(), other) {
        let (status, _) = send(method, &path, body).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    let unchanged: bool = sqlx::query_scalar(
        "SELECT (SELECT count(*)=1 FROM applications WHERE deleted_at IS NULL AND access='everyone')
            AND (SELECT count(*)=2 FROM users WHERE status='active')
            AND (SELECT count(*)=2 FROM platform_operators WHERE enabled)
            AND NOT EXISTS (SELECT FROM user_roles)",
    )
    .fetch_one(pool)
    .await?;
    assert!(unchanged, "a refused request changed something");
    assert_eq!(send("GET", "/v1/me", None).await?.0, StatusCode::OK);

    assert_eq!(f.confirm().await?, StatusCode::NO_CONTENT);
    assert!(times(pool, &f.token).await?.0.is_some());
    for (method, path, body) in sensitive(&f.path(), other) {
        let (status, _) = send(method, &path, body).await?;
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    Ok(())
}

/// The first platform operator cannot be claimed with it either.
#[tokio::test]
async fn externally_confirmed_session_cannot_claim_the_first_operator() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL")?;
    sqlx::query("DELETE FROM platform_operators")
        .execute(&f.db.pool)
        .await?;
    sqlx::query("UPDATE user_sessions SET auth_time=NOW(), local_auth_at=NULL")
        .execute(&f.db.pool)
        .await?;
    let (status, _) = call(
        &f.router,
        &f.token,
        &f.admission,
        "POST",
        "/v1/auth/admin/bootstrap",
        Some(json!({"openbao_token":"unused"})),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

/// The session token in the cookie that `issue_full` set.
fn issued(headers: &HeaderMap) -> Result<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.strip_prefix("__Host-permesi_session="))
        .find_map(|value| value.split(';').next())
        .map(str::to_owned)
        .context("session cookie")
}

/// A second factor or a replaced cookie proves no password, so neither may add or refresh the time.
#[tokio::test]
async fn second_factor_and_renewal_never_create_a_local_proof() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let auth = auth_state();
    let client = Client::default();
    for first in [FirstFactor::Local, FirstFactor::External] {
        for policy in [Policy::Challenge, Policy::Enrollment] {
            let user = insert_active_user(pool, &format!("{}@example.com", Uuid::new_v4())).await?;
            let mut connection = pool.acquire().await?;
            let limited = if matches!(policy, Policy::Challenge) {
                storage::insert_mfa_challenge_session_on(
                    &mut connection,
                    user,
                    300,
                    5,
                    &SignIn::begun(first),
                )
                .await?
            } else {
                upsert_mfa_state(&mut *connection, user, MfaState::RequiredUnenrolled, None)
                    .await?;
                storage::insert_mfa_bootstrap_session_on(
                    &mut connection,
                    user,
                    300,
                    &SignIn::begun(first),
                )
                .await?
            };
            drop(connection);
            let complete = async |token: &str, policy: Policy| {
                let mut headers = HeaderMap::new();
                headers.insert(COOKIE, format!("__Host-permesi_session={token}").parse()?);
                let guard = AuthorityGuard::acquire(pool, &headers, user, policy, 1000)
                    .await
                    .map_err(|status| anyhow!("guard: {status}"))?;
                let attempt = Attempt::new(Method::Totp, &client);
                let cookies = guard
                    .issue_full(&auth, attempt, ProvedAt::Now)
                    .await
                    .map_err(|status| anyhow!("issue: {status}"))?;
                issued(&cookies)
            };
            if first == FirstFactor::External && matches!(policy, Policy::Enrollment) {
                let refused = complete(&limited, policy).await;
                assert!(
                    refused.is_err(),
                    "a provider must not decide the second factor"
                );
                continue;
            }
            let full = complete(&limited, policy).await?;
            let (proved, signed_in_now) = times(pool, &full).await?;
            assert_eq!(proved.is_some(), first == FirstFactor::Local);
            assert!(
                signed_in_now,
                "the sign-in itself is new, whoever confirmed it"
            );

            sqlx::query("UPDATE user_sessions SET local_auth_at=local_auth_at-INTERVAL '5 minutes' WHERE user_id=$1")
                .bind(user)
                .execute(pool)
                .await?;
            let before = times(pool, &full).await?.0;
            let renewed = complete(&full, Policy::Full).await?;
            assert_eq!(times(pool, &renewed).await?.0, before);
        }
    }
    let user = insert_active_user(pool, "outside@example.com").await?;
    let mut connection = pool.acquire().await?;
    let token = storage::insert_session_on(
        &mut connection,
        user,
        300,
        &SignIn::begun(FirstFactor::External),
    )
    .await?;
    assert_eq!(times(pool, &token).await?, (None, true));
    Ok(())
}

/// When a session was created, signed in and proved, and when it ends.
type Life = (
    jiff_sqlx::Timestamp,
    jiff_sqlx::Timestamp,
    Option<jiff_sqlx::Timestamp>,
    jiff_sqlx::Timestamp,
);

async fn life(pool: &PgPool, token: &str) -> Result<Life> {
    Ok(sqlx::query_as(
        "SELECT created_at,auth_time,proved_at,expires_at FROM user_sessions WHERE session_hash=$1",
    )
    .bind(hash_session_token(token))
    .fetch_one(pool)
    .await?)
}

/// Completes the second factor of `limited`, as the routes do after they accepted it.
async fn complete(pool: &PgPool, user: Uuid, token: &str, policy: Policy) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, format!("__Host-permesi_session={token}").parse()?);
    AuthorityGuard::acquire(pool, &headers, user, policy, 1000)
        .await
        .map_err(|status| anyhow!("guard: {status}"))?
        .issue_full(
            &auth_state(),
            Attempt::new(Method::Totp, &Client::default()),
            ProvedAt::Now,
        )
        .await
        .map_err(|status| anyhow!("issue: {status}"))
}

/// The time applications learn is the first own proof of this sign-in: the password and not the code
/// after it, the code after a provider, and nothing when a factor was only set up.
#[tokio::test]
async fn proved_at_is_the_first_own_proof_of_the_sign_in() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    sqlx::query(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,new_people)
         VALUES ('google','client','vault:v1:x',TRUE,'anyone')",
    )
    .execute(pool)
    .await?;
    // First factor, kind of limited session, what the limited session knows, what the full one says.
    for (first, policy, known, expected) in [
        (FirstFactor::Local, Policy::Challenge, true, Some("before")),
        (FirstFactor::Local, Policy::Enrollment, true, Some("before")),
        (FirstFactor::External, Policy::Challenge, false, Some("now")),
        (FirstFactor::Origin, Policy::Challenge, false, Some("now")),
        (FirstFactor::Origin, Policy::Enrollment, false, None),
        // A limited session of the version before, which knew no time.
        (FirstFactor::Local, Policy::Challenge, false, None),
        (FirstFactor::Local, Policy::Enrollment, false, None),
    ] {
        let user = insert_active_user(pool, &format!("{}@example.com", Uuid::new_v4())).await?;
        let mut connection = pool.acquire().await?;
        let sign_in = SignIn::begun(first);
        let limited = if matches!(policy, Policy::Challenge) {
            storage::insert_mfa_challenge_session_on(&mut connection, user, 300, 5, &sign_in)
                .await?
        } else {
            upsert_mfa_state(&mut *connection, user, MfaState::RequiredUnenrolled, None).await?;
            if first == FirstFactor::Origin {
                // Only somebody without a password may set up a factor after a provider.
                sqlx::query("UPDATE users SET opaque_registration_record=NULL WHERE id=$1")
                    .bind(user)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query(
                    "INSERT INTO user_origins (user_id,provider,subject,address,company)
                     SELECT id,'google',id::text,email,FALSE FROM users WHERE id=$1",
                )
                .bind(user)
                .execute(&mut *connection)
                .await?;
            }
            storage::insert_mfa_bootstrap_session_on(&mut connection, user, 300, &sign_in).await?
        };
        drop(connection);
        for table in ["user_mfa_challenge_sessions", "user_mfa_bootstrap_sessions"] {
            let moved = sqlx::query_scalar::<_, Option<bool>>(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET created_at=created_at-INTERVAL '2 minutes',
                     proved_at=CASE WHEN $2 THEN proved_at-INTERVAL '2 minutes' END
                 WHERE user_id=$1 RETURNING OLD.proved_at IS NOT NULL"
            )))
            .bind(user)
            .bind(known)
            .fetch_optional(pool)
            .await?;
            assert!(
                moved.is_none_or(|stored| stored == Some(first == FirstFactor::Local)),
                "{first:?}"
            );
        }
        let full = issued(&complete(pool, user, &limited, policy).await?)?;
        let found: Option<String> = sqlx::query_scalar(
            "SELECT CASE WHEN proved_at=auth_time THEN 'now'
                 WHEN proved_at<auth_time-INTERVAL '119 seconds' THEN 'before' END
             FROM user_sessions WHERE session_hash=$1",
        )
        .bind(hash_session_token(&full))
        .fetch_one(pool)
        .await?;
        assert_eq!(found.as_deref(), expected, "{first:?}, known: {known}");
    }
    Ok(())
}

/// A session that is replaced after a change of a factor keeps its times and its end, and the cookie
/// lives no longer than it. It is the one in use, so a full account doesn't lose it next.
#[tokio::test]
async fn a_replaced_session_gets_no_new_time_and_no_new_life() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    for proved in [true, false] {
        let user = insert_active_user(pool, &format!("{}@example.com", Uuid::new_v4())).await?;
        let old = insert_session(pool, user).await?;
        sqlx::query(
            "UPDATE user_sessions SET created_at=NOW()-INTERVAL '2 hours', auth_time=NOW()-INTERVAL '2 hours',
                 proved_at=CASE WHEN $2 THEN NOW()-INTERVAL '2 hours' END,
                 expires_at=clock_timestamp()+INTERVAL '1 minute' WHERE user_id=$1",
        )
        .bind(user)
        .bind(proved)
        .execute(pool)
        .await?;
        let before = life(pool, &old).await?;
        let cookies = complete(pool, user, &old, Policy::Full).await?;
        let new = issued(&cookies)?;
        assert_ne!(new, old);
        assert_eq!(life(pool, &new).await?, before);
        let age: i64 = cookies
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok()?.split("Max-Age=").nth(1))
            .find_map(|rest| rest.split(';').next()?.parse().ok())
            .context("Max-Age")?;
        assert!((1..=60).contains(&age), "{age}");
        let in_use: bool = sqlx::query_scalar(
            "SELECT last_seen_at>NOW()-INTERVAL '1 minute' FROM user_sessions WHERE session_hash=$1",
        )
        .bind(hash_session_token(&new))
        .fetch_one(pool)
        .await?;
        assert!(in_use);
        assert!(life(pool, &old).await.is_err(), "the old token is gone");
    }
    Ok(())
}

/// Confirming a password or passkey inside Permesi proves the person for a sensitive change. It is no
/// sign-in, so applications learn nothing from it.
#[tokio::test]
async fn a_confirmation_moves_only_the_local_proof() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let pool = &db.pool;
    let user = insert_active_user(pool, "confirm@example.com").await?;
    let token = insert_session(pool, user).await?;
    sqlx::query(
        "UPDATE user_sessions SET created_at=NOW()-INTERVAL '1 hour', auth_time=NOW()-INTERVAL '1 hour',
             proved_at=NOW()-INTERVAL '1 hour', local_auth_at=NULL",
    )
    .execute(pool)
    .await?;
    let before = life(pool, &token).await?;
    assert!(storage::confirm_local_proof(pool, user, &hash_session_token(&token)).await?);
    assert_eq!(life(pool, &token).await?, before);
    assert!(times(pool, &token).await?.0.is_some());
    Ok(())
}
