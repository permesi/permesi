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
    storage::{self, FirstFactor, LocalAuth},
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
                storage::insert_mfa_challenge_session_on(&mut connection, user, 300, 5, first)
                    .await?
            } else {
                upsert_mfa_state(&mut *connection, user, MfaState::RequiredUnenrolled, None)
                    .await?;
                storage::insert_mfa_bootstrap_session_on(&mut connection, user, 300, first).await?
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
                    .issue_full(&auth, attempt)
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
                "applications still learn the real sign-in time"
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
    let token = storage::insert_session_on(&mut connection, user, 300, LocalAuth::Never).await?;
    assert_eq!(times(pool, &token).await?, (None, true));
    Ok(())
}
