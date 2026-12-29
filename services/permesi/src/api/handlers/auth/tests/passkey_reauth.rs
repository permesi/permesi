//! Confirming a change with a passkey, through the real routes and an authenticator that signs.

use super::*;
use super::{
    super::storage,
    admin_elevation::{Fixture, send},
    admin_passkey::{Person, passkey, person, request},
};
use serde_json::Value;

const START: &str = "/v1/auth/passkey/reauth/start";
const FINISH: &str = "/v1/auth/passkey/reauth/finish";
const OPERATOR_START: &str = "/v1/auth/admin/passkey/start";

async fn answer(app: &Router, person: &mut Person, start: &str) -> Result<Value> {
    let (status, start) = send(app, request(start, &person.cookie, &json!({}))?).await?;
    anyhow::ensure!(status == StatusCode::OK, "no challenge: {status}");
    let challenge = start.get("challenge").context("challenge")?;
    let response = person.key.authenticate(challenge, person.id)?;
    Ok(json!({"auth_id": start.get("auth_id"), "response": response}))
}

async fn finish(app: &Router, cookie: &str, body: &Value) -> Result<StatusCode> {
    Ok(send(app, request(FINISH, cookie, body)?).await?.0)
}

/// Whether the sessions of the account carry a proof of the last minute.
async fn proved(pool: &PgPool, user: Uuid) -> Result<Vec<bool>> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(local_auth_at>NOW()-INTERVAL '1 minute',FALSE) FROM user_sessions
         WHERE user_id=$1 ORDER BY created_at",
    )
    .bind(user)
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
async fn passkey_reauth_renews_exactly_its_session_once() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let (app, pool) = (&app, &f.db.pool);
    let mut alice = person(&state).await?;
    let other = storage::insert_session(pool, alice.id, 3600).await?;
    // Came in with a provider: no password, and no proof in either session.
    sqlx::query("UPDATE users SET opaque_registration_record=NULL WHERE id=$1")
        .bind(alice.id)
        .execute(pool)
        .await?;
    sqlx::query("UPDATE user_sessions SET local_auth_at=NULL")
        .execute(pool)
        .await?;

    let mallory = person(&state).await?;
    let good = answer(app, &mut alice, START).await?;
    assert_eq!(finish(app, &other, &good).await?, StatusCode::UNAUTHORIZED);
    assert_eq!(
        finish(app, &alice.cookie, &good).await?,
        StatusCode::UNAUTHORIZED,
        "another session used it up"
    );
    let good = answer(app, &mut alice, START).await?;
    let stolen = finish(app, &mallory.cookie, &good).await?;
    assert_eq!(stolen, StatusCode::UNAUTHORIZED);
    let operator = answer(app, &mut alice, OPERATOR_START).await?;
    assert_eq!(
        finish(app, &alice.cookie, &operator).await?,
        StatusCode::UNAUTHORIZED,
        "a challenge for the admin pages"
    );
    alice.key.verifies = false;
    let unverified = answer(app, &mut alice, START).await?;
    assert_eq!(
        finish(app, &alice.cookie, &unverified).await?,
        StatusCode::UNAUTHORIZED,
        "nobody checked who holds the key"
    );
    alice.key.verifies = true;
    assert_eq!(proved(pool, alice.id).await?, [false, false]);

    let good = answer(app, &mut alice, START).await?;
    assert_eq!(
        finish(app, &alice.cookie, &good).await?,
        StatusCode::NO_CONTENT
    );
    assert_eq!(proved(pool, alice.id).await?, [true, false]);
    assert_eq!(
        finish(app, &alice.cookie, &good).await?,
        StatusCode::UNAUTHORIZED,
        "replay"
    );
    Ok(())
}

#[tokio::test]
async fn passkey_reauth_refuses_a_removed_passkey_and_an_account_without() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let (app, pool) = (&app, &f.db.pool);
    let mut alice = person(&state).await?;
    sqlx::query("UPDATE user_sessions SET local_auth_at=NULL")
        .execute(pool)
        .await?;
    let late = answer(app, &mut alice, START).await?;
    let kept = passkey(&state, alice.id).await?;
    sqlx::query("DELETE FROM passkeys WHERE credential_id<>$1")
        .bind(&kept.id)
        .execute(pool)
        .await?;
    assert_eq!(
        finish(app, &alice.cookie, &late).await?,
        StatusCode::UNAUTHORIZED
    );
    sqlx::query("DELETE FROM passkeys").execute(pool).await?;
    let (status, _) = send(app, request(START, &alice.cookie, &json!({}))?).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = send(app, request(START, "nobody", &json!({}))?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(proved(pool, alice.id).await?, [false]);
    Ok(())
}
