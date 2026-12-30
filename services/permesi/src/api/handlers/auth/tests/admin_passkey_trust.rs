//! Trusting one's own passkey with an OpenBao token and ending that again, through the real
//! routes, a real database, a stub OpenBao and an authenticator that signs for real.

use super::{
    admin_elevation::{Fixture, operator, send, settings},
    admin_passkey::{Person, forget_attempts, infra, passkey, person, request, step_up},
    *,
};
use crate::api::handlers::auth::storage;
use base64::Engine as _;
use serde_json::Value;

const START: &str = "/v1/auth/admin/passkey/start";
const ELEVATE: &str = "/v1/auth/admin/passkey/elevate";
const TRUST_START: &str = "/v1/auth/admin/passkey/trust/start";
const TRUST: &str = "/v1/auth/admin/passkey/trust";

/// An enabled operator who has a passkey that nobody trusted yet.
async fn untrusting_operator(state: &crate::api::AppState) -> Result<Person> {
    let person = person(state).await?;
    sqlx::query("INSERT INTO platform_operators(user_id) VALUES($1)")
        .bind(person.id)
        .execute(&state.pool)
        .await?;
    Ok(person)
}

/// Answers a challenge for a passkey that is to be trusted, without a token.
async fn proof(app: &Router, person: &mut Person) -> Result<Value> {
    let (status, start) = send(app, request(TRUST_START, &person.cookie, &json!({}))?).await?;
    anyhow::ensure!(status == StatusCode::OK, "no challenge: {status}");
    let challenge = start.get("challenge").context("challenge")?;
    let response = person.key.authenticate(challenge, person.id)?;
    Ok(json!({"auth_id": start.get("auth_id"), "response": response}))
}

fn with_token(mut proof: Value) -> Value {
    if let Some(proof) = proof.as_object_mut() {
        proof.insert("openbao_token".to_owned(), json!("s.operator"));
    }
    proof
}

pub(super) async fn trust(app: &Router, person: &mut Person) -> Result<StatusCode> {
    let body = with_token(proof(app, person).await?);
    Ok(send(app, request(TRUST, &person.cookie, &body)?).await?.0)
}

pub(super) async fn untrust(
    app: &Router,
    cookie: &str,
    credential: &[u8],
) -> Result<(StatusCode, Value)> {
    let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(credential);
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/me/webauthn/credentials/{id}/trust"))
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .header("origin", "https://permesi.dev")
        .body(Body::empty())?;
    send(app, request).await
}

/// Trusted passkeys, open elevations, records of trust, and mails: what a refusal must not change.
async fn facts(pool: &PgPool) -> Result<(i64, i64, i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT (SELECT count(*) FROM passkeys WHERE trusted_at IS NOT NULL),
                (SELECT count(*) FROM platform_operator_elevations),
                (SELECT count(*) FROM platform_operator_audit_log WHERE action LIKE '%trust_passkey'),
                (SELECT count(*) FROM email_outbox WHERE purpose='security_notice')",
    )
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
async fn token_and_passkey_together_trust_the_passkey_for_later() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = untrusting_operator(&state).await?;
    let spare = passkey(&state, alice.id).await?;
    let (status, _) = send(&app, request(START, &alice.cookie, &json!({}))?).await?;
    assert_eq!(status, StatusCode::CONFLICT, "nothing opens the pages yet");

    assert_eq!(trust(&app, &mut alice).await?, StatusCode::OK);
    assert_eq!(facts(pool).await?, (1, 1, 1, 1));
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);
    let trusted: Vec<u8> =
        sqlx::query_scalar("SELECT credential_id FROM passkeys WHERE trusted_at IS NOT NULL")
            .fetch_one(pool)
            .await?;
    assert_eq!(trusted, alice.key.id, "exactly the passkey that was proved");
    let method: String = sqlx::query_scalar(
        "SELECT method FROM platform_operator_audit_log WHERE action='trust_passkey' AND actor_id=$1",
    )
    .bind(alice.id)
    .fetch_one(pool)
    .await?;
    assert_eq!(method, "openbao_token");

    // From now on the passkey is enough.
    sqlx::query("DELETE FROM platform_operator_elevations")
        .execute(pool)
        .await?;
    f.openbao_token(0, Duration::ZERO).await;
    assert_eq!(step_up(&app, &mut alice).await?, StatusCode::OK);
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);

    // It cannot trust the next one: that takes a token again, and this one has ended.
    let trusted = std::mem::replace(&mut alice.key, spare);
    let body = proof(&app, &mut alice).await?;
    let (status, _) = send(&app, request(TRUST, &alice.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no token");
    assert_eq!(trust(&app, &mut alice).await?, StatusCode::FORBIDDEN);
    assert_eq!(facts(pool).await?, (1, 1, 1, 1));
    alice.key = trusted;
    let (_, start) = send(&app, request(TRUST_START, &alice.cookie, &json!({}))?).await?;
    let offered = start
        .pointer("/challenge/publicKey/allowCredentials")
        .and_then(Value::as_array)
        .context("offered passkeys")?;
    assert_eq!(offered.len(), 1, "only the one that is not trusted yet");
    Ok(())
}

#[tokio::test]
async fn trusting_a_passkey_refuses_everything_else_and_changes_nothing() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = untrusting_operator(&state).await?;
    let nobody = person(&state).await?;
    let nothing = (0, 0, 0, 0);
    f.openbao_token(3600, Duration::ZERO).await;

    let (status, _) = send(&app, request(TRUST_START, &nobody.cookie, &json!({}))?).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "not an operator");
    // The proof belongs to one account and one session, and counts once.
    let body = with_token(proof(&app, &mut alice).await?);
    let elsewhere = storage::insert_session(pool, alice.id, 3600).await?;
    for (cookie, expected) in [
        (&nobody.cookie, StatusCode::FORBIDDEN),
        (&elsewhere, StatusCode::UNAUTHORIZED),
        (&alice.cookie, StatusCode::UNAUTHORIZED),
    ] {
        let (status, _) = send(&app, request(TRUST, cookie, &body)?).await?;
        assert_eq!(status, expected);
    }
    assert_eq!(facts(pool).await?, nothing);
    // It opens nothing on the route for passkeys that are trusted already.
    forget_attempts(pool).await?;
    let body = proof(&app, &mut alice).await?;
    let (status, _) = send(&app, request(ELEVATE, &alice.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(facts(pool).await?, nothing);

    // An OpenBao token that has ended.
    forget_attempts(pool).await?;
    f.openbao_token(0, Duration::ZERO).await;
    assert_eq!(trust(&app, &mut alice).await?, StatusCode::FORBIDDEN);
    assert_eq!(facts(pool).await?, nothing);
    f.openbao_token(3600, Duration::ZERO).await;

    // Somebody at the device has to confirm.
    alice.key.verifies = false;
    assert_eq!(trust(&app, &mut alice).await?, StatusCode::UNAUTHORIZED);
    alice.key.verifies = true;
    assert_eq!(facts(pool).await?, nothing);

    // Without a place for the mail there is no trust either: nobody would hear about it.
    forget_attempts(pool).await?;
    let mut blocker = pool.begin().await?;
    sqlx::query("SELECT 1 FROM email_outbox_slot FOR UPDATE")
        .execute(&mut *blocker)
        .await?;
    assert_eq!(
        trust(&app, &mut alice).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    blocker.rollback().await?;
    assert_eq!(facts(pool).await?, nothing);

    // An operator who is disabled while OpenBao answers.
    forget_attempts(pool).await?;
    f.openbao_token(3600, Duration::from_millis(700)).await;
    let body = with_token(proof(&app, &mut alice).await?);
    let (answer, disabled) =
        tokio::join!(send(&app, request(TRUST, &alice.cookie, &body)?), async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            sqlx::query("UPDATE platform_operators SET enabled=FALSE")
                .execute(pool)
                .await
        });
    disabled?;
    assert_eq!(answer?.0, StatusCode::FORBIDDEN);
    assert_eq!(facts(pool).await?, nothing);
    Ok(())
}

#[tokio::test]
async fn ending_the_trust_closes_the_pages_at_once() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = untrusting_operator(&state).await?;
    let (_, other) = operator(pool).await?;
    assert_eq!(trust(&app, &mut alice).await?, StatusCode::OK);
    assert_eq!(step_up(&app, &mut alice).await?, StatusCode::OK);
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);

    let (status, _) = untrust(&app, &other, &alice.key.id).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "somebody else's passkey");
    let age = |minutes: i32| async move {
        sqlx::query("UPDATE user_sessions SET local_auth_at=NOW()-$1*INTERVAL '1 minute'")
            .bind(minutes)
            .execute(pool)
            .await
            .map(|_| ())
    };
    age(60).await?;
    let (status, body) = untrust(&app, &alice.cookie, &alice.key.id).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.to_string().contains("reauthentication_required"));
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);
    age(0).await?;

    // It works while no mail can be queued: taking authority away has to.
    let mut blocker = pool.begin().await?;
    sqlx::query("SELECT 1 FROM email_outbox_slot FOR UPDATE")
        .execute(&mut *blocker)
        .await?;
    let (status, _) = untrust(&app, &alice.cookie, &alice.key.id).await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "also the last one");
    blocker.rollback().await?;
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);
    assert_eq!(settings(&app, &alice.cookie).await?, StatusCode::FORBIDDEN);
    let (trusted, _, records, mails) = facts(pool).await?;
    assert_eq!((trusted, records, mails), (0, 2, 1));
    let (status, _) = untrust(&app, &alice.cookie, &alice.key.id).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(&app, request(START, &alice.cookie, &json!({}))?).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    // The token can trust it again, and ending that is mailed when the queue has a place.
    assert_eq!(trust(&app, &mut alice).await?, StatusCode::OK);
    let (status, _) = untrust(&app, &alice.cookie, &alice.key.id).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, records, mails) = facts(pool).await?;
    assert_eq!((records, mails), (4, 3));
    Ok(())
}
