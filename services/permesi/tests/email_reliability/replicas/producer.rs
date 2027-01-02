//! Witnesses the originating HTTP transaction and unrelated IAM while SMTP is down.
//!
//! Flow Overview: block one real commit on an owned constraint trigger, exercise both
//! reserved slot bounds, then independently prove the relay is not an IAM prerequisite.

use super::{
    super::{
        delivery::observe,
        fixture::{Fixture, OutboxCapacity, ServeOptions, Served},
        wait_for_refusal,
    },
    ClaimGate, Identity, assert_captures, profile, settle,
};
use anyhow::{Context, Result, ensure};
use reqwest::{StatusCode, header::SET_COOKIE};
use serde_json::Value;
use std::io::ErrorKind;
use test_support::relay::OfflineRelay;
use tokio::net::TcpStream;

/// Requires rollback even when the inserts succeeded and only the actual commit fails.
pub(super) async fn rollback_and_capacity(fixture: &Fixture) -> Result<()> {
    let listener = OfflineRelay::reserve()?.listen()?;
    let address = listener.local_addr()?;
    let options = ServeOptions {
        capacity: Some(OutboxCapacity {
            // One slot of each cap is kept for password resets.
            pending: 2,
            retained: 3,
        }),
        ..profile()
    };
    let app = fixture.serve_with(address, options).await?;
    ddl(
        fixture,
        "CREATE FUNCTION pg_public_qualification_fail_origin() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN
             RAISE EXCEPTION 'owned originating commit control' USING ERRCODE='23514';
         END; $$;
         CREATE CONSTRAINT TRIGGER qualification_fail_origin AFTER INSERT ON email_outbox
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
         EXECUTE FUNCTION pg_public_qualification_fail_origin();",
    )
    .await?;
    let rolled_back = Identity::new()?;
    denied_signup(&rolled_back, &app, fixture).await?;
    counts(fixture, (0, 0, 0, 0, 0)).await?;
    ddl(
        fixture,
        "DROP TRIGGER qualification_fail_origin ON email_outbox;
         DROP FUNCTION pg_public_qualification_fail_origin();",
    )
    .await?;

    let one = Identity::new()?;
    let binding = one.register(&app, fixture).await?;
    let original = observe(&fixture.pool, &one.email).await?;
    let gate = ClaimGate::open(fixture, &listener, (&one.email, &original)).await?;
    let two = Identity::new()?;
    denied_signup(&two, &app, fixture).await?;
    counts(fixture, (1, 1, 1, 1, 1)).await?;
    observe(&fixture.pool, &one.email).await?.assert_held(
        &original,
        gate.claimed.claim.context("Missing saturated claim")?,
    )?;
    settle(fixture, &listener, gate, (&app, &binding)).await?;
    let binding = two.register(&app, fixture).await?;
    let original_two = observe(&fixture.pool, &two.email).await?;
    let gate = ClaimGate::open(fixture, &listener, (&two.email, &original_two)).await?;
    settle(fixture, &listener, gate, (&app, &binding)).await?;

    let unavailable = Identity::new()?;
    denied_signup(&unavailable, &app, fixture).await?;
    counts(fixture, (2, 2, 2, 0, 2)).await?;
    for (identity, before) in [(&one, &original), (&two, &original_two)] {
        let after = observe(&fixture.pool, &identity.email).await?;
        after.assert_same(before)?;
        ensure!(
            after.sent && after.activated,
            "Retained cap evicted an earlier delivery"
        );
    }
    assert_captures(fixture, &one.email, 1).await?;
    assert_captures(fixture, &two.email, 1).await?;
    app.stop().await
}

/// Renews access for an unrelated active account using real OPAQUE and serves OIDC keys
/// while a second identity's original verification is pending after genuine refusal.
pub(super) async fn iam_during_outage(fixture: &Fixture) -> Result<()> {
    let listener = OfflineRelay::reserve()?.listen()?;
    let app = fixture
        .serve_with(listener.local_addr()?, profile())
        .await?;
    let account = Identity::new()?;
    let binding = account.register(&app, fixture).await?;
    let original = observe(&fixture.pool, &account.email).await?;
    let gate = ClaimGate::open(fixture, &listener, (&account.email, &original)).await?;
    settle(fixture, &listener, gate, (&app, &binding)).await?;
    drop(listener);
    // Restart only the candidate to retire its seed SMTP session before proving refusal.
    let port = app.https_port();
    let options = ServeOptions {
        https_port: Some(&port),
        ..profile()
    };
    app.stop().await?;
    let endpoint = OfflineRelay::reserve()?;
    let address = endpoint.address()?;
    let app = fixture.serve_with(address, options).await?;

    let queued = Identity::new()?;
    let binding = queued.register(&app, fixture).await?;
    let original = observe(&fixture.pool, &queued.email).await?;
    wait_for_refusal(&fixture.pool, &queued.email, &original).await?;
    ensure!(
        TcpStream::connect(address)
            .await
            .is_err_and(|error| error.kind() == ErrorKind::ConnectionRefused),
        "Owned SMTP endpoint was not refusing connections during the IAM witness"
    );
    app.healthy().await?;
    account.login(&app, fixture).await?;
    let metadata = oidc_json(&app, "/.well-known/openid-configuration").await?;
    let jwks_uri = format!("{}/.well-known/jwks.json", app.origin);
    ensure!(
        metadata.get("issuer").and_then(Value::as_str) == Some(app.origin.as_str())
            && metadata.get("jwks_uri").and_then(Value::as_str) == Some(jwks_uri.as_str()),
        "OIDC metadata did not identify the serving candidate and key endpoint"
    );
    let jwks = oidc_json(&app, "/.well-known/jwks.json").await?;
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .context("OIDC omitted its signing keys")?;
    ensure!(
        keys.iter().any(|key| {
            key.get("kty").and_then(Value::as_str) == Some("RSA")
                && key.get("n").is_some_and(Value::is_string)
                && key.get("e").is_some_and(Value::is_string)
        }),
        "OIDC did not publish its real RSA signing key"
    );
    let still_pending = observe(&fixture.pool, &queued.email).await?;
    still_pending.assert_same(&original)?;
    ensure!(
        still_pending.is_pending(),
        "Relay refusal did not preserve the original live job"
    );
    let listener = endpoint.listen()?;
    let gate = ClaimGate::open(fixture, &listener, (&queued.email, &original)).await?;
    settle(fixture, &listener, gate, (&app, &binding)).await?;
    assert_captures(fixture, &queued.email, 1).await?;
    app.stop().await
}

/// Executes fixture-owned schema controls without reporting SQL or database values.
async fn ddl(fixture: &Fixture, sql: &'static str) -> Result<()> {
    sqlx::raw_sql(sql)
        .execute(&fixture.pool)
        .await
        .map_err(|_| anyhow::anyhow!("Unable to apply owned deferred commit control"))?;
    Ok(())
}

/// Checks the producer's fail-closed response without exposing a returned capability.
async fn denied_signup(identity: &Identity, app: &Served, fixture: &Fixture) -> Result<()> {
    let response = identity.finish_signup(app, fixture).await?;
    ensure!(
        response.status() == StatusCode::SERVICE_UNAVAILABLE
            && !response.headers().contains_key(SET_COOKIE),
        "Failed originating signup disclosed success or the signup binding"
    );
    Ok(())
}

/// Counts complete transactions and both classes of slot reservation.
async fn counts(fixture: &Fixture, expected: (i64, i64, i64, i64, i64)) -> Result<()> {
    let actual: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users),
                (SELECT count(*) FROM email_verification_tokens),
                (SELECT count(*) FROM email_outbox),
                (SELECT count(*) FROM email_outbox_slot WHERE kind='pending' AND holder IS NOT NULL),
                (SELECT count(*) FROM email_outbox_slot WHERE kind='retained' AND holder IS NOT NULL)"
    ).fetch_one(&fixture.pool).await
        .map_err(|_| anyhow::anyhow!("Cannot read producer transaction cardinality"))?;
    ensure!(
        actual == expected,
        "Wrong cardinality of users, verifiers, outbox jobs or reservations"
    );
    Ok(())
}

/// Reads the real discovery or public key response without displaying it.
async fn oidc_json(app: &Served, path: &str) -> Result<Value> {
    let response = app
        .client
        .get(format!("{}{path}", app.origin))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("OIDC request failed during relay outage"))?;
    ensure!(
        response.status() == StatusCode::OK,
        "OIDC endpoint did not return 200 during relay outage"
    );
    response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid OIDC response"))
}
