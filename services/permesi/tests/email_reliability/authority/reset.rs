//! Uses a real native OPAQUE reset and verifies the changed credential by login.
//!
//! Flow Overview: activate the signup, remove the relay before reset issuance,
//! redeem the original Mailpit capability anonymously, and prove one-time rotation.

use super::{
    Fixture, Purpose, Relay, Served, WINDOW, attempt_counts, deliver, negative, redeem_signup,
    refused_address, token,
};
use crate::signup::{Signup, Suite, admission, identifiers, native_post};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    errors::ProtocolError,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use reqwest::{StatusCode, header::SET_COOKIE};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

const RESET_START: &str = "/v1/auth/opaque/password-reset/start";
const RESET_FINISH: &str = "/v1/auth/opaque/password-reset/finish";

/// One request during the closed relay window must later rotate the original account.
pub(super) async fn outage(fixture: &Fixture, app: &Served, address: SocketAddr) -> Result<()> {
    let email = test_support::mailpit::synthetic_recipient();
    let mut old_password = [0; 32];
    let mut new_password = [0; 32];
    getrandom::fill(&mut old_password)?;
    getrandom::fill(&mut new_password)?;

    let listener = Relay::bind(address).await?;
    let signup =
        Signup::register_with(app, &fixture.admission, ((&email, None), &old_password)).await?;
    let booking = fixture.booking(&email, Purpose::Signup);
    let original = booking.observe().await?;
    let (mut relay, captured) = deliver(fixture, booking, (&listener, &original, 1)).await?;
    redeem_signup(booking, &original, signup, &captured).await?;
    drop(listener);
    tokio::time::timeout(WINDOW, relay.finish())
        .await
        .context("Signup relay session did not retire before reset outage")??;
    drop(relay);

    refused_address(address).await?;
    let request = post(
        fixture,
        app,
        "/v1/auth/opaque/password-reset/request",
        json!({"email":email.to_ascii_uppercase()}),
    )
    .await?;
    ensure!(
        request.status() == StatusCode::NO_CONTENT
            && !request.headers().contains_key(SET_COOKIE)
            && request.bytes().await?.is_empty(),
        "Reset request was not opaque 204 without a cookie"
    );
    let booking = fixture.booking(&email, Purpose::Reset);
    let original = booking.observe().await?;
    let idle = negative(booking, &original, 1).await?;
    attempt_counts(app, Purpose::Reset, "operational", 1).await?;
    let listener = Relay::bind(address).await?;
    booking.make_due(&idle, None).await?;
    let (_, captured) = deliver(fixture, booking, (&listener, &original, 2)).await?;
    replace(
        fixture,
        app,
        (
            &email,
            token(&captured, Purpose::Reset, &original)?,
            &new_password,
        ),
    )
    .await?;
    let consumed = booking.observe().await?;
    consumed.retired(&original, "smtp_accepted")?;
    ensure!(
        consumed.authority.active && consumed.authority.consumed && !consumed.authority.expired,
        "Reset did not consume the original authority"
    );
    ensure!(
        !login(fixture, app, (&email, &old_password)).await?,
        "Former OPAQUE password still works"
    );
    ensure!(
        login(fixture, app, (&email, &new_password)).await?,
        "Replacement OPAQUE password did not log in"
    );
    Ok(())
}

#[derive(Deserialize)]
struct Start {
    client_identifier: String,
    registration_response: String,
}

/// Anonymous registration must commit once with the same captured capability at start and finish.
async fn replace(fixture: &Fixture, app: &Served, input: (&str, &str, &[u8])) -> Result<()> {
    let (email, token, password) = input;
    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    let start = ClientRegistration::<Suite>::start(&mut rng, password)?;
    let response = post(
        fixture,
        app,
        RESET_START,
        json!({
            "token": token, "registration_request": STANDARD.encode(start.message.serialize())
        }),
    )
    .await?;
    ensure!(
        response.status() == StatusCode::OK && !response.headers().contains_key(SET_COOKIE),
        "Original token did not start anonymous reset registration"
    );
    let transcript: Start = response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid reset transcript"))?;
    ensure!(
        transcript.client_identifier == email,
        "Reset returned the wrong canonical identifier"
    );
    let bytes = STANDARD
        .decode(transcript.registration_response)
        .map_err(|_| anyhow::anyhow!("Invalid reset registration encoding"))?;
    let ksf = argon2::Argon2::default();
    let record = start.state.finish(
        &mut rng,
        password,
        RegistrationResponse::deserialize(&bytes)?,
        ClientRegistrationFinishParameters::new(identifiers(email), Some(&ksf)),
    )?;
    let body =
        json!({"token":token, "registration_record":STANDARD.encode(record.message.serialize())});
    let finished = post(fixture, app, RESET_FINISH, body.clone()).await?;
    ensure!(
        finished.status() == StatusCode::NO_CONTENT,
        "Original reset finish did not commit"
    );
    let replay = post(fixture, app, RESET_FINISH, body).await?;
    ensure!(
        replay.status() == StatusCode::BAD_REQUEST && !replay.headers().contains_key(SET_COOKIE),
        "Consumed reset capability was reusable"
    );
    Ok(())
}

#[derive(Deserialize)]
struct LoginStart {
    login_id: String,
    credential_response: String,
}

/// A wrong password must fail cryptographic proof, not merely fail an unrelated network call.
async fn login(fixture: &Fixture, app: &Served, credential: (&str, &[u8])) -> Result<bool> {
    let (email, password) = credential;
    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    let start = ClientLogin::<Suite>::start(&mut rng, password)?;
    let response = post(
        fixture,
        app,
        "/v1/auth/opaque/login/start",
        json!({
            "email":email, "credential_request":STANDARD.encode(start.message.serialize())
        }),
    )
    .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "OPAQUE login start was not 200"
    );
    let reply: LoginStart = response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid login transcript"))?;
    let bytes = STANDARD
        .decode(reply.credential_response)
        .map_err(|_| anyhow::anyhow!("Invalid login response encoding"))?;
    let ksf = argon2::Argon2::default();
    let finish = match start.state.finish(
        &mut rng,
        password,
        CredentialResponse::deserialize(&bytes)?,
        ClientLoginFinishParameters::new(None, identifiers(email), Some(&ksf)),
    ) {
        Ok(finish) => finish,
        Err(ProtocolError::InvalidLoginError) => return Ok(false),
        Err(_) => anyhow::bail!("Invalid OPAQUE login proof"),
    };
    let response = post(
        fixture,
        app,
        "/v1/auth/opaque/login/finish",
        json!({
            "email":email, "login_id":reply.login_id,
            "credential_finalization":STANDARD.encode(finish.message.serialize())
        }),
    )
    .await?;
    ensure!(
        response.status() == StatusCode::NO_CONTENT && response.headers().contains_key(SET_COOKIE),
        "Valid replacement login did not receive a session"
    );
    Ok(true)
}

/// These anonymous recovery and login requests never attach an authenticated session.
async fn post(
    fixture: &Fixture,
    app: &Served,
    path: &str,
    body: Value,
) -> Result<reqwest::Response> {
    Ok(native_post(app, path, &admission(&fixture.admission)?)
        .json(&body)
        .send()
        .await?)
}
