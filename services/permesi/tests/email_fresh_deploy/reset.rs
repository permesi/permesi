//! Real password reset through the served API: request, mailed capability, one redemption.
//!
//! Flow Overview: an admitted request queues a private link for a verified account. The
//! captured link is checked against the stored verifier digest, then an anonymous OPAQUE
//! registration replaces the password once. A replay of the same capability is refused.

use super::fixture::{ADMISSION_ISSUER, FRONTEND, Fixture, Served};
use admission_token::{
    AdmissionTokenClaims, AdmissionTokenFooter, PaserkKey, build_token, encode_signing_input,
    rfc3339_from_unix,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use opaque_ke::{
    CipherSuite, ClientRegistration, ClientRegistrationFinishParameters, Identifiers,
    RegistrationResponse, key_exchange::tripledh::TripleDh,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use reqwest::{StatusCode, header::ORIGIN};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

const REQUEST: &str = "/v1/auth/opaque/password-reset/request";
const START: &str = "/v1/auth/opaque/password-reset/start";
const FINISH: &str = "/v1/auth/opaque/password-reset/finish";

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

#[derive(Deserialize)]
struct Transcript {
    registration_response: String,
    client_identifier: String,
}

/// Posts one admission-protected JSON request with a fresh proof.
async fn post(
    app: &Served,
    issuer: &SigningKey,
    path: &str,
    body: Value,
) -> Result<reqwest::Response> {
    Ok(app
        .client
        .post(format!("{}{path}", app.origin))
        .header(ORIGIN, FRONTEND)
        .header("X-Permesi-Zero-Token", admission(issuer)?)
        .json(&body)
        .send()
        .await?)
}

/// Queues a reset for an active account; the reply is empty and reveals nothing else.
pub(super) async fn request(app: &Served, issuer: &SigningKey, email: &str) -> Result<()> {
    let response = post(app, issuer, REQUEST, json!({"email": email})).await?;
    ensure!(
        response.status() == StatusCode::NO_CONTENT,
        "Reset request was not 204"
    );
    Ok(())
}

/// Redeems the one captured link for `email`, then proves the capability cannot be replayed.
pub(super) async fn redeem(fixture: &Fixture, app: &Served, email: &str) -> Result<()> {
    let token = captured_token(fixture, email).await?;
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT t.token_hash FROM password_reset_tokens t JOIN users u ON u.id = t.user_id
         WHERE u.email = $1 AND t.consumed_at IS NULL",
    )
    .bind(email)
    .fetch_one(&fixture.pool)
    .await
    .map_err(|_| anyhow::anyhow!("Expected exactly one live reset verifier"))?;
    ensure!(
        Sha256::digest(token.as_bytes())[..] == stored,
        "Mailed reset capability does not match the original verifier"
    );
    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    let mut password = [0u8; 32];
    getrandom::fill(&mut password)?;
    let issuer = &fixture.admission;
    let registration = ClientRegistration::<Suite>::start(&mut rng, &password)?;
    let request = STANDARD.encode(registration.message.serialize());
    let start = post(
        app,
        issuer,
        START,
        json!({"token": token, "registration_request": request}),
    )
    .await?;
    ensure!(start.status() == StatusCode::OK, "Reset start was not 200");
    let transcript: Transcript = start
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid reset start transcript"))?;
    let bytes = STANDARD
        .decode(transcript.registration_response)
        .map_err(|_| anyhow::anyhow!("Invalid reset registration encoding"))?;
    let ksf = argon2::Argon2::default();
    let finish = registration.state.finish(
        &mut rng,
        &password,
        RegistrationResponse::<Suite>::deserialize(&bytes)?,
        ClientRegistrationFinishParameters::new(
            Identifiers {
                client: Some(transcript.client_identifier.as_bytes()),
                server: Some(b"auth.permesi.dev"),
            },
            Some(&ksf),
        ),
    )?;
    let body = json!({
        "token": token,
        "registration_record": STANDARD.encode(finish.message.serialize()),
    });
    let done = post(app, issuer, FINISH, body.clone()).await?;
    ensure!(
        done.status() == StatusCode::NO_CONTENT,
        "Reset finish was not 204"
    );
    let replay = post(app, issuer, FINISH, body).await?;
    ensure!(
        replay.status() == StatusCode::BAD_REQUEST,
        "Replayed reset capability was not refused"
    );
    Ok(())
}

/// Extracts the capability from the one reset letter among whatever else the account received.
async fn captured_token(fixture: &Fixture, email: &str) -> Result<String> {
    let letters: Vec<_> = fixture
        .mail
        .messages_to(email)
        .await?
        .into_iter()
        .filter(|letter| letter.subject == "Reset your Permesi password")
        .collect();
    let [letter] = letters.as_slice() else {
        anyhow::bail!("Expected exactly one captured reset letter");
    };
    let text = fixture.mail.message(&letter.id).await?.text;
    let prefix = format!("{FRONTEND}/reset-password#token=");
    text.lines()
        .find_map(|line| line.trim().strip_prefix(&prefix).map(str::to_owned))
        .context("Captured reset letter has no capability at the configured origin")
}

/// Issues one short-lived synthetic proof accepted only by this fixture's OpenBao authority.
fn admission(issuer: &SigningKey) -> Result<String> {
    let now = jiff::Timestamp::now().as_second();
    let claims = AdmissionTokenClaims {
        iss: ADMISSION_ISSUER.into(),
        aud: "permesi".into(),
        iat: rfc3339_from_unix(now)?,
        exp: rfc3339_from_unix(now + 120)?,
        jti: Uuid::new_v4().to_string(),
        sub: None,
        purpose: Some(admission_token::AdmissionPurpose::Reset),
        action: "admission".into(),
    };
    let footer = AdmissionTokenFooter {
        kid: PaserkKey::from_ed25519_public_key_bytes(&issuer.verifying_key().to_bytes())?.kid,
    };
    let input = encode_signing_input(&claims, &footer)?;
    let signature = issuer.sign(&input.pre_auth);
    Ok(build_token(
        &input.payload,
        &input.footer,
        &signature.to_bytes(),
    ))
}
