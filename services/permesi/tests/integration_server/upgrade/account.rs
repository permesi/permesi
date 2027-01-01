//! Uses the account of the row files on a running service: its password, its open session and the
//! refresh token of an application. All of them were stored before the upgrade.

use super::super::mail::{admission_key, issue_zero_token};
use admission_token::{AdmissionPurpose, PaserkKey};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, ServerRegistration,
    ServerSetup, key_exchange::tripledh::TripleDh,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use rand_chacha::ChaCha20Rng;
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};

const EMAIL: &str = "alice@example.com";
const PASSWORD: &[u8] = b"correct horse battery staple";
/// What the fixture stores in OpenBao and passes to the service.
const SEED: [u8; 32] = [b'a'; 32];
const SERVER: &str = "auth.permesi.dev";
/// The public client of the row files, and the refresh token that it holds.
const CLIENT: &str = "a5000000-0000-4000-8000-000000000031";
const REFRESH: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB21A";

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

fn identifiers() -> Identifiers<'static> {
    Identifiers {
        client: Some(EMAIL.as_bytes()),
        server: Some(SERVER.as_bytes()),
    }
}

/// The record that signup stores for the password.
pub(super) fn password_record() -> Result<Vec<u8>> {
    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    let setup = ServerSetup::<Suite>::new(&mut ChaCha20Rng::from_seed(SEED));
    let started = ClientRegistration::<Suite>::start(&mut rng, PASSWORD)?;
    let answer = ServerRegistration::<Suite>::start(&setup, started.message, EMAIL.as_bytes())?;
    let ksf = argon2::Argon2::default();
    let finished = started.state.finish(
        &mut rng,
        PASSWORD,
        answer.message,
        ClientRegistrationFinishParameters::new(identifiers(), Some(&ksf)),
    )?;
    Ok(ServerRegistration::<Suite>::finish(finished.message)
        .serialize()
        .to_vec())
}

fn text<'a>(answer: &'a Value, name: &str) -> Result<&'a str> {
    answer
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("the answer has no {name}"))
}

/// Signs in with the password and returns the cookie of the new session.
async fn sign_in(client: &Client, base: &str) -> Result<String> {
    let kid =
        PaserkKey::from_ed25519_public_key_bytes(&admission_key().verifying_key().to_bytes())?.kid;
    let post = |step: &str, body: Value| -> Result<_> {
        let admission = issue_zero_token(&admission_key(), &kid, AdmissionPurpose::Login)?;
        Ok(client
            .post(format!("{base}/v1/auth/opaque/login/{step}"))
            .header(header::ORIGIN, super::super::FRONTEND_ORIGIN)
            .header("X-Permesi-Zero-Token", admission)
            .json(&body))
    };
    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    let started = ClientLogin::<Suite>::start(&mut rng, PASSWORD)?;
    let request = STANDARD.encode(started.message.serialize());
    let answer = post(
        "start",
        json!({"email": EMAIL, "credential_request": request}),
    )?
    .send()
    .await?;
    ensure!(answer.status() == StatusCode::OK, "sign-in did not start");
    let answer: Value = answer.json().await?;
    let response = text(&answer, "credential_response")?;
    let ksf = argon2::Argon2::default();
    let finished = started
        .state
        .finish(
            &mut rng,
            PASSWORD,
            CredentialResponse::deserialize(&STANDARD.decode(response)?)?,
            ClientLoginFinishParameters::new(None, identifiers(), Some(&ksf)),
        )
        .context("the stored password was not accepted")?;
    let proof = STANDARD.encode(finished.message.serialize());
    let body = json!({"login_id": text(&answer, "login_id")?, "email": EMAIL, "credential_finalization": proof});
    let answer = post("finish", body)?.send().await?;
    ensure!(
        answer.status() == StatusCode::NO_CONTENT,
        "sign-in ended with {}",
        answer.status()
    );
    answer
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|cookie| cookie.to_str().ok()?.split(';').next())
        .find(|cookie| cookie.contains("permesi_session="))
        .map(str::to_owned)
        .context("sign-in set no session")
}

/// Requires that the password, the session and the refresh token from before the upgrade work.
pub(super) async fn still_works(client: &Client, base: &str) -> Result<()> {
    let new = sign_in(client, base).await?;
    for cookie in ["__Host-permesi_session=session", &new] {
        let answer = client
            .get(format!("{base}/v1/auth/session"))
            .header(header::COOKIE, cookie)
            .send()
            .await?;
        ensure!(
            answer.status() == StatusCode::OK,
            "a session was answered with {}",
            answer.status()
        );
        let session: Value = answer.json().await?;
        ensure!(
            text(&session, "email")? == EMAIL,
            "the session is of somebody else"
        );
    }
    let answer = client
        .post(format!("{base}/token"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={REFRESH}&client_id={CLIENT}"
        ))
        .send()
        .await?;
    ensure!(
        answer.status() == StatusCode::OK,
        "no token for an old account: {}",
        answer.status()
    );
    text(&answer.json().await?, "access_token")?;
    Ok(())
}
