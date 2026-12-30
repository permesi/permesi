//! Drives real signup and verification on the served API origin with its original cookie.
//!
//! Flow Overview: complete OPAQUE once, retain the issued binding in native
//! memory or the original Chromium context, then redeem the mailed capability.
//! Chromium owns its cookies; this API-level witness does not exercise the shipped UI. No session is created or substituted.

#[path = "authority/admission.rs"]
mod proofs;
pub(super) use proofs::admission;

use super::chromium::Browser;
use super::delivery::{Delivery, observe};
use super::fixture::{FRONTEND, Fixture, Served};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use opaque_ke::{
    CipherSuite, ClientRegistration, ClientRegistrationFinishParameters, Identifiers,
    RegistrationResponse, key_exchange::tripledh::TripleDh,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use reqwest::{
    StatusCode,
    header::{COOKIE, HeaderValue, ORIGIN, SET_COOKIE},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};

pub(super) struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

#[derive(Deserialize)]
struct Registration {
    registration_response: String,
}

pub(super) struct Signup<'a> {
    app: &'a Served,
    issuer: &'a SigningKey,
    client: Client<'a>,
}

enum Client<'a> {
    Native(HeaderValue),
    Chromium(&'a mut Browser),
}

impl<'a> Signup<'a> {
    /// Runs the real registration ceremony once, retaining the only issued signup binding.
    pub(super) async fn register(
        app: &'a Served,
        issuer: &'a SigningKey,
        context: (&str, Option<&'a mut Browser>),
    ) -> Result<Self> {
        let mut password = [0u8; 32];
        getrandom::fill(&mut password)?;
        Self::register_with(app, issuer, (context, &password)).await
    }

    /// Registers with the caller's in-memory password so a native reset case can prove rotation.
    pub(super) async fn register_with(
        app: &'a Served,
        issuer: &'a SigningKey,
        input: ((&str, Option<&'a mut Browser>), &[u8]),
    ) -> Result<Self> {
        let ((email, mut browser), password) = input;
        let mut rng = StdRng::try_from_rng(&mut SysRng)?;
        let start = ClientRegistration::<Suite>::start(&mut rng, password)?;
        let start_payload = json!({"email":email,"registration_request":STANDARD.encode(start.message.serialize())});
        let proof = admission(issuer, admission_token::AdmissionPurpose::Signup)?;
        let registration = if let Some(browser) = browser.as_deref_mut() {
            let result = browser
                .post(("start", "original"), &proof, &start_payload)
                .await?;
            ensure!(
                result.status()? == StatusCode::OK,
                "Browser signup start was not 200"
            );
            result
                .registration
                .context("Browser signup omitted its registration response")?
        } else {
            let response = native_post(app, "/v1/auth/opaque/signup/start", &proof)
                .json(&start_payload)
                .send()
                .await?;
            ensure!(
                response.status() == StatusCode::OK,
                "Signup start was not 200"
            );
            let value: Registration = response
                .json()
                .await
                .map_err(|_| anyhow::anyhow!("Invalid signup start response"))?;
            value.registration_response
        };
        let bytes = STANDARD
            .decode(registration)
            .map_err(|_| anyhow::anyhow!("Invalid OPAQUE response encoding"))?;
        let ksf = argon2::Argon2::default();
        let finish = start.state.finish(
            &mut rng,
            password,
            RegistrationResponse::deserialize(&bytes)?,
            ClientRegistrationFinishParameters::new(identifiers(email), Some(&ksf)),
        )?;
        let finish_payload = json!({"email":email,"registration_record":STANDARD.encode(finish.message.serialize())});
        let proof = admission(issuer, admission_token::AdmissionPurpose::Signup)?;
        let client = if let Some(browser) = browser {
            let result = browser
                .post(("finish", "original"), &proof, &finish_payload)
                .await?;
            ensure!(
                result.status()? == StatusCode::CREATED,
                "Browser signup finish was not 201"
            );
            Client::Chromium(browser)
        } else {
            let response = native_post(app, "/v1/auth/opaque/signup/finish", &proof)
                .json(&finish_payload)
                .send()
                .await?;
            ensure!(
                response.status() == StatusCode::CREATED,
                "Signup finish was not 201"
            );
            Client::Native(original_binding(&response)?)
        };
        Ok(Self {
            app,
            issuer,
            client,
        })
    }

    /// Denies the unbound request, then sends the original binding to its issuing HTTPS origin.
    /// Fresh admission proofs are required per request; neither proof replaces the cookie.
    pub(super) async fn redeem(self, token: &str) -> Result<()> {
        let payload = json!({"token":token});
        let original = match self.client {
            Client::Native(binding) => {
                let post = || verify_post(self.app, self.issuer, &payload);
                let elsewhere = post()?.send().await?.status();
                ensure!(
                    elsewhere == StatusCode::CONFLICT,
                    "Unbound redemption was not 409"
                );
                post()?.header(COOKIE, binding).send().await?.status()
            }
            Client::Chromium(browser) => {
                let elsewhere = browser
                    .post(
                        ("verify", "other"),
                        &admission(self.issuer, admission_token::AdmissionPurpose::Signup)?,
                        &payload,
                    )
                    .await?
                    .status()?;
                ensure!(
                    elsewhere == StatusCode::CONFLICT,
                    "Browser unbound redemption was not 409"
                );
                browser
                    .post(
                        ("verify", "original"),
                        &admission(self.issuer, admission_token::AdmissionPurpose::Signup)?,
                        &payload,
                    )
                    .await?
                    .status()?
            }
        };
        ensure!(
            original == StatusCode::NO_CONTENT,
            "Original binding did not redeem (expected 204)"
        );
        Ok(())
    }

    /// Submits the same native binding for a stale or replayed capability without replacing it.
    pub(super) async fn native_verify_status(&self, token: &str) -> Result<StatusCode> {
        let Client::Native(binding) = &self.client else {
            anyhow::bail!("Expected the native signup binding")
        };
        Ok(verify_post(self.app, self.issuer, &json!({"token":token}))?
            .header(COOKIE, binding)
            .send()
            .await?
            .status())
    }
}

/// Uses a new admission proof for every native verification attempt.
fn verify_post(
    app: &Served,
    issuer: &SigningKey,
    body: &serde_json::Value,
) -> Result<reqwest::RequestBuilder> {
    Ok(native_post(
        app,
        "/v1/auth/verify-email",
        &admission(issuer, admission_token::AdmissionPurpose::Signup)?,
    )
    .json(body))
}

/// Canonical OPAQUE identities used for signup, login and recovery at the served API.
pub(super) fn identifiers(email: &str) -> Identifiers<'_> {
    Identifiers {
        client: Some(email.as_bytes()),
        server: Some(b"auth.permesi.dev"),
    }
}

/// Proves that the single captured message activates the original still-valid signup.
pub(super) async fn redeem_captured(
    fixture: &Fixture,
    signup: Signup<'_>,
    booking: (&str, &Delivery),
) -> Result<()> {
    let (email, claimed) = booking;
    let captured = fixture.mail.wait_for_message(email).await?;
    ensure!(
        captured.recipients().eq([email]),
        "Mailpit captured a different envelope"
    );
    let link = format!("{FRONTEND}/verify-email#token=");
    let token = captured
        .text
        .lines()
        .find_map(|line| line.trim().strip_prefix(&link))
        .context("Captured text has no verification capability at the configured origin")?;
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    ensure!(
        digest.as_slice() == claimed.hash,
        "Mailed capability does not match the original verifier"
    );
    signup.redeem(token).await?;
    let active = observe(&fixture.pool, email).await?;
    active.assert_same(claimed)?;
    ensure!(
        active.activated && active.sent && active.attempts == claimed.attempts,
        "Original verifier was not consumed inside its original validity or the job changed"
    );
    Ok(())
}

/// Native-only same-origin request builder; never used to send Chromium requests.
pub(super) fn native_post(app: &Served, path: &str, proof: &str) -> reqwest::RequestBuilder {
    app.client
        .post(format!("{}{path}", app.origin))
        .header(ORIGIN, FRONTEND)
        .header("X-Permesi-Zero-Token", proof)
}

/// Retains the original cookie only for the default native witness.
fn original_binding(response: &reqwest::Response) -> Result<HeaderValue> {
    let cookie = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .find_map(|header| {
            let text = header.to_str().ok()?;
            let (pair, attributes) = text.split_once(';')?;
            let binding = pair.strip_prefix("__Host-permesi_signup=")?;
            (!binding.is_empty()
                && attributes.contains("HttpOnly")
                && attributes.contains("Secure"))
            .then_some(pair)
        })
        .context("Signup did not issue its original secure HTTP-only binding")?;
    let mut binding = HeaderValue::from_str(cookie)?;
    binding.set_sensitive(true);
    Ok(binding)
}
