//! Native OPAQUE witnesses with an owned signup binding that survives child replacement.
//!
//! Flow Overview: issue disposable admission proofs, complete signup, retain its actual
//! cookie outside the original app, then redeem only against the exact issuing origin.

use super::super::delivery::{Delivery, observe};
use super::super::fixture::{ADMISSION_ISSUER, FRONTEND, Fixture, Served};
use admission_token::{
    AdmissionTokenClaims, AdmissionTokenFooter, PaserkKey, build_token, encode_signing_input,
    rfc3339_from_unix,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    key_exchange::tripledh::TripleDh,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use reqwest::{
    Response, StatusCode,
    header::{COOKIE, HeaderValue, ORIGIN, SET_COOKIE},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

pub(super) struct Identity {
    pub(super) email: String,
    password: [u8; 32],
}

pub(super) struct Binding {
    origin: String,
    cookie: HeaderValue,
}

impl Identity {
    /// Invents credentials used only for the owned candidate.
    pub(super) fn new() -> Result<Self> {
        let mut password = [0; 32];
        getrandom::fill(&mut password)?;
        Ok(Self {
            email: test_support::mailpit::synthetic_recipient(),
            password,
        })
    }

    /// Returns the actual finish response, including when the originating transaction fails.
    pub(super) async fn finish_signup(&self, app: &Served, fixture: &Fixture) -> Result<Response> {
        let mut rng = StdRng::try_from_rng(&mut SysRng)?;
        let start = ClientRegistration::<Suite>::start(&mut rng, &self.password)?;
        let response = post(app, fixture, ("/v1/auth/opaque/signup/start", json!({
            "email": self.email, "registration_request": STANDARD.encode(start.message.serialize())
        }))).await?;
        let body = read_ok(response).await?;
        let bytes = decode(&body, "registration_response")?;
        let ksf = argon2::Argon2::default();
        let finish = start.state.finish(
            &mut rng,
            &self.password,
            RegistrationResponse::deserialize(&bytes)?,
            ClientRegistrationFinishParameters::new(self.identifiers(), Some(&ksf)),
        )?;
        post(app, fixture, ("/v1/auth/opaque/signup/finish", json!({
            "email": self.email, "registration_record": STANDARD.encode(finish.message.serialize())
        }))).await
    }

    /// Retains only the original secure HTTP-only binding from the committed response.
    pub(super) async fn register(&self, app: &Served, fixture: &Fixture) -> Result<Binding> {
        let response = self.finish_signup(app, fixture).await?;
        ensure!(
            response.status() == StatusCode::CREATED,
            "Signup did not commit"
        );
        let pair = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .find_map(|cookie| {
                let (pair, attributes) = cookie.to_str().ok()?.split_once(';')?;
                let value = pair.strip_prefix("__Host-permesi_signup=")?;
                (!value.is_empty()
                    && attributes.contains("HttpOnly")
                    && attributes.contains("Secure"))
                .then_some(pair)
            })
            .context("Signup omitted secure original binding")?;
        let mut cookie = HeaderValue::from_str(pair)?;
        cookie.set_sensitive(true);
        Ok(Binding {
            origin: app.origin.clone(),
            cookie,
        })
    }

    /// Completes a real login with the unrelated account's unchanged OPAQUE registration.
    pub(super) async fn login(&self, app: &Served, fixture: &Fixture) -> Result<()> {
        let mut rng = StdRng::try_from_rng(&mut SysRng)?;
        let start = ClientLogin::<Suite>::start(&mut rng, &self.password)?;
        let body = read_ok(post(app, fixture, ("/v1/auth/opaque/login/start", json!({
            "email": self.email, "credential_request": STANDARD.encode(start.message.serialize())
        }))).await?).await?;
        let login_id = body
            .get("login_id")
            .and_then(Value::as_str)
            .context("Login start omitted exchange ID")?;
        let bytes = decode(&body, "credential_response")?;
        let ksf = argon2::Argon2::default();
        let finish = start.state.finish(
            &mut rng,
            &self.password,
            CredentialResponse::deserialize(&bytes)?,
            ClientLoginFinishParameters::new(None, self.identifiers(), Some(&ksf)),
        )?;
        let response = post(
            app,
            fixture,
            (
                "/v1/auth/opaque/login/finish",
                json!({
                    "email": self.email, "login_id": login_id,
                    "credential_finalization": STANDARD.encode(finish.message.serialize())
                }),
            ),
        )
        .await?;
        let status = response.status();
        let session_cookie = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .any(|header| header.as_bytes().starts_with(b"__Host-permesi_session="));
        ensure!(
            status == StatusCode::NO_CONTENT && session_cookie,
            "Unrelated login did not issue a session: status={} session_cookie={session_cookie}",
            status.as_u16()
        );
        Ok(())
    }

    fn identifiers(&self) -> Identifiers<'_> {
        Identifiers {
            client: Some(self.email.as_bytes()),
            server: Some(b"auth.permesi.dev"),
        }
    }
}

impl Binding {
    /// Redeems the token in the captured positive delivery and rejects replay.
    pub(super) async fn redeem(
        &self,
        app: &Served,
        fixture: &Fixture,
        job: (&str, &Delivery),
    ) -> Result<()> {
        let (email, original) = job;
        ensure!(
            app.origin == self.origin,
            "Verification must use issuing HTTPS origin"
        );
        let captures = fixture
            .mail
            .messages_to(email)
            .await
            .map_err(|_| anyhow::anyhow!("Cannot list owned verification captures"))?;
        let mut original_token = None;
        for hit in captures {
            let capture = fixture
                .mail
                .message(&hit.id)
                .await
                .map_err(|_| anyhow::anyhow!("Cannot read owned verification capture"))?;
            let prefix = format!("{FRONTEND}/verify-email#token=");
            let token = capture
                .text
                .lines()
                .find_map(|line| line.trim().strip_prefix(&prefix))
                .context("Missing verification capability in owned capture")?;
            ensure!(
                capture.recipients().eq([email])
                    && Sha256::digest(token.as_bytes())[..] == original.hash,
                "Capture did not carry the original verifier and recipient"
            );
            original_token = Some(token.to_owned());
        }
        let token = original_token.context("No owned verification capture")?;
        for (cookie, expected) in [
            (None, StatusCode::CONFLICT),
            (Some(&self.cookie), StatusCode::NO_CONTENT),
            (Some(&self.cookie), StatusCode::BAD_REQUEST),
        ] {
            let mut request = app
                .client
                .post(format!("{}/v1/auth/verify-email", app.origin))
                .header(ORIGIN, FRONTEND)
                .header(
                    "X-Permesi-Zero-Token",
                    admission(
                        &fixture.admission,
                        admission_token::AdmissionPurpose::Signup,
                    )?,
                )
                .json(&json!({"token": token}));
            if let Some(cookie) = cookie {
                request = request.header(COOKIE, cookie);
            }
            let response = request
                .send()
                .await
                .map_err(|_| anyhow::anyhow!("Verification request failed"))?;
            ensure!(
                response.status() == expected,
                "Wrong verification or replay status (expected {expected})"
            );
        }
        let active = observe(&fixture.pool, email).await?;
        active.assert_same(original)?;
        ensure!(
            active.activated && active.sent,
            "Original verifier did not activate the identity"
        );
        Ok(())
    }
}

/// Sends one actual admission-protected operation without logging a payload or response.
async fn post(app: &Served, fixture: &Fixture, request: (&str, Value)) -> Result<Response> {
    let (path, payload) = request;
    let purpose = if path.contains("/login/") {
        admission_token::AdmissionPurpose::Login
    } else {
        admission_token::AdmissionPurpose::Signup
    };
    app.client
        .post(format!("{}{path}", app.origin))
        .header(ORIGIN, FRONTEND)
        .header(
            "X-Permesi-Zero-Token",
            admission(&fixture.admission, purpose)?,
        )
        .json(&payload)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Owned IAM request failed"))
}

async fn read_ok(response: Response) -> Result<Value> {
    ensure!(
        response.status() == StatusCode::OK,
        "OPAQUE start did not return 200"
    );
    response
        .json()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid OPAQUE start response"))
}

fn decode(body: &Value, field: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(
            body.get(field)
                .and_then(Value::as_str)
                .context("OPAQUE start omitted its response")?,
        )
        .map_err(|_| anyhow::anyhow!("Invalid OPAQUE response encoding"))
}

/// Mints short-lived proofs accepted only by the fixture's disposable authority.
fn admission(issuer: &SigningKey, purpose: admission_token::AdmissionPurpose) -> Result<String> {
    let now = jiff::Timestamp::now().as_second();
    let claims = AdmissionTokenClaims {
        iss: ADMISSION_ISSUER.into(),
        aud: "permesi".into(),
        iat: rfc3339_from_unix(now)?,
        exp: rfc3339_from_unix(now + 120)?,
        jti: Uuid::new_v4().to_string(),
        sub: None,
        purpose: Some(purpose),
        action: "admission".into(),
    };
    let footer = AdmissionTokenFooter {
        kid: PaserkKey::from_ed25519_public_key_bytes(&issuer.verifying_key().to_bytes())?.kid,
    };
    let input = encode_signing_input(&claims, &footer)?;
    Ok(build_token(
        &input.payload,
        &input.footer,
        &issuer.sign(&input.pre_auth).to_bytes(),
    ))
}
