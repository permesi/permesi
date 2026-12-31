//! A passkey made of software, so that a load run can sign people in with one.
//!
//! Flow Overview: a person who just signed in with a password registers the passkey; after that each
//! sign-in asks for a challenge and signs it. Permesi checks everything as for a real device. Only
//! the device and its question for a finger or a PIN are missing, and both answers claim that check.
//! One RSA key serves all passkeys of a run, because making keys is not what a run measures.

use crate::{
    client::{Actor, Api, PasswordFlow, not_refused},
    error::{Failure, Result, Safe, check},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::StatusCode;
use rsa::{Pkcs1v15Sign, PrivateKey, traits::PublicKeyParts as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::sync::Arc;
use url::Url;
use uuid::Uuid;

/// The flags of an answer: the person was there and was verified.
const VERIFIED: u8 = 0x05;
/// The same, and the public key follows.
const WITH_KEY: u8 = 0x45;

/// One passkey of one account at the isolated issuer.
pub struct Passkey {
    key: Arc<PrivateKey>,
    id: Uuid,
    user: Uuid,
}

impl Passkey {
    /// A key for `register`; it lives in memory only.
    pub fn key() -> Result<Arc<PrivateKey>> {
        PrivateKey::new(&mut rand::rngs::SysRng, 2048)
            .map(Arc::new)
            .safe("Cannot generate the key of the passkeys.")
    }

    /// Signs in with the password, which adding a passkey needs, and registers one.
    pub async fn register(actor: &Actor, api: &Api, key: Arc<PrivateKey>) -> Result<Self> {
        let proof = actor.password_proof(api, PasswordFlow::Login).await?;
        let session = api
            .authenticated_response(&proof.finish(api).await?)
            .await?;
        let passkey = Self {
            key,
            id: Uuid::new_v4(),
            user: session
                .user_id
                .ok_or_else(|| Failure::harness("A session without its account."))?,
        };
        let started = post(
            &session,
            "/v1/me/webauthn/register/options",
            json!({}),
            StatusCode::OK,
        )
        .await?;
        let started: Value = started
            .json()
            .await
            .safe("Invalid options for a passkey.")?;
        let client = client_data(&session, &started, "webauthn.create")?;
        let answer = json!({
            "reg_id": text(&started, "/reg_id")?,
            "response": {
                "id": passkey.id(),
                "rawId": passkey.id(),
                "type": "public-key",
                "response": {
                    "attestationObject": URL_SAFE_NO_PAD.encode(passkey.attestation(&session)?),
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client),
                },
            },
        });
        post(
            &session,
            "/v1/me/webauthn/register/finish",
            answer,
            StatusCode::OK,
        )
        .await?;
        Ok(passkey)
    }

    /// Four requests, as with a password: start and finish, each with an admission token.
    pub async fn sign_in(&self, api: &Api) -> Result<reqwest::Response> {
        let started = post(
            api,
            "/v1/auth/passkey/login/start",
            json!({}),
            StatusCode::OK,
        )
        .await?;
        let started: Value = started
            .json()
            .await
            .safe("Invalid challenge for a passkey.")?;
        let client = client_data(api, &started, "webauthn.get")?;
        let data = authenticator_data(api, VERIFIED)?;
        let mut signed = data.clone();
        signed.extend(Sha256::digest(&client));
        let signature = self
            .key
            .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&signed))
            .safe("Cannot sign with the passkey.")?;
        let answer = json!({
            "auth_id": text(&started, "/auth_id")?,
            "response": {
                "id": self.id(),
                "rawId": self.id(),
                "type": "public-key",
                "response": {
                    "authenticatorData": URL_SAFE_NO_PAD.encode(data),
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client),
                    "signature": URL_SAFE_NO_PAD.encode(signature),
                    "userHandle": URL_SAFE_NO_PAD.encode(self.user.as_bytes()),
                },
            },
        });
        api.auth_response("/v1/auth/passkey/login/finish", answer)
            .await
    }

    fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.id.as_bytes())
    }

    /// `{"fmt": "none", "attStmt": {}, "authData": …}` in CBOR, with the public key inside.
    fn attestation(&self, api: &Api) -> Result<Vec<u8>> {
        let mut data = authenticator_data(api, WITH_KEY)?;
        data.extend([0; 16]);
        data.extend([0, 16]);
        data.extend(self.id.as_bytes());
        // COSE: key type RSA (1: 3), RS256 (3: -257), modulus (-1) and exponent (-2).
        data.extend([0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20]);
        data.extend(bytes(&self.key.n_bytes())?);
        data.push(0x21);
        data.extend(bytes(&self.key.e_bytes())?);
        let mut attestation = vec![0xa3];
        attestation.extend(b"\x63fmt\x64none\x67attStmt\xa0\x68authData");
        attestation.extend(bytes(&data)?);
        Ok(attestation)
    }
}

/// A byte string in CBOR, with its length in two bytes.
fn bytes(content: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(content.len()).safe("A passkey is too large.")?;
    let mut encoded = vec![0x59];
    encoded.extend(length.to_be_bytes());
    encoded.extend(content);
    Ok(encoded)
}

/// The site, the flags, and a counter that stays 0 as for passkeys that people synchronize.
fn authenticator_data(api: &Api, flags: u8) -> Result<Vec<u8>> {
    let origin = Url::parse(&api.origin).safe("Invalid isolated issuer.")?;
    let host = origin
        .host_str()
        .ok_or_else(|| Failure::harness("The isolated issuer has no host."))?;
    let mut data = Sha256::digest(host).to_vec();
    data.push(flags);
    data.extend([0; 4]);
    Ok(data)
}

/// What a browser adds: the challenge, the page that asked, and the reason.
fn client_data(api: &Api, started: &Value, reason: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(&json!({
        "type": reason,
        "challenge": text(started, "/challenge/publicKey/challenge")?,
        "origin": api.origin,
        "crossOrigin": false,
    }))
    .safe("Cannot write the answer of a browser.")
}

fn text<'a>(value: &'a Value, pointer: &str) -> Result<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::assertion("A passkey answer misses a field."))
}

/// Keeps 429 and 503 apart from other failures, like the steps with a password.
async fn post(
    api: &Api,
    path: &str,
    body: Value,
    expected: StatusCode,
) -> Result<reqwest::Response> {
    let response = api.auth_response(path, body).await?;
    not_refused(response.status())?;
    check(
        response.status() == expected,
        "A passkey request returned an unexpected status.",
    )?;
    Ok(response)
}
