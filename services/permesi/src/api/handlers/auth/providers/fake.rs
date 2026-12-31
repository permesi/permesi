//! What a server that operators add publishes and signs, for tests. Its keys are made on the spot.

use super::wire::Wire;
use anyhow::{Context as _, Result};
use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
        RSA_PSS_SHA256,
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

pub(super) const HOST: &str = "sign-in.example.test";
pub(super) const ISSUER: &str = "https://sign-in.example.test/realms/staff";

pub(in crate::api::handlers::auth) enum Signer {
    Rsa(KeyPair),
    P256(EcdsaKeyPair),
}

impl Signer {
    pub(in crate::api::handlers::auth) fn rsa() -> Result<Self> {
        Ok(Self::Rsa(KeyPair::generate(KeySize::Rsa2048)?))
    }

    pub(in crate::api::handlers::auth) fn p256() -> Result<Self> {
        Ok(Self::P256(EcdsaKeyPair::generate(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
        )?))
    }

    /// The public key as the server publishes it.
    pub(in crate::api::handlers::auth) fn jwk(&self, kid: &str) -> Result<Value> {
        let encoded = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        Ok(match self {
            Self::Rsa(pair) => {
                use rsa::{pkcs1::DecodeRsaPublicKey as _, traits::PublicKeyParts as _};
                let public = rsa::PublicKey::from_pkcs1_der(pair.public_key().as_ref())?;
                json!({"kty":"RSA","use":"sig","kid":kid,
                    "n":encoded(&public.n_bytes()),
                    "e":encoded(&public.e_bytes())})
            }
            Self::P256(pair) => {
                let point = pair.public_key().as_ref();
                json!({"kty":"EC","crv":"P-256","use":"sig","kid":kid,
                    "x":encoded(point.get(1..33).context("x")?),
                    "y":encoded(point.get(33..65).context("y")?)})
            }
        })
    }

    /// A compact token with any header. `algorithm` says how it is really signed.
    pub(in crate::api::handlers::auth) fn sign(
        &self,
        algorithm: &str,
        header: &Value,
        claims: &Value,
    ) -> Result<String> {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let signed = format!("{}.{}", part(header), part(claims));
        let signature = match self {
            Self::Rsa(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                let padding: &'static dyn aws_lc_rs::signature::RsaEncoding =
                    if algorithm == "PS256" {
                        &RSA_PSS_SHA256
                    } else {
                        &RSA_PKCS1_SHA256
                    };
                pair.sign(
                    padding,
                    &SystemRandom::new(),
                    signed.as_bytes(),
                    &mut signature,
                )?;
                signature
            }
            Self::P256(pair) => pair
                .sign(&SystemRandom::new(), signed.as_bytes())?
                .as_ref()
                .to_vec(),
        };
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// A server that answers for every host. Its paths begin with the host that was asked.
pub(super) struct Fake {
    pub(super) server: MockServer,
    pub(super) wire: Wire,
}

impl Fake {
    pub(super) async fn new() -> Result<Self> {
        let server = MockServer::start().await;
        let wire = Wire::for_tests(server.uri())?;
        Ok(Self { server, wire })
    }

    /// Replaces everything it said before.
    pub(super) async fn says(&self, answers: Vec<(&str, ResponseTemplate)>) {
        self.server.reset().await;
        for (address, answer) in answers {
            Mock::given(method("GET"))
                .and(path(format!("/{address}")))
                .respond_with(answer)
                .mount(&self.server)
                .await;
        }
    }

    /// The addresses that were asked, with the host as the first part.
    pub(super) async fn asked(&self) -> Vec<String> {
        let requests = self.server.received_requests().await.unwrap_or_default();
        requests
            .iter()
            .map(|request| request.url.path().trim_start_matches('/').to_owned())
            .collect()
    }
}
