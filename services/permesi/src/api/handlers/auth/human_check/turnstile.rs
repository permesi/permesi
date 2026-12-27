//! Cloudflare Turnstile as the provider of the human check.
//!
//! The browser gets a token from the widget; this asks Siteverify whether it is good. A token
//! lives five minutes and is good once. Only `success` together with the expected hostname and
//! action counts, so a token from another site that uses the same key pair, or from another form,
//! is refused. The visitor's address is not sent along.

use super::Refused;
use anyhow::{Context, Result, anyhow, ensure};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::time::Duration;
use tracing::{error, warn};

const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/// The longest token Turnstile documents.
const MAX_TOKEN_BYTES: usize = 2048;
/// Far more than any answer; what is longer did not come from the provider.
const MAX_ANSWER_BYTES: usize = 16 * 1024;
/// Answers that blame the token. Every other error is about this server or the provider.
const TOKEN_ERRORS: [&str; 3] = [
    "missing-input-response",
    "invalid-input-response",
    "timeout-or-duplicate",
];

#[derive(Deserialize)]
struct Answer {
    success: bool,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    action: String,
    #[serde(default, rename = "error-codes")]
    errors: Vec<String>,
}

pub(super) struct Turnstile {
    client: reqwest::Client,
    url: String,
    secret: SecretString,
    hostnames: Vec<String>,
}

impl Turnstile {
    pub(super) fn new(secret: SecretString, origins: &[String], timeout: Duration) -> Result<Self> {
        let hostnames = origins
            .iter()
            .filter_map(|origin| url::Url::parse(origin).ok()?.host_str().map(str::to_owned))
            .collect();
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build the Turnstile client")?;
        Ok(Self {
            client,
            url: SITEVERIFY.to_owned(),
            secret,
            hostnames,
        })
    }

    #[cfg(test)]
    pub(super) fn set_url(&mut self, url: String) {
        self.url = url;
    }

    /// Asks Siteverify about one token. Nothing about the token or the secret is logged.
    pub(super) async fn verify(&self, token: &str, action: &str) -> Result<(), Refused> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(Refused::Failed);
        }
        let answer = self.ask(token).await.map_err(|error| {
            warn!("Turnstile gave no usable answer: {error}");
            Refused::Unavailable
        })?;
        if !answer.success {
            let about_the_token = !answer.errors.is_empty()
                && answer
                    .errors
                    .iter()
                    .all(|code| TOKEN_ERRORS.contains(&code.as_str()));
            if about_the_token {
                return Err(Refused::Failed);
            }
            let rejected = answer.errors.iter().any(|code| code.ends_with("-secret"));
            error!(
                secret_rejected = rejected,
                "Turnstile could not check a token"
            );
            return Err(Refused::Unavailable);
        }
        if !self.hostnames.contains(&answer.hostname) || answer.action != action {
            warn!("Turnstile token was solved on another site or form");
            return Err(Refused::Failed);
        }
        Ok(())
    }

    /// Only a successful status with a short, complete answer counts. The error holds neither the
    /// URL nor the body.
    async fn ask(&self, token: &str) -> Result<Answer> {
        let mut response = self
            .client
            .post(&self.url)
            .json(&serde_json::json!({
                "secret": self.secret.expose_secret(),
                "response": token,
            }))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status().is_success(),
            "HTTP {}",
            response.status().as_u16()
        );
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            body.extend_from_slice(&chunk);
            ensure!(body.len() <= MAX_ANSWER_BYTES, "the answer is too long");
        }
        serde_json::from_slice(&body).map_err(|_| anyhow!("the answer is malformed"))
    }
}
