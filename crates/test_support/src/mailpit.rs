//! Disposable, capture-only Mailpit fixture for tests that send mail.
//!
//! Flow Overview: start an owned container on engine-chosen IPv4 loopback ports, wait
//! (bounded) until its REST API reports ready, let the code under test submit to the SMTP
//! port, then read what arrived through Mailpit's REST API. A test selects its messages by
//! a unique synthetic recipient and an exact address match, never by position, so parallel
//! tests and leftover mail cannot be confused.
//!
//! The fixture is isolated by construction: the image tag is pinned (never `latest`), only
//! the `MP_*` options below are set (no relay, forwarding, webhook, auth bypass or storage
//! mount, and no host `MP_*` variable is inherited), and both ports are published on
//! 127.0.0.1 alone. Captured mail lives in the container's memory and disappears with it.
//! The same image and options are what the `just mailpit` development container uses; the
//! tests below check this module against the `.justfile` so the two cannot drift apart.
//! Startup and readiness failures are errors, never skips.

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::HashMap;
use std::ops::Deref;
use testcontainers::{ContainerRequest, GenericImage, ImageExt};
use tokio::time::{Duration, Instant, sleep};
use uuid::Uuid;

use crate::container::{
    FixtureContainer, resolve_host_port, start_with_port_retry, with_loopback_ports,
};

const IMAGE: &str = "docker.io/axllent/mailpit";
const TAG: &str = "v1.35.1";
pub const SMTP_PORT: u16 = 1025;
pub const API_PORT: u16 = 8025;
/// Capture-only configuration: bounded in-memory inbox, no external side effects.
pub const OPTIONS: [(&str, &str); 6] = [
    ("MP_ALLOWED_HOSTS", "localhost,127.0.0.1"),
    ("MP_DISABLE_VERSION_CHECK", "true"),
    ("MP_ENABLE_PROMETHEUS", "true"),
    ("MP_MAX_AGE", "1d"),
    ("MP_MAX_MESSAGES", "500"),
    ("MP_SMTP_DISABLE_RDNS", "true"),
];
const READY_DEADLINE: Duration = Duration::from_secs(25);
const READY_POLL: Duration = Duration::from_millis(200);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Mailpit refreshes its counters about every ten seconds, so allow several refreshes.
const METRIC_DEADLINE: Duration = Duration::from_secs(30);
const METRIC_POLL: Duration = Duration::from_millis(500);
/// Most recent matches requested from Mailpit's substring search before exact filtering.
const SEARCH_LIMIT: &str = "200";

/// A mailbox as Mailpit reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct Address {
    #[serde(rename = "Address")]
    pub address: String,
}

/// A captured message; `text` is empty in search results and filled by [`MailpitContainer::message`].
#[derive(Debug, Clone, Deserialize)]
pub struct CapturedMessage {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Subject")]
    pub subject: String,
    #[serde(rename = "From")]
    pub from: Option<Address>,
    #[serde(rename = "To")]
    to: Option<Vec<Address>>,
    #[serde(rename = "Cc")]
    cc: Option<Vec<Address>>,
    #[serde(rename = "Bcc")]
    bcc: Option<Vec<Address>>,
    #[serde(rename = "Text", default)]
    pub text: String,
}

impl CapturedMessage {
    /// Every envelope recipient Mailpit recorded: To, Cc and Bcc.
    pub fn recipients(&self) -> impl Iterator<Item = &str> {
        [&self.to, &self.cc, &self.bcc]
            .into_iter()
            .flatten()
            .flatten()
            .map(|address| address.address.as_str())
    }

    /// Whether `recipient` is one of the recorded recipients, compared exactly
    /// (ASCII case-insensitively), never as a substring.
    #[must_use]
    pub fn is_addressed_to(&self, recipient: &str) -> bool {
        self.recipients()
            .any(|candidate| candidate.eq_ignore_ascii_case(recipient))
    }
}

#[derive(Debug, Deserialize)]
struct SearchResponse {
    messages: Vec<CapturedMessage>,
}

/// An owned Mailpit container reachable only on host loopback.
#[derive(Debug)]
pub struct MailpitContainer {
    container: FixtureContainer,
    smtp_port: u16,
    capture: MailpitCapture,
}

/// Read-only REST access to the capture listener published by an owned fixture.
#[derive(Debug)]
pub struct MailpitCapture {
    api_url: String,
    client: reqwest::Client,
}

impl Deref for MailpitContainer {
    type Target = MailpitCapture;

    fn deref(&self) -> &Self::Target {
        &self.capture
    }
}

/// A unique, undeliverable address in the reserved `.test` TLD for exact matching.
#[must_use]
pub fn synthetic_recipient() -> String {
    format!("rcpt-{}@permesi.test", Uuid::new_v4().simple())
}

impl MailpitContainer {
    /// Start Mailpit and wait until its REST API is ready.
    ///
    /// # Errors
    /// Returns an error when no container runtime is available, the container cannot
    /// start, its ports are not published, or it is not ready within 25 seconds.
    pub async fn start() -> Result<Self> {
        crate::runtime::ensure_container_runtime()?;
        let (container, name) =
            start_with_port_retry("Mailpit", "mailpit", fixture_request).await?;
        let smtp_port = resolve_host_port(&container, SMTP_PORT).await?;
        let api_port = resolve_host_port(&container, API_PORT).await?;
        let capture = MailpitCapture::connect(api_port)
            .await
            .with_context(|| crate::evidence::of(&name))?;
        Ok(Self {
            container,
            smtp_port,
            capture,
        })
    }

    /// Removes this owned fixture explicitly so cleanup failure is visible.
    ///
    /// # Errors
    /// Returns an error when the local container engine cannot remove the fixture.
    pub async fn remove(self) -> Result<()> {
        self.container
            .rm()
            .await
            .context("Mailpit fixture removal failed")
    }

    /// Host loopback port of the SMTP listener.
    #[must_use]
    pub fn smtp_port(&self) -> u16 {
        self.smtp_port
    }

    /// The engine's identifier of the container, for inspection by the caller.
    #[must_use]
    pub fn container_id(&self) -> &str {
        self.container.id()
    }
}

/// Pinned capture image used by disposable fixtures.
#[must_use]
pub fn image_ref() -> String {
    format!("{IMAGE}:{TAG}")
}

impl MailpitCapture {
    /// Connects to the owned loopback REST port. A missing or unready sink is an error.
    ///
    /// # Errors
    /// Returns an error on client setup or if readiness is not reached within 25 seconds.
    pub async fn connect(port: u16) -> Result<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()?;
        let api_url = format!("http://127.0.0.1:{port}");
        wait_until_ready(&client, &api_url, READY_DEADLINE).await?;
        Ok(Self { api_url, client })
    }

    /// Base URL of the REST API, for example `http://127.0.0.1:41234`.
    #[must_use]
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// Waits for a single message to this run's unique recipient, then returns its body.
    ///
    /// # Errors
    /// Returns an error for absent, ambiguous, or unreadable capture.
    pub async fn wait_for_message(&self, recipient: &str) -> Result<CapturedMessage> {
        tokio::time::timeout(READY_DEADLINE, async {
            loop {
                match self.messages_to(recipient).await?.as_slice() {
                    [] => sleep(READY_POLL).await,
                    [message] => return self.message(&message.id).await,
                    _ => bail!("expected one message for the fixture recipient"),
                }
            }
        })
        .await
        .context("mail capture deadline exceeded")?
    }

    /// Captured messages addressed to exactly `recipient`, newest first.
    ///
    /// Mailpit's `to:` search is a substring match, so its hits are filtered again here.
    ///
    /// # Errors
    /// Returns an error for a recipient outside the plain address alphabet or when the
    /// REST request fails.
    pub async fn messages_to(&self, recipient: &str) -> Result<Vec<CapturedMessage>> {
        ensure!(
            !recipient.is_empty()
                && recipient
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"@._+-".contains(&byte)),
            "recipient must be a plain address"
        );
        let url = reqwest::Url::parse_with_params(
            &format!("{}/api/v1/search", self.api_url),
            [
                ("query", format!("to:\"{recipient}\"")),
                ("limit", SEARCH_LIMIT.into()),
            ],
        )?;
        let response: SearchResponse = self
            .client
            .get(url)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(response
            .messages
            .into_iter()
            .filter(|message| message.is_addressed_to(recipient))
            .collect())
    }

    /// Full detail, including the text body, of one captured message.
    ///
    /// # Errors
    /// Returns an error for a malformed id or when the REST request fails.
    pub async fn message(&self, id: &str) -> Result<CapturedMessage> {
        Ok(serde_json::from_str(
            &self
                .get_text(&format!("/api/v1/message/{}", checked_id(id)?))
                .await?,
        )?)
    }

    /// The message exactly as Mailpit received it over SMTP.
    ///
    /// # Errors
    /// Returns an error for a malformed id or when the REST request fails.
    pub async fn raw(&self, id: &str) -> Result<String> {
        self.get_text(&format!("/api/v1/message/{}/raw", checked_id(id)?))
            .await
    }

    /// The message's headers, each name mapped to all of its values.
    ///
    /// # Errors
    /// Returns an error for a malformed id or when the REST request fails.
    pub async fn headers(&self, id: &str) -> Result<HashMap<String, Vec<String>>> {
        Ok(serde_json::from_str(
            &self
                .get_text(&format!("/api/v1/message/{}/headers", checked_id(id)?))
                .await?,
        )?)
    }

    /// Mailpit's own count of messages its SMTP listener accepted.
    ///
    /// # Errors
    /// Returns an error when the metrics endpoint fails or lacks the counter.
    pub async fn smtp_accepted_total(&self) -> Result<u64> {
        let metrics = self.get_text("/metrics").await?;
        metrics
            .lines()
            .find_map(|line| line.strip_prefix("mailpit_smtp_accepted_total "))
            .context("metric mailpit_smtp_accepted_total is missing")?
            .trim()
            .parse()
            .context("metric mailpit_smtp_accepted_total is not an integer")
    }

    /// Wait until Mailpit's SMTP-accepted counter equals `expected`.
    ///
    /// The counter is a snapshot Mailpit refreshes periodically, not a live value, so a
    /// single read right after a send can lag; the wait is bounded at 30 seconds.
    ///
    /// # Errors
    /// Returns an error when the counter does not reach `expected` in time or the metrics
    /// endpoint fails.
    pub async fn wait_for_smtp_accepted_total(&self, expected: u64) -> Result<()> {
        let give_up = Instant::now() + METRIC_DEADLINE;
        loop {
            let current = self.smtp_accepted_total().await?;
            if current == expected {
                return Ok(());
            }
            ensure!(
                Instant::now() < give_up,
                "mailpit_smtp_accepted_total is {current}, expected {expected} within {METRIC_DEADLINE:?}"
            );
            sleep(METRIC_POLL).await;
        }
    }

    async fn get_text(&self, path: &str) -> Result<String> {
        Ok(self
            .client
            .get(format!("{}{path}", self.api_url))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?)
    }
}

/// Mailpit ids are alphanumeric; refuse anything that could alter the request path.
fn checked_id(id: &str) -> Result<&str> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("malformed Mailpit message id");
    }
    Ok(id)
}

/// Poll `/readyz` until it succeeds, failing at `deadline` so a dead fixture never hangs a test.
async fn wait_until_ready(
    client: &reqwest::Client,
    api_url: &str,
    deadline: Duration,
) -> Result<()> {
    let give_up = Instant::now() + deadline;
    loop {
        let ready = client
            .get(format!("{api_url}/readyz"))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success());
        if ready {
            return Ok(());
        }
        ensure!(
            Instant::now() < give_up,
            "Mailpit did not report ready at {api_url} within {deadline:?}"
        );
        sleep(READY_POLL).await;
    }
}

/// The exact container request: pinned image, capture-only options, loopback-only ports.
fn fixture_request(container_name: &str) -> ContainerRequest<GenericImage> {
    let mut request = GenericImage::new(IMAGE, TAG).with_container_name(container_name);
    for (name, value) in OPTIONS {
        request = request.with_env_var(name, value);
    }
    with_loopback_ports(request, &[SMTP_PORT, API_PORT])
}

#[cfg(test)]
mod tests;
