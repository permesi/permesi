//! Disposable `RustFS` S3-compatible object storage fixture for integration tests.
//!
//! Flow Overview: start an owned `ghcr.io/rustfs/rustfs:1.1.0` container named
//! `permesi-test-rustfs-<uuid>` on an engine-chosen IPv4 loopback port (`127.0.0.1`),
//! wait (bounded) for `/health/ready` AND a live signed `s3m-core` `ListBuckets` call,
//! then let tests provision isolated per-test buckets (`permesi-test-<uuid>`) so
//! parallel tests never collide.
//!
//! The pinned image tag matches `.justfile` (`rustfs_image`) and is checked by unit
//! tests below so local dev and integration fixtures never drift apart.

use anyhow::{Context, Result, anyhow, ensure};
use s3m_core::{
    Credentials, Region, S3,
    s3::actions::{CreateBucket, HeadObject, ListBuckets},
};
use secrecy::SecretString;
use testcontainers::{ContainerRequest, GenericImage, ImageExt};
use tokio::time::{Duration, Instant, sleep};
use uuid::Uuid;

use crate::container::{
    FixtureContainer, resolve_host_port, start_with_port_retry, with_loopback_ports,
};

const IMAGE: &str = "ghcr.io/rustfs/rustfs";
const TAG: &str = "1.1.0";
pub const API_PORT: u16 = 9000;
/// Any region but `us-east-1`: `s3m-core` always names the region when it creates a bucket, and
/// S3 refuses that for `us-east-1`. The container is told the same name.
const REGION_NAME: &str = "eu-central-1";
const READY_DEADLINE: Duration = Duration::from_secs(30);
const READY_POLL: Duration = Duration::from_millis(250);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Owned `RustFS` container reachable only on host loopback.
#[derive(Debug)]
pub struct RustfsContainer {
    container: FixtureContainer,
    endpoint: String,
    access_key: String,
    secret_key: String,
}

/// Pinned `RustFS` image used by both local dev and disposable test fixtures.
#[must_use]
pub fn image_ref() -> String {
    format!("{IMAGE}:{TAG}")
}

/// Generates a unique, valid lowercase S3 bucket name for isolated parallel tests.
#[must_use]
pub fn unique_bucket(prefix: &str) -> String {
    let clean: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(20)
        .collect();
    let short_id = Uuid::new_v4().simple().to_string();
    format!("permesi-{clean}-{}", short_id.get(..12).unwrap_or("0"))
}

impl RustfsContainer {
    /// Starts an isolated `RustFS` container on loopback and waits until both
    /// `/health/ready` and a signed `s3m-core` `ListBuckets` request succeed.
    ///
    /// # Errors
    /// Returns an error if no container runtime is available, the container fails to
    /// start, ambient `AWS_*` env vars conflict with isolated test credentials, or
    /// readiness is not reached within 30 seconds.
    pub async fn start() -> Result<Self> {
        crate::runtime::ensure_container_runtime()?;
        let ak_id = Uuid::new_v4().simple().to_string();
        let access_key = format!("testak{}", ak_id.get(..12).unwrap_or("0"));
        let secret_key = format!("testsk{}", Uuid::new_v4().simple());
        let ak = access_key.clone();
        let sk = secret_key.clone();

        let (container, name) = start_with_port_retry("RustFS", "rustfs", move |name| {
            fixture_request(name, &ak, &sk)
        })
        .await?;
        let port = resolve_host_port(&container, API_PORT).await?;
        let endpoint = format!("http://127.0.0.1:{port}");

        let fixture = Self {
            container,
            endpoint,
            access_key,
            secret_key,
        };
        fixture
            .wait_until_ready()
            .await
            .with_context(|| crate::evidence::of(&name))?;
        Ok(fixture)
    }

    /// Loopback endpoint URL (e.g. `http://127.0.0.1:41234`).
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Isolated access key generated for this container.
    #[must_use]
    pub fn access_key(&self) -> &str {
        &self.access_key
    }

    /// Isolated secret key generated for this container.
    #[must_use]
    pub fn secret_key(&self) -> &str {
        &self.secret_key
    }

    /// Signing region for this fixture.
    #[must_use]
    pub const fn region(&self) -> &'static str {
        REGION_NAME
    }

    /// Creates a private bucket on this `RustFS` fixture via `s3m-core`.
    ///
    /// # Errors
    /// Returns an error if the S3 `CreateBucket` request fails (other than already owned).
    pub async fn create_bucket(&self, bucket: &str) -> Result<()> {
        let s3 = self.s3_client(Some(bucket.to_owned()))?;
        match CreateBucket::new("private", false).request(&s3).await {
            Ok(_) => Ok(()),
            Err(err)
                if matches!(
                    err.code(),
                    Some("BucketAlreadyOwnedByYou" | "BucketAlreadyExists")
                ) =>
            {
                Ok(())
            }
            Err(err) => Err(anyhow!("failed to create RustFS bucket {bucket}: {err}")),
        }
    }

    /// Checks whether an object exists in `bucket` at `key` via `s3m-core` `HeadObject`.
    ///
    /// # Errors
    /// Returns an error on transport or unexpected API failure (non-404).
    pub async fn object_exists(&self, bucket: &str, key: &str) -> Result<bool> {
        let s3 = self.s3_client(Some(bucket.to_owned()))?;
        match HeadObject::new(key, None).request(&s3).await {
            Ok(_) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(anyhow!(
                "RustFS HeadObject failed for {bucket}/{key}: {err}"
            )),
        }
    }

    /// Removes this owned fixture explicitly so teardown failures are visible.
    ///
    /// # Errors
    /// Returns an error if container removal fails.
    pub async fn remove(self) -> Result<()> {
        self.container
            .rm()
            .await
            .context("RustFS fixture removal failed")
    }

    fn s3_client(&self, bucket: Option<String>) -> Result<S3> {
        let secret = SecretString::from(self.secret_key.clone());
        let creds = Credentials::new(&self.access_key, &secret);
        if creds.aws_access_key_id() != self.access_key
            || creds.aws_secret_access_key() != self.secret_key
        {
            anyhow::bail!(
                "Ambient AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY conflicts with isolated RustFS test credentials; unset ambient AWS_* env vars before running integration tests"
            );
        }
        let region = Region::custom(REGION_NAME, self.endpoint.clone());
        Ok(S3::new(&creds, &region, bucket, false)
            .strict_status()
            .without_proxy())
    }

    async fn wait_until_ready(&self) -> Result<()> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()?;
        let s3 = self.s3_client(None)?;
        let give_up = Instant::now() + READY_DEADLINE;
        loop {
            let health_ok = http
                .get(format!("{}/health/ready", self.endpoint))
                .send()
                .await
                .is_ok_and(|resp| resp.status().is_success());
            if health_ok
                && tokio::time::timeout(REQUEST_TIMEOUT, ListBuckets::new(None).request(&s3))
                    .await
                    .is_ok_and(|res| res.is_ok())
            {
                return Ok(());
            }
            ensure!(
                Instant::now() < give_up,
                "RustFS did not become ready (health + signed ListBuckets) at {} within {READY_DEADLINE:?}",
                self.endpoint
            );
            sleep(READY_POLL).await;
        }
    }
}

fn fixture_request(
    container_name: &str,
    access_key: &str,
    secret_key: &str,
) -> ContainerRequest<GenericImage> {
    let request = GenericImage::new(IMAGE, TAG)
        .with_container_name(container_name)
        .with_env_var("RUSTFS_ACCESS_KEY", access_key)
        .with_env_var("RUSTFS_SECRET_KEY", secret_key)
        .with_env_var("RUSTFS_REGION", REGION_NAME);
    with_loopback_ports(request, &[API_PORT])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustfs_fixture_image_matches_justfile() {
        let justfile = include_str!("../../../.justfile");
        let expected = format!("rustfs_image := \"{}\"", image_ref());
        assert!(
            justfile.contains(&expected),
            "expected .justfile to pin `{expected}`"
        );
    }

    #[test]
    fn unique_bucket_is_valid_s3_name() {
        let bucket = unique_bucket("Avatar_Test");
        assert!(bucket.len() >= 3 && bucket.len() <= 63);
        assert!(
            bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );
    }
}
