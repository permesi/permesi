//! Cloud-agnostic S3-compatible object storage client using AWS Signature Version 4.
//!
//! Supports `MinIO`, Garage, Cloudflare R2, Ceph RGW, and AWS S3 using `reqwest` + `hmac` +
//! `sha2` without coupling Permesi to a vendor SDK. Plain HTTP is refused unless the
//! endpoint host is loopback.

use anyhow::{Context, Result, anyhow};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use url::Url;

use super::is_loopback_host;

type HmacSha256 = Hmac<Sha256>;

/// Validated settings for an S3-compatible avatar object store.
#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub force_path_style: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("force_path_style", &self.force_path_style)
            .finish_non_exhaustive()
    }
}

/// Minimal S3 `SigV4` HTTP client for storing, fetching, and deleting avatar PNG variants.
pub struct S3AvatarClient {
    http: Client,
    endpoint: Url,
    bucket: String,
    region: String,
    access_key_id: SecretString,
    secret_access_key: SecretString,
    force_path_style: bool,
}

impl S3AvatarClient {
    /// Validates S3 configuration and constructs a bounded HTTP client.
    ///
    /// # Errors
    /// Rejects non-HTTPS endpoints (except loopback), invalid bucket names, or empty credentials.
    pub fn new(config: S3Config) -> Result<Self> {
        let parsed =
            Url::parse(config.endpoint.trim()).context("invalid --avatar-s3-endpoint URL")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("--avatar-s3-endpoint must include a host"))?;
        match parsed.scheme() {
            "https" => {}
            "http" if is_loopback_host(host) => {}
            _ => {
                return Err(anyhow!(
                    "--avatar-s3-endpoint must use https (or http only for loopback hosts)"
                ));
            }
        }
        let bucket = config.bucket.trim().to_owned();
        if bucket.len() < 3
            || bucket.len() > 63
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(anyhow!("invalid --avatar-s3-bucket name"));
        }
        let region = config.region.trim().to_owned();
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(anyhow!("invalid --avatar-s3-region"));
        }
        if config.access_key_id.expose_secret().trim().is_empty()
            || config.secret_access_key.expose_secret().trim().is_empty()
        {
            return Err(anyhow!(
                "S3 avatar storage requires --avatar-s3-access-key-id and --avatar-s3-secret-access-key"
            ));
        }

        let http = Client::builder()
            .user_agent(crate::APP_USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .context("failed to build S3 HTTP client")?;

        Ok(Self {
            http,
            endpoint: parsed,
            bucket,
            region,
            access_key_id: config.access_key_id,
            secret_access_key: config.secret_access_key,
            force_path_style: config.force_path_style,
        })
    }

    /// Uploads a PNG avatar variant to the configured object store.
    ///
    /// # Errors
    /// Returns an error if signing, transport, or S3 response status fails.
    pub async fn put_png(&self, key: &str, body: Vec<u8>) -> Result<()> {
        let (url, host, canonical_uri) = self.object_target(key)?;
        let now = time::OffsetDateTime::now_utc();
        let headers = self.sign_headers(
            &Method::PUT,
            &host,
            &canonical_uri,
            &body,
            Some("image/png"),
            now,
        )?;
        let mut req = self.http.put(url).header("content-type", "image/png");
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let resp = req
            .body(body)
            .send()
            .await
            .context("S3 PUT avatar request failed")?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "S3 PUT avatar failed with status {}",
                resp.status()
            ));
        }
        Ok(())
    }

    /// Fetches a stored PNG avatar variant from the configured object store.
    /// Returns `Ok(None)` when the object does not exist (404).
    ///
    /// # Errors
    /// Returns an error on transport failure or unexpected non-2xx/404 status.
    pub async fn get_png(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (url, host, canonical_uri) = self.object_target(key)?;
        let now = time::OffsetDateTime::now_utc();
        let headers = self.sign_headers(&Method::GET, &host, &canonical_uri, &[], None, now)?;
        let mut req = self.http.get(url);
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let resp = req.send().await.context("S3 GET avatar request failed")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(anyhow!(
                "S3 GET avatar failed with status {}",
                resp.status()
            ));
        }
        if let Some(len) = resp.content_length()
            && usize::try_from(len).is_ok_and(|n| n > super::avatar::MAX_VARIANT_PNG_BYTES)
        {
            return Err(anyhow!("S3 avatar object exceeds maximum variant size"));
        }
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("failed to read S3 avatar body")?
        {
            if body.len().saturating_add(chunk.len()) > super::avatar::MAX_VARIANT_PNG_BYTES {
                return Err(anyhow!("S3 avatar object exceeds maximum variant size"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }

    /// Deletes an object from the configured store; 404 is treated as already deleted.
    ///
    /// # Errors
    /// Returns an error on transport failure or non-2xx/404 status.
    pub async fn delete_object(&self, key: &str) -> Result<()> {
        let (url, host, canonical_uri) = self.object_target(key)?;
        let now = time::OffsetDateTime::now_utc();
        let headers = self.sign_headers(&Method::DELETE, &host, &canonical_uri, &[], None, now)?;
        let mut req = self.http.delete(url);
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let resp = req
            .send()
            .await
            .context("S3 DELETE avatar request failed")?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(anyhow!(
            "S3 DELETE avatar failed with status {}",
            resp.status()
        ))
    }

    fn object_target(&self, key: &str) -> Result<(Url, String, String)> {
        let clean_key = key.trim_start_matches('/');
        if clean_key.is_empty() || clean_key.contains("..") {
            return Err(anyhow!("invalid S3 object key"));
        }
        let mut url = self.endpoint.clone();
        let canonical_uri = if self.force_path_style {
            let prefix = url.path().trim_end_matches('/');
            let full_path = format!("{prefix}/{}/{clean_key}", self.bucket);
            url.set_path(&full_path);
            encode_s3_path(&full_path)
        } else {
            let host = url
                .host_str()
                .ok_or_else(|| anyhow!("missing S3 endpoint host"))?;
            let virtual_host = format!("{}.{host}", self.bucket);
            url.set_host(Some(&virtual_host))
                .context("failed to set virtual-hosted S3 bucket host")?;
            let full_path = format!("/{clean_key}");
            url.set_path(&full_path);
            encode_s3_path(&full_path)
        };
        let host = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            (None, _) => return Err(anyhow!("missing S3 host")),
        };
        Ok((url, host, canonical_uri))
    }

    fn sign_headers(
        &self,
        method: &Method,
        host: &str,
        canonical_uri: &str,
        payload: &[u8],
        content_type: Option<&str>,
        timestamp: time::OffsetDateTime,
    ) -> Result<Vec<(&'static str, String)>> {
        let amz_date = format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            timestamp.year(),
            u8::from(timestamp.month()),
            timestamp.day(),
            timestamp.hour(),
            timestamp.minute(),
            timestamp.second(),
        );
        let date_stamp = format!(
            "{:04}{:02}{:02}",
            timestamp.year(),
            u8::from(timestamp.month()),
            timestamp.day(),
        );
        let payload_hash = hex::encode(Sha256::digest(payload));

        let (canonical_headers, signed_headers) = if let Some(ct) = content_type {
            (
                format!(
                    "content-type:{ct}\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
                ),
                "content-type;host;x-amz-content-sha256;x-amz-date",
            )
        } else {
            (
                format!(
                    "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
                ),
                "host;x-amz-content-sha256;x-amz-date",
            )
        };

        let canonical_request = format!(
            "{}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
            method.as_str()
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );

        let signature = compute_sigv4(
            self.secret_access_key.expose_secret(),
            &date_stamp,
            &self.region,
            &string_to_sign,
        )?;
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id.expose_secret()
        );

        Ok(vec![
            ("x-amz-date", amz_date),
            ("x-amz-content-sha256", payload_hash),
            ("authorization", authorization),
        ])
    }
}

fn compute_sigv4(
    secret: &str,
    date_stamp: &str,
    region: &str,
    string_to_sign: &str,
) -> Result<String> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    Ok(hex::encode(sig))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| anyhow!("invalid HMAC key"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn encode_s3_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_client_refuses_non_loopback_http_and_validates_bucket() {
        let base = |endpoint: &str, bucket: &str| S3Config {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            region: "auto".to_owned(),
            access_key_id: SecretString::from("AKIAEXAMPLE".to_owned()),
            secret_access_key: SecretString::from("secret-key".to_owned()),
            force_path_style: true,
        };
        assert!(S3AvatarClient::new(base("http://s3.example.com", "permesi-avatars")).is_err());
        assert!(S3AvatarClient::new(base("http://127.0.0.1:9000", "permesi-avatars")).is_ok());
        assert!(S3AvatarClient::new(base("https://s3.example.com", "INVALID_BUCKET")).is_err());
    }

    #[test]
    fn sigv4_signature_is_deterministic_and_hex_encoded() -> Result<()> {
        let sig = compute_sigv4(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20261224",
            "us-east-1",
            "AWS4-HMAC-SHA256\n20261224T000000Z\n20261224/us-east-1/s3/aws4_request\nabc",
        )?;
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
        Ok(())
    }
}
