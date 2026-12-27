//! S3-compatible avatar object storage client built on `s3m-core`.
//!
//! All S3 request signing (AWS Signature Version 4), connection pooling, and HTTP
//! actions (`PutObjectReader`, `GetObject`, `DeleteObject`) are delegated to
//! `s3m-core`. Permesi adds strict endpoint/bucket validation, ambient credential
//! conflict detection, per-operation deadlines, format checks, and
//! operation-specific error classification so `NoSuchBucket` or codeless `404`
//! responses are never mistaken for absent objects.

use anyhow::{Context, Result, anyhow};
use s3m_core::{
    Credentials, Error as S3mError, Region, RequestOptions, S3,
    s3::{
        actions::{DeleteObject, GetBucketVersioning, GetObject, PutObjectReader},
        responses::VersioningStatus,
    },
};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest as _, Sha256};
use std::{io::Cursor, net::IpAddr, time::Duration};
use url::Url;

use super::{
    avatar::{AvatarFormat, MAX_VARIANT_BYTES},
    is_loopback_host,
};

/// Default per-request S3 timeout in seconds.
pub const DEFAULT_S3_TIMEOUT_SECONDS: u64 = 10;
/// Maximum GET timeout so a slow S3 read never stalls public or owner avatar reads.
const MAX_GET_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated settings for an S3-compatible avatar object store.
#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub force_path_style: bool,
    pub timeout: Duration,
}

impl S3Config {
    /// Checks every setting except the credentials, which may still have to be loaded.
    ///
    /// # Errors
    /// Returns an error for an invalid endpoint, bucket, region or timeout.
    pub fn validate_settings(&self) -> Result<()> {
        parse_and_validate_endpoint(&self.endpoint, self.force_path_style)?;
        validate_bucket(&self.bucket, self.force_path_style)?;
        validate_region(&self.region)?;
        validate_timeout(self.timeout)?;
        Ok(())
    }
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("force_path_style", &self.force_path_style)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Sanitized S3 error categories used by handlers and cleanup workers.
///
/// Never exposes credentials or raw upstream XML response bodies to clients.
#[derive(Debug, thiserror::Error)]
pub enum S3AvatarError {
    /// Object explicitly reported absent by S3 (`NoSuchKey` API error).
    #[error("avatar object not found")]
    MissingObject,
    /// Conditional `If-None-Match: *` upload refused because the key already exists.
    #[error("avatar object key already exists")]
    PreconditionFailed,
    /// S3 DELETE created a delete marker on a versioned bucket instead of permanently removing data.
    #[error("avatar bucket has versioning enabled; permanent deletion refused")]
    VersionedDeleteMarker,
    /// The per-operation deadline expired before S3 responded or completed body transfer.
    #[error("avatar object storage timed out")]
    Timeout,
    /// A transport failure occurred before a definitive HTTP response was received.
    #[error("avatar object storage transport failure")]
    Transport,
    /// Downloaded bytes failed size or format validation.
    #[error("stored avatar object failed integrity check")]
    InvalidObject,
    /// A transient/ambiguous HTTP response (e.g. `408`, `429`, `5xx` gateway error)
    /// where a forwarded write may still complete upstream.
    #[error("avatar object storage returned an ambiguous error ({status_or_kind})")]
    Ambiguous { status_or_kind: String },
    /// Any other definite operational error (missing bucket, 403, 3xx redirect, malformed answer).
    #[error("avatar object storage failed ({status_or_kind})")]
    Operational { status_or_kind: String },
}

impl S3AvatarError {
    /// Returns `true` when the failure is ambiguous (timeout, transport drop, or
    /// transient `408`/`429`/`5xx` upstream response) so a forwarded PUT could still
    /// complete on the server and must stay in the delayed deletion lease rather than
    /// being deleted immediately.
    #[must_use]
    pub const fn is_ambiguous(&self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Transport | Self::Ambiguous { .. }
        )
    }
}

/// Reusable `s3m-core` avatar object store client sharing one HTTP connection pool.
#[derive(Clone)]
pub struct S3AvatarClient {
    s3: S3,
    request_timeout: Duration,
    get_timeout: Duration,
    request_options: RequestOptions,
}

impl std::fmt::Debug for S3AvatarClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3AvatarClient")
            .field("bucket", &self.s3.bucket())
            .field("request_timeout", &self.request_timeout)
            .field("get_timeout", &self.get_timeout)
            .finish_non_exhaustive()
    }
}

impl S3AvatarClient {
    /// Validates S3 configuration and initializes a reusable `s3m-core` client.
    ///
    /// # Errors
    /// Rejects malformed endpoints, userinfo/query/fragment, non-loopback plain HTTP,
    /// virtual-hosted IP literals or dotted buckets, invalid credentials, or ambient
    /// `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` conflicts.
    pub fn new(config: &S3Config) -> Result<Self> {
        let parsed = parse_and_validate_endpoint(&config.endpoint, config.force_path_style)?;
        let bucket = validate_bucket(&config.bucket, config.force_path_style)?;
        let region_name = validate_region(&config.region)?;
        let request_timeout = validate_timeout(config.timeout)?;

        let access_key = config.access_key_id.expose_secret().trim();
        let secret_key = config.secret_access_key.expose_secret().trim();
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(anyhow!(
                "S3 avatar storage requires an access key ID and a secret access key"
            ));
        }

        // `s3m_core::Credentials::new` prioritizes ambient AWS_ACCESS_KEY_ID and
        // AWS_SECRET_ACCESS_KEY when present in the process environment. Verify the
        // effective pair exactly matches Permesi's validated credentials so ambient
        // shell/pod variables can never silently override or mix credentials.
        let secret_trimmed = SecretString::from(secret_key.to_owned());
        let credentials = Credentials::new(access_key, &secret_trimmed);
        if credentials.aws_access_key_id() != access_key
            || credentials.aws_secret_access_key() != secret_key
        {
            return Err(anyhow!(
                "Ambient AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY conflicts with configured --avatar-s3-* credentials; unset ambient AWS_* variables or align them"
            ));
        }

        let (region, s3_bucket) =
            build_region_and_bucket(&parsed, &region_name, &bucket, config.force_path_style)?;
        let mut s3 = S3::new(&credentials, &region, s3_bucket, false).strict_status();
        if parsed.host_str().is_some_and(is_loopback_host) {
            s3 = s3.without_proxy();
        }
        // Validate the resolved endpoint URL eagerly at startup.
        let _ = s3.endpoint().context("failed to build S3 endpoint URL")?;

        let get_timeout = request_timeout.min(MAX_GET_TIMEOUT);
        let mut request_options = RequestOptions::new();
        request_options.retries = 1;

        Ok(Self {
            s3,
            request_timeout,
            get_timeout,
            request_options,
        })
    }

    /// Checks the configured bucket's versioning status via `s3m-core`'s
    /// `GetBucketVersioning`.
    ///
    /// Permesi requires an unversioned bucket (`Ok(None)`) so `DELETE` permanently
    /// removes avatar objects instead of leaving behind delete markers.
    ///
    /// # Errors
    /// Returns a sanitized [`S3AvatarError`] if the bucket cannot be queried or times out.
    pub async fn bucket_versioning_status(
        &self,
    ) -> std::result::Result<Option<VersioningStatus>, S3AvatarError> {
        let action = GetBucketVersioning::new();
        let config = tokio::time::timeout(self.get_timeout, action.request(&self.s3))
            .await
            .map_err(|_| S3AvatarError::Timeout)?
            .map_err(|err| classify_operational_error(&err))?;
        Ok(config.status)
    }

    /// Signs one read of an object that cannot exist, to learn whether the bucket accepts the
    /// configured credentials for reading. It proves nothing about write access.
    ///
    /// # Errors
    /// Returns a sanitized [`S3AvatarError`] when the bucket refuses the request or is unreachable.
    pub async fn check_access(&self) -> std::result::Result<(), S3AvatarError> {
        let key = format!("avatars/{}/{}/64.png", uuid::Uuid::nil(), uuid::Uuid::nil());
        match self.get_image(&key, AvatarFormat::Png, None).await {
            Ok(_) | Err(S3AvatarError::MissingObject) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Configured per-request timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Uploads a pre-rendered avatar variant using `s3m-core`'s `PutObjectReader`
    /// with `x-amz-content-sha256` verification and conditional `If-None-Match: *`.
    ///
    /// # Errors
    /// Returns [`S3AvatarError`] on timeout, transport failure, precondition conflict, or API error.
    pub async fn put_image(
        &self,
        key: &str,
        body: Vec<u8>,
    ) -> std::result::Result<(), S3AvatarError> {
        validate_object_key(key)?;
        let length = u64::try_from(body.len()).map_err(|_| S3AvatarError::InvalidObject)?;
        let sha256: [u8; 32] = Sha256::digest(&body).into();
        let action = PutObjectReader::new(key, Cursor::new(body), length, sha256).if_none_match();

        match tokio::time::timeout(
            self.request_timeout,
            action.request(&self.s3, &self.request_options),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(err)) => Err(classify_put_error(&err)),
            Err(_) => Err(S3AvatarError::Timeout),
        }
    }

    /// Fetches a stored avatar variant using `s3m-core`'s `GetObject`, enforcing
    /// total read deadline, size cap, file signature, and expected byte length.
    ///
    /// # Errors
    /// Returns [`S3AvatarError::MissingObject`] only for explicit `NoSuchKey` answers.
    pub async fn get_image(
        &self,
        key: &str,
        format: AvatarFormat,
        expected_len: Option<usize>,
    ) -> std::result::Result<Vec<u8>, S3AvatarError> {
        validate_object_key(key)?;
        let action = GetObject::new(key, None);
        let fetch_future = async {
            let mut resp = action
                .request(&self.s3, &self.request_options)
                .await
                .map_err(|err| classify_get_error(&err))?;

            if let Some(declared) = resp.content_length()
                && usize::try_from(declared).is_ok_and(|n| n > MAX_VARIANT_BYTES)
            {
                return Err(S3AvatarError::InvalidObject);
            }
            let cap = expected_len
                .unwrap_or(MAX_VARIANT_BYTES)
                .min(MAX_VARIANT_BYTES);
            let mut body = Vec::with_capacity(cap.min(64 * 1024));
            while let Some(chunk) = resp.chunk().await.map_err(|_| S3AvatarError::Transport)? {
                if body.len().saturating_add(chunk.len()) > MAX_VARIANT_BYTES {
                    return Err(S3AvatarError::InvalidObject);
                }
                body.extend_from_slice(&chunk);
            }
            if !format.matches(&body) {
                return Err(S3AvatarError::InvalidObject);
            }
            if let Some(expected) = expected_len
                && body.len() != expected
            {
                return Err(S3AvatarError::InvalidObject);
            }
            Ok(body)
        };

        tokio::time::timeout(self.get_timeout, fetch_future)
            .await
            .map_err(|_| S3AvatarError::Timeout)?
    }

    /// Permanently deletes an avatar object using `s3m-core`'s `DeleteObject`.
    ///
    /// Treats explicit S3 `NoSuchKey` as idempotent success, but rejects versioned
    /// delete markers, `NoSuchBucket`, and codeless `404` responses as operational errors
    /// so queue rows are never dropped unless deletion actually succeeded.
    ///
    /// # Errors
    /// Returns [`S3AvatarError`] on timeout, transport error, delete marker, or API error.
    pub async fn delete_object(&self, key: &str) -> std::result::Result<(), S3AvatarError> {
        validate_object_key(key)?;
        let action = DeleteObject::new(key);
        match tokio::time::timeout(self.request_timeout, action.request(&self.s3)).await {
            Ok(Ok(output)) => {
                if output.delete_marker {
                    Err(S3AvatarError::VersionedDeleteMarker)
                } else {
                    Ok(())
                }
            }
            Ok(Err(err)) => {
                if is_explicit_no_such_key(&err) {
                    Ok(())
                } else {
                    Err(classify_operational_error(&err))
                }
            }
            Err(_) => Err(S3AvatarError::Timeout),
        }
    }
}

fn parse_and_validate_endpoint(raw: &str, force_path_style: bool) -> Result<Url> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).context("invalid --avatar-s3-endpoint URL")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!(
            "--avatar-s3-endpoint must not include userinfo credentials"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(anyhow!(
            "--avatar-s3-endpoint must not include a query or fragment"
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("--avatar-s3-endpoint must include a host"))?;
    let loopback = is_loopback_host(host);
    match parsed.scheme() {
        "https" => {}
        "http" if loopback => {
            if !force_path_style {
                return Err(anyhow!(
                    "plain http loopback --avatar-s3-endpoint requires --avatar-s3-force-path-style=true"
                ));
            }
        }
        _ => {
            return Err(anyhow!(
                "--avatar-s3-endpoint must use https (or http only for loopback hosts)"
            ));
        }
    }
    if !force_path_style {
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
            return Err(anyhow!(
                "virtual-hosted S3 addressing cannot be used with an IP literal endpoint; enable --avatar-s3-force-path-style=true"
            ));
        }
        let path = parsed.path().trim_end_matches('/');
        if !path.is_empty() {
            return Err(anyhow!(
                "virtual-hosted S3 addressing requires an endpoint origin without a base path; enable --avatar-s3-force-path-style=true"
            ));
        }
    }
    Ok(parsed)
}

fn validate_bucket(raw: &str, force_path_style: bool) -> Result<String> {
    let bucket = raw.trim().to_owned();
    if bucket.len() < 3
        || bucket.len() > 63
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || bucket.starts_with(['-', '.'])
        || bucket.ends_with(['-', '.'])
        || bucket.contains("..")
    {
        return Err(anyhow!("invalid --avatar-s3-bucket name"));
    }
    if !force_path_style && bucket.contains('.') {
        return Err(anyhow!(
            "bucket names containing '.' break wildcard TLS in virtual-hosted mode; enable --avatar-s3-force-path-style=true or use a dot-free bucket name"
        ));
    }
    Ok(bucket)
}

fn validate_region(raw: &str) -> Result<String> {
    let region = raw.trim().to_owned();
    if region.is_empty()
        || !region
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(anyhow!("invalid --avatar-s3-region"));
    }
    Ok(region)
}

fn validate_timeout(timeout: Duration) -> Result<Duration> {
    if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(60) {
        return Err(anyhow!(
            "--avatar-s3-timeout-seconds must be between 1 and 60"
        ));
    }
    Ok(timeout)
}

fn build_region_and_bucket(
    endpoint: &Url,
    region_name: &str,
    bucket: &str,
    force_path_style: bool,
) -> Result<(Region, Option<String>)> {
    if force_path_style {
        let normalized = endpoint.as_str().trim_end_matches('/').to_owned();
        Ok((
            Region::custom(region_name.to_owned(), normalized),
            Some(bucket.to_owned()),
        ))
    } else {
        let mut vhost = endpoint.clone();
        let host = vhost
            .host_str()
            .ok_or_else(|| anyhow!("missing --avatar-s3-endpoint host"))?;
        let virtual_host = format!("{bucket}.{host}");
        vhost
            .set_host(Some(&virtual_host))
            .context("failed to build virtual-hosted S3 endpoint")?;
        vhost.set_path("");
        let normalized = vhost.as_str().trim_end_matches('/').to_owned();
        Ok((Region::custom(region_name.to_owned(), normalized), None))
    }
}

fn validate_object_key(key: &str) -> std::result::Result<(), S3AvatarError> {
    if key.is_empty() || key.starts_with('/') || key.contains("..") || !key.starts_with("avatars/")
    {
        return Err(S3AvatarError::InvalidObject);
    }
    Ok(())
}

/// Returns `true` only for an explicit S3 `NoSuchKey` XML error (never `NoSuchBucket`,
/// redirects, or codeless `404` responses from proxies or wrong endpoints).
fn is_explicit_no_such_key(err: &S3mError) -> bool {
    matches!(
        err,
        S3mError::Api(api) if !err.is_redirect() && api.code.as_deref() == Some("NoSuchKey")
    )
}

fn classify_put_error(err: &S3mError) -> S3AvatarError {
    if err.is_precondition_failed() {
        return S3AvatarError::PreconditionFailed;
    }
    classify_operational_error(err)
}

fn classify_get_error(err: &S3mError) -> S3AvatarError {
    if is_explicit_no_such_key(err) {
        return S3AvatarError::MissingObject;
    }
    classify_operational_error(err)
}

/// Maps the upstream error code to a fixed label: the raw value is text the endpoint chose.
fn known_error_code(code: Option<&str>) -> &'static str {
    const KNOWN: [&str; 14] = [
        "AccessDenied",
        "ExpiredToken",
        "InternalError",
        "InvalidAccessKeyId",
        "InvalidArgument",
        "InvalidRequest",
        "NoSuchBucket",
        "NoSuchKey",
        "NotImplemented",
        "RequestTimeTooSkewed",
        "ServiceUnavailable",
        "SignatureDoesNotMatch",
        "SlowDown",
        "Unauthorized",
    ];
    code.map_or("http_error", |code| {
        KNOWN
            .into_iter()
            .find(|known| *known == code)
            .unwrap_or("unrecognized")
    })
}

fn classify_operational_error(err: &S3mError) -> S3AvatarError {
    match err {
        S3mError::ResponseTimeout { .. } => S3AvatarError::Timeout,
        S3mError::Transport { .. } | S3mError::Io(_) => S3AvatarError::Transport,
        S3mError::Http(http_err) => {
            if http_err.is_timeout() {
                S3AvatarError::Timeout
            } else {
                S3AvatarError::Transport
            }
        }
        S3mError::Api(api) => {
            let code = known_error_code(api.code.as_deref());
            let status_or_kind = format!("status={}, code={code}", api.status);
            // Only explicit 4xx rejections (excluding 408 timeout, 412 precondition, and 429
            // throttling) prove an upload was not applied; 5xx, 3xx, and unexpected statuses
            // remain ambiguous so staged upload leases are preserved.
            if (400..500).contains(&api.status)
                && !matches!(api.status, 408 | 412 | 429)
                && !api.is_transient()
            {
                S3AvatarError::Operational { status_or_kind }
            } else {
                S3AvatarError::Ambiguous { status_or_kind }
            }
        }
        S3mError::Xml(_) | S3mError::XmlSerialize(_) => S3AvatarError::Ambiguous {
            status_or_kind: "xml_error".to_owned(),
        },
        S3mError::Header(_)
        | S3mError::Method(_)
        | S3mError::Url(_)
        | S3mError::HeaderName(_)
        | S3mError::HeaderValue(_)
        | S3mError::Other(_) => S3AvatarError::Ambiguous {
            status_or_kind: "protocol_error".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, header_exists, method, path},
    };

    fn test_config(endpoint: &str, bucket: &str, force_path_style: bool) -> S3Config {
        S3Config {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: SecretString::from("test-access-key".to_owned()),
            secret_access_key: SecretString::from("test-secret-key".to_owned()),
            force_path_style,
            timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn endpoint_and_bucket_validation_enforces_security_boundaries() -> Result<()> {
        temp_env::with_vars(
            [
                ("AWS_ACCESS_KEY_ID", None::<&str>),
                ("AWS_SECRET_ACCESS_KEY", None::<&str>),
            ],
            || {
                // Reject non-loopback plain HTTP.
                assert!(
                    S3AvatarClient::new(&test_config("http://s3.example.com", "avatars", true))
                        .is_err()
                );
                // Reject userinfo, query, and fragment on endpoint.
                assert!(
                    S3AvatarClient::new(&test_config(
                        "https://user:pass@s3.example.com",
                        "avatars",
                        true
                    ))
                    .is_err()
                );
                assert!(
                    S3AvatarClient::new(&test_config(
                        "https://s3.example.com?foo=1",
                        "avatars",
                        true
                    ))
                    .is_err()
                );
                assert!(
                    S3AvatarClient::new(&test_config(
                        "https://s3.example.com#frag",
                        "avatars",
                        true
                    ))
                    .is_err()
                );
                // Reject virtual-hosted mode on loopback plain HTTP, IP literals, base paths, or dotted buckets.
                assert!(
                    S3AvatarClient::new(&test_config("http://127.0.0.1:9000", "avatars", false))
                        .is_err()
                );
                assert!(
                    S3AvatarClient::new(&test_config("https://10.0.0.5:9000", "avatars", false))
                        .is_err()
                );
                assert!(
                    S3AvatarClient::new(&test_config(
                        "https://s3.example.com/prefix",
                        "avatars",
                        false
                    ))
                    .is_err()
                );
                assert!(
                    S3AvatarClient::new(&test_config(
                        "https://s3.example.com",
                        "my.avatars",
                        false
                    ))
                    .is_err()
                );

                // Path-style on loopback HTTP and virtual-hosted on clean HTTPS succeed.
                let path_client = S3AvatarClient::new(&test_config(
                    "http://127.0.0.1:9000",
                    "permesi-avatars",
                    true,
                ))?;
                assert_eq!(
                    path_client.s3.endpoint()?.as_str(),
                    "http://127.0.0.1:9000/permesi-avatars"
                );

                let vhost_client = S3AvatarClient::new(&test_config(
                    "https://s3.us-east-1.amazonaws.com",
                    "permesi-avatars",
                    false,
                ))?;
                assert_eq!(
                    vhost_client.s3.endpoint()?.as_str(),
                    "https://permesi-avatars.s3.us-east-1.amazonaws.com/"
                );
                Ok(())
            },
        )
    }

    #[test]
    fn error_classification_distinguishes_no_such_key_ambiguous_5xx_and_definite_4xx() {
        let no_such_key = S3mError::Api(s3m_core::ApiError {
            status: 404,
            code: Some("NoSuchKey".to_owned()),
            message: Some("missing".to_owned()),
            details: "404 NoSuchKey".to_owned(),
        });
        assert!(is_explicit_no_such_key(&no_such_key));
        assert!(matches!(
            classify_get_error(&no_such_key),
            S3AvatarError::MissingObject
        ));

        let no_such_bucket = S3mError::Api(s3m_core::ApiError {
            status: 404,
            code: Some("NoSuchBucket".to_owned()),
            message: Some("bucket gone".to_owned()),
            details: "404 NoSuchBucket".to_owned(),
        });
        assert!(!is_explicit_no_such_key(&no_such_bucket));
        assert!(matches!(
            classify_get_error(&no_such_bucket),
            S3AvatarError::Operational { .. }
        ));
        assert!(!classify_put_error(&no_such_bucket).is_ambiguous());

        let codeless_404 = S3mError::Api(s3m_core::ApiError {
            status: 404,
            code: None,
            message: None,
            details: "404 Not Found".to_owned(),
        });
        assert!(!is_explicit_no_such_key(&codeless_404));
        assert!(matches!(
            classify_get_error(&codeless_404),
            S3AvatarError::Operational { .. }
        ));

        for status in [408_u16, 429, 500, 502, 503, 504] {
            let transient = S3mError::Api(s3m_core::ApiError {
                status,
                code: None,
                message: None,
                details: format!("{status} upstream"),
            });
            let classified = classify_put_error(&transient);
            assert!(
                classified.is_ambiguous(),
                "HTTP {status} must be treated as ambiguous so upload lease is preserved"
            );
        }

        let forbidden = S3mError::Api(s3m_core::ApiError {
            status: 403,
            code: Some("AccessDenied".to_owned()),
            message: None,
            details: "403 AccessDenied".to_owned(),
        });
        assert!(!classify_put_error(&forbidden).is_ambiguous());

        // Unexpected 202 Accepted rejected by s3m-core strict_status arrives as Error::Other
        // and MUST be treated as ambiguous so staged upload leases are preserved.
        let strict_202 = S3mError::Other("unexpected 202 Accepted".to_owned());
        assert!(classify_put_error(&strict_202).is_ambiguous());
    }

    #[tokio::test]
    async fn s3m_core_wire_contract_put_get_delete_and_versioned_marker_refusal() -> Result<()> {
        let server = MockServer::start().await;
        let client = temp_env::with_vars(
            [
                ("AWS_ACCESS_KEY_ID", None::<&str>),
                ("AWS_SECRET_ACCESS_KEY", None::<&str>),
            ],
            || S3AvatarClient::new(&test_config(&server.uri(), "permesi-avatars", true)),
        )?;
        let key = "avatars/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222/128.webp";
        let mut file = b"RIFF\x24\0\0\0WEBP".to_vec();
        file.extend_from_slice(&[0_u8; 32]);
        let expected_sha = hex::encode(Sha256::digest(&file));

        Mock::given(method("PUT"))
            .and(path(format!("/permesi-avatars/{key}")))
            .and(header("if-none-match", "*"))
            .and(header("x-amz-content-sha256", expected_sha.as_str()))
            .and(header_exists("authorization"))
            .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"abc\""))
            .mount(&server)
            .await;

        client.put_image(key, file.clone()).await?;

        Mock::given(method("GET"))
            .and(path(format!("/permesi-avatars/{key}")))
            .and(header_exists("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(file.clone()))
            .mount(&server)
            .await;

        let downloaded = client
            .get_image(key, AvatarFormat::WebP, Some(file.len()))
            .await?;
        assert_eq!(downloaded, file);

        // A file of another format or length mismatch must be rejected with InvalidObject.
        let corrupt_key = "avatars/11111111-1111-4111-8111-111111111111/55555555-5555-4555-8555-555555555555/128.webp";
        Mock::given(method("GET"))
            .and(path(format!("/permesi-avatars/{corrupt_key}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(b"\x89PNG\r\n\x1a\nold".to_vec()),
            )
            .mount(&server)
            .await;
        let corrupt_err = client
            .get_image(corrupt_key, AvatarFormat::WebP, None)
            .await
            .err()
            .ok_or_else(|| anyhow!("a file of another format must fail"))?;
        assert!(matches!(corrupt_err, S3AvatarError::InvalidObject));

        // Versioned delete marker must be rejected rather than treated as permanent deletion.
        Mock::given(method("DELETE"))
            .and(path(format!("/permesi-avatars/{key}")))
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header("x-amz-delete-marker", "true")
                    .insert_header("x-amz-version-id", "v-marker-1"),
            )
            .mount(&server)
            .await;

        let err = client
            .delete_object(key)
            .await
            .err()
            .ok_or_else(|| anyhow!("delete marker must fail"))?;
        assert!(matches!(err, S3AvatarError::VersionedDeleteMarker));

        // Codeless 404 on DELETE must NOT be treated as successful deletion.
        let codeless_key = "avatars/11111111-1111-4111-8111-111111111111/33333333-3333-4333-8333-333333333333/64.png";
        Mock::given(method("DELETE"))
            .and(path(format!("/permesi-avatars/{codeless_key}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let err = client
            .delete_object(codeless_key)
            .await
            .err()
            .ok_or_else(|| anyhow!("codeless 404 must fail"))?;
        assert!(matches!(err, S3AvatarError::Operational { .. }));

        // Explicit NoSuchKey on DELETE is treated as idempotent success.
        let absent_key = "avatars/11111111-1111-4111-8111-111111111111/44444444-4444-4444-8444-444444444444/64.png";
        Mock::given(method("DELETE"))
            .and(path(format!("/permesi-avatars/{absent_key}")))
            .respond_with(ResponseTemplate::new(404).set_body_string(
                "<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>",
            ))
            .mount(&server)
            .await;
        client.delete_object(absent_key).await?;

        // GetBucketVersioning reports Enabled cleanly via s3m-core.
        Mock::given(method("GET"))
            .and(path("/permesi-avatars"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>"#,
            ))
            .mount(&server)
            .await;
        assert_eq!(
            client.bucket_versioning_status().await?,
            Some(VersioningStatus::Enabled)
        );
        Ok(())
    }

    /// A refused key pair is told apart from an outage, without repeating upstream text.
    #[tokio::test]
    async fn check_access_reports_refused_credentials_with_fixed_labels() -> Result<()> {
        let server = MockServer::start().await;
        let client = temp_env::with_vars(
            [
                ("AWS_ACCESS_KEY_ID", None::<&str>),
                ("AWS_SECRET_ACCESS_KEY", None::<&str>),
            ],
            || S3AvatarClient::new(&test_config(&server.uri(), "permesi-avatars", true)),
        )?;
        for (status, code, expected) in [
            (404, "NoSuchKey", None),
            (403, "InvalidAccessKeyId", Some("code=InvalidAccessKeyId")),
            (403, "echoed-access-key", Some("code=unrecognized")),
        ] {
            let _mock = Mock::given(method("GET"))
                .and(header_exists("authorization"))
                .respond_with(ResponseTemplate::new(status).set_body_string(format!(
                    "<Error><Code>{code}</Code><Message>echoed-access-key</Message></Error>"
                )))
                .mount_as_scoped(&server)
                .await;
            match (client.check_access().await, expected) {
                (Ok(()), None) => {}
                (Err(err @ S3AvatarError::Operational { .. }), Some(label)) => {
                    let printed = format!("{err} {err:?}");
                    assert!(printed.contains(label), "{printed}");
                    assert!(!printed.contains("echoed"), "{printed}");
                }
                (result, _) => return Err(anyhow!("{status} {code}: {result:?}")),
            }
        }
        Ok(())
    }
}
