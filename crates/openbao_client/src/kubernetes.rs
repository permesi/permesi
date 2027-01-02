//! Native Kubernetes authentication for direct OpenBao connections.
//!
//! Flow Overview: validate the origin and relative auth mount, read the projected
//! service-account JWT afresh, then exchange it for a renewable OpenBao token.
//! The services log in this way again, with the JWT the file holds by then, before the
//! token reaches its maximum age or when renewing it keeps failing.
//! Neither credentials nor remote error bodies may escape through diagnostics.

use anyhow::{Result, anyhow};
use http::HeaderValue;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use std::path::PathBuf;
use url::Url;

/// Non-secret Kubernetes login settings; the JWT is never stored in configuration.
#[derive(Clone, Debug)]
pub struct KubernetesAuth {
    pub mount: String,
    pub role: String,
    pub token_path: PathBuf,
}

/// Validate a relative auth mount without URL syntax, empty or traversal segments.
///
/// # Errors
/// Rejects API/auth prefixes, leading/trailing slashes and characters outside
/// ASCII letters, digits, `-`, `_`, `.`, and separating slashes.
pub fn validate_auth_mount(mount: &str) -> Result<String, String> {
    if mount.is_empty()
        || mount.starts_with("auth/")
        || mount.starts_with("v1/auth/")
        || mount.split('/').any(|part| {
            part.is_empty()
                || matches!(part, "." | "..")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
    {
        return Err("OpenBao Kubernetes auth mount must be a relative mount without API prefixes or traversal".to_string());
    }
    Ok(mount.to_string())
}

/// Construct a Kubernetes login endpoint only from an HTTP(S) OpenBao origin.
///
/// # Errors
/// Rejects credentials, paths, queries and fragments so JWTs cannot be directed
/// through an ambiguous operator-supplied login URL.
pub fn kubernetes_login_url(origin: &str, mount: &str) -> Result<String> {
    validate_auth_mount(mount).map_err(|e| anyhow!(e))?;
    let mut url = Url::parse(origin).map_err(|_| anyhow!("invalid OpenBao Kubernetes origin"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(anyhow!(
            "OpenBao Kubernetes authentication requires an HTTP(S) origin without credentials, path, query or fragment"
        ));
    }
    url.set_path(&format!("/v1/auth/{mount}/login"));
    Ok(url.into())
}

/// Exchange the current JWT file for a usable renewable OpenBao service token.
///
/// Reads on every invocation (including projected-volume symlink replacement).
/// Redirects are refused to prevent forwarding the JWT outside the configured
/// OpenBao origin. Errors never include JWTs, issued tokens or remote response text.
/// The caller owns renewal and fail-closed restart, not live token replacement.
///
/// # Errors
/// Fails closed on unreadable/empty JWTs, transport or protocol errors, and tokens
/// without a positive renewable lease or a usable `X-Vault-Token` value.
pub async fn kubernetes_login(
    user_agent: &str,
    origin: &str,
    config: &KubernetesAuth,
) -> Result<(SecretString, u64)> {
    let url = kubernetes_login_url(origin, &config.mount)?;
    if config.role.trim().is_empty() {
        return Err(anyhow!("OpenBao Kubernetes role must not be empty"));
    }
    let jwt = tokio::fs::read_to_string(&config.token_path)
        .await
        .map(SecretString::from)
        .map_err(|_| anyhow!("could not read OpenBao Kubernetes JWT file"))?;
    let jwt = jwt.expose_secret().trim();
    if jwt.is_empty() {
        return Err(anyhow!("OpenBao Kubernetes JWT file is empty"));
    }
    let client = crate::transport::client_builder(origin)
        .map_err(|_| anyhow!("could not build OpenBao Kubernetes login client"))?
        .user_agent(user_agent)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| anyhow!("could not build OpenBao Kubernetes login client"))?;
    let mut counted = crate::transport::Counted::new();
    let response = client
        .post(url)
        .json(&json!({ "role": config.role, "jwt": jwt }))
        .send()
        .await
        .map_err(|_| anyhow!("OpenBao Kubernetes login request failed"))?;
    let status = response.status();
    if !status.is_success() {
        counted.answered(status);
        return Err(anyhow!("OpenBao Kubernetes login rejected (HTTP {status})"));
    }
    let body = crate::transport::read_json(response)
        .await
        .map_err(|error| {
            // Any other error may quote the answer, which holds the token.
            if error.to_string() == crate::transport::TOO_LARGE {
                error
            } else {
                anyhow!("invalid OpenBao Kubernetes login response")
            }
        })?;
    counted.answered(status);
    let auth = body
        .get("auth")
        .ok_or_else(|| anyhow!("OpenBao Kubernetes login returned no auth data"))?;
    let token = auth
        .get("client_token")
        .and_then(Value::as_str)
        .filter(|token| {
            !token.is_empty()
                && !token.bytes().any(|b| b.is_ascii_whitespace())
                && HeaderValue::from_str(token).is_ok()
        })
        .ok_or_else(|| anyhow!("OpenBao Kubernetes login returned an unusable token"))?;
    let lease = auth
        .get("lease_duration")
        .and_then(Value::as_u64)
        .filter(|lease| *lease > 0)
        .ok_or_else(|| anyhow!("OpenBao Kubernetes login requires a positive token lease"))?;
    if auth.get("renewable").and_then(Value::as_bool) != Some(true) {
        return Err(anyhow!(
            "OpenBao Kubernetes login requires a renewable token"
        ));
    }
    Ok((SecretString::from(token), lease))
}

#[cfg(test)]
mod tests;
