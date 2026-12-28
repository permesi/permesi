//! Small helpers for auth validation and email verification token handling.
//!
//! This module provides utility functions for normalizing emails, validating
//! formats, generating secure tokens, and hashing them for storage.

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{net::IpAddr, sync::LazyLock};

use super::AuthConfig;

/// Normalize an email for lookup/uniqueness checks.
pub(crate) fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// The mailbox a normalized address delivers to, as far as its spelling tells: without a `+tag`,
/// and without the dots that Gmail ignores. Only budgets use it, so spelling an address
/// differently buys no extra mail. Accounts and login identifiers keep the exact address.
pub(super) fn mailbox(email_normalized: &str) -> String {
    let Some((local, domain)) = email_normalized.rsplit_once('@') else {
        return email_normalized.to_owned();
    };
    let base = match local.split_once('+') {
        Some((base, _)) if !base.is_empty() => base,
        _ => local,
    };
    if matches!(domain, "gmail.com" | "googlemail.com") {
        format!("{}@gmail.com", base.replace('.', ""))
    } else {
        format!("{base}@{domain}")
    }
}

/// Longest accepted address, equal to the check on `users.email`.
const MAX_EMAIL_CHARS: usize = 255;

/// Basic email format check on already-normalized input, bounded before anything is hashed,
/// matched or looked up with it.
pub(crate) fn valid_email(email_normalized: &str) -> bool {
    // Compiled once: this runs on every signup, login and resend request.
    static PATTERN: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^[^@\s]+@[^@\s]+\.[^@\s]+$").ok());
    email_normalized.chars().count() <= MAX_EMAIL_CHARS
        && PATTERN
            .as_ref()
            .is_some_and(|regex| regex.is_match(email_normalized))
}

/// Create a new verification token for email links.
///
/// The verifier table stores its hash; the protected outbox carries the delivery link.
pub(crate) fn generate_verification_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).context("failed to generate verification token")?;
    Ok(general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Create a new session token for the auth cookie.
///
/// The raw value is only returned to set the cookie; the database stores a hash.
pub(crate) fn generate_session_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).context("failed to generate session token")?;
    Ok(general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Hash a verification token for lookup; delivery material stays in the protected outbox.
pub(super) fn hash_verification_token(token: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().to_vec()
}

/// Hash a session token so raw values never touch the database.
///
/// The hash is used for lookups when the cookie is presented.
pub(crate) fn hash_session_token(token: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().to_vec()
}

/// Append the verification route to the validated mail base and keep the base64url token in the fragment.
pub(super) fn build_verify_url(config: &AuthConfig, token: &str) -> String {
    format!("{}/verify-email#token={token}", config.mail_base_url())
}

/// Every OPAQUE message here is a few hundred bytes; longer text is refused before decoding.
const MAX_OPAQUE_FIELD_BYTES: usize = 4096;

/// Decode a base64 payload (used by OPAQUE handlers).
pub(super) fn decode_base64_field(value: &str) -> Result<Vec<u8>, String> {
    if value.len() > MAX_OPAQUE_FIELD_BYTES {
        return Err("Invalid base64 payload".to_string());
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("Missing opaque payload".to_string());
    }
    general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|_| "Invalid base64 payload".to_string())
}

/// Reads only the canonical address installed by the served transport-trust middleware.
/// Public forwarding headers never authorize a throttling identity.
pub(crate) fn extract_client_ip(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("x-permesi-client-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
}

/// Where a request came from, as the transport-trust middleware established it. Recorded with
/// sign-in activity; the country never decides anything.
#[derive(Clone, Debug, Default)]
pub(crate) struct Client {
    ip: Option<String>,
    country: Option<String>,
    asn: Option<i64>,
    known_browser: Option<secrecy::SecretString>,
}

impl Client {
    #[cfg(test)]
    pub(crate) fn at(ip: &str) -> Self {
        Self {
            ip: Some(ip.to_owned()),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_country(mut self, country: &str) -> Self {
        self.country = Some(country.to_owned());
        self
    }

    /// A client of which only the address matters.
    pub(super) fn from_ip(ip: Option<&str>) -> Self {
        Self {
            ip: ip.map(str::to_owned),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_asn(mut self, asn: i64) -> Self {
        self.asn = Some(asn);
        self
    }

    pub(crate) fn of(headers: &axum::http::HeaderMap) -> Self {
        Self {
            ip: extract_client_ip(headers),
            country: headers
                .get(super::operations::CLIENT_COUNTRY)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            asn: headers
                .get(super::operations::CLIENT_ASN)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok()),
            known_browser: super::known_browser::presented(headers).map(Into::into),
        }
    }

    /// The unverified cookie of a browser that signed in before; see `known_browser`.
    pub(super) fn known_browser(&self) -> Option<&str> {
        self.known_browser
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
    }

    pub(crate) fn ip(&self) -> Option<&str> {
        self.ip.as_deref()
    }

    /// The AS number of the client's provider, if the trusted proxy sent one.
    pub(crate) fn asn(&self) -> Option<i64> {
        self.asn
    }

    /// The two-character code the trusted proxy sent, if any.
    pub(crate) fn country(&self) -> Option<&str> {
        self.country.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };

    #[test]
    fn normalize_email_trims_and_lowercases() {
        assert_eq!(normalize_email(" Alice@Example.COM "), "alice@example.com");
    }

    #[test]
    fn valid_email_accepts_basic_format() {
        assert!(valid_email("a@example.com"));
        assert!(valid_email("name.surname@example.co"));
    }

    #[test]
    fn valid_email_accepts_only_what_the_database_can_store() {
        let domain = "@example.com";
        let longest = format!("{}{domain}", "a".repeat(MAX_EMAIL_CHARS - domain.len()));
        assert!(valid_email(&longest));
        assert!(!valid_email(&format!("a{longest}")));
    }

    #[test]
    fn valid_email_rejects_missing_parts() {
        assert!(!valid_email("not-an-email"));
        assert!(!valid_email("missing-at.example.com"));
        assert!(!valid_email("missing-domain@"));
    }

    #[test]
    fn build_verify_url_preserves_mail_prefix_and_fragment() -> Result<()> {
        for (base, expected_path) in [
            ("https://permesi.dev", "/verify-email"),
            (
                "https://permesi.dev/console/a-._~",
                "/console/a-._~/verify-email",
            ),
        ] {
            let config = AuthConfig::new(base.to_owned());
            let link = build_verify_url(&config, "fixture_-token");
            let parsed = url::Url::parse(&link)?;
            assert_eq!(parsed.origin().ascii_serialization(), "https://permesi.dev");
            assert_eq!(parsed.path(), expected_path);
            assert_eq!(parsed.query(), None);
            assert_eq!(parsed.fragment(), Some("token=fixture_-token"));
        }
        Ok(())
    }

    #[test]
    fn decode_base64_field_rejects_empty_or_invalid() {
        assert!(decode_base64_field(" ").is_err());
        assert!(decode_base64_field("not-base64").is_err());
        assert!(decode_base64_field(&"A".repeat(4096)).is_ok());
        assert!(decode_base64_field(&"A".repeat(4100)).is_err());
    }

    #[test]
    fn decode_base64_field_accepts_valid() {
        let payload = b"hello";
        let encoded = STANDARD.encode(payload);
        let decoded = decode_base64_field(&encoded);
        assert_eq!(decoded.as_deref(), Ok(payload.as_slice()));
    }

    #[test]
    fn generate_verification_token_round_trip() {
        let decoded_len = generate_verification_token()
            .ok()
            .and_then(|token| URL_SAFE_NO_PAD.decode(token.as_bytes()).ok())
            .map(|bytes| bytes.len());
        assert_eq!(decoded_len, Some(32));
    }

    #[test]
    fn hash_verification_token_stable() {
        let first = hash_verification_token("token");
        let second = hash_verification_token("token");
        let different = hash_verification_token("other");
        assert_eq!(first, second);
        assert_ne!(first, different);
    }

    #[test]
    fn extract_client_ip_rejects_raw_cloudflare() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("1.1.1.1"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("2.2.2.2"));
        assert_eq!(extract_client_ip(&headers), None);
    }

    #[test]
    fn extract_client_ip_rejects_raw_forwarded() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 5.6.7.8"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("9.9.9.9"));
        assert_eq!(extract_client_ip(&headers), None);
    }

    #[test]
    fn extract_client_ip_rejects_raw_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("9.9.9.9"));
        assert_eq!(extract_client_ip(&headers), None);
    }

    #[test]
    fn extract_client_ip_none_when_missing() {
        let headers = HeaderMap::new();
        assert_eq!(extract_client_ip(&headers), None);
    }

    #[test]
    fn extract_client_ip_ignores_invalid_forwarding_values() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("attacker"));
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("not-an-ip, 192.0.2.1"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("2001:db8::1"));

        assert_eq!(extract_client_ip(&headers), None);
    }

    #[test]
    fn mailbox_ignores_spelling_that_reaches_the_same_inbox() {
        for (address, expected) in [
            ("alice+shop@example.com", "alice@example.com"),
            ("alice+a+b@example.com", "alice@example.com"),
            ("a.li.ce+x@gmail.com", "alice@gmail.com"),
            ("alice@googlemail.com", "alice@gmail.com"),
            ("a.lice@example.com", "a.lice@example.com"),
            ("+tag@example.com", "+tag@example.com"),
            ("no-at-sign", "no-at-sign"),
        ] {
            assert_eq!(super::mailbox(address), expected);
        }
    }
}
