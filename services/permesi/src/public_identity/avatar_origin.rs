//! The dedicated public origin for avatar images.
//!
//! User-uploaded images can be kept off the hosts that serve login and the web application.
//! This module validates that origin and parses request authorities strictly enough to route
//! on them: a hostname that two components could read differently is refused, never guessed.

use anyhow::{Result, ensure};
use std::net::Ipv6Addr;
use url::{Host, Url};

const HTTPS_PORT: u16 = 443;

/// Canonical HTTPS origin that serves only avatar images.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarOrigin {
    origin: String,
    host: String,
    port: u16,
}

impl AvatarOrigin {
    /// Parses an exact canonical HTTPS origin with a DNS hostname.
    ///
    /// # Errors
    /// Returns an error for any other scheme, an IP address, a trailing dot, an invalid DNS
    /// label, port zero, credentials, a path, a query, a fragment, or a spelling that differs
    /// from the canonical origin. International names must be given as punycode.
    pub fn parse(value: &str) -> Result<Self> {
        const EXPECTED: &str = "expected a canonical origin such as https://avatars.example.com";
        let url = Url::parse(value).map_err(|_| anyhow::anyhow!(EXPECTED))?;
        ensure!(url.scheme() == "https", EXPECTED);
        ensure!(url.origin().ascii_serialization() == value, EXPECTED);
        let Some(Host::Domain(host)) = url.host() else {
            anyhow::bail!(EXPECTED);
        };
        ensure!(is_dns_name(host), EXPECTED);
        let port = url.port().unwrap_or(HTTPS_PORT);
        ensure!(port != 0, EXPECTED);
        Ok(Self {
            origin: value.to_owned(),
            host: host.to_owned(),
            port,
        })
    }

    /// The origin without a trailing slash, the base of every generated avatar URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.origin
    }

    /// Whether `url` names the same host, on any port.
    pub(crate) fn shares_host_with(&self, url: &str) -> bool {
        Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|host| host.trim_end_matches('.') == self.host)
    }

    /// Whether a request names this hostname, on any port.
    pub(crate) fn matches_host(&self, authority: &RequestAuthority) -> bool {
        authority.host == self.host
    }

    /// Whether a request names this origin's public port; an omitted port means 443.
    pub(crate) fn matches_port(&self, authority: &RequestAuthority) -> bool {
        authority.port == self.port
    }
}

/// Whether every label is a valid ASCII hostname label; rejects empty ones.
fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Host and port a request asked for, normalized for comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestAuthority {
    /// Lowercase name without its DNS root dot, or a canonical IP address.
    host: String,
    port: u16,
    root_dot: bool,
}

impl RequestAuthority {
    /// Whether the host was spelled with a trailing DNS root dot.
    pub(crate) const fn has_root_dot(&self) -> bool {
        self.root_dot
    }

    /// Parses `host[:port]`, or returns `None` for anything ambiguous: user information,
    /// percent-encoding, lists, or an empty, zero or non-decimal port. One DNS root dot is
    /// valid and remembered, so the caller can refuse it.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let (host, port, root_dot) = if let Some(rest) = raw.strip_prefix('[') {
            let (address, port) = rest.split_once(']')?;
            (address.parse::<Ipv6Addr>().ok()?.to_string(), port, false)
        } else {
            let end = raw.find(':').unwrap_or(raw.len());
            let (host, port) = raw.split_at_checked(end)?;
            let (host, root_dot) = host
                .strip_suffix('.')
                .map_or((host, false), |name| (name, true));
            let valid = !host.is_empty()
                && !host.ends_with('.')
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte));
            valid.then(|| (host.to_ascii_lowercase(), port, root_dot))?
        };
        let port = match port.strip_prefix(':') {
            Some(digits) if digits.bytes().all(|byte| byte.is_ascii_digit()) => {
                digits.parse().ok().filter(|port| *port != 0)?
            }
            None if port.is_empty() => HTTPS_PORT,
            _ => return None,
        };
        Some(Self {
            host,
            port,
            root_dot,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avatar_origin_accepts_only_canonical_https_dns_origins() -> Result<()> {
        let origin = AvatarOrigin::parse("https://avatars.example.com")?;
        assert_eq!(origin.as_str(), "https://avatars.example.com");
        AvatarOrigin::parse("https://avatars.permesi.localhost:8443")?;
        AvatarOrigin::parse("https://xn--bcher-kva.example")?;
        for invalid in [
            "",
            "avatars.example.com",
            "http://avatars.example.com",
            "https://avatars.example.com/",
            "https://avatars.example.com/images",
            "https://avatars.example.com?x=1",
            "https://avatars.example.com#x",
            "https://avatars.example.com:443",
            "https://avatars.example.com.",
            "https://Avatars.example.com",
            "https://user@avatars.example.com",
            "https://192.0.2.1",
            "https://[::1]",
            "https://avatars.example.com:0",
            "https://avatars..example.com",
            "https://avatars_example.com",
            "https://-avatars.example.com",
            "https://b\u{fc}cher.example",
        ] {
            assert!(AvatarOrigin::parse(invalid).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn avatar_origin_detects_shared_hosts_across_ports_and_case() -> Result<()> {
        let origin = AvatarOrigin::parse("https://avatars.example.com")?;
        assert!(origin.shares_host_with("https://AVATARS.example.com:8443/path"));
        assert!(origin.shares_host_with("https://avatars.example.com."));
        assert!(!origin.shares_host_with("https://auth.example.com"));
        Ok(())
    }

    #[test]
    fn request_authority_rejects_ambiguous_spellings() {
        let parsed = |raw| RequestAuthority::parse(raw).map(|a| (a.host, a.port));
        assert_eq!(
            parsed("Avatars.Example.com"),
            Some(("avatars.example.com".to_owned(), 443))
        );
        assert_eq!(parsed("10.0.0.7:8443"), Some(("10.0.0.7".to_owned(), 8443)));
        assert_eq!(parsed("[::1]:8443"), Some(("::1".to_owned(), 8443)));
        // The root dot is valid DNS, and IPv6 spellings of one address are equal.
        assert_eq!(
            parsed("Auth.example.com.:443"),
            Some(("auth.example.com".to_owned(), 443))
        );
        assert_eq!(
            RequestAuthority::parse("[::1]"),
            RequestAuthority::parse("[0:0:0:0:0:0:0:1]:443")
        );
        assert_ne!(
            RequestAuthority::parse("example.com."),
            RequestAuthority::parse("example.com")
        );
        for invalid in [
            "",
            ".",
            ":443",
            "example.com..",
            "example.com:",
            "example.com:0",
            "example.com:+443",
            "example.com:65536",
            "example.com:443:443",
            "a.example.com,b.example.com",
            "user@example.com",
            "example%2ecom",
            "exa mple.com",
            "[::1",
            "[::1]x",
            "[example.com]",
        ] {
            assert_eq!(parsed(invalid), None, "{invalid}");
        }
    }
}
