//! Username normalization, anti-impersonation reserved-name rules, safe external link
//! validation, and RFC 6350 vCard rendering for optional public identity profiles.
//!
//! Strict lowercase ASCII (`[a-z0-9-]`, 3–32 chars, no consecutive hyphens) prevents
//! Unicode homoglyph/confusable spoofing while preserving case-insensitive uniqueness.

use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

/// Minimum length of a public username.
pub const MIN_USERNAME_LEN: usize = 3;
/// Maximum length of a public username.
pub const MAX_USERNAME_LEN: usize = 32;
/// Maximum number of external links stored on a public profile.
pub const MAX_PUBLIC_LINKS: usize = 8;

/// Reserved usernames that cannot be claimed by regular accounts to prevent route
/// collisions, phishing, and platform impersonation.
const RESERVED_USERNAMES: &[&str] = &[
    "about",
    "abuse",
    "account",
    "accounts",
    "admin",
    "administrator",
    "api",
    "app",
    "apps",
    "assets",
    "auth",
    "authorize",
    "avatar",
    "avatars",
    "billing",
    "blog",
    "brand",
    "cdn",
    "console",
    "contact",
    "dashboard",
    "dev",
    "developer",
    "developers",
    "dmca",
    "docs",
    "documentation",
    "email",
    "forgot-password",
    "genesis",
    "gravatar",
    "health",
    "healthz",
    "help",
    "home",
    "hostmaster",
    "iam",
    "identity",
    "idp",
    "index",
    "info",
    "internal",
    "jwks",
    "legal",
    "live",
    "login",
    "logout",
    "mail",
    "me",
    "metrics",
    "mfa",
    "noreply",
    "null",
    "oauth",
    "oauth2",
    "official",
    "oidc",
    "openid",
    "operator",
    "org",
    "organization",
    "organizations",
    "orgs",
    "owner",
    "passkey",
    "passkeys",
    "password",
    "permesi",
    "permesi-admin",
    "permesi-dev",
    "permesi-official",
    "permesi-security",
    "permesi-staff",
    "permesi-support",
    "permesi-team",
    "phishing",
    "postmaster",
    "privacy",
    "profile",
    "profiles",
    "public",
    "ready",
    "register",
    "reset-password",
    "revoke",
    "robots",
    "root",
    "security",
    "session",
    "sessions",
    "settings",
    "signin",
    "signout",
    "signup",
    "sitemap",
    "staff",
    "static",
    "status",
    "support",
    "sysadmin",
    "system",
    "team",
    "terms",
    "token",
    "trust",
    "undefined",
    "user",
    "userinfo",
    "username",
    "users",
    "vcard",
    "verify",
    "verify-email",
    "webmaster",
    "well-known",
    "www",
];

/// Validated external profile link rendered on a public profile card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicProfileLink {
    pub label: String,
    pub url: String,
}

/// Reason a candidate public username was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsernameError {
    TooShort,
    TooLong,
    InvalidCharacters,
    InvalidHyphenPlacement,
    Reserved,
}

impl UsernameError {
    /// Human-readable validation message returned in HTTP 400 responses.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooShort => "Username must be at least 3 characters.",
            Self::TooLong => "Username must be 32 characters or fewer.",
            Self::InvalidCharacters => {
                "Username may contain only ASCII letters, numbers, and hyphens."
            }
            Self::InvalidHyphenPlacement => {
                "Username must start and end with a letter or number and cannot contain consecutive hyphens."
            }
            Self::Reserved => "That username is reserved and cannot be claimed.",
        }
    }
}

/// Normalizes a candidate username to lowercase ASCII and enforces format and reserved-word rules.
///
/// # Errors
/// Returns [`UsernameError`] when length, character set, hyphen placement, or reserved rules fail.
pub fn normalize_username(raw: &str) -> Result<String, UsernameError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() < MIN_USERNAME_LEN {
        return Err(UsernameError::TooShort);
    }
    if normalized.len() > MAX_USERNAME_LEN {
        return Err(UsernameError::TooLong);
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(UsernameError::InvalidCharacters);
    }
    if normalized.starts_with('-') || normalized.ends_with('-') || normalized.contains("--") {
        return Err(UsernameError::InvalidHyphenPlacement);
    }
    if is_reserved_username(&normalized) {
        return Err(UsernameError::Reserved);
    }
    Ok(normalized)
}

/// Checks whether a normalized lowercase username is reserved for platform or security protection.
#[must_use]
pub fn is_reserved_username(normalized: &str) -> bool {
    RESERVED_USERNAMES.contains(&normalized) || normalized.starts_with("permesi-")
}

/// Normalizes a public lookup handle from a URL path without disclosing reserved-name rules.
/// Returns `None` if the segment cannot possibly match a stored username.
#[must_use]
pub fn normalize_lookup_username(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() < MIN_USERNAME_LEN || normalized.len() > MAX_USERNAME_LEN {
        return None;
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    if normalized.starts_with('-') || normalized.ends_with('-') || normalized.contains("--") {
        return None;
    }
    Some(normalized)
}

/// Validates an optional text field with bounded Unicode scalar length and no control characters.
///
/// # Errors
/// Returns a user-facing error message if length or control-character checks fail.
pub fn validate_text_field(
    raw: Option<String>,
    field_name: &'static str,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<Option<String>, String> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!(
            "{field_name} must be {max_chars} characters or fewer."
        ));
    }
    let bad_control = trimmed.chars().any(|ch| {
        if allow_newlines && (ch == '\n' || ch == '\r') {
            return false;
        }
        ch.is_control()
    });
    if bad_control {
        return Err(format!("{field_name} cannot contain control characters."));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Validates a public HTTP(S) URL, rejecting `javascript:`, `data:`, embedded credentials,
/// and control characters to prevent stored XSS and open-credential leaks.
///
/// # Errors
/// Returns a user-facing error message when the URL is malformed or uses a disallowed scheme.
pub fn validate_public_url(raw: &str, field_name: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > 255 {
        return Err(format!("{field_name} must be 255 characters or fewer."));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field_name} cannot contain control characters."));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| format!("{field_name} must be a valid https:// or http:// URL."))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(format!("{field_name} must use https:// or http://."));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{field_name} must not include credentials."));
    }
    if parsed.host_str().is_none() {
        return Err(format!("{field_name} must include a valid host."));
    }
    let canonical = parsed.to_string();
    if canonical.len() > 255 {
        return Err(format!("{field_name} must be 255 characters or fewer."));
    }
    Ok(canonical)
}

/// Validates an array of external profile links (at most 8 links, safe labels and HTTP(S) URLs).
///
/// # Errors
/// Returns a user-facing error message when link count, label, or URL validation fails.
pub fn validate_links(raw: Vec<PublicProfileLink>) -> Result<Vec<PublicProfileLink>, String> {
    if raw.len() > MAX_PUBLIC_LINKS {
        return Err(format!(
            "At most {MAX_PUBLIC_LINKS} external links are allowed."
        ));
    }
    let mut validated = Vec::with_capacity(raw.len());
    for link in raw {
        let label = link.label.trim();
        if label.is_empty() {
            return Err("Each external link must include a label.".to_owned());
        }
        if label.chars().count() > 40 {
            return Err("Link labels must be 40 characters or fewer.".to_owned());
        }
        if label.chars().any(char::is_control) {
            return Err("Link labels cannot contain control characters.".to_owned());
        }
        let url = validate_public_url(&link.url, "External link URL")?;
        validated.push(PublicProfileLink {
            label: label.to_owned(),
            url,
        });
    }
    Ok(validated)
}

/// Explicitly published fields rendered into an RFC 6350 vCard 4.0 document.
#[derive(Debug, Clone, Copy)]
pub struct VCardInput<'a> {
    pub username: &'a str,
    pub profile_url: &'a str,
    pub display_name: Option<&'a str>,
    pub headline: Option<&'a str>,
    pub bio: Option<&'a str>,
    pub location: Option<&'a str>,
    pub website: Option<&'a str>,
    pub avatar_url: Option<&'a str>,
}

/// Renders an RFC 6350 vCard 4.0 document exclusively from explicitly published public fields.
#[must_use]
pub fn render_vcard(input: &VCardInput<'_>) -> String {
    let mut lines = vec![
        "BEGIN:VCARD".to_owned(),
        "VERSION:4.0".to_owned(),
        format!(
            "FN:{}",
            escape_vcard_text(input.display_name.unwrap_or(input.username))
        ),
        format!("NICKNAME:{}", escape_vcard_text(input.username)),
        format!("URL:{}", escape_vcard_uri(input.profile_url)),
    ];
    if let Some(title) = input.headline {
        lines.push(format!("TITLE:{}", escape_vcard_text(title)));
    }
    if let Some(note) = input.bio {
        lines.push(format!("NOTE:{}", escape_vcard_text(note)));
    }
    if let Some(loc) = input.location {
        lines.push(format!("ADR;TYPE=home:;;{};;;;", escape_vcard_text(loc)));
    }
    if let Some(site) = input.website {
        lines.push(format!("URL;TYPE=work:{}", escape_vcard_uri(site)));
    }
    if let Some(photo) = input.avatar_url {
        lines.push(format!(
            "PHOTO;MEDIATYPE=image/png:{}",
            escape_vcard_uri(photo)
        ));
    }
    lines.push("END:VCARD".to_owned());
    lines.join("\r\n") + "\r\n"
}

fn escape_vcard_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other if other.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

fn escape_vcard_uri(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_normalization_enforces_ascii_uniqueness_and_reserved_names() {
        assert_eq!(normalize_username("  Alice "), Ok("alice".to_owned()));
        assert_eq!(
            normalize_username("Ada-Lovelace-42"),
            Ok("ada-lovelace-42".to_owned())
        );

        assert_eq!(normalize_username("ab"), Err(UsernameError::TooShort));
        assert_eq!(
            normalize_username(&"a".repeat(33)),
            Err(UsernameError::TooLong)
        );
        // Confusable Unicode characters and underscores are rejected.
        assert_eq!(
            normalize_username("al\u{0456}ce"),
            Err(UsernameError::InvalidCharacters)
        );
        assert_eq!(
            normalize_username("ada_lovelace"),
            Err(UsernameError::InvalidCharacters)
        );
        assert_eq!(
            normalize_username("-alice"),
            Err(UsernameError::InvalidHyphenPlacement)
        );
        assert_eq!(
            normalize_username("alice-"),
            Err(UsernameError::InvalidHyphenPlacement)
        );
        assert_eq!(
            normalize_username("al--ice"),
            Err(UsernameError::InvalidHyphenPlacement)
        );

        for reserved in [
            "admin",
            "api",
            "permesi",
            "permesi-ops",
            "well-known",
            "oauth",
            "account",
        ] {
            assert_eq!(
                normalize_username(reserved),
                Err(UsernameError::Reserved),
                "{reserved}"
            );
        }
    }

    #[test]
    fn public_url_validation_rejects_xss_and_credentials() {
        assert!(validate_public_url("https://example.com/alice", "Website").is_ok());
        assert!(validate_public_url("javascript:alert(1)", "Website").is_err());
        assert!(validate_public_url("data:text/html,<script>", "Website").is_err());
        assert!(validate_public_url("https://user:pass@example.com/", "Website").is_err());
        assert!(validate_public_url("https://example.com/\nX-Header: 1", "Website").is_err());
        // Unicode path characters percent-encode to 6 bytes each and must be rechecked against 255.
        let unicode_expanding = format!("https://example.com/{}", "é".repeat(50));
        assert!(unicode_expanding.len() < 255);
        assert!(validate_public_url(&unicode_expanding, "Website").is_err());
    }

    #[test]
    fn vcard_escapes_special_characters_and_strips_crlf_injection() {
        let card = render_vcard(&VCardInput {
            username: "alice",
            profile_url: "https://permesi.com/u/alice",
            display_name: Some("Alice; Jr, \\ Test"),
            headline: Some("Founder\r\nEMAIL:injected@example.com"),
            bio: Some("Line 1\nLine 2"),
            location: None,
            website: Some("https://alice.example"),
            avatar_url: Some("https://permesi.com/a/00000000-0000-0000-0000-000000000001?s=256"),
        });
        assert!(card.contains("FN:Alice\\; Jr\\, \\\\ Test\r\n"));
        assert!(card.contains("TITLE:Founder\\nEMAIL:injected@example.com\r\n"));
        assert!(!card.contains("\r\nEMAIL:injected@example.com\r\n"));
        assert!(card.contains("NOTE:Line 1\\nLine 2\r\n"));
        assert!(card.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert!(card.ends_with("END:VCARD\r\n"));
    }
}
